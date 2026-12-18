//! Protected handoff file between the desktop user and the elevated helper.
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, SetFileInformationByHandle, CREATE_NEW, DELETE,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn process_sid(process: HANDLE) -> io::Result<String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut needed = 0;
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut data = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            data.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = &*data.as_ptr().cast::<TOKEN_USER>();
        let mut sid_string = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_string) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _allocation = LocalAllocation(sid_string.cast());
        let mut len = 0;
        while *sid_string.add(len) != 0 {
            len += 1;
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
            sid_string, len,
        )))
    }
}

fn session_descriptor(owner: &str) -> io::Result<LocalAllocation> {
    // Explicit owner allows an elevated desktop whose token default owner is Administrators.
    let sddl = format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;SY)(A;;FA;;;BA)");
    let wide: Vec<_> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor))
}

fn descriptor_text(descriptor: &LocalAllocation) -> io::Result<Vec<u16>> {
    let mut raw = null_mut();
    let mut length = 0;
    unsafe {
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut raw,
            &mut length,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _allocation = LocalAllocation(raw.cast());
        Ok(std::slice::from_raw_parts(raw, length as usize).to_vec())
    }
}

fn delete_on_close(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn write_session_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let descriptor = session_descriptor(&process_sid(unsafe { GetCurrentProcess() })?)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_WRITE | DELETE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_handle(handle) };
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        delete_on_close(&file)?;
        return Err(error);
    }
    Ok(())
}

pub fn read_session_file(path: &Path, max_bytes: u64) -> io::Result<(File, String)> {
    let file = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > max_bytes
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid TUN session file type or size",
        ));
    }
    let mut raw = String::new();
    (&file).take(max_bytes + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TUN session file is too large",
        ));
    }
    Ok((file, raw))
}

/// Only mark this exact handle for deletion after confirming its owner and protected DACL.
pub fn verify_session_owner(file: &File, parent_pid: u32) -> io::Result<()> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, parent_pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    let expected = session_descriptor(&process_sid(process.as_raw_handle())?)?;
    let mut raw = null_mut();
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut raw,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let actual = LocalAllocation(raw);
    if descriptor_text(&actual)? != descriptor_text(&expected)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TUN session owner or protected ACL does not match the desktop process",
        ));
    }
    delete_on_close(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumes_protected_handoff_and_preserves_unverified_files() {
        let dir = std::env::temp_dir().join(format!("rustsuite-acl-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("session.json");
        write_session_file(&path, b"{}").unwrap();
        assert!(write_session_file(&path, b"again").is_err());
        let (verified, raw) = read_session_file(&path, 16).unwrap();
        assert_eq!(raw, "{}");
        verify_session_owner(&verified, std::process::id()).unwrap();
        drop(verified);
        assert!(!path.exists());
        std::fs::write(&path, b"{}").unwrap();
        let (unverified, _) = read_session_file(&path, 16).unwrap();
        assert!(verify_session_owner(&unverified, std::process::id()).is_err());
        drop(unverified);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
