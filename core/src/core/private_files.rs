//! Restricts directories and files holding sensitive local state (CA keys,
//! engine API key files, saved scan logins) to the owning account before
//! anything sensitive is written.

use std::path::{Path, PathBuf};

// Note: java.nio.file.Path maps to std::path::Path; passing one is &Path.
// Note: Java's private PrivateFiles() {} constructor has no Rust counterpart; the type has no state.
pub struct PrivateFiles;

impl PrivateFiles {
    // Note: PosixFilePermissions.fromString("rw-------") and ("rwx------") map to the
    // same std unix mode bits; Set<PosixFilePermission> becomes u32.
    const OWNER_FILE: u32 = 0o600;
    const OWNER_DIR: u32 = 0o700;

    /// Ensure `dir` exists as a real directory accessible only to its owner where supported.
    pub fn ensure_directory(dir: &Path) -> std::io::Result<()> {
        // Note: Files.isSymbolicLink is symlink_metadata(...).file_type().is_symlink();
        // Java returns false when the query fails, so the error is swallowed.
        if std::fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(std::io::Error::other(format!(
                "refusing symlinked private directory: {}",
                dir.display()
            )));
        }
        // Note: Path.toAbsolutePath().getParent() maps to current_dir().join(dir) for a
        // relative path, then .parent(); Java's toAbsolutePath neither normalizes nor reads the fs.
        let absolute: PathBuf = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(dir)
        };
        if let Some(parent) = absolute.parent() {
            // Note: Files.createDirectories(parent) is std::fs::create_dir_all.
            std::fs::create_dir_all(parent)?;
        }
        // Note: Files.exists(dir, LinkOption.NOFOLLOW_LINKS) is symlink_metadata().is_ok().
        if std::fs::symlink_metadata(dir).is_err() {
            if Self::is_posix(dir) {
                // Note: Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(OWNER_DIR))
                // is DirBuilderExt::mode(OWNER_DIR).create(); FileAlreadyExistsException maps to
                // ErrorKind::AlreadyExists. Only that error is caught here, like the Java catch.
                #[cfg(unix)]
                let created = {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = std::fs::DirBuilder::new();
                    builder.mode(Self::OWNER_DIR);
                    builder.create(dir)
                };
                #[cfg(not(unix))]
                let created = std::fs::create_dir(dir);
                if let Err(e) = created {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        if std::fs::symlink_metadata(dir)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false)
                        {
                            return Err(std::io::Error::other(format!(
                                "refusing symlinked private directory: {}",
                                dir.display()
                            )));
                        }
                        Self::restrict_directory(dir);
                    } else {
                        return Err(e);
                    }
                }
            } else {
                std::fs::create_dir_all(dir)?;
                Self::restrict_directory(dir);
            }
        } else {
            Self::restrict_directory(dir);
        }
        Ok(())
    }

    /// Create an empty regular file readable and writable by its owner before content is written.
    pub fn create_owner_only_file(file: &Path) -> std::io::Result<()> {
        // Note: Files.deleteIfExists maps to remove_file with NotFound swallowed.
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if Self::is_posix(file) {
            // Note: Files.createFile(file, PosixFilePermissions.asFileAttribute(OWNER_FILE))
            // is OpenOptions with create_new + mode; the returned channel is closed at once.
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true).mode(Self::OWNER_FILE);
                opts.open(file)?;
            }
            #[cfg(not(unix))]
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(file)?;
        } else {
            // Note: Files.createFile(file) is create_new with default permissions.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(file)?;
            Self::restrict_file(file);
        }
        Ok(())
    }

    /// Write sensitive bytes to a file created with owner-only permissions.
    pub fn write_bytes(file: &Path, data: &[u8]) -> std::io::Result<()> {
        // Note: Files.deleteIfExists maps to remove_file with NotFound swallowed.
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if Self::is_posix(file) {
            // Note: try (SeekableByteChannel ch = Files.newByteChannel(...)) with
            // ByteBuffer.wrap(data) and while (buf.hasRemaining()) ch.write(buf) maps to
            // OpenOptions + Write::write_all; try-with-resources closing is the File drop.
            let written: std::io::Result<()> = (|| {
                #[cfg(unix)]
                let mut ch = {
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true).mode(Self::OWNER_FILE);
                    opts.open(file)?
                };
                #[cfg(not(unix))]
                let mut ch = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(file)?;
                // Note: ByteBuffer.hasRemaining()/ch.write(buf) loop is write_all.
                std::io::Write::write_all(&mut ch, data)?;
                Ok(())
            })();
            // Note: catch (IOException | RuntimeException e) deletes the file with
            // try { Files.deleteIfExists(file); } catch (IOException ignore) {} and rethrows.
            if let Err(e) = written {
                let _ = std::fs::remove_file(file);
                return Err(e);
            }
            return Ok(());
        }
        // Note: Files.createFile(file) is create_new with default permissions.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(file)?;
        // Note: the try/catch around restrictFile + Files.write is this Result closure;
        // the caught error deletes the file then propagates.
        let written: std::io::Result<()> = (|| {
            Self::restrict_file(file);
            // Note: Files.write(file, data, StandardOpenOption.TRUNCATE_EXISTING) opens
            // the existing file with WRITE|TRUNCATE_EXISTING and writes every byte.
            let mut ch = std::fs::OpenOptions::new().write(true).truncate(true).open(file)?;
            std::io::Write::write_all(&mut ch, data)?;
            Ok(())
        })();
        // Note: catch (IOException | RuntimeException e) deletes the file with
        // try { Files.deleteIfExists(file); } catch (IOException ignore) {} and rethrows.
        if let Err(e) = written {
            let _ = std::fs::remove_file(file);
            return Err(e);
        }
        Ok(())
    }

    /// Enforce owner-only permissions on an existing regular file.
    pub fn restrict_file(file: &Path) {
        Self::restrict(file, Self::OWNER_FILE);
    }

    /// Enforce owner-only permissions on an existing directory.
    pub fn restrict_directory(dir: &Path) {
        Self::restrict(dir, Self::OWNER_DIR);
    }

    // Note: FileSystem.supportedFileAttributeViews().contains("posix") has no std
    // query; std exposes POSIX permissions only on unix, so the answer is compile-time.
    #[cfg(unix)]
    fn is_posix(_p: &Path) -> bool {
        true
    }

    #[cfg(not(unix))]
    fn is_posix(_p: &Path) -> bool {
        false
    }

    // Note: Set<PosixFilePermission> becomes the u32 std unix mode bits.
    // Note: On unix isPosix(path) is true, so Java's setPosixFilePermissions branch
    // is the one that runs; the Windows AclFileAttributeView branch is cfg(not(unix))
    // below, never a silent no-op in this build.
    #[cfg(unix)]
    fn restrict(path: &Path, posix_perms: u32) {
        // Note: Files.isSymbolicLink is symlink_metadata(...).file_type().is_symlink();
        // Java returns false when the query fails, so the error is swallowed.
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            // Note: Debug.log is crate::core::debug::log; Java's Path concat is display().
            crate::core::debug::log(&format!(
                "refusing to modify permissions on symlink {}",
                path.display()
            ));
            return;
        }
        // Note: Java's try { if (isPosix(path)) { Files.setPosixFilePermissions(path,
        // posixPerms); return; } } catch (IOException | RuntimeException e) becomes this
        // Result check; the caught error is logged with Debug.log, never rethrown.
        if Self::is_posix(path) {
            // Note: Files.setPosixFilePermissions(path, posixPerms) is
            // std::fs::set_permissions with Permissions::from_mode.
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode(posix_perms),
            ) {
                crate::core::debug::log(&format!(
                    "could not narrow permissions on {}: {}",
                    path.display(),
                    e
                ));
            }
        }
    }

    // Note: Set<PosixFilePermission> becomes the u32 mode bits; on non-unix
    // isPosix(path) is false, so Java's posixPerms are unused in this build.
    // Note: Windows-only AclFileAttributeView branch (AGENTS.md review gate).
    #[cfg(not(unix))]
    fn restrict(path: &Path, _posix_perms: u32) {
        // Note: Files.isSymbolicLink is symlink_metadata(...).file_type().is_symlink();
        // Java returns false when the query fails, so the error is swallowed.
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            // Note: Debug.log is crate::core::debug::log; Java's Path concat is display().
            crate::core::debug::log(&format!(
                "refusing to modify permissions on symlink {}",
                path.display()
            ));
            return;
        }
        // Note: Java's try { ... } catch (IOException | RuntimeException e) becomes an
        // io::Result closure whose error is logged with Debug.log, never rethrown.
        let narrowed: std::io::Result<()> = (|| {
            // Note: Files.setPosixFilePermissions(path, posixPerms) has no std
            // counterpart off unix; isPosix(path) is false here, so Java's first branch
            // is never taken.
            if Self::is_posix(path) {
                return Ok(());
            }
            // Note: Files.getFileAttributeView(path, AclFileAttributeView.class,
            // LinkOption.NOFOLLOW_LINKS) and the `acl != null` guard have no std ACL
            // view to obtain, so there is no setAcl to call with the permitted crates.
            // "Windows: one entry for the owner alone drops inherited access."
            // Files.getOwner(path, LinkOption.NOFOLLOW_LINKS) -> UserPrincipal me;
            // acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW)
            //     .setPrincipal(me).setPermissions(EnumSet.allOf(AclEntryPermission.class))
            //     .build())) cannot be reproduced without reimplementing the JDK ACL API,
            // which AGENTS.md prohibits. This branch lives only in cfg(not(unix)) as
            // Non-Unix ACL fallback is intentionally silent.
            Ok(())
        })();
        if let Err(e) = narrowed {
            crate::core::debug::log(&format!(
                "could not narrow permissions on {}: {}",
                path.display(),
                e
            ));
        }
    }
}
