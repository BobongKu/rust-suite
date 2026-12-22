//! Android SDK Manager catalog and interactive system image installation.
use super::{avd, sdk};
use crate::mobile::types::MobileSystemImageDto;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    sdk_root: String,
    images: Vec<Package>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    package_id: String,
    api: String,
    tag: String,
    abi: String,
    description: String,
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Progress {
    License { text: String },
    Installing { percent: Option<u8> },
}

fn package(id: &str, host: &str) -> Option<Package> {
    let mut parts = id.strip_prefix("system-images;android-")?.split(';');
    let (api, tag, abi) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || id.len() > 150
        || avd::abi_rank(host, abi) == 0
        || tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || api.split('.').count() > 2
        || !api
            .split('.')
            .all(|s| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(Package {
        package_id: id.to_owned(),
        api: api.to_owned(),
        tag: tag.to_owned(),
        abi: abi.to_owned(),
        description: String::new(),
    })
}

fn parse_catalog(output: &str, host: &str, installed: &[MobileSystemImageDto]) -> Vec<Package> {
    let mut seen: HashSet<String> = installed
        .iter()
        .map(|i| i.rel_path.replace('/', ";"))
        .collect();
    let mut images = Vec::new();
    for line in output.lines() {
        let mut cols = line.split('|').map(str::trim);
        let Some(mut image) = cols.next().and_then(|id| package(id, host)) else {
            continue;
        };
        let (Some(_), Some(description), None) = (cols.next(), cols.next(), cols.next()) else {
            continue; // installed packages also have a location column
        };
        if seen.insert(image.package_id.clone()) {
            image.description = description.to_owned();
            images.push(image);
        }
    }
    images.sort_by_cached_key(|i| {
        let version: Vec<_> = i
            .api
            .split('.')
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        (
            std::cmp::Reverse(version),
            std::cmp::Reverse(avd::abi_rank(host, &i.abi)),
            i.tag != "google_apis",
            i.tag.clone(),
        )
    });
    images
}

struct Tools {
    root: PathBuf,
    command: Command,
}

fn tools() -> Result<Tools, String> {
    let roots = sdk::list_candidate_sdk_roots();
    let manager = sdk::find_cmdline_tool(&roots, "sdkmanager")
        .ok_or("Install Android SDK Command-line Tools (sdkmanager) and refresh.")?;
    let java =
        sdk::java_binary().ok_or("Java not found. Set JAVA_HOME or install Android Studio.")?;
    // A distribution SDK such as /usr/lib/android-sdk is often read-only.
    let root = roots
        .into_iter()
        .find(|root| tempfile::tempfile_in(root).is_ok())
        .unwrap_or_else(sdk::user_sdk_dir);
    let manager = fs::canonicalize(&manager).unwrap_or(manager);
    let dir = sdk::tool_path(&manager)
        .parent()
        .and_then(Path::parent)
        .ok_or("Invalid sdkmanager location.")?;
    let jar = dir.join("lib/sdkmanager-classpath.jar");
    // Run the same CLI as the official launchers directly. This handles spaces in
    // Windows SDK paths and makes cancellation terminate Java, not a shell wrapper.
    let mut command = if jar.is_file() {
        let mut cmd = super::sdk_command(&java);
        cmd.arg(format!("-Dcom.android.sdklib.toolsdir={}", dir.display()))
            .arg("-Dfile.encoding=UTF-8")
            .arg("-classpath")
            .arg(jar)
            .arg("com.android.sdklib.tool.sdkmanager.SdkManagerCli");
        cmd
    } else {
        let mut cmd = super::sdk_command(sdk::tool_path(&manager));
        if let Some(home) = java.parent().and_then(Path::parent) {
            cmd.env("JAVA_HOME", home);
        }
        cmd
    };
    command.arg("--channel=0");
    Ok(Tools { root, command })
}

pub fn catalog() -> Result<Catalog, String> {
    let Tools { root, mut command } = tools()?;
    // Listing packages shouldn't create an empty SDK that shadows the distribution SDK.
    let list_root = if root.is_dir() {
        root.clone()
    } else {
        sdk::detect_sdk_root().unwrap_or_else(|| root.clone())
    };
    command
        .arg(format!("--sdk_root={}", list_root.display()))
        .arg("--list");
    let log = run(&mut command, Duration::from_secs(90), None, |_| Ok(()))?
        .ok_or("Image lookup cancelled.")?;
    if !log.contains("Available Packages:") || !log.contains("system-images;android-") {
        return Err(format!(
            "No system image catalog from sdkmanager. {}",
            diagnostic(&log)
        ));
    }
    Ok(Catalog {
        sdk_root: root.to_string_lossy().into_owned(),
        images: parse_catalog(&log, avd::host_arch(), &avd::list_installed_system_images()),
    })
}

struct Active {
    id: String,
    actions: mpsc::Sender<Option<String>>,
}

#[derive(Default)]
pub struct Installer(Mutex<Option<Active>>);

impl Installer {
    pub fn action(&self, id: &str, license: Option<String>) -> Result<(), String> {
        let active = self.0.lock().unwrap_or_else(|e| e.into_inner());
        active
            .as_ref()
            .filter(|job| job.id == id)
            .ok_or("No matching image installation.")?
            .actions
            .send(license)
            .map_err(|_| "Image installation ended.".to_owned())
    }

    pub fn install(
        &self,
        id: String,
        package_id: &str,
        expected_root: &str,
        progress: impl FnMut(Progress) -> Result<(), String>,
    ) -> Result<Option<MobileSystemImageDto>, String> {
        let image =
            package(package_id, avd::host_arch()).ok_or("Invalid or incompatible system image.")?;
        let (actions, input) = mpsc::channel();
        {
            let mut active = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_some() {
                return Err("Another system image installation is running.".into());
            }
            *active = Some(Active { id, actions });
        }
        let result = (|| {
            let Tools { root, mut command } = tools()?;
            if root != Path::new(expected_root) {
                return Err("Android SDK location changed. Refresh the image list.".into());
            }
            let rel = image.package_id.replace(';', "/");
            if let Some(installed) = installed_image(&root, &rel) {
                return Ok(Some(installed));
            }
            fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            command
                .arg(format!("--sdk_root={}", root.display()))
                .args(["--install", package_id]);
            let Some(log) = run(
                &mut command,
                Duration::from_secs(3600),
                Some(input),
                progress,
            )?
            else {
                return Ok(None);
            };
            installed_image(&root, &rel).map(Some).ok_or_else(|| {
                format!(
                    "sdkmanager did not install {package_id}. {}",
                    diagnostic(&log)
                )
            })
        })();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        result
    }
}

fn installed_image(root: &Path, rel: &str) -> Option<MobileSystemImageDto> {
    let system = root.join(rel).join("system.img");
    if !system
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0)
    {
        return None;
    }
    avd::list_installed_system_images_in_roots(&[root.to_owned()])
        .into_iter()
        .find(|i| i.rel_path == rel)
}

fn diagnostic(log: &str) -> String {
    log.lines()
        .rev()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(800)
        .collect()
}

fn license_prompt(log: &str) -> Option<String> {
    let (before, _) = log.rsplit_once("Accept? (y/N)")?;
    let header = before
        .split(['\r', '\n'])
        .find(|line| line.starts_with("License ") && line.ends_with(':'))?;
    let start = before.find(header)?;
    Some(before[start..].trim().to_owned())
}

fn percentage(log: &str) -> Option<u8> {
    let (before, _) = log.rsplit_once('%')?;
    before
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
        .filter(|p| *p <= 100)
}

// Keep the process alive while a license is displayed. An affirmative reply must
// match the exact prompt shown for this job. Closing the dialog sends cancellation.
fn run(
    command: &mut Command,
    timeout: Duration,
    actions: Option<mpsc::Receiver<Option<String>>>,
    mut progress: impl FnMut(Progress) -> Result<(), String>,
) -> Result<Option<String>, String> {
    let (mut reader, writer) = std::io::pipe().map_err(|e| e.to_string())?;
    let mut child = command
        .stdin(if actions.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(writer.try_clone().map_err(|e| e.to_string())?)
        .stderr(writer)
        .spawn()
        .map_err(|e| format!("Could not start sdkmanager: {e}"))?;
    command.stdout(Stdio::null()).stderr(Stdio::null());
    let (send, output) = mpsc::sync_channel(16);
    std::thread::spawn(move || {
        let mut buf = [0; 8192];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 || send.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let result = (|| {
        let start = Instant::now();
        let mut log = Vec::new();
        let mut prompt = None;
        let mut last = None;
        loop {
            if start.elapsed() > timeout {
                return Err("sdkmanager timed out. Check your network and try again.".into());
            }
            if let Some(input) = &actions {
                if let Ok(reply) = input.try_recv() {
                    let Some(text) = reply else { return Ok(None) };
                    if prompt.as_ref() != Some(&text) {
                        return Err("The Android SDK license prompt changed. Please retry.".into());
                    }
                    child
                        .stdin
                        .as_mut()
                        .ok_or("sdkmanager input closed.")?
                        .write_all(b"y\n")
                        .map_err(|e| e.to_string())?;
                    prompt = None;
                    log.clear();
                    progress(Progress::Installing { percent: None })?;
                }
            }
            match output.recv_timeout(Duration::from_millis(120)) {
                Ok(chunk) => {
                    log.extend_from_slice(&chunk);
                    if actions.is_some() && log.len() > 256 * 1024 {
                        log.drain(..128 * 1024);
                    } else if log.len() > 8 * 1024 * 1024 {
                        return Err("sdkmanager output exceeded the size limit.".into());
                    }
                    if actions.is_some() && prompt.is_none() {
                        let text = String::from_utf8_lossy(&log[log.len().saturating_sub(1024)..]);
                        if text.contains("Accept? (y/N)") {
                            let license = license_prompt(&String::from_utf8_lossy(&log))
                                .ok_or("Could not read the full Android SDK license.")?;
                            progress(Progress::License {
                                text: license.clone(),
                            })?;
                            prompt = Some(license);
                        } else if let Some(percent) = percentage(&text) {
                            if last != Some(percent) {
                                last = Some(percent);
                                progress(Progress::Installing { percent: last })?;
                            }
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                        let log = String::from_utf8_lossy(&log).into_owned();
                        return if status.success() {
                            Ok(Some(log))
                        } else {
                            Err(format!("sdkmanager ({status}): {}", diagnostic(&log)))
                        };
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    })();
    if !matches!(result, Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_catalog_filters_installed_and_incompatible_packages() {
        let log = "system-images;android-35;google_apis;x86_64 | 9 | Google APIs\r\n\
                   system-images;android-36.1;default;x86_64 | 2 | Android\r\n\
                   system-images;android-36.1;default;x86_64 | 2 | Android\r\n\
                   system-images;android-36;google_apis;arm64-v8a | 1 | ARM\r\n\
                   system-images;android-34;default;x86 | 1 | Installed | path\r\n\
                   system-images;android-38.0-beta1;default;x86_64 | 1 | Beta\r\n";
        let list = parse_catalog(log, "x86_64", &[]);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].api, "36.1");
        assert_eq!(list[1].tag, "google_apis");
        assert_eq!(parse_catalog(log, "aarch64", &[]).len(), 1);
        for id in [
            "platform-tools",
            "system-images;android-35;../bad;x86_64",
            "system-images;android-35;default;x86_64;--licenses",
            "system-images;android-35;bad&name;x86_64",
        ] {
            assert!(package(id, "x86_64").is_none());
        }
    }

    #[test]
    fn prompts_for_whole_license_and_parses_carriage_return_progress() {
        let text = "License android-sdk-license:\r\n----\r\nLicense Agreement\r\n----";
        assert_eq!(
            license_prompt(&format!(
                "10% Computing updates...\r{text}\r\nAccept? (y/N): "
            ))
            .as_deref(),
            Some(text)
        );
        assert_eq!(
            percentage("[ ] 8% Downloading\r[==] 42% Unzipping"),
            Some(42)
        );
        assert_eq!(percentage("progress unknown"), None);
    }

    #[test]
    fn handles_interactive_install_and_checks_files_before_reporting_success() {
        // Run only this test as a stand-in CLI, with a private empty working directory.
        const REL: &str = "system-images/android-35/google_apis/x86_64";
        if std::env::var_os("RUSTSUITE_TEST_IMAGE_CLI").is_some() {
            print!("\rLicense fixture:\nExample terms\nAccept? (y/N): ");
            std::io::stdout().flush().unwrap();
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer).unwrap();
            assert_eq!(answer.trim(), "y");
            print!("\r[==] 90% Installing\r");
            fs::write(Path::new(REL).join("system.img"), b"fixture").unwrap();
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(REL);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("source.properties"),
            "AndroidVersion.ApiLevel=35\n",
        )
        .unwrap();
        fs::write(dir.join("system.img"), b"").unwrap();
        assert!(installed_image(tmp.path(), REL).is_none());
        let mut command = super::super::sdk_command(std::env::current_exe().unwrap());
        command
            .current_dir(tmp.path())
            .env("RUSTSUITE_TEST_IMAGE_CLI", "1")
            .args([
                "handles_interactive_install_and_checks_files_before_reporting_success",
                "--nocapture",
            ]);
        let (tx, rx) = mpsc::channel();
        let mut reported = false;
        let result = run(&mut command, Duration::from_secs(10), Some(rx), |event| {
            match event {
                Progress::License { text } => {
                    assert_eq!(text, "License fixture:\nExample terms");
                    tx.send(Some(text)).unwrap();
                }
                Progress::Installing { percent: Some(90) } => reported = true,
                _ => {}
            }
            Ok(())
        })
        .unwrap();
        assert!(result.is_some() && reported);
        assert_eq!(installed_image(tmp.path(), REL).unwrap().api_level, 35);
    }

    #[test]
    #[ignore = "Uses the local sdkmanager and online repository, declines any license"]
    fn live_catalog_and_license_cancel() {
        let catalog = catalog().unwrap();
        let image = catalog
            .images
            .iter()
            .find(|i| i.tag == "google_apis")
            .unwrap();
        eprintln!(
            "{} compatible packages, testing {}",
            catalog.images.len(),
            image.package_id
        );
        let tmp = tempfile::tempdir().unwrap();
        let mut isolated = tools().unwrap().command;
        isolated
            .arg(format!("--sdk_root={}", tmp.path().display()))
            .args(["--install", &image.package_id]);
        let (send, receive) = mpsc::channel();
        let mut prompted = false;
        let result = run(&mut isolated, Duration::from_secs(60), Some(receive), |p| {
            if let Progress::License { text } = p {
                prompted = text.starts_with("License ") && text.len() > 500;
                send.send(None).unwrap();
            }
            Ok(())
        })
        .unwrap();
        assert!(prompted && result.is_none());
        assert!(!tmp.path().join("licenses/android-sdk-license").exists());
    }
}
