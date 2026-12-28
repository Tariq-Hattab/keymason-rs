// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Search only absolute directories on `PATH` and exclude the current
//! directory. Other accounts must not be able to replace the tool.
//!
//! Pass only [`INHERITED_VARIABLES`] to the child. A caller's interpreter,
//! configuration or certificate settings could redirect a request.
//!
//! A Windows job object or Unix process group lets the timeout stop the
//! tool and its children together. Bound both output streams and keep
//! their contents out of errors because they can contain secrets.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use process_wrap::std::{ChildWrapper, CommandWrap, KillOnDrop};
use zeroize::Zeroizing;

use crate::Error;

/// Maximum bytes accepted on standard output.
const MAX_TOOL_OUTPUT: usize = 64 * 1024;
/// Limit standard error even though the tool's diagnostics are discarded.
const MAX_TOOL_STDERR: usize = 64 * 1024;
/// The time to end and collect a tool after a failure.
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Inherit only the variables listed here. Windows compares names without
/// regard to case.
pub(crate) const INHERITED_VARIABLES: &[&str] = &[
    // The tools look for saved credentials under `~/.aws`, `~/.azure` and
    // `~/.config/gcloud`. On Windows, gcloud uses `%APPDATA%`.
    "HOME",
    "USER",
    "LOGNAME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
    "USERDOMAIN",
    "TEMP",
    "TMP",
    "TMPDIR",
    // The system and the locale.
    "SystemDrive",
    "COMPUTERNAME",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    // Proxy settings apply to the vendor tools.
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    // Amazon Web Services (AWS) credentials, profile and region.
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_EC2_METADATA_DISABLED",
    // Google Cloud account, project and credentials.
    "CLOUDSDK_CORE_ACCOUNT",
    "CLOUDSDK_CORE_PROJECT",
    "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
    "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT",
    "GOOGLE_APPLICATION_CREDENTIALS",
    // Azure service principal and managed identity.
    "AZURE_CLIENT_ID",
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_SECRET",
    "IDENTITY_ENDPOINT",
    "IDENTITY_HEADER",
    "IDENTITY_SERVER_THUMBPRINT",
    "IMDS_ENDPOINT",
    "MSI_ENDPOINT",
    "MSI_SECRET",
];

/// Use the default service endpoints and limit logging by the
/// command-line interface (CLI).
/// Credential helpers still use the account's configuration.
pub(crate) const SET_VARIABLES: &[(&str, &str)] = &[
    ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true"),
    ("CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION", "false"),
    (
        "CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDKMS",
        "https://cloudkms.googleapis.com/",
    ),
    (
        "CLOUDSDK_API_ENDPOINT_OVERRIDES_IAMCREDENTIALS",
        "https://iamcredentials.googleapis.com/",
    ),
    (
        "CLOUDSDK_AUTH_TOKEN_HOST",
        "https://oauth2.googleapis.com/token",
    ),
    ("CLOUDSDK_CORE_LOG_HTTP", "false"),
    ("CLOUDSDK_CORE_DISABLE_FILE_LOGGING", "true"),
    ("AZURE_LOGGING_ENABLE_LOG_FILE", "false"),
];

/// Pass the root bundle to the AWS CLI and `gcloud`. The Azure CLI
/// selects its own root certificates.
pub(crate) const ROOTS_VARIABLES: &[&str] =
    &["AWS_CA_BUNDLE", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"];

/// Require the server's certificate chain to end at a root in this Mozilla PEM
/// bundle.
pub(crate) fn mozilla_roots_pem() -> Result<Vec<u8>, Error> {
    let mut pem = Vec::new();
    for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let certificate = openssl::x509::X509::from_der(root.as_ref())
            .and_then(|certificate| certificate.to_pem())
            .map_err(|error| {
                Error::Tool(format!(
                    "Cannot read the Mozilla root certificates: {error}"
                ))
            })?;
        pem.extend_from_slice(&certificate);
    }
    Ok(pem)
}

/// Keep the caller's proxies and AWS credentials out of emulator requests.
pub(crate) const EMULATOR_REMOVED_VARIABLES: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
];

/// The null device, which the AWS CLI treats as a missing file.
pub(crate) const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// A proxy could send local requests off the machine. Disable proxies
/// including the Windows system proxy. Point both AWS files at the null device
/// and supply placeholder credentials.
pub(crate) const EMULATOR_SET_VARIABLES: &[(&str, &str)] = &[
    ("NO_PROXY", "*"),
    ("AWS_CONFIG_FILE", NULL_DEVICE),
    ("AWS_SHARED_CREDENTIALS_FILE", NULL_DEVICE),
    ("AWS_ACCESS_KEY_ID", "emulator"),
    ("AWS_SECRET_ACCESS_KEY", "emulator"),
    ("AWS_EC2_METADATA_DISABLED", "true"),
];

fn staging_directory(what: &'static str) -> Result<PathBuf, Error> {
    keymason::provider_scratch_directory().map_err(|error| Error::Stage {
        what,
        source: io::Error::other(error),
    })
}

/// Concurrent tools share the same root certificates. Verify the file on every
/// use and keep its handle open until the tool exits.
pub(crate) fn certificate_file() -> Result<(std::fs::File, String), Error> {
    let what = "the root certificates";
    let folder = staging_directory(what)?;
    let bytes = mozilla_roots_pem()?;
    let digest = keymason::sha256(&bytes)?;
    let path = folder.join(format!("roots-{}.pem", hex::encode(digest)));
    checked_certificates(&path, &bytes)
}

pub(crate) fn checked_certificates(
    path: &Path,
    bytes: &[u8],
) -> Result<(std::fs::File, String), Error> {
    let what = "the root certificates";
    let stage = |source| Error::Stage { what, source };
    let text = path
        .to_str()
        .ok_or_else(|| stage(io::Error::other("The certificate path is not UTF-8.")))?;
    // Concurrent starts could leave redundant staging files behind. Serialize
    // creation within this process. Across processes, `create_new_file`
    // publishes the complete file with an atomic rename.
    static PUBLISH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    {
        let _guard = PUBLISH
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keymason::create_new_file(path, bytes)?;
    }
    let file = keymason::open_immutable_file(path)?;
    let mut actual = Vec::new();
    (&file)
        .take(bytes.len() as u64 + 1)
        .read_to_end(&mut actual)
        .map_err(stage)?;
    if actual != bytes {
        return Err(stage(io::Error::other(
            "The staged root certificates were changed.",
        )));
    }
    Ok((file, text.to_owned()))
}

type InputSlot = std::sync::Mutex<Option<keymason::ScratchFile>>;

/// Some gcloud arguments require a file. Use the shared scratch file only for
/// public inputs and hold it until the tool exits, including on timeout.
///
/// Reopening the path during cleanup could affect a replacement file. Use the
/// original handle.
pub(crate) struct StagedInput {
    slot: std::sync::MutexGuard<'static, Option<keymason::ScratchFile>>,
    pub(crate) path: String,
}

impl StagedInput {
    pub(crate) fn new(bytes: &[u8], what: &'static str) -> Result<Self, Error> {
        static INPUT: InputSlot = std::sync::Mutex::new(None);
        Self::new_in(&INPUT, &staging_directory(what)?, bytes, what)
    }

    pub(crate) fn new_in(
        slot: &'static InputSlot,
        folder: &Path,
        bytes: &[u8],
        what: &'static str,
    ) -> Result<Self, Error> {
        let stage = |source| Error::Stage { what, source };
        let mut slot = slot
            .lock()
            .map_err(|_| stage(io::Error::other("The staging lock was poisoned.")))?;
        if slot.is_none() {
            *slot =
                Some(keymason::ScratchFile::new(folder).map_err(|e| stage(io::Error::other(e)))?);
        }
        let file = slot.as_mut().expect("initialized input slot");
        if file.path().parent() != Some(folder) {
            return Err(stage(io::Error::other("The staging directory changed.")));
        }
        let path = file
            .path()
            .to_str()
            .ok_or_else(|| stage(io::Error::other("The staging path is not UTF-8.")))?
            .to_string();
        let mut staged = Self { slot, path };
        staged
            .slot
            .as_mut()
            .expect("initialized input slot")
            .write(bytes)
            .map_err(|e| stage(io::Error::other(e)))?;
        Ok(staged)
    }
}

impl Drop for StagedInput {
    fn drop(&mut self) {
        if let Some(file) = self.slot.as_mut()
            && let Err(error) = file.write(&[])
        {
            eprintln!("Cloud input retained at {:?}: {error}", self.path);
        }
    }
}

/// Resolve bare program names on `PATH` without searching relative entries or
/// the current directory. Only this account, administrators and the system may
/// modify the resolved program.
pub(crate) fn resolve_program(program: &str) -> Result<PathBuf, Error> {
    let path = locate_program(program)?;
    #[cfg(unix)]
    let checked = path.canonicalize().map_err(|error| {
        Error::Tool(format!(
            "Cannot read the program {}: {error}",
            path.display()
        ))
    })?;
    #[cfg(not(unix))]
    let checked = path.clone();
    keymason::check_immutable_file(&checked).map_err(|error| {
        Error::Tool(format!(
            "{error} A cloud tool must be changeable only by this account, administrators and the system."
        ))
    })?;
    // A symlink can change after validation. Run the verified target directly.
    Ok(checked)
}

/// Finds a program by the rules of [`resolve_program`], without its permission check.
fn locate_program(program: &str) -> Result<PathBuf, Error> {
    if program.is_empty() {
        return Err(Error::Tool("The program name is empty.".into()));
    }
    let current = std::env::current_dir()
        .map_err(|error| Error::Tool(format!("Cannot read the current directory: {error}")))?;
    let path = Path::new(program);
    if path.components().count() != 1 {
        return Ok(current.join(path));
    }
    let not_found = || {
        Error::Tool(format!(
            "Program '{program}' was not found on PATH. The current directory is not searched."
        ))
    };
    // Select the tool from the same protected folders that it receives as
    // PATH. Otherwise a link in a shared folder can name an immutable target
    // and win this lookup even though that folder is removed before launch.
    let search = tool_search_path()?;
    // An empty search path would make `which` look in the current directory.
    if search.is_empty() {
        return Err(not_found());
    }
    which::which_in(program, Some(search), &current).map_err(|_| not_found())
}

/// The absolute folders of `PATH` other than the current directory, the
/// folders a program is looked up in.
fn search_directories() -> Result<OsString, Error> {
    let current = std::env::current_dir()
        .map_err(|error| Error::Tool(format!("Cannot read the current directory: {error}")))?;
    let current_real = current.canonicalize().unwrap_or(current);
    let path = search_path();
    let directories = std::env::split_paths(&path).filter(|directory| {
        directory.is_absolute()
            && !directory
                .canonicalize()
                .is_ok_and(|real| real == current_real)
    });
    std::env::join_paths(directories)
        .map_err(|error| Error::Tool(format!("Cannot read PATH: {error}")))
}

/// Even a trusted executable can start an interpreter by name. Restrict
/// the child process's `PATH` so another account cannot substitute a
/// helper such as the Python interpreter used by `gcloud`.
fn tool_search_path() -> Result<OsString, Error> {
    let directories: Vec<PathBuf> = std::env::split_paths(&search_directories()?)
        .filter_map(|directory| keymason::check_search_folder(&directory).ok())
        .collect();
    std::env::join_paths(directories)
        .map_err(|error| Error::Tool(format!("Cannot read PATH: {error}")))
}

/// Windows environment variable names are case-insensitive.
fn same_name(first: &OsStr, second: &OsStr) -> bool {
    if cfg!(windows) {
        first.eq_ignore_ascii_case(second)
    } else {
        first == second
    }
}

/// Apply `removed` to [`INHERITED_VARIABLES`] before adding `set`. Apply
/// `pinned` last so callers cannot override fixed settings.
pub(crate) fn child_environment(
    parent: impl IntoIterator<Item = (OsString, OsString)>,
    removed: &[&str],
    set: &[(&str, &str)],
    pinned: Vec<(OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let listed = |names: &[&str], name: &OsStr| {
        names
            .iter()
            .any(|listed| same_name(OsStr::new(listed), name))
    };
    let mut environment: Vec<(OsString, OsString)> = parent
        .into_iter()
        .filter(|(name, _)| listed(INHERITED_VARIABLES, name) && !listed(removed, name))
        .collect();
    let later = set
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .chain(pinned);
    for (name, value) in later {
        environment.retain(|(kept, _)| !same_name(kept, &name));
        environment.push((name, value));
    }
    environment
}

#[cfg(not(windows))]
fn pinned_variables(path: OsString) -> Result<Vec<(OsString, OsString)>, String> {
    Ok(vec![(OsString::from("PATH"), path)])
}

/// Pin `PATH`, system directories, the command interpreter and executable
/// extensions. Disable program lookup in the current directory.
#[cfg(windows)]
fn pinned_variables(path: OsString) -> Result<Vec<(OsString, OsString)>, String> {
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetSystemWindowsDirectoryW,
    };
    let windows = system_folder(GetSystemWindowsDirectoryW)?;
    let system = system_folder(GetSystemDirectoryW)?;
    Ok(vec![
        ("PATH".into(), path),
        ("SystemRoot".into(), windows.clone().into_os_string()),
        ("windir".into(), windows.into_os_string()),
        ("COMSPEC".into(), system.join("cmd.exe").into_os_string()),
        ("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into()),
        // Exclude the current directory from command lookup.
        ("NoDefaultCurrentDirectoryInExePath".into(), "1".into()),
    ])
}

/// A Windows folder from `get`, `GetSystemDirectoryW` or `GetSystemWindowsDirectoryW`.
#[cfg(windows)]
fn system_folder(get: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Result<PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    const UNITS: u32 = 1024;
    let mut buffer = [0u16; UNITS as usize];
    // SAFETY: the buffer holds `UNITS` UTF-16 units, the length that the call
    // receives.
    let length = unsafe { get(buffer.as_mut_ptr(), UNITS) };
    match buffer.get(..length as usize) {
        Some(folder) if length != 0 => Ok(PathBuf::from(OsString::from_wide(folder))),
        _ => Err("Cannot read the Windows system folder.".into()),
    }
}

#[cfg(test)]
thread_local! {
    /// The search path of this test thread. It overrides `PATH`.
    pub(crate) static TEST_SEARCH_PATH: std::cell::RefCell<Option<OsString>> =
        const { std::cell::RefCell::new(None) };
}

fn search_path() -> OsString {
    #[cfg(test)]
    {
        if let Some(path) = TEST_SEARCH_PATH.with(|cell| cell.borrow().clone()) {
            return path;
        }
    }
    std::env::var_os("PATH").unwrap_or_default()
}

/// Windows starts `.bat` and `.cmd` files through `cmd.exe`, which reparses
/// their arguments as shell syntax. Windows ignores trailing dots and spaces.
fn is_batch_file(executable: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let name = executable
        .file_name()
        .map(|name| name.as_encoded_bytes())
        .unwrap_or_default();
    let end = name
        .iter()
        .rposition(|byte| !matches!(byte, b'.' | b' '))
        .map_or(0, |index| index + 1);
    let tail = name[..end].get(end.saturating_sub(4)..).unwrap_or_default();
    tail.eq_ignore_ascii_case(b".bat") || tail.eq_ignore_ascii_case(b".cmd")
}

/// Reject arguments that the batch interpreter could change.
///
/// The standard library quotes batch-file arguments for `cmd.exe`, the fix
/// for the Common Vulnerabilities and Exposures (CVE) entry CVE-2024-24576.
/// It rejects NUL, carriage return (CR) and line feed (LF). This function
/// also rejects `%`, `!` and `"`. Their escape holds for one `cmd.exe` parse
/// only. A batch file with delayed expansion, or one that passes its
/// arguments to another `cmd.exe`, would expand or split them.
fn batch_safe(argument: &[u8]) -> bool {
    !argument.iter().any(|byte| b"\0\r\n%!\"".contains(byte))
}

enum Event {
    Input(io::Result<()>),
    Output(Result<Zeroizing<Vec<u8>>, String>),
    Errors(Result<Zeroizing<Vec<u8>>, String>),
}

/// Tool output can contain secrets. Read the error code from standard error
/// for classification and keep both output streams out of the reported
/// failure.
pub(crate) struct Failure {
    pub(crate) reason: String,
    /// The tool's exit code, after it exited with a failure.
    pub(crate) exit_code: Option<i32>,
    /// The tool's stderr, after it exited with a failure.
    pub(crate) stderr: Zeroizing<Vec<u8>>,
}

impl Failure {
    fn timeout(timeout: Duration) -> Self {
        Self::new(format!(
            "The program did not finish within {} seconds.",
            timeout.as_secs()
        ))
    }

    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            exit_code: None,
            stderr: Zeroizing::new(Vec::new()),
        }
    }

    /// The reason, which never holds the tool's output.
    pub(crate) fn into_reason(self) -> String {
        self.reason
    }
}

impl From<String> for Failure {
    fn from(reason: String) -> Self {
        Self::new(reason)
    }
}

impl From<&str> for Failure {
    fn from(reason: &str) -> Self {
        Self::new(reason)
    }
}

impl std::ops::Deref for Failure {
    type Target = str;

    fn deref(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl std::fmt::Debug for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Failure")
            .field("reason", &self.reason)
            .field("exit_code", &self.exit_code)
            .finish_non_exhaustive()
    }
}

/// Lets one thread at a time start a tool in a Windows job object.
///
/// Concurrent Windows job starts can stall while each takes a system-wide
/// thread snapshot to resume its first process. Serialize startup within the
/// deadline. Once started, tools run concurrently.
#[cfg(windows)]
fn windows_launch_slot(
    deadline: Instant,
    timeout: Duration,
) -> Result<std::sync::MutexGuard<'static, ()>, Failure> {
    use std::sync::{Mutex, TryLockError};

    static LAUNCH: Mutex<()> = Mutex::new(());
    loop {
        match LAUNCH.try_lock() {
            Ok(guard) => return Ok(guard),
            // The lock only serializes startup. A panic cannot leave shared
            // data inconsistent.
            Err(TryLockError::Poisoned(error)) => return Ok(error.into_inner()),
            Err(TryLockError::WouldBlock) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(Failure::timeout(timeout));
                }
                std::thread::sleep(POLL_INTERVAL.min(remaining));
            }
        }
    }
}

/// Runs `executable` and returns its standard output after a successful
/// exit.
///
/// Run the tool from its own directory with the environment from
/// [`child_environment`]. Send `input` over standard input and keep tool
/// output out of errors.
pub(crate) fn run(
    executable: &Path,
    arguments: &[OsString],
    input: &[u8],
    environment: (&[&str], &[(&str, &str)]),
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let (removed, set) = environment;
    if is_batch_file(executable)
        && !arguments
            .iter()
            .all(|argument| batch_safe(argument.as_encoded_bytes()))
    {
        return Err(
            "A batch-file tool's arguments may not contain NUL, CR, LF, %, ! or \", which cmd.exe can't take safely."
                .into(),
        );
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("The helper timeout is too large.")?;
    // Running in the tool's folder is safe: Windows already loads the tool's
    // libraries from there.
    let folder = executable
        .parent()
        .ok_or("The program's path has no folder.")?;
    let path = tool_search_path().map_err(|error| error.to_string())?;
    let environment = child_environment(std::env::vars_os(), removed, set, pinned_variables(path)?);
    let mut command = CommandWrap::with_new(executable, |command| {
        command
            .args(arguments)
            .env_clear()
            .envs(environment)
            .current_dir(folder)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    });
    #[cfg(windows)]
    command
        .wrap(process_wrap::std::CreationFlags(
            windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
        ))
        .wrap(process_wrap::std::JobObject);
    #[cfg(unix)]
    command.wrap(process_wrap::std::ProcessGroup::leader());
    command.wrap(KillOnDrop);
    // Path checks and process creation can block. Recheck the deadline before
    // launch and before sending input.
    let mut child = {
        #[cfg(windows)]
        let _launch = windows_launch_slot(deadline, timeout)?;
        if Instant::now() >= deadline {
            return Err(Failure::timeout(timeout));
        }
        command
            .spawn()
            .map_err(|error| format!("Cannot start the program: {error}"))?
    };
    let result = if Instant::now() >= deadline {
        Err(Failure::timeout(timeout))
    } else {
        let (sender, events) = mpsc::channel();
        start_pipes(child.as_mut(), Zeroizing::new(input.to_vec()), &sender);
        drop(sender);
        collect(child.as_mut(), &events, deadline, timeout)
    };
    if let Err(mut error) = result {
        if let Err(cleanup) = end(child.as_mut()) {
            error.reason = format!("{} {cleanup}", error.reason);
        }
        return Err(error);
    }
    result
}

/// A full output pipe can block the tool while it waits for input. Service all
/// three pipes concurrently and bound the output retained in wiped buffers.
fn start_pipes(
    child: &mut dyn ChildWrapper,
    input: Zeroizing<Vec<u8>>,
    sender: &mpsc::Sender<Event>,
) {
    if let Some(mut stdin) = child.stdin().take() {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let written = match stdin.write_all(&input) {
                // A tool may exit without reading. Its exit status decides.
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                other => other,
            };
            drop(stdin);
            let _ = sender.send(Event::Input(written));
        });
    }
    if let Some(stdout) = child.stdout().take() {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let _ = sender.send(Event::Output(read_bounded(stdout, MAX_TOOL_OUTPUT)));
        });
    }
    if let Some(stderr) = child.stderr().take() {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let _ = sender.send(Event::Errors(read_bounded(stderr, MAX_TOOL_STDERR)));
        });
    }
}

/// Reserve the full byte limit to avoid leaving copies behind during buffer
/// growth. Reject additional output.
fn read_bounded(mut reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut kept = Zeroizing::new(Vec::with_capacity(limit));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let mut total = 0usize;
    loop {
        let count = match reader.read(chunk.as_mut_slice()) {
            Ok(0) => return Ok(kept),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("Cannot read the program's output: {error}")),
        };
        total += count;
        if total > limit {
            return Err(format!("The program printed more than {limit} bytes."));
        }
        kept.extend_from_slice(&chunk[..count]);
    }
}

/// Waits for the tool's exit and its pipes until `deadline`.
fn collect(
    child: &mut dyn ChildWrapper,
    events: &mpsc::Receiver<Event>,
    deadline: Instant,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut output = None;
    let mut errors = None;
    let mut status = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::timeout(timeout));
        }
        if status.is_none() {
            status = child
                .try_wait()
                .map_err(|error| format!("Cannot wait for the program: {error}"))?;
        }
        if let (Some(status), Some(_), Some(_)) = (status, &output, &errors) {
            if !status.success() {
                // `STATUS_DLL_NOT_FOUND`: the Windows loader could not find a
                // dynamic-link library (DLL) that the program imports.
                #[cfg(windows)]
                if status.code().map(i32::cast_unsigned) == Some(0xC000_0135) {
                    return Err(
                        "The program could not start because a DLL it imports is missing.".into(),
                    );
                }
                return Err(Failure {
                    reason: format!("The program failed ({status}); its output is withheld."),
                    exit_code: status.code(),
                    stderr: errors.unwrap_or_default(),
                });
            }
            return output.ok_or_else(|| "The program printed nothing.".into());
        }
        match events.recv_timeout(POLL_INTERVAL.min(remaining)) {
            Ok(Event::Input(result)) => {
                result.map_err(|error| format!("Cannot write to the program: {error}"))?;
            }
            Ok(Event::Output(result)) => output = Some(result?),
            Ok(Event::Errors(result)) => errors = Some(result?),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(POLL_INTERVAL.min(remaining));
            }
        }
    }
}

/// Ends the tool with its whole job on Windows or its whole process group
/// on Unix, then collects it.
fn end(child: &mut dyn ChildWrapper) -> Result<(), String> {
    child
        .start_kill()
        .map_err(|error| format!("The program could not be ended: {error}"))?;
    let deadline = Instant::now() + REAP_TIMEOUT;
    while Instant::now() < deadline {
        if child.try_wait().is_ok_and(|status| status.is_some()) {
            return Ok(());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    Err(format!(
        "The program did not end within {} seconds.",
        REAP_TIMEOUT.as_secs()
    ))
}

/// Decodes base64 in either alphabet, with or without padding.
pub(crate) fn base64(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let text = text.trim();
    let mut standard = Zeroizing::new(String::with_capacity(text.len() + 3));
    for character in text.chars() {
        standard.push(match character {
            '-' => '+',
            '_' => '/',
            other => other,
        });
    }
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    openssl::base64::decode_block(&standard)
        .map(Zeroizing::new)
        .map_err(|_| {
            Error::UnexpectedOutput("The cloud tool printed text that is not base64.".into())
        })
}

pub(crate) fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::{
        INHERITED_VARIABLES, ROOTS_VARIABLES, SET_VARIABLES, StagedInput, TEST_SEARCH_PATH,
        checked_certificates, child_environment, resolve_program, run, strings,
    };
    use crate::test_utils::{AWS, GCP, Service, allow_other_accounts, expected_mac, test_folder};
    use crate::{Error, WrappingKey};
    use std::ffi::OsString;
    use std::time::{Duration, Instant};

    /// No inherited variable taken away.
    const NOTHING_REMOVED: &[&str] = &[];

    #[cfg(unix)]
    #[test]
    fn the_tool_runs_by_its_verified_target_name() {
        let directory = test_folder("tool-link-");
        let program = directory.path().join("helper");
        std::fs::write(&program, b"test helper").unwrap();
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(&program, &alias).unwrap();
        let resolved = resolve_program(alias.to_str().unwrap()).unwrap();
        assert_eq!(resolved, program.canonicalize().unwrap());
        assert_ne!(resolved, alias);
    }

    #[cfg(unix)]
    #[test]
    fn a_shared_search_folder_cannot_choose_the_initial_cloud_tool() {
        let service = Service::install();
        let shared = test_folder("shared-tool-path-");
        allow_other_accounts(shared.path());
        let alias = shared.path().join("gcloud");
        let other = service.folder().join("aws");
        std::os::unix::fs::symlink(&other, &alias).expect("plant the link");
        let first = which::which_in("gcloud", Some(shared.path()), service.folder()).unwrap();
        assert_eq!(first.canonicalize().unwrap(), other.canonicalize().unwrap());
        let searched = TEST_SEARCH_PATH.with(|cell| cell.borrow().clone().expect("search path"));
        let mut folders = vec![shared.path().to_path_buf()];
        folders.extend(std::env::split_paths(&searched));
        TEST_SEARCH_PATH
            .with(|cell| *cell.borrow_mut() = Some(std::env::join_paths(folders).expect("PATH")));

        let resolved = resolve_program("gcloud").expect("the protected stand-in");
        assert_eq!(
            resolved,
            service.folder().join("gcloud").canonicalize().unwrap()
        );
    }

    #[test]
    fn a_cloud_tool_other_accounts_can_change_is_rejected() {
        let directory = test_folder("tool-");
        let program = directory.path().join("token-helper.cmd");
        std::fs::write(&program, b"@echo token").expect("write the tool");
        let name = program.to_str().expect("UTF-8 path");
        assert_eq!(
            resolve_program(name).expect("a private tool resolves"),
            program
        );
        allow_other_accounts(directory.path());
        let error = resolve_program(name)
            .expect_err("a tool others can change is rejected")
            .to_string();
        assert!(
            error.contains("changeable only by this account, administrators and the system"),
            "{error}"
        );
    }

    /// The caller's environment reaches a tool only for the account's folders,
    /// credentials, proxy, locale and system folders. A variable that picks the
    /// tool's Python, config folder, certificates or command interpreter does not.
    #[test]
    fn a_tool_gets_only_the_inherited_variables_and_the_pinned_ones() {
        let parent = [
            ("USERPROFILE", "C:\\Users\\someone"),
            ("HOME", "/home/someone"),
            ("APPDATA", "C:\\Users\\someone\\AppData\\Roaming"),
            ("AWS_PROFILE", "production"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("GOOGLE_APPLICATION_CREDENTIALS", "adc.json"),
            ("CLOUDSDK_CORE_ACCOUNT", "someone@example.org"),
            ("AZURE_CLIENT_ID", "client"),
            ("HTTPS_PROXY", "http://proxy.example:3128"),
            ("CLOUDSDK_PYTHON", "C:\\planted\\python.exe"),
            ("CLOUDSDK_PYTHON_ARGS", "-c planted"),
            ("PYTHONPATH", "C:\\planted"),
            ("PYTHONHOME", "C:\\planted"),
            ("VIRTUAL_ENV", "C:\\planted"),
            ("CLOUDSDK_CONFIG", "C:\\planted"),
            ("CLOUDSDK_ACTIVE_CONFIG_NAME", "planted"),
            ("CLOUDSDK_CORE_UNIVERSE_DOMAIN", "planted.example"),
            ("CLOUDSDK_ROOT_DIR", "C:\\planted"),
            ("AWS_CONFIG_FILE", "planted"),
            ("AWS_SHARED_CREDENTIALS_FILE", "planted"),
            ("AWS_DATA_PATH", "planted"),
            ("AZURE_CONFIG_DIR", "planted"),
            ("AZURE_AUTHORITY_HOST", "https://planted.example"),
            ("SSLKEYLOGFILE", "keys.log"),
            ("REQUESTS_CA_BUNDLE", "planted.pem"),
            ("COMSPEC", "C:\\planted\\cmd.exe"),
            ("PATHEXT", ".JS;.EXE"),
            ("PWD", "/untrusted/caller"),
            ("SHLVL", "17"),
            ("__CF_USER_TEXT_ENCODING", "planted"),
            ("PATH", "planted"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let pinned = vec![(OsString::from("PATH"), OsString::from("C:\\Windows"))];
        let child = child_environment(parent, NOTHING_REMOVED, SET_VARIABLES, pinned);
        let names: Vec<&str> = child
            .iter()
            .map(|(name, _)| name.to_str().expect("UTF-8 name"))
            .collect();
        let expected: Vec<&str> = [
            "USERPROFILE",
            "HOME",
            "APPDATA",
            "AWS_PROFILE",
            "AWS_ACCESS_KEY_ID",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "CLOUDSDK_CORE_ACCOUNT",
            "AZURE_CLIENT_ID",
            "HTTPS_PROXY",
        ]
        .into_iter()
        .chain(SET_VARIABLES.iter().map(|(name, _)| *name))
        .chain(["PATH"])
        .collect();
        assert_eq!(names, expected);
        assert_eq!(
            child.last(),
            Some(&(OsString::from("PATH"), OsString::from("C:\\Windows")))
        );
    }

    #[test]
    fn a_missing_tool_is_reported_with_its_name() {
        let _service = Service::install();
        TEST_SEARCH_PATH.with(|cell| *cell.borrow_mut() = Some(OsString::new()));
        let error = WrappingKey::parse(AWS)
            .expect("URI")
            .unwrap(b"wrapped", None)
            .expect_err("no aws")
            .to_string();
        assert!(error.contains("'aws' was not found"), "{error}");
    }

    #[test]
    fn a_tool_that_prints_more_than_its_limit_is_an_error() {
        let _service = Service::install_with(&[("MOCK_KMS_OVERSIZE", "1")]);
        let error = WrappingKey::parse(GCP)
            .expect("URI")
            .wrap_new_key(32, None)
            .expect_err("too much output")
            .to_string();
        assert!(error.contains("printed more than 65536 bytes"), "{error}");
    }

    #[test]
    fn an_expired_deadline_prevents_launching_a_tool() {
        // A spawn attempt would return a file-not-found error instead.
        let folder = test_folder("expired-");
        let error = run(
            &folder.path().join("absent"),
            &[],
            &[],
            (NOTHING_REMOVED, SET_VARIABLES),
            Duration::ZERO,
        )
        .expect_err("no time left");
        assert!(error.contains("did not finish within 0 seconds"), "{error}");
    }

    #[test]
    fn a_tool_that_overruns_its_time_limit_is_ended() {
        let service = Service::install_with(&[("FAKE_KMS_SLEEP", "30")]);
        let gcloud = resolve_program("gcloud").expect("stand-in");
        assert!(gcloud.starts_with(service.folder()));
        let started = Instant::now();
        let error = run(
            &gcloud,
            &[OsString::from("kms"), OsString::from("list")],
            &[],
            (NOTHING_REMOVED, SET_VARIABLES),
            Duration::from_secs(2),
        )
        .expect_err("overran");
        assert!(error.contains("did not finish within 2 seconds"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "{:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_overruns_its_time_limit_is_ended_with_its_children() {
        use std::os::unix::fs::PermissionsExt;
        let folder = test_folder("process-group-");
        let pid_file = folder.path().join("child.pid");
        let program = folder.path().join("gcloud");
        // Like gcloud, the tool runs its work in a child process.
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nsleep 30 &\necho $! > '{}'\nwait\n",
                pid_file.display()
            ),
        )
        .expect("tool");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
            .expect("executable");
        let error = run(
            &program,
            &[],
            &[],
            (NOTHING_REMOVED, SET_VARIABLES),
            Duration::from_secs(2),
        )
        .expect_err("overran");
        assert!(error.contains("did not finish within 2 seconds"), "{error}");
        let child = std::fs::read_to_string(&pid_file).expect("the child's process ID");
        let child = child.trim();
        // An ended child stays a zombie until its new parent collects it.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let state = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", child])
                .output()
                .expect("ps runs");
            let state = String::from_utf8_lossy(&state.stdout);
            let state = state.trim();
            if state.is_empty() || state.starts_with('Z') {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the tool's child {child} still runs ({state})"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_tool_gets_the_set_variables_and_loses_the_removed_ones() {
        let report = test_folder("environment-");
        let report_file = report.path().join("names.txt");
        let report_path = report_file.to_str().expect("UTF-8 path").replace('\\', "/");
        let service = Service::install_with(&[
            ("FAKE_KMS_ENV_FILE", &report_path),
            ("FAKE_KMS_ENV_VALUE", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"),
        ]);
        let aws = resolve_program("aws").expect("stand-in");
        assert!(aws.starts_with(service.folder()));
        let removed = ["TEMP"];
        // The stand-in records unknown calls before rejecting them.
        let _ = run(
            &aws,
            &[OsString::from("unknown")],
            &[],
            (&removed, SET_VARIABLES),
            Duration::from_secs(30),
        );
        let names = std::fs::read_to_string(&report_file).expect("environment report");
        assert!(
            names
                .lines()
                .any(|line| line == "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true"),
            "{names}"
        );
        assert!(!names.lines().any(|name| name == "TEMP"), "{names}");
        assert!(names.lines().any(|name| name == "PATH"), "{names}");
    }

    // The shell and macOS can add variables after Keymason clears the
    // environment. Check which ones appear even with an empty environment.
    #[cfg(unix)]
    fn wrapper_environment(service: &Service, report: &std::path::Path) -> String {
        let output = std::process::Command::new(service.folder().join("gcloud"))
            .args(["auth", "print-access-token", "--format", "value(token)"])
            .current_dir(service.folder())
            .env_clear()
            .output()
            .expect("run the mock with an empty environment");
        assert!(output.status.success(), "{:?}", output.stderr);
        std::fs::read_to_string(report).expect("wrapper environment")
    }

    /// Running in the caller's directory could pick up a local `python` or
    /// `tmpfile`. Start the tool in its own directory and allow only absolute
    /// search paths.
    #[test]
    fn a_tool_runs_in_its_own_folder_with_an_absolute_search_path() {
        let report = test_folder("environment-");
        let report_file = report.path().join("names.txt");
        let report_path = report_file.to_str().expect("UTF-8 path").replace('\\', "/");
        let service = Service::install_with(&[
            ("FAKE_KMS_ENV_FILE", &report_path),
            (
                "FAKE_KMS_ENV_VALUE",
                "PATH,COMSPEC,PATHEXT,NODEFAULTCURRENTDIRECTORYINEXEPATH,PWD",
            ),
        ]);
        let searched = TEST_SEARCH_PATH.with(|cell| cell.borrow().clone().expect("search path"));
        let mut folders = vec![
            std::path::PathBuf::from("relative-folder"),
            std::path::PathBuf::from("."),
        ];
        folders.extend(std::env::split_paths(&searched));
        TEST_SEARCH_PATH
            .with(|cell| *cell.borrow_mut() = Some(std::env::join_paths(folders).expect("PATH")));
        let _ = WrappingKey::parse(AWS)
            .expect("URI")
            .unwrap(b"wrapped", None);
        let names = std::fs::read_to_string(&report_file).expect("environment report");
        let value = |name: &str| {
            names
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name}=")))
                .unwrap_or_else(|| panic!("{name} is not reported: {names}"))
                .to_string()
        };
        let folder = std::path::PathBuf::from(value("cwd"));
        assert_eq!(
            folder.canonicalize().expect("the tool's folder"),
            service
                .folder()
                .canonicalize()
                .expect("the stand-in folder"),
            "{names}"
        );
        let path = value("PATH");
        for entry in std::env::split_paths(&path) {
            assert!(entry.is_absolute(), "{}: {path}", entry.display());
        }
        // Cargo gives the test process its `CARGO_` variables. A tool has no use for them.
        assert!(
            !names.lines().any(|name| name.starts_with("CARGO_")),
            "{names}"
        );
        let pinned = [
            "PATH",
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "NODEFAULTCURRENTDIRECTORYINEXEPATH",
            // cmd.exe, which runs the stand-in, sets `PROMPT` for itself.
            "PROMPT",
            // The test wrapper sets these after the tool starts.
            "FAKE_KMS_ENV_FILE",
            "FAKE_KMS_ENV_VALUE",
        ];
        let known = INHERITED_VARIABLES
            .iter()
            .chain(SET_VARIABLES.iter().map(|(name, _)| name))
            .chain(ROOTS_VARIABLES)
            .chain(&pinned);
        #[cfg(unix)]
        let wrapper = wrapper_environment(&service, &report_file);
        // Each line before the reported values is a variable's name.
        for name in names.lines().take_while(|line| !line.contains(['=', ':'])) {
            // /bin/sh sets `PWD` when it starts the Unix stand-in. It must
            // identify the tool's own working directory, never the caller's.
            if cfg!(unix) && name == "PWD" {
                assert_eq!(std::path::PathBuf::from(value("PWD")), folder);
                continue;
            }
            #[cfg(unix)]
            if matches!(name, "SHLVL" | "__CF_USER_TEXT_ENCODING") {
                assert!(
                    wrapper.lines().any(|line| line == name),
                    "{name} reached the tool"
                );
                continue;
            }
            assert!(
                known.clone().any(|known| known.eq_ignore_ascii_case(name)),
                "{name} reached the tool: {names}"
            );
        }
        if cfg!(windows) {
            let system =
                std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
                    .join("System32")
                    .join("cmd.exe");
            assert!(
                value("COMSPEC").eq_ignore_ascii_case(system.to_str().expect("UTF-8 path")),
                "{names}"
            );
            assert_eq!(value("PATHEXT"), ".COM;.EXE;.BAT;.CMD");
            assert_eq!(value("NODEFAULTCURRENTDIRECTORYINEXEPATH"), "1");
        }
    }

    #[test]
    fn a_search_path_folder_other_accounts_can_change_does_not_reach_the_tool() {
        let report = test_folder("environment-");
        let report_file = report.path().join("names.txt");
        let report_path = report_file.to_str().expect("UTF-8 path").replace('\\', "/");
        let _service = Service::install_with(&[
            ("FAKE_KMS_ENV_FILE", &report_path),
            ("FAKE_KMS_ENV_VALUE", "PATH"),
        ]);
        let shared = test_folder("shared-path-");
        allow_other_accounts(shared.path());
        let searched = TEST_SEARCH_PATH.with(|cell| cell.borrow().clone().expect("search path"));
        let mut folders = vec![shared.path().to_path_buf()];
        folders.extend(std::env::split_paths(&searched));
        TEST_SEARCH_PATH
            .with(|cell| *cell.borrow_mut() = Some(std::env::join_paths(folders).expect("PATH")));
        let _ = WrappingKey::parse(AWS)
            .expect("URI")
            .unwrap(b"wrapped", None);
        let names = std::fs::read_to_string(&report_file).expect("environment report");
        let path = names
            .lines()
            .find_map(|line| line.strip_prefix("PATH="))
            .unwrap_or_else(|| panic!("PATH is not reported: {names}"));
        let shared = shared.path().canonicalize().expect("the shared folder");
        let entries: Vec<_> = std::env::split_paths(path).collect();
        assert!(!entries.is_empty(), "{path}");
        assert!(
            entries
                .iter()
                .all(|entry| entry.canonicalize().ok().as_ref() != Some(&shared)),
            "{path}"
        );
    }

    /// The tools get fixed endpoint and certificate settings through the
    /// variables each documents as stronger than its config file.
    #[test]
    fn a_cloud_tool_gets_fixed_endpoint_and_certificate_settings() {
        let report = test_folder("environment-");
        let report_file = report.path().join("names.txt");
        let report_path = report_file.to_str().expect("UTF-8 path").replace('\\', "/");
        let fixed = [
            ("CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION", "false"),
            (
                "CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDKMS",
                "https://cloudkms.googleapis.com/",
            ),
            (
                "CLOUDSDK_API_ENDPOINT_OVERRIDES_IAMCREDENTIALS",
                "https://iamcredentials.googleapis.com/",
            ),
            (
                "CLOUDSDK_AUTH_TOKEN_HOST",
                "https://oauth2.googleapis.com/token",
            ),
            // No HTTP log or log file of a call that carries a plaintext key.
            ("CLOUDSDK_CORE_LOG_HTTP", "false"),
            ("CLOUDSDK_CORE_DISABLE_FILE_LOGGING", "true"),
            ("AZURE_LOGGING_ENABLE_LOG_FILE", "false"),
        ];
        let bundles = ["AWS_CA_BUNDLE", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"];
        let shown: Vec<&str> = fixed.iter().map(|(name, _)| *name).chain(bundles).collect();
        let _service = Service::install_with(&[
            ("FAKE_KMS_ENV_FILE", &report_path),
            ("FAKE_KMS_ENV_VALUE", &shown.join(",")),
        ]);
        // The stand-in writes the report before it fails on the unknown wrapped key.
        let _ = WrappingKey::parse(GCP)
            .expect("URI")
            .unwrap(b"wrapped", None);
        let names = std::fs::read_to_string(&report_file).expect("environment report");
        for (name, value) in fixed {
            assert!(
                names.lines().any(|line| line == format!("{name}={value}")),
                "{names}"
            );
        }
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.len();
        for name in bundles {
            assert!(
                names
                    .lines()
                    .any(|line| line == format!("{name}:certificates={roots}")),
                "{name}: {names}"
            );
        }
        for name in [
            "CLOUDSDK_ACTIVE_CONFIG_NAME",
            "CLOUDSDK_CORE_UNIVERSE_DOMAIN",
            "ADAL_PYTHON_SSL_NO_VERIFY",
        ] {
            assert!(
                !INHERITED_VARIABLES
                    .iter()
                    .any(|inherited| inherited.eq_ignore_ascii_case(name)),
                "{name} is inherited"
            );
        }
    }

    #[test]
    fn changed_certificates_are_rejected_without_replacement() {
        let folder = test_folder("roots-");
        let path = folder.path().join("certificates.pem");
        checked_certificates(&path, b"original").expect("first install");
        checked_certificates(&path, b"original").expect("reuse");
        std::fs::write(&path, b"modified").unwrap();
        assert!(checked_certificates(&path, b"original").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"modified");
    }

    /// A staged file is created only in a folder that no other account can
    /// change, and only this account can read it.
    #[test]
    fn a_staged_file_needs_a_folder_other_accounts_cannot_change() {
        static SLOT: std::sync::Mutex<Option<keymason::ScratchFile>> = std::sync::Mutex::new(None);
        let folder = test_folder("stage-");
        let staged = StagedInput::new_in(&SLOT, folder.path(), b"roots", "the test input")
            .expect("a private folder");
        let path = std::path::PathBuf::from(&staged.path);
        assert_eq!(std::fs::read(&path).expect("staged"), b"roots");
        drop(staged);
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        let second = StagedInput::new_in(&SLOT, folder.path(), b"new", "input").unwrap();
        assert_eq!(std::path::Path::new(&second.path), path);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        drop(second);
        allow_other_accounts(folder.path());
        let error = StagedInput::new_in(&SLOT, folder.path(), b"roots", "the test input")
            .err()
            .expect("a folder other accounts can change");
        assert!(matches!(error, Error::Stage { .. }), "{error}");
    }

    /// Regression for CVE-2024-24576. Windows batch files must receive
    /// staged paths with spaces and quotes intact.
    #[test]
    fn a_tool_gets_a_path_with_spaces_and_quoted_characters() {
        let service = Service::install();
        let folder = test_folder("with space (1) & a'b^\u{e9}-");
        let input = folder.path().join("input");
        std::fs::write(&input, b"input").expect("input");
        let gcloud = resolve_program("gcloud").expect("stand-in");
        let mut arguments: Vec<OsString> = strings(&[
            "kms",
            "mac-sign",
            "--project",
            "keymason-test",
            "--location",
            "global",
            "--keyring",
            "keys",
            "--key",
            "mac-key",
            "--version",
            "1",
            "--signature-file",
            "-",
            "--input-file",
        ])
        .into_iter()
        .map(OsString::from)
        .collect();
        arguments.push(input.into_os_string());
        let environment = (NOTHING_REMOVED, SET_VARIABLES);
        let mac = run(
            &gcloud,
            &arguments,
            &[],
            environment,
            Duration::from_secs(60),
        )
        .expect("the path reaches the tool");
        assert_eq!(
            mac.as_slice(),
            expected_mac("keymason-test/global/keys/mac-key", b"input")
        );
        if cfg!(windows) {
            // cmd.exe expands % and ! inside quotes, and the standard library
            // rejects NUL, CR and LF.
            for rejected in ["a%b", "a!b", "a\"b", "a\rb", "a\nb", "a\0b"] {
                let error = run(
                    &gcloud,
                    &[OsString::from(rejected)],
                    &[],
                    environment,
                    Duration::from_secs(60),
                )
                .expect_err(rejected);
                assert!(error.contains("batch-file tool"), "{rejected:?}: {error}");
            }
            assert_eq!(service.calls().lines().count(), 1, "{}", service.calls());
        }
    }
}
