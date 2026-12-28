// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The mock commands require Python with `cryptography`. Set
//! `KEYMASON_CLOUD_TEST_PYTHON` to override `python` on Windows or `python3`
//! on Unix.
//!
//! Terminate TLS for the Google Cloud Key Management Service (KMS) mock
//! with Keymason's OpenSSL. Python's OpenSSL may lack the hybrid groups
//! the client negotiates.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream};

use crate::cloudkms::TEST_ENDPOINT;
use crate::tool::TEST_SEARCH_PATH;
use crate::{Signer, WrapContext};

/// The variable that sets the Python interpreter of the stand-ins.
const PYTHON_VARIABLE: &str = "KEYMASON_CLOUD_TEST_PYTHON";
/// The Azure Key Vault key version the stand-in reports.
pub(crate) const AZURE_VERSION: &str = "0123456789abcdef0123456789abcdef";
/// The access token the stand-in `gcloud auth print-access-token` prints.
pub(crate) const ACCESS_TOKEN: &str = "ya29.keymason-fake-access-token";
pub(crate) const CLOUD_KMS_HOST: &str = "cloudkms.googleapis.com";

pub(crate) const GCP: &str =
    "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/wrapper";
pub(crate) const OTHER_GCP: &str =
    "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/other";
pub(crate) const AWS: &str =
    "aws-kms://arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
pub(crate) const AZURE: &str = "azure-kv://test-vault.vault.azure.net/keys/wrapper";
pub(crate) const GCP_SIGNER: &str = "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/signer/cryptoKeyVersions/1";
pub(crate) const OTHER_GCP_SIGNER: &str = "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/other-signer/cryptoKeyVersions/1";
pub(crate) const GCP_ML_DSA_SIGNER: &str = "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/pq-signer/cryptoKeyVersions/1";
/// The Amazon Web Services (AWS) mock selects keys by the final ID digit.
/// Digits 1 and 2 select the two RSA keys. Digit 3 selects the
/// Module-Lattice-Based Digital Signature Algorithm (ML-DSA) key.
pub(crate) const AWS_SIGNER: &str =
    "aws-kms://arn:aws:kms:us-east-1:111122223333:key/5161676e-0000-4000-8000-000000000001";
pub(crate) const AWS_ML_DSA_SIGNER: &str =
    "aws-kms://arn:aws:kms:us-east-1:111122223333:key/5161676e-0000-4000-8000-000000000003";
pub(crate) const GCP_HYBRID_SIGNER: &str = "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/pq-signer/cryptoKeyVersions/1,gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/ec-signer/cryptoKeyVersions/1";
/// Digit 4 selects the alternate ML-DSA key. Digits 5 and 6 select
/// the two P-384 keys.
pub(crate) const AWS_HYBRID_SIGNER: &str = "aws-kms://arn:aws:kms:us-east-1:111122223333:key/5161676e-0000-4000-8000-000000000003,aws-kms://arn:aws:kms:us-east-1:111122223333:key/5161676e-0000-4000-8000-000000000005";
pub(crate) const AZURE_SIGNER: &str =
    "azure-kv://test-vault.vault.azure.net/keys/signer/0123456789abcdef0123456789abcdef";
pub(crate) const AZURE_EC_SIGNER: &str =
    "azure-kv://test-vault.vault.azure.net/keys/ec-key/0123456789abcdef0123456789abcdef";
pub(crate) const GCP_MAC: &str = "gcp-kms://projects/keymason-test/locations/global/keyRings/keys/cryptoKeys/mac-key/cryptoKeyVersions/1";
pub(crate) const AWS_MAC: &str =
    "aws-kms://arn:aws:kms:us-east-1:111122223333:key/0e1d2c3b-4a59-4687-9a8b-7c6d5e4f3a21";

/// The stand-in tools, on this thread's search path until dropped.
pub(crate) struct Service {
    folder: tempfile::TempDir,
    python: PathBuf,
    wrapping: keymason::ScratchFile,
    signing: keymason::ScratchFile,
    azure: keymason::ScratchFile,
}

/// The stand-in Cloud KMS server. This test thread's Cloud KMS calls reach
/// it until it is dropped.
pub(crate) struct CloudKms {
    process: std::process::Child,
    folder: PathBuf,
    front_port: u16,
    /// Set to end the TLS front.
    stop: Arc<AtomicBool>,
    front: Option<std::thread::JoinHandle<()>>,
}

impl Service {
    /// Puts the stand-in tools on this thread's search path.
    pub(crate) fn install() -> Self {
        Self::install_with(&[])
    }

    /// Only tests using Azure need another RSA key pair.
    pub(crate) fn install_with_azure() -> Self {
        let mut service = Self::install();
        let key = zeroize::Zeroizing::new(azure_key());
        service.azure.write(key.as_bytes()).expect("Azure test key");
        service
    }

    /// Puts the stand-in tools on this thread's search path. Each tool sets
    /// `variables` for the stand-in script.
    pub(crate) fn install_with(variables: &[(&str, &str)]) -> Self {
        // The stand-in's keys need the FIPS provider loaded first.
        keymason::Library::approved_only().expect("the FIPS provider loads");
        let python = std::env::var(PYTHON_VARIABLE)
            .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.to_string());
        let python = which::which(&python).unwrap_or_else(|_| {
            panic!(
                "The cloud tool stand-ins need Python 3: '{python}' was not found. Install it or set {PYTHON_VARIABLE} to its path."
            )
        });
        let folder = test_folder("mock-kms-");
        let script = folder.path().join("mock_kms.py");
        std::fs::write(&script, include_str!("../tests/mock_kms.py")).expect("stand-in script");
        std::fs::write(folder.path().join("p384.json"), p384_curve()).expect("P-384 curve");
        // The tools and the HTTPS server share an index of file names only.
        // Retain the original handles until the test ends.
        let scratch = || keymason::ScratchFile::new(folder.path()).expect("private scratch file");
        let wrapping = scratch();
        let signing = scratch();
        let azure = scratch();
        let index = serde_json::json!({
            "wrapping": wrapping.path().file_name().unwrap().to_str().unwrap(),
            "signing": signing.path().file_name().unwrap().to_str().unwrap(),
            "azure": azure.path().file_name().unwrap().to_str().unwrap(),
        });
        std::fs::write(folder.path().join("key_files.json"), index.to_string()).expect("key index");
        for tool in ["gcloud", "aws", "az"] {
            write_tool(&folder.path().join(tool), &python, &script, tool, variables);
        }
        let mut service = Self {
            folder,
            python,
            wrapping,
            signing,
            azure,
        };
        service
            .signing
            .write(signing_keys().as_bytes())
            .expect("signing keys");
        let key = keymason::random_key(32).expect("mock wrapping key");
        service
            .wrapping
            .write(&key.expose())
            .expect("store test key");
        TEST_SEARCH_PATH.with(|cell| *cell.borrow_mut() = Some(service.path()));
        service
    }

    /// Starts the stand-in Cloud KMS server with OpenSSL's default TLS groups
    /// and a certificate that lists `host`. This test thread accepts only
    /// that certificate.
    pub(crate) fn serve_cloud_kms(&self, host: &str) -> CloudKms {
        self.serve(host, None)
    }

    /// Starts the stand-in Cloud KMS server as [`Self::serve_cloud_kms`]
    /// does, with only the TLS groups `groups`, such as `P-384:P-256`.
    pub(crate) fn serve_cloud_kms_with_groups(&self, host: &str, groups: &str) -> CloudKms {
        self.serve(host, Some(groups))
    }

    fn serve(&self, host: &str, groups: Option<&str>) -> CloudKms {
        let (key, certificate) = tls_certificate(host);
        let mut context = SslContext::builder(SslMethod::tls_server()).expect("TLS context");
        if let Some(groups) = groups {
            context.set_groups_list(groups).expect("TLS groups");
        }
        context.set_certificate(&certificate).expect("certificate");
        context.set_private_key(&key).expect("key");
        let context = context.build();
        let folder = self.folder.path().to_path_buf();
        let port_file = folder.join("cloudkms-port.txt");
        // A stale port file could send this test to an earlier mock.
        match std::fs::remove_file(&port_file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                panic!("cannot clear the stand-in's port file: {error}")
            }
            _ => (),
        }
        let process = std::process::Command::new(&self.python)
            .arg(folder.join("mock_kms.py"))
            .arg("cloudkms")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("the Cloud KMS stand-in starts");
        let mut server = CloudKms {
            process,
            folder,
            front_port: 0,
            stop: Arc::new(AtomicBool::new(false)),
            front: None,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let plain_port = loop {
            if let Ok(port) = std::fs::read_to_string(&port_file) {
                break port.trim().parse::<u16>().expect("the stand-in's port");
            }
            assert!(
                Instant::now() < deadline,
                "the Cloud KMS stand-in did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("a TLS port");
        server.front_port = listener.local_addr().expect("the TLS port").port();
        let stop = Arc::clone(&server.stop);
        server.front = Some(std::thread::spawn(move || {
            for socket in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let (Ok(socket), Ok(ssl)) = (socket, Ssl::new(&context)) else {
                    continue;
                };
                // A failed handshake reaches the stand-in with nothing.
                if let Ok(mut tls) = ssl.accept(socket) {
                    let _ = relay(&mut tls, plain_port);
                }
            }
        }));
        let roots = certificate.to_pem().expect("certificate PEM");
        TEST_ENDPOINT.with(|cell| *cell.borrow_mut() = Some((server.front_port, roots)));
        server
    }

    pub(crate) fn folder(&self) -> &Path {
        self.folder.path()
    }

    /// A missing mock must never launch an installed cloud tool. Put only the
    /// mocks on the search path and use an absolute interpreter path.
    fn path(&self) -> OsString {
        std::env::join_paths([self.folder.path()]).expect("PATH")
    }

    /// Every call so far, one JSON array of arguments per line.
    pub(crate) fn calls(&self) -> String {
        std::fs::read_to_string(self.folder.path().join("calls.jsonl")).unwrap_or_default()
    }

    /// Checks that no argument of any call holds `secret` in hexadecimal or base64.
    pub(crate) fn assert_never_given(&self, secret: &[u8]) {
        let calls = self.calls();
        assert!(!calls.is_empty(), "the stand-in tools were not called");
        for form in [
            hex::encode(secret),
            hex::encode_upper(secret),
            openssl::base64::encode_block(secret),
        ] {
            assert!(!calls.contains(&form), "a tool argument holds the key");
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        TEST_SEARCH_PATH.with(|cell| *cell.borrow_mut() = None);
        for file in [&mut self.wrapping, &mut self.signing, &mut self.azure] {
            if let Err(error) = file.write(&[]) {
                eprintln!("Mock key retained at {:?}: {error}", file.path());
            }
        }
    }
}

#[test]
fn the_mock_clears_its_key_files_when_the_service_ends() {
    let paths = {
        let service = Service::install_with_azure();
        let paths = [&service.wrapping, &service.signing, &service.azure]
            .map(|file| file.path().to_owned());
        assert_eq!(std::fs::metadata(&paths[0]).unwrap().len(), 32);
        for path in &paths[1..] {
            assert!(std::fs::metadata(path).unwrap().len() > 0);
        }
        paths
    };
    for path in paths {
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
    }
}

impl CloudKms {
    /// Each request so far, in order.
    pub(crate) fn requests(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.folder.join("cloudkms.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a request record"))
            .collect()
    }

    /// Select the next response fault from `cloud_kms_response` in
    /// `mock_kms.py`. An empty `mode` restores normal responses.
    pub(crate) fn set_mode(&self, mode: &str) {
        std::fs::write(self.folder.join("cloudkms-mode.txt"), mode).expect("stand-in mode");
    }
}

impl Drop for CloudKms {
    fn drop(&mut self) {
        TEST_ENDPOINT.with(|cell| *cell.borrow_mut() = None);
        if let Some(front) = self.front.take() {
            self.stop.store(true, Ordering::SeqCst);
            // A connection ends the front's wait for the next one.
            let _ = TcpStream::connect(("127.0.0.1", self.front_port));
            let _ = front.join();
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Forward one HTTP request to the local mock. The mock closes the connection
/// to mark the end of the response.
fn relay(tls: &mut SslStream<TcpStream>, port: u16) -> std::io::Result<()> {
    let mut request = Vec::new();
    let mut chunk = [0; 65536];
    while !whole_request(&request) {
        let count = tls.read(&mut chunk)?;
        if count == 0 {
            return Ok(());
        }
        request.extend_from_slice(&chunk[..count]);
    }
    let mut plain = TcpStream::connect(("127.0.0.1", port))?;
    plain.write_all(&request)?;
    let mut response = Vec::new();
    plain.read_to_end(&mut response)?;
    tls.write_all(&response)?;
    tls.shutdown().map_err(std::io::Error::other)?;
    Ok(())
}

/// Wait for the full body indicated by `Content-Length` before forwarding the
/// request.
fn whole_request(request: &[u8]) -> bool {
    let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let length = String::from_utf8_lossy(&request[..end])
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    request.len() >= end + 4 + length
}

/// A P-384 key and its self-signed certificate, which lists `host`.
fn tls_certificate(
    host: &str,
) -> (
    openssl::pkey::PKey<openssl::pkey::Private>,
    openssl::x509::X509,
) {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).expect("P-384");
    let key = openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).expect("key"))
        .expect("key");
    let mut name = openssl::x509::X509NameBuilder::new().expect("name");
    name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, host)
        .expect("name");
    let name = name.build();
    let mut certificate = openssl::x509::X509::builder().expect("certificate");
    certificate.set_version(2).expect("version");
    certificate.set_subject_name(&name).expect("subject");
    certificate.set_issuer_name(&name).expect("issuer");
    certificate.set_pubkey(&key).expect("public key");
    certificate
        .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).expect("time"))
        .expect("not before");
    certificate
        .set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).expect("time"))
        .expect("not after");
    let names = openssl::x509::extension::SubjectAlternativeName::new()
        .dns(host)
        .build(&certificate.x509v3_context(None, None))
        .expect("subject alternative name");
    certificate.append_extension(names).expect("extension");
    certificate
        .sign(&key, openssl::hash::MessageDigest::sha384())
        .expect("signature");
    (key, certificate.build())
}

/// Returns the test key's ML-DSA-65 public component in FIPS 204 format.
pub(crate) fn ml_dsa_65_public_key(name: &str) -> Vec<u8> {
    let keys: serde_json::Value = serde_json::from_str(signing_keys()).expect("signing keys");
    hex::decode(keys[name]["ml_dsa_public"].as_str().expect(name)).expect("public key")
}

/// Keep test output, including files created by child processes whose
/// identities are unknown to this process.
pub(crate) fn test_folder(prefix: &str) -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix).disable_cleanup(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(test_root()).expect("cloud test folder")
}

/// A private folder in the build's target folder for test files, made once
/// per test process. Only this account, administrators and the system have
/// access, as the cloud tool check requires.
fn test_root() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = std::env::var_os("KEYMASON_TEST_DIRECTORY")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .expect("the test program's path")
                    .parent()
                    .and_then(Path::parent)
                    .expect("the target folder")
                    .join("tmp")
            })
            .join("keymason-cloud-tests");
        keymason::ensure_private_directory(&root).expect("private cloud test folder");
        root
    })
    .clone()
}

/// Grants every account write access to a test folder and its contents.
pub(crate) fn allow_other_accounts(path: &Path) {
    #[cfg(windows)]
    {
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("icacls runs");
        assert!(status.success(), "icacls grants access");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777))
            .expect("relax the folder");
    }
}

fn hex_number(number: &openssl::bn::BigNumRef) -> String {
    number.to_hex_str().expect("hex").to_string()
}

fn azure_key() -> String {
    let rsa = openssl::rsa::Rsa::generate(2048).expect("stand-in RSA key");
    serde_json::json!({
        "n": hex_number(rsa.n()), "e": hex_number(rsa.e()), "d": hex_number(rsa.d()),
        "version": AZURE_VERSION,
    })
    .to_string()
}

/// The P-384 curve as JSON, for the stand-in's elliptic curve signatures. It
/// holds the curve's prime, coefficients, generator and order in hexadecimal.
fn p384_curve() -> String {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).expect("P-384");
    let mut context = openssl::bn::BigNumContext::new().expect("context");
    let number = || openssl::bn::BigNum::new().expect("number");
    let (mut p, mut a, mut b) = (number(), number(), number());
    let (mut x, mut y, mut order) = (number(), number(), number());
    group
        .components_gfp(&mut p, &mut a, &mut b, &mut context)
        .expect("curve coefficients");
    group
        .generator_opt()
        .expect("generator")
        .affine_coordinates(&group, &mut x, &mut y, &mut context)
        .expect("generator");
    group.order(&mut order, &mut context).expect("order");
    serde_json::json!({
        "p": hex_number(&p), "a": hex_number(&a), "b": hex_number(&b),
        "gx": hex_number(&x), "gy": hex_number(&y), "n": hex_number(&order),
    })
    .to_string()
}

/// Signing keys as JSON, made once per test process. They are an RSA-3072
/// "signer", an ML-DSA-65 "pq-signer", a P-384 "ec-signer", and an "other-"
/// key of each kind.
fn signing_keys() -> &'static str {
    static KEYS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut keys = serde_json::Map::new();
        for name in ["signer", "other-signer"] {
            let rsa = openssl::rsa::Rsa::generate(3072).expect("stand-in signing key");
            let public = openssl::pkey::PKey::from_rsa(
                openssl::rsa::Rsa::from_public_components(
                    rsa.n().to_owned().expect("n"),
                    rsa.e().to_owned().expect("e"),
                )
                .expect("public key"),
            )
            .expect("public key");
            let der = public.public_key_to_der().expect("DER");
            let pem = public.public_key_to_pem().expect("PEM");
            keys.insert(
                name.to_string(),
                serde_json::json!({
                    "n": hex_number(rsa.n()), "e": hex_number(rsa.e()), "d": hex_number(rsa.d()),
                    "der": openssl::base64::encode_block(&der),
                    "pem": String::from_utf8(pem).expect("PEM text"),
                }),
            );
        }
        for name in ["pq-signer", "other-pq-signer"] {
            let mut seed = [0; 32];
            openssl::rand::rand_bytes(&mut seed).expect("ML-DSA-65 seed");
            let key = openssl::pkey::PKey::private_key_from_seed(
                None,
                openssl::pkey::KeyType::ML_DSA_65,
                None,
                &seed,
            )
            .expect("stand-in ML-DSA-65 key");
            keys.insert(
                name.to_string(),
                serde_json::json!({
                    "ml_dsa_private": hex::encode(key.raw_private_key().expect("private key")),
                    "ml_dsa_public": hex::encode(key.raw_public_key().expect("public key")),
                    "der": openssl::base64::encode_block(&key.public_key_to_der().expect("DER")),
                }),
            );
        }
        let group =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).expect("P-384");
        for name in ["ec-signer", "other-ec-signer"] {
            let key = openssl::ec::EcKey::generate(&group).expect("stand-in P-384 key");
            let public = openssl::pkey::PKey::from_ec_key(
                openssl::ec::EcKey::from_public_key(&group, key.public_key()).expect("public key"),
            )
            .expect("public key");
            let pem = public.public_key_to_pem().expect("PEM");
            keys.insert(
                name.to_string(),
                serde_json::json!({
                    "ec_private": hex_number(key.private_key()),
                    "der": openssl::base64::encode_block(&public.public_key_to_der().expect("DER")),
                    "pem": String::from_utf8(pem).expect("PEM text"),
                }),
            );
        }
        serde_json::Value::Object(keys).to_string()
    })
}

#[cfg(windows)]
fn write_tool(path: &Path, python: &Path, script: &Path, tool: &str, variables: &[(&str, &str)]) {
    let mut body: String = variables
        .iter()
        .map(|(name, value)| format!("@set \"{name}={value}\"\r\n"))
        .collect();
    body.push_str(&format!(
        "@\"{}\" \"{}\" {tool} %*\r\n",
        python.display(),
        script.display()
    ));
    std::fs::write(path.with_extension("cmd"), body).expect("stand-in tool");
}

#[cfg(not(windows))]
fn write_tool(path: &Path, python: &Path, script: &Path, tool: &str, variables: &[(&str, &str)]) {
    use std::os::unix::fs::PermissionsExt;
    let mut body = String::from("#!/bin/sh\n");
    for (name, value) in variables {
        body.push_str(&format!("export {name}='{value}'\n"));
    }
    body.push_str(&format!(
        "exec '{}' '{}' {tool} \"$@\"\n",
        python.display(),
        script.display()
    ));
    std::fs::write(path, body).expect("stand-in tool");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("executable");
}

pub(crate) const STORE: &str = "5f2c1b9e-8d3a-4c6f-9b1e-2a7d4e8f0c13";

pub(crate) fn context() -> WrapContext {
    WrapContext::new(&[("purpose", "store-entry"), ("owner", STORE)]).expect("context")
}

pub(crate) fn signer(uri: &str) -> Signer {
    Signer::parse(uri).expect(uri)
}

/// Match the mock's HMAC-SHA-256 by deriving the secret from the SHA-256
/// digest of `fake-hmac:` followed by the key name.
pub(crate) fn expected_mac(key: &str, data: &[u8]) -> Vec<u8> {
    let secret = keymason::sha256(format!("fake-hmac:{key}").as_bytes()).expect("secret");
    let mut mac = keymason::Hmac::new(keymason::DigestAlgorithm::Sha256, &secret).expect("HMAC");
    mac.update(data).expect("HMAC");
    mac.finish().expect("HMAC")
}
