//! `axiom mount webdav` must stop cleanly on SIGTERM, SIGHUP and SIGINT, as a
//! service manager or Ctrl+C sends them. Uses a synthetic throwaway vault created through the
//! core API.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use axiomvault_common::VaultId;
use axiomvault_crypto::KdfParams;
use axiomvault_vault::VaultManager;

fn stops_cleanly_on(signal: &str) {
    let root = std::env::temp_dir().join(format!(
        "axiom-webdav-signal-it-{}-{signal}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let password_file = root.join("password.txt");
    fs::write(&password_file, b"synthetic-password\n").unwrap();
    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600)).unwrap();

    let vault_path = root.join("vault");
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        VaultManager::new()
            .create_vault(
                VaultId::unique("TestVault").unwrap(),
                b"synthetic-password".as_slice(),
                "local",
                serde_json::json!({"root": vault_path.to_string_lossy().to_string()}),
                KdfParams::interactive(),
            )
            .await
            .expect("create synthetic vault");
    });

    // Ask the kernel for a free loopback port.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let mut child = Command::new(env!("CARGO_BIN_EXE_axiom"))
        .args(["--password-file", password_file.to_str().unwrap()])
        .args(["mount", "webdav", "--path", vault_path.to_str().unwrap()])
        .args(["--port", &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run axiom");

    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    // Log lines may come first.
    let mut line = String::new();
    while !line.starts_with("WebDAV server running at") {
        line.clear();
        assert_ne!(
            stdout.read_line(&mut line).unwrap(),
            0,
            "axiom exited early"
        );
    }

    // The line is printed before the listener is bound; wait until it serves.
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "WebDAV server never listened");
        std::thread::sleep(Duration::from_millis(20));
    }

    let killed = Command::new("kill")
        .args([&format!("-{signal}"), &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("axiom mount webdav did not stop within 10 s of SIG{signal}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();

    assert!(status.success(), "{status}");
    assert!(rest.contains("Stopping WebDAV server"), "{rest}");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn mount_webdav_stops_cleanly_on_sigterm() {
    stops_cleanly_on("TERM");
}

#[test]
fn mount_webdav_stops_cleanly_on_sighup() {
    stops_cleanly_on("HUP");
}

#[test]
fn mount_webdav_stops_cleanly_on_sigint() {
    stops_cleanly_on("INT");
}
