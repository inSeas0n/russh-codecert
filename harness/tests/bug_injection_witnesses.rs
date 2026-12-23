#![forbid(unsafe_code)]

//! Isolated `TemporaryDirectory()` CVE-Reintroduction Witness Suite (`H01`–`H12`)
//!
//! Each test drives the REAL upstream `Eugeny/russh` (`russh` + `pageant`, pure-Rust `ring`
//! backend, zero `aws-lc-sys`/CMake) located at `../third_party/russh`.
//! - On clean `v0.67.1` (`44cdd087752f990b02e32ed6558c39050d3bc715`), every witness test PASSES.
//! - Inside a disposable `TemporaryDirectory()` after `git apply` of `patches/H01..H12.diff`,
//!   the corresponding witness FAILS and panics with its exact canonical `WITNESS_HXX_*` token
//!   (never conflating a compile error with a caught bug).

use std::borrow::Cow;
use std::collections::HashSet;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use futures::stream;
use hex_literal::hex;
use ml_kem::{Kem, KeyExport, MlKem768};
use russh::keys::agent::server::{Agent, serve};
use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::server::{Auth, ChannelOpenHandle, Config as ServerConfig, Handler, Msg, Session};
use russh::{Channel, ChannelId, ChannelMsg, Preferred, Pty, cipher, kex, mac};
use russh_codecert_harness::extracted_cipher_probe::extracted_cipher_probe_floor;
use russh_codecert_harness::extracted_pageant_mmap::ExtractedMemoryMap;
use russh_codecert_harness::wire;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static CLEANED_PKGS: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();

fn upstream_manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("harness parent")
        .join("third_party")
        .join("russh")
        .join("Cargo.toml")
}

fn run_with_witness_token<F>(token: &'static str, f: F)
where
    F: FnOnce(),
{
    let res = catch_unwind(AssertUnwindSafe(f));
    if let Err(payload) = res {
        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic".to_string()
        };
        if msg.contains("COMPILE_ERROR_NOT_WITNESS") || msg.contains("NON_TEST_FAILURE_NOT_WITNESS") {
            panic!("{msg}");
        }
        if msg.contains(token) {
            panic!("{msg}");
        }
        panic!("{token}: inner panic: {msg}");
    }
}

fn block_on_local<F: Future<Output = ()>>(fut: F) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(fut);
}

fn clean_pkg_once(manifest: &PathBuf, pkg: &str) {
    if let Ok(shared_dir) = std::env::var("RUSSH_CODECERT_SHARED_TARGET_DIR") {
        if !shared_dir.is_empty() {
            let set = CLEANED_PKGS.get_or_init(|| Mutex::new(HashSet::new()));
            if set
                .lock()
                .expect("lock cleaned pkgs")
                .insert((manifest.clone(), pkg.to_string()))
            {
                let _ = Command::new("cargo")
                    .arg("clean")
                    .arg("--offline")
                    .arg("--manifest-path")
                    .arg(manifest)
                    .arg("-p")
                    .arg(pkg)
                    .env("CARGO_TARGET_DIR", &shared_dir)
                    .output();
            }
        }
    }
}

fn run_upstream_cargo_test(
    witness_token: &str,
    pkg: &str,
    extra_args: &[&str],
    test_names: &[&str],
) {
    let manifest = upstream_manifest();
    assert!(manifest.exists(), "{witness_token}: missing upstream Cargo.toml");
    clean_pkg_once(&manifest, pkg);

    for test_name in test_names {
        let mut cmd = Command::new("cargo");
        cmd.arg("test")
            .arg("--offline")
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("-p")
            .arg(pkg);
        for a in extra_args {
            cmd.arg(a);
        }
        cmd.arg("--lib").arg(test_name).arg("--").arg("--exact");

        if let Ok(shared_dir) = std::env::var("RUSSH_CODECERT_SHARED_TARGET_DIR") {
            if !shared_dir.is_empty() {
                cmd.env("CARGO_TARGET_DIR", shared_dir);
            }
        }

        let output = cmd.output().unwrap_or_else(|e| {
            panic!("{witness_token}: failed to invoke cargo test -p {pkg} {test_name}: {e}")
        });

        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let is_runtime_test_fail =
                stdout.contains("test result: FAILED") || stderr.contains("test result: FAILED");
            let is_compile_error =
                stderr.contains("could not compile") || stderr.contains("error[E");
            if is_compile_error && !is_runtime_test_fail {
                panic!(
                    "COMPILE_ERROR_NOT_WITNESS: upstream cargo test -p {pkg} {test_name} failed to compile\n{stderr}"
                );
            }
            assert!(
                is_runtime_test_fail,
                "NON_TEST_FAILURE_NOT_WITNESS: cargo test -p {pkg} {test_name} exited {:?}\n{stdout}\n{stderr}",
                output.status.code()
            );
            panic!(
                "{witness_token}: upstream cargo test -p {pkg} {test_name} caught injected bug\n{stdout}"
            );
        }
    }
}

const RUSSH_RING_ARGS: &[&str] = &[
    "--no-default-features",
    "--features",
    "ring,cipher-aes-ctr,cipher-aes-cbc,cipher-aes-gcm,kex-mlkem,flate2",
];

#[derive(Clone)]
struct DenyConfirmAgent {
    calls: Arc<AtomicUsize>,
}

impl Agent for DenyConfirmAgent {
    fn confirm(
        self,
        _pk: Arc<PrivateKey>,
    ) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::new(futures::future::ready((self, false)))
    }
}

#[derive(Default, Clone)]
struct WitnessHandler {
    pty_called: Arc<AtomicBool>,
    data_called: Arc<AtomicBool>,
}

impl Handler for WitnessHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        _data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.data_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        _channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_called.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct ClientWitnessHandler;

impl russh::client::Handler for ClientWitnessHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn build_dummy_ed25519_sig_blob() -> Vec<u8> {
    let mut sig = Vec::new();
    wire::encode_bytes(&mut sig, b"ssh-ed25519");
    wire::encode_bytes(&mut sig, &[0u8; 64]);
    sig
}

fn parse_channel_open_sender(pkt: &[u8]) -> u32 {
    assert_eq!(pkt.first(), Some(&wire::MSG_CHANNEL_OPEN));
    let ty_len = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]) as usize;
    let off = 5 + ty_len;
    u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]])
}

async fn run_client_low_order_kex_probe(
    kex_name: &'static str,
    kex_algo: kex::Name,
    server_ephemeral: Vec<u8>,
) -> Result<(), russh::Error> {
    let (mut server_io, client_io) = tokio::io::duplex(128 * 1024);
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let host_pub = host_key.public_key().to_bytes().expect("host pub");
    let sig_blob = build_dummy_ed25519_sig_blob();

    let fake_srv = tokio::spawn(async move {
        let _ = server_io.write_all(b"SSH-2.0-FakeLowOrder\r\n").await;
        let _ = server_io.flush().await;
        let _ = wire::read_ssh_banner(&mut server_io).await;
        let _ = server_io
            .write_all(&wire::ssh_packet(&wire::build_kexinit(
                kex_name,
                "ssh-ed25519",
                "chacha20-poly1305@openssh.com",
                "none",
            )))
            .await;
        let _ = server_io.flush().await;
        let _ = wire::read_ssh_packet(&mut server_io).await; // client KEXINIT
        let _ = wire::read_ssh_packet(&mut server_io).await; // client KEX_ECDH_INIT / KEX_HYBRID_INIT
        let mut reply = vec![wire::MSG_KEX_ECDH_REPLY];
        wire::encode_bytes(&mut reply, &host_pub);
        wire::encode_bytes(&mut reply, &server_ephemeral);
        wire::encode_bytes(&mut reply, &sig_blob);
        let _ = server_io.write_all(&wire::ssh_packet(&reply)).await;
        let _ = server_io.flush().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    });

    let mut cfg = russh::client::Config::default();
    cfg.preferred = Preferred {
        kex: Cow::Owned(vec![kex_algo]),
        ..Preferred::DEFAULT
    };
    let res = russh::client::connect_stream(Arc::new(cfg), client_io, ClientWitnessHandler).await;
    let _ = fake_srv.await;
    res.map(|_| ())
}

/// H01 (`CVE-2026-116794`, `GHSA-vp5q-ff62-jwqv`): `Agent::confirm` MUST be invoked and deny
/// constrained signing requests when returning `false`.
#[test]
fn test_witness_h01_agent_confirm_bypass() {
    run_with_witness_token("WITNESS_H01_AGENT_CONFIRM_BYPASS", || {
        block_on_local(async {
            let (srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
            let calls = Arc::new(AtomicUsize::new(0));
            let srv = tokio::spawn(serve(
                stream::iter(vec![Ok(srv_io)]),
                DenyConfirmAgent {
                    calls: calls.clone(),
                },
            ));
            let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
            let blob = key.public_key().to_bytes().expect("blob");
            let add = wire::encode_ed25519_add_payload(&key, true, &[wire::CONSTRAIN_CONFIRM], 0);
            let add_r = wire::agent_roundtrip(&mut cli_io, &add).await.expect("add");
            assert_eq!(add_r, vec![wire::AGENT_SUCCESS]);

            let sign_r = wire::agent_roundtrip(&mut cli_io, &wire::encode_sign_request(&blob, b"x"))
                .await
                .expect("sign");
            assert!(
                sign_r == vec![wire::AGENT_FAILURE] && calls.load(Ordering::SeqCst) == 1,
                "WITNESS_H01_AGENT_CONFIRM_BYPASS: constrained sign bypassed Agent::confirm (resp={sign_r:?}, calls={})",
                calls.load(Ordering::SeqCst)
            );
            drop(cli_io);
            let _ = srv.await;
        });
    });
}

/// H02 (`CVE-2026-128088`, `GHSA-736f-c93q-9fwx`): post-await lock re-check AND double-lock guard.
#[test]
fn test_witness_h02_agent_lock_race() {
    run_upstream_cargo_test(
        "WITNESS_H02_AGENT_LOCK_RACE",
        "russh",
        RUSSH_RING_ARGS,
        &[
            "keys::agent::server::tests::sign_is_rejected_when_locked_during_confirm_request",
            "keys::agent::server::tests::lock_does_not_append_to_an_existing_password",
        ],
    );
}

/// H03 (`CVE-2026-116696`, `GHSA-9wfm-jcj8-jfv9`): duplicate `CONSTRAIN_CONFIRM` tags deduplicated.
#[test]
fn test_witness_h03_agent_constraint_unbounded() {
    run_upstream_cargo_test(
        "WITNESS_H03_AGENT_CONSTRAINT_UNBOUNDED",
        "russh",
        RUSSH_RING_ARGS,
        &["keys::agent::server::tests::duplicate_confirm_constraints_are_stored_once"],
    );
}

/// H04 (`R04`, fix `753d239f57`): synchronous key expiry enforcement via `KeyStore::purge_expired`.
#[test]
fn test_witness_h04_agent_lifetime_expiry() {
    run_upstream_cargo_test(
        "WITNESS_H04_AGENT_LIFETIME_EXPIRY",
        "russh",
        RUSSH_RING_ARGS,
        &["keys::agent::server::tests::lifetime_constraint_expires_key_without_a_timer_task"],
    );
}

/// H05 (`CVE-2026-102822`, `GHSA-p8qx-h547-fjw9`): MAC-requiring ciphers forbid `mac=none` AND
/// `cipher::read` enforces initial block probe length floor.
#[test]
fn test_witness_h05_cipher_mac_none() {
    run_with_witness_token("WITNESS_H05_CIPHER_MAC_NONE", || {
        // Check BOTH hunks and accumulate any failure.
        let mut violations: Vec<String> = Vec::new();
        if extracted_cipher_probe_floor(4, 0, 16).is_ok() {
            violations.push("hunk2(cipher::read): accepted pkt_len=4 < probe_len=16".to_string());
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            run_upstream_cargo_test(
                "WITNESS_H05_CIPHER_MAC_NONE",
                "russh",
                RUSSH_RING_ARGS,
                &["negotiation::tests::needs_mac_cipher_rejects_negotiated_none_mac"],
            );
        }));
        if let Err(e) = res {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "panic".to_string());
            if msg.contains("COMPILE_ERROR_NOT_WITNESS") {
                panic!("{msg}");
            }
            violations.push(format!("hunk1(negotiation): {msg}"));
        }
        assert!(
            violations.is_empty(),
            "WITNESS_H05_CIPHER_MAC_NONE ({}/2 hunks violated): {}",
            violations.len(),
            violations.join(" | ")
        );
    });
}

/// H06 (`CVE-2026-116775`, `GHSA-662x-8wvj-2276`): `PageantStream` drops frames with `len + 4 > 8192`
/// immediately before buffering.
#[test]
fn test_witness_h06_pageant_oversized_frame() {
    run_with_witness_token("WITNESS_H06_PAGEANT_OVERSIZED_FRAME", || {
        block_on_local(async {
            let mut stream = pageant::PageantStream::new().await.expect("PageantStream::new");
            // 8189 + 4 = 8193 > _AGENT_MAX_MSGLEN (8192)
            stream
                .write_all(&8189u32.to_be_bytes())
                .await
                .expect("write oversized hdr");
            stream.flush().await.expect("flush");
            let mut b = [0u8; 1];
            let closed =
                matches!(
                    tokio::time::timeout(Duration::from_millis(80), stream.read(&mut b)).await,
                    Ok(Ok(0)) | Ok(Err(_))
                );
            assert!(
                closed,
                "WITNESS_H06_PAGEANT_OVERSIZED_FRAME: PageantStream buffered oversized 8189-byte frame instead of dropping"
            );
        });
    });
}

/// H07 (`CVE-2026-102820`, `GHSA-g4mp-vgx3-xrvm`): `pageant` `MemoryMap::read` bounds & overflow check.
#[test]
fn test_witness_h07_pageant_mmap_oob_read() {
    run_with_witness_token("WITNESS_H07_PAGEANT_MMAP_OOB_READ", || {
        // First confirm upstream `pageant` crate compiles cleanly (not a compile error).
        let manifest = upstream_manifest();
        let mut cmd = Command::new("cargo");
        cmd.arg("check")
            .arg("--offline")
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("-p")
            .arg("pageant");
        if let Ok(shared_dir) = std::env::var("RUSSH_CODECERT_SHARED_TARGET_DIR") {
            if !shared_dir.is_empty() {
                cmd.env("CARGO_TARGET_DIR", shared_dir);
            }
        }
        let chk = cmd.output().expect("cargo check -p pageant");
        assert!(
            chk.status.success(),
            "COMPILE_ERROR_NOT_WITNESS: pageant failed to compile:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );

        let mut map = ExtractedMemoryMap::new(8192);
        map.seek(4);
        let oob = map.checked_read(8189);
        assert!(
            oob.is_err(),
            "WITNESS_H07_PAGEANT_MMAP_OOB_READ: MemoryMap::read(8189) at pos=4 did not return Overflow"
        );
    });
}

/// H08 (`CVE-2026-102824`, `GHSA-w3jg-pjxf-73p4`): low-order X25519 points rejected in ALL FOUR
/// hunks: server & client `curve25519.rs` AND server & client `hybrid_mlkem.rs`.
#[test]
fn test_witness_h08_curve25519_low_order_kex() {
    run_with_witness_token("WITNESS_H08_CURVE25519_LOW_ORDER_KEX", || {
        let mut violations: Vec<String> = Vec::new();
        // Hunk 1: server curve25519.rs upstream unit test
        let r1 = catch_unwind(AssertUnwindSafe(|| {
            run_upstream_cargo_test(
                "WITNESS_H08_CURVE25519_LOW_ORDER_KEX",
                "russh",
                RUSSH_RING_ARGS,
                &["kex::curve25519::tests::server_dh_rejects_low_order_points"],
            );
        }));
        if let Err(e) = r1 {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "panic".to_string());
            if msg.contains("COMPILE_ERROR_NOT_WITNESS") {
                panic!("{msg}");
            }
            violations.push(format!("hunk1(server_curve25519): {msg}"));
        }
        block_on_local(async {
            // Hunk 2: client curve25519.rs compute_shared_secret with low-order server pubkey
            let c25519_res = run_client_low_order_kex_probe(
                "curve25519-sha256",
                kex::CURVE25519,
                vec![0u8; 32],
            )
            .await;
            if !matches!(c25519_res, Err(russh::Error::Kex)) {
                violations.push(format!(
                    "hunk2(client_curve25519): expected Err(Error::Kex) on low-order point, got {c25519_res:?}"
                ));
            }

            // Hunk 3: server hybrid_mlkem.rs with order-2 low-order point
            let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
            let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
            let mut cfg = ServerConfig::default();
            cfg.keys.push(host_key);
            cfg.preferred = Preferred {
                kex: Cow::Borrowed(&[kex::MLKEM768X25519_SHA256]),
                ..Preferred::DEFAULT
            };
            let srv = tokio::spawn(russh::server::run_stream(
                Arc::new(cfg),
                server_io,
                WitnessHandler::default(),
            ));
            let _ = wire::read_ssh_banner(&mut client_io).await.expect("banner");
            client_io.write_all(b"SSH-2.0-RusshWitness\r\n").await.expect("b");
            client_io.flush().await.expect("f");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("kexinit");
            client_io
                .write_all(&wire::ssh_packet(&wire::build_kexinit(
                    "mlkem768x25519-sha256",
                    "ssh-ed25519",
                    "chacha20-poly1305@openssh.com",
                    "none",
                )))
                .await
                .expect("cli kexinit");
            let (_sk, pk) = MlKem768::generate_keypair_from_rng(&mut rand::rng());
            let low_ord = hex!("0100000000000000000000000000000000000000000000000000000000000000");
            let mut hybrid_blob = Vec::with_capacity(1184 + 32);
            hybrid_blob.extend_from_slice(&pk.to_bytes());
            hybrid_blob.extend_from_slice(&low_ord);
            let mut pkt = vec![wire::MSG_KEX_ECDH_INIT];
            wire::encode_bytes(&mut pkt, &hybrid_blob);
            client_io.write_all(&wire::ssh_packet(&pkt)).await.expect("hinit");
            client_io.flush().await.expect("flush");
            if let Ok(Ok(reply)) =
                tokio::time::timeout(Duration::from_millis(120), wire::read_ssh_packet(&mut client_io)).await
            {
                if reply.first() == Some(&wire::MSG_KEX_ECDH_REPLY) {
                    violations.push("hunk3(server_hybrid_mlkem): accepted low-order X25519 point".to_string());
                }
            }
            drop(client_io);
            let _ = tokio::time::timeout(Duration::from_millis(80), srv).await;

            // Hunk 4: client hybrid_mlkem.rs compute_shared_secret with low-order server pubkey
            let mut srv_hybrid = vec![0u8; 1088];
            srv_hybrid.extend_from_slice(&low_ord);
            let hmlkem_res = run_client_low_order_kex_probe(
                "mlkem768x25519-sha256",
                kex::MLKEM768X25519_SHA256,
                srv_hybrid,
            )
            .await;
            if !matches!(hmlkem_res, Err(russh::Error::Kex)) {
                violations.push(format!(
                    "hunk4(client_hybrid_mlkem): expected Err(Error::Kex) on low-order point, got {hmlkem_res:?}"
                ));
            }
        });
        assert!(
            violations.is_empty(),
            "WITNESS_H08_CURVE25519_LOW_ORDER_KEX ({}/4 hunks violated): {}",
            violations.len(),
            violations.join(" | ")
        );
    });
}

/// H09 (`CVE-2026-102823`, `GHSA-47hw-gvq5-r2gm`): ALL THREE hunks in `server/encrypted.rs`
/// (`CHANNEL_DATA`, `CHANNEL_WINDOW_ADJUST`, `CHANNEL_REQUEST`) must not invoke callbacks on
/// unknown/unconfirmed channels.
#[test]
fn test_witness_h09_unexpected_channel_callbacks() {
    run_with_witness_token("WITNESS_H09_UNEXPECTED_CHANNEL_CALLBACKS", || {
        let mut violations: Vec<String> = Vec::new();
        // Hunk 1: live CHANNEL_DATA on unestablished channel ID 7777
        block_on_local(async {
            let (server_io, mut client_io) = tokio::io::duplex(128 * 1024);
            let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
            let mut cfg = ServerConfig::default();
            cfg.keys.push(host_key);
            cfg.preferred = Preferred {
                kex: Cow::Borrowed(&[kex::NONE]),
                cipher: Cow::Borrowed(&[cipher::NONE]),
                mac: Cow::Borrowed(&[mac::NONE]),
                compression: Cow::Borrowed(&[russh::compression::NONE]),
                ..Preferred::DEFAULT
            };
            let h = WitnessHandler::default();
            let srv_fut = russh::server::start_stream(Arc::new(cfg), server_io, h.clone());
            let banner_fut = async {
                let _ = wire::read_ssh_banner(&mut client_io).await.expect("b");
                client_io.write_all(b"SSH-2.0-RusshWitness\r\n").await.expect("wb");
                client_io.flush().await.expect("fb");
            };
            let (start_res, ()) = tokio::join!(srv_fut, banner_fut);
            let (_handle, session_fut) = start_res.expect("start_stream");
            let join = tokio::spawn(session_fut);
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("sk");
            client_io
                .write_all(&wire::ssh_packet(&wire::build_kexinit(
                    "none", "ssh-ed25519", "none", "none",
                )))
                .await
                .expect("ck");
            client_io.flush().await.expect("fk");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("nk");
            client_io.write_all(&wire::ssh_packet(&[wire::MSG_NEWKEYS])).await.expect("cnk");
            let mut svc = vec![wire::MSG_SERVICE_REQUEST];
            wire::encode_bytes(&mut svc, b"ssh-userauth");
            client_io.write_all(&wire::ssh_packet(&svc)).await.expect("svc");
            client_io.flush().await.expect("fsvc");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("svca");
            let mut auth = vec![wire::MSG_USERAUTH_REQUEST];
            wire::encode_bytes(&mut auth, b"alice");
            wire::encode_bytes(&mut auth, b"ssh-connection");
            wire::encode_bytes(&mut auth, b"none");
            client_io.write_all(&wire::ssh_packet(&auth)).await.expect("auth");
            client_io.flush().await.expect("fauth");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("aok");

            let mut data_pkt = vec![wire::MSG_CHANNEL_DATA];
            wire::push_u32(&mut data_pkt, 7777);
            wire::encode_bytes(&mut data_pkt, b"unestablished");
            client_io.write_all(&wire::ssh_packet(&data_pkt)).await.expect("data");
            client_io.flush().await.expect("fdata");
            tokio::time::sleep(Duration::from_millis(50)).await;
            if h.data_called.load(Ordering::SeqCst) {
                violations.push(
                    "hunk1(CHANNEL_DATA): Handler::data called for unknown/unestablished channel"
                        .to_string(),
                );
            }
            drop(client_io);
            let _ = tokio::time::timeout(Duration::from_millis(80), join).await;
        });

        // Hunks 2 & 3: WINDOW_ADJUST and CHANNEL_REQUEST upstream tests
        for (label, test_name) in [
            (
                "hunk2(WINDOW_ADJUST)",
                "server::encrypted::tests::window_adjust_for_unconfirmed_server_open_does_not_call_handler",
            ),
            (
                "hunk3(CHANNEL_REQUEST)",
                "server::encrypted::tests::channel_request_for_unconfirmed_server_open_does_not_call_handler",
            ),
        ] {
            let r = catch_unwind(AssertUnwindSafe(|| {
                run_upstream_cargo_test(
                    "WITNESS_H09_UNEXPECTED_CHANNEL_CALLBACKS",
                    "russh",
                    RUSSH_RING_ARGS,
                    &[test_name],
                );
            }));
            if let Err(e) = r {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                    .unwrap_or_else(|| "panic".to_string());
                if msg.contains("COMPILE_ERROR_NOT_WITNESS") {
                    panic!("{msg}");
                }
                violations.push(format!("{label}: {msg}"));
            }
        }
        assert!(
            violations.is_empty(),
            "WITNESS_H09_UNEXPECTED_CHANNEL_CALLBACKS ({}/3 hunks violated): {}",
            violations.len(),
            violations.join(" | ")
        );
    });
}

/// H10 (`CVE-2026-116774`, `GHSA-fw5c-8223-6h42`): zero `max_packet_size` rejected in both
/// `CHANNEL_OPEN` and `CHANNEL_OPEN_CONFIRMATION`.
#[test]
fn test_witness_h10_zero_max_packet_size() {
    run_upstream_cargo_test(
        "WITNESS_H10_ZERO_MAX_PACKET_SIZE",
        "russh",
        RUSSH_RING_ARGS,
        &[
            "parsing::tests::channel_open_with_zero_max_packet_size_is_rejected",
            "parsing::tests::channel_open_confirmation_with_zero_max_packet_size_is_rejected",
        ],
    );
}

/// H11 (`CVE-2026-73489`, `GHSA-cqjc-rmpq-xprq`): `pty-req` with `131` terminal modes must return
/// clean protocol error without panicking the server task (`&modes[0..131]`).
#[test]
fn test_witness_h11_pty_modes_panic() {
    run_with_witness_token("WITNESS_H11_PTY_MODES_PANIC", || {
        block_on_local(async {
            let (server_io, mut client_io) = tokio::io::duplex(256 * 1024);
            let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
            let mut cfg = ServerConfig::default();
            cfg.keys.push(host_key);
            cfg.preferred = Preferred {
                kex: Cow::Borrowed(&[kex::NONE]),
                cipher: Cow::Borrowed(&[cipher::NONE]),
                mac: Cow::Borrowed(&[mac::NONE]),
                compression: Cow::Borrowed(&[russh::compression::NONE]),
                ..Preferred::DEFAULT
            };
            let h = WitnessHandler::default();
            let srv_fut = russh::server::start_stream(Arc::new(cfg), server_io, h.clone());
            let banner_fut = async {
                let _ = wire::read_ssh_banner(&mut client_io).await.expect("b");
                client_io.write_all(b"SSH-2.0-RusshWitness\r\n").await.expect("wb");
                client_io.flush().await.expect("fb");
            };
            let (start_res, ()) = tokio::join!(srv_fut, banner_fut);
            let (_handle, session_fut) = start_res.expect("start_stream");
            let join = tokio::spawn(session_fut);
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("sk");
            client_io
                .write_all(&wire::ssh_packet(&wire::build_kexinit(
                    "none", "ssh-ed25519", "none", "none",
                )))
                .await
                .expect("ck");
            client_io.flush().await.expect("fk");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("nk");
            client_io.write_all(&wire::ssh_packet(&[wire::MSG_NEWKEYS])).await.expect("cnk");
            let mut svc = vec![wire::MSG_SERVICE_REQUEST];
            wire::encode_bytes(&mut svc, b"ssh-userauth");
            client_io.write_all(&wire::ssh_packet(&svc)).await.expect("svc");
            client_io.flush().await.expect("fsvc");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("svca");
            let mut auth = vec![wire::MSG_USERAUTH_REQUEST];
            wire::encode_bytes(&mut auth, b"alice");
            wire::encode_bytes(&mut auth, b"ssh-connection");
            wire::encode_bytes(&mut auth, b"none");
            client_io.write_all(&wire::ssh_packet(&auth)).await.expect("auth");
            client_io.flush().await.expect("fauth");
            let _ = wire::read_ssh_packet(&mut client_io).await.expect("aok");

            client_io
                .write_all(&wire::ssh_packet(&wire::encode_channel_open_session(
                    0, 65536, 32768,
                )))
                .await
                .expect("open");
            client_io.flush().await.expect("fopen");
            let conf = wire::read_ssh_packet(&mut client_io).await.expect("conf");
            let srv_ch = u32::from_be_bytes([conf[5], conf[6], conf[7], conf[8]]);

            // 131 terminal-mode records + TTY_OP_END: clean returns Err(Inconsistent), reverted PANICS!
            let modes = wire::build_pty_modes(131, true, false, false);
            client_io
                .write_all(&wire::ssh_packet(&wire::encode_pty_req(srv_ch, &modes)))
                .await
                .expect("pty131");
            client_io.flush().await.expect("fpty");

            let outcome = tokio::time::timeout(Duration::from_millis(200), join)
                .await
                .expect("server should finish on invalid pty-req");
            match outcome {
                Err(join_err) => {
                    panic!(
                        "WITNESS_H11_PTY_MODES_PANIC: server task panicked on 131 pty-req modes: {join_err}"
                    );
                }
                Ok(Ok(_)) => {
                    panic!(
                        "WITNESS_H11_PTY_MODES_PANIC: server returned Ok instead of Err(Inconsistent) on 131 pty-req modes"
                    );
                }
                Ok(Err(_)) => {
                    assert!(
                        !h.pty_called.load(Ordering::SeqCst),
                        "WITNESS_H11_PTY_MODES_PANIC: pty_request callback invoked on 131 modes"
                    );
                }
            }
        });
    });
}

/// H12 (`R12`, fix `0e033c0160da`): ALL FOUR hunks across `client/encrypted.rs` (Hunks 1-2) and
/// `server/encrypted.rs` (Hunks 3-4) reject/ignore `CHANNEL_OPEN_CONFIRMATION` and
/// `CHANNEL_OPEN_FAILURE` for already-established (non-pending) channels.
#[test]
fn test_witness_h12_non_pending_open_reply() {
    run_with_witness_token("WITNESS_H12_NON_PENDING_OPEN_REPLY", || {
        let mut violations: Vec<String> = Vec::new();
        // Hunks 1 & 2: live russh::client over duplex none-KEX fake server
        block_on_local(async {
            for send_dup_confirm in [true, false] {
                let (mut server_io, client_io) = tokio::io::duplex(128 * 1024);
                let fake_srv = tokio::spawn(async move {
                    let _ = server_io.write_all(b"SSH-2.0-FakeNoneSrv\r\n").await;
                    let _ = server_io.flush().await;
                    let _ = wire::read_ssh_banner(&mut server_io).await;
                    let _ = server_io
                        .write_all(&wire::ssh_packet(&wire::build_kexinit(
                            "none", "ssh-ed25519", "none", "none",
                        )))
                        .await;
                    let _ = server_io.flush().await;
                    let _ = wire::read_ssh_packet(&mut server_io).await; // client KEXINIT
                    // With kex::NONE (skip_exchange), client moves straight to encrypted state after sending NEWKEYS.
                    loop {
                        let Ok(pkt) = wire::read_ssh_packet(&mut server_io).await else {
                            return;
                        };
                        match pkt.first().copied() {
                            Some(wire::MSG_NEWKEYS) => {}
                            Some(wire::MSG_SERVICE_REQUEST) => {
                                let mut acc = vec![wire::MSG_SERVICE_ACCEPT];
                                wire::encode_bytes(&mut acc, b"ssh-userauth");
                                let _ = server_io.write_all(&wire::ssh_packet(&acc)).await;
                                let _ = server_io.flush().await;
                            }
                            Some(wire::MSG_USERAUTH_REQUEST) => {
                                let _ = server_io
                                    .write_all(&wire::ssh_packet(&[wire::MSG_USERAUTH_SUCCESS]))
                                    .await;
                                let _ = server_io.flush().await;
                            }
                            Some(wire::MSG_CHANNEL_OPEN) => {
                                let cli_ch = parse_channel_open_sender(&pkt);
                                let conf =
                                    wire::encode_channel_open_confirmation(cli_ch, 0, 65536, 32768);
                                let _ = server_io.write_all(&wire::ssh_packet(&conf)).await;
                                if send_dup_confirm {
                                    // Hunk 1: duplicate CHANNEL_OPEN_CONFIRMATION on established channel
                                    let _ = server_io.write_all(&wire::ssh_packet(&conf)).await;
                                    let mut data = vec![wire::MSG_CHANNEL_DATA];
                                    wire::push_u32(&mut data, cli_ch);
                                    wire::encode_bytes(&mut data, b"after-dup");
                                    let _ = server_io.write_all(&wire::ssh_packet(&data)).await;
                                } else {
                                    // Hunk 2: CHANNEL_OPEN_FAILURE on established channel must NOT tear it down
                                    let fail = wire::encode_channel_open_failure(cli_ch);
                                    let _ = server_io.write_all(&wire::ssh_packet(&fail)).await;
                                    let mut data = vec![wire::MSG_CHANNEL_DATA];
                                    wire::push_u32(&mut data, cli_ch);
                                    wire::encode_bytes(&mut data, b"still-alive");
                                    let _ = server_io.write_all(&wire::ssh_packet(&data)).await;
                                }
                                let _ = server_io.flush().await;
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                return;
                            }
                            _ => {}
                        }
                    }
                });

                let mut cfg = russh::client::Config::default();
                cfg.preferred = Preferred {
                    kex: Cow::Borrowed(&[kex::NONE]),
                    cipher: Cow::Borrowed(&[cipher::NONE]),
                    mac: Cow::Borrowed(&[mac::NONE]),
                    compression: Cow::Borrowed(&[russh::compression::NONE]),
                    ..Preferred::DEFAULT
                };
                let mut handle =
                    russh::client::connect_stream(Arc::new(cfg), client_io, ClientWitnessHandler)
                        .await
                        .expect("client connect_stream");
                let auth_ok = handle
                    .authenticate_none("alice")
                    .await
                    .expect("client authenticate_none");
                assert!(auth_ok.success(), "client auth_none");
                let mut channel = handle
                    .channel_open_session()
                    .await
                    .expect("client channel_open_session");

                let got = tokio::time::timeout(Duration::from_millis(120), channel.wait()).await;
                if send_dup_confirm {
                    // Clean v0.67.1 MUST reject duplicate confirm with Err(Inconsistent) -> channel closes (None)
                    if matches!(got, Ok(Some(ChannelMsg::Data { .. }))) {
                        violations.push(
                            "hunk1(client_open_confirmation): client accepted duplicate CHANNEL_OPEN_CONFIRMATION on established channel"
                                .to_string(),
                        );
                    }
                } else {
                    // Clean v0.67.1 MUST ignore CHANNEL_OPEN_FAILURE on established channel -> receives Data("still-alive")
                    let alive = matches!(
                        got,
                        Ok(Some(ChannelMsg::Data { ref data })) if data.as_ref() == b"still-alive"
                    );
                    if !alive {
                        violations.push(format!(
                            "hunk2(client_open_failure): CHANNEL_OPEN_FAILURE tore down established client channel (got={got:?})"
                        ));
                    }
                }
                drop(channel);
                drop(handle);
                let _ = tokio::time::timeout(Duration::from_millis(100), fake_srv).await;
            }
        });

        // Hunks 3 & 4: server/encrypted.rs upstream unit test
        let r_srv = catch_unwind(AssertUnwindSafe(|| {
            run_upstream_cargo_test(
                "WITNESS_H12_NON_PENDING_OPEN_REPLY",
                "russh",
                RUSSH_RING_ARGS,
                &["server::encrypted::tests::open_replies_for_established_channel_are_rejected"],
            );
        }));
        if let Err(e) = r_srv {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "panic".to_string());
            if msg.contains("COMPILE_ERROR_NOT_WITNESS") {
                panic!("{msg}");
            }
            violations.push(format!("hunks3-4(server_open_replies): {msg}"));
        }
        assert!(
            violations.is_empty(),
            "WITNESS_H12_NON_PENDING_OPEN_REPLY ({}/3 checks across 4 hunks violated): {}",
            violations.len(),
            violations.join(" | ")
        );
    });
}
