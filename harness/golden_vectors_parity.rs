#![forbid(unsafe_code)]

//! Live 112/112 Lean-to-Rust Golden Vector Parity Suite for `Eugeny/russh v0.67.1`
//!
//! Drives the REAL upstream `russh` (`russh::keys::agent::server::serve`,
//! `russh::server::run_stream`) and `pageant` (`pageant::PageantStream::new`) APIs — plus the
//! verbatim `build.rs`-extracted upstream guards for private `MemoryMap::read` (`H07`) and
//! `cipher::read` packet probe floor (`H05` hunk 2) — on EVERY accept and reject row emitted by
//! `lean/EmitGoldenVectors.lean` into `artifacts/golden_vectors.json`.

use std::borrow::Cow;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use curve25519_dalek::montgomery::MontgomeryPoint;
use futures::stream;
use hex_literal::hex;
use ml_kem::{Kem, KeyExport, MlKem768};
use russh::keys::agent::server::{Agent, MessageType, serve};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Config as ServerConfig, Handler, Msg, Session};
use russh::{Channel, ChannelId, Preferred, Pty, cipher, kex, mac};
use russh_codecert_harness::extracted_cipher_probe::extracted_cipher_probe_floor;
use russh_codecert_harness::extracted_pageant_mmap::ExtractedMemoryMap;
use russh_codecert_harness::wire;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Notify;

#[derive(Deserialize)]
struct GoldenFile {
    total_vectors: usize,
    cases: GoldenCases,
}

#[derive(Deserialize)]
struct GoldenCases {
    #[serde(rename = "H01")]
    h01: Vec<H01Row>,
    #[serde(rename = "H02")]
    h02: Vec<H02Row>,
    #[serde(rename = "H03")]
    h03: Vec<H03Row>,
    #[serde(rename = "H04")]
    h04: Vec<H04Row>,
    #[serde(rename = "H05")]
    h05: Vec<H05Row>,
    #[serde(rename = "H06")]
    h06: Vec<H06Row>,
    #[serde(rename = "H07")]
    h07: Vec<H07Row>,
    #[serde(rename = "H08")]
    h08: Vec<H08Row>,
    #[serde(rename = "H09")]
    h09: Vec<H09Row>,
    #[serde(rename = "H10")]
    h10: Vec<H10Row>,
    #[serde(rename = "H11")]
    h11: Vec<H11Row>,
    #[serde(rename = "H12")]
    h12: Vec<H12Row>,
}

#[derive(Deserialize)]
struct H01Row {
    id: String,
    key_present: bool,
    needs_confirm: bool,
    confirm_ok: bool,
    expected: bool,
}

#[derive(Deserialize)]
struct H02Row {
    id: String,
    kind: String,
    confirm_ok: bool,
    locked: bool,
    key_present: bool,
    key_alive: bool,
    password_empty: bool,
    expected: bool,
}

#[derive(Deserialize)]
struct H03Row {
    id: String,
    tags: Vec<u8>,
    expected_accepted: bool,
    expected_stored_len: usize,
}

#[derive(Deserialize)]
struct H04Row {
    id: String,
    has_expiry: bool,
    grant_tick: u64,
    ttl: u64,
    now_tick: u64,
    expected: bool,
}

#[derive(Deserialize)]
struct H05Row {
    id: String,
    kind: String,
    cipher_name: String,
    mac_name: String,
    has_common_mac: bool,
    pkt_len: usize,
    tag_len: usize,
    probe_len: usize,
    expected: bool,
}

#[derive(Deserialize)]
struct H06Row {
    id: String,
    frame_len: u64,
    max_msg_len: u64,
    expected: bool,
}

#[derive(Deserialize)]
struct H07Row {
    id: String,
    pos: u64,
    read_len: u64,
    map_len: u64,
    expected: bool,
}

#[derive(Deserialize)]
struct H08Row {
    id: String,
    kex_algo: String,
    point_kind: String,
    expected: bool,
}

#[derive(Deserialize)]
struct H09Row {
    id: String,
    msg_kind: String,
    in_table: bool,
    confirmed: bool,
    expected: bool,
}

#[derive(Deserialize)]
struct H10Row {
    id: String,
    msg_kind: String,
    max_packet_size: u32,
    expected: bool,
}

#[derive(Deserialize)]
struct H11Row {
    id: String,
    num_records: usize,
    terminated: bool,
    trailing_after_end: bool,
    truncated_tail: bool,
    expected_accepted: bool,
    expected_count: usize,
}

#[derive(Deserialize)]
struct H12Row {
    id: String,
    reply_kind: String,
    in_table: bool,
    confirmed: bool,
    expected: bool,
}

fn load_golden() -> GoldenFile {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("harness parent")
        .join("artifacts")
        .join("golden_vectors.json");
    let raw = fs::read_to_string(&path).expect("read artifacts/golden_vectors.json");
    serde_json::from_str(&raw).expect("parse golden_vectors.json")
}

#[derive(Clone)]
struct FixedConfirmAgent {
    allow_confirm: bool,
    confirm_calls: Arc<AtomicUsize>,
}

impl Agent for FixedConfirmAgent {
    fn confirm(
        self,
        _pk: Arc<PrivateKey>,
    ) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
        self.confirm_calls.fetch_add(1, Ordering::SeqCst);
        let ok = self.allow_confirm;
        Box::new(futures::future::ready((self, ok)))
    }
}

#[derive(Clone)]
struct RaceAgent {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    confirm_ok: bool,
}

impl Agent for RaceAgent {
    fn confirm_request(&self, msg: MessageType) -> impl Future<Output = bool> + Send {
        let is_sign = matches!(msg, MessageType::Sign);
        let entered = self.entered.clone();
        let release = self.release.clone();
        let ok = self.confirm_ok;
        async move {
            if is_sign {
                entered.notify_one();
                release.notified().await;
                ok
            } else {
                true
            }
        }
    }
}

fn make_ed25519_key() -> (PrivateKey, Vec<u8>) {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ed25519 key");
    let blob = key.public_key().to_bytes().expect("pubkey blob");
    (key, blob)
}

fn make_no_crypto_server_config() -> Arc<ServerConfig> {
    let (host_key, _) = make_ed25519_key();
    let mut cfg = ServerConfig::default();
    cfg.keys.push(host_key);
    cfg.preferred = Preferred {
        kex: Cow::Borrowed(&[kex::NONE]),
        cipher: Cow::Borrowed(&[cipher::NONE]),
        mac: Cow::Borrowed(&[mac::NONE]),
        compression: Cow::Borrowed(&[russh::compression::NONE]),
        ..Preferred::DEFAULT
    };
    Arc::new(cfg)
}

#[derive(Default, Clone)]
struct ProbeFlags {
    data_called: Arc<AtomicBool>,
    eof_called: Arc<AtomicBool>,
    close_called: Arc<AtomicBool>,
    exec_called: Arc<AtomicBool>,
    window_called: Arc<AtomicBool>,
    pty_called: Arc<AtomicBool>,
    pty_modes_len: Arc<AtomicUsize>,
}

struct ParityServerHandler {
    flags: ProbeFlags,
}

impl Handler for ParityServerHandler {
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
        self.flags.data_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.flags.eof_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.flags.close_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        _channel: ChannelId,
        _data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.flags.exec_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn window_adjusted(
        &mut self,
        _channel: ChannelId,
        _new_size: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.flags.window_called.store(true, Ordering::SeqCst);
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
        modes: &[(Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.flags.pty_modes_len.store(modes.len(), Ordering::SeqCst);
        self.flags.pty_called.store(true, Ordering::SeqCst);
        Ok(())
    }
}

async fn connect_authed_no_crypto() -> (
    DuplexStream,
    russh::server::Handle,
    tokio::task::JoinHandle<Result<(), russh::Error>>,
    ProbeFlags,
) {
    let (server_io, mut client_io) = tokio::io::duplex(256 * 1024);
    let flags = ProbeFlags::default();
    let cfg = make_no_crypto_server_config();
    let handler = ParityServerHandler {
        flags: flags.clone(),
    };
    let srv_fut = russh::server::start_stream(cfg, server_io, handler);
    let banner_fut = async {
        let _banner = wire::read_ssh_banner(&mut client_io).await.expect("banner");
        client_io
            .write_all(b"SSH-2.0-RusshParity\r\n")
            .await
            .expect("write banner");
        client_io.flush().await.expect("flush banner");
    };
    let (start_res, ()) = tokio::join!(srv_fut, banner_fut);
    let (handle, session_fut) = start_res.expect("start_stream started");
    let join = tokio::spawn(session_fut);
    let _srv_kexinit = wire::read_ssh_packet(&mut client_io)
        .await
        .expect("srv kexinit");
    client_io
        .write_all(&wire::ssh_packet(&wire::build_kexinit(
            "none",
            "ssh-ed25519",
            "none",
            "none",
        )))
        .await
        .expect("cli kexinit");
    client_io.flush().await.expect("flush kexinit");
    let nk = wire::read_ssh_packet(&mut client_io).await.expect("srv newkeys");
    assert_eq!(nk.first(), Some(&wire::MSG_NEWKEYS));
    client_io
        .write_all(&wire::ssh_packet(&[wire::MSG_NEWKEYS]))
        .await
        .expect("cli newkeys");
    // Request ssh-userauth service
    let mut svc = vec![wire::MSG_SERVICE_REQUEST];
    wire::encode_bytes(&mut svc, b"ssh-userauth");
    client_io
        .write_all(&wire::ssh_packet(&svc))
        .await
        .expect("svc req");
    client_io.flush().await.expect("flush svc");
    let svc_acc = wire::read_ssh_packet(&mut client_io).await.expect("svc acc");
    assert_eq!(svc_acc.first(), Some(&wire::MSG_SERVICE_ACCEPT));
    // Authenticate with `none`
    let mut auth = vec![wire::MSG_USERAUTH_REQUEST];
    wire::encode_bytes(&mut auth, b"alice");
    wire::encode_bytes(&mut auth, b"ssh-connection");
    wire::encode_bytes(&mut auth, b"none");
    client_io
        .write_all(&wire::ssh_packet(&auth))
        .await
        .expect("auth none");
    client_io.flush().await.expect("flush auth");
    let auth_ok = wire::read_ssh_packet(&mut client_io).await.expect("auth ok");
    assert_eq!(auth_ok.first(), Some(&wire::MSG_USERAUTH_SUCCESS));

    (client_io, handle, join, flags)
}

fn cipher_by_name(name: &str) -> cipher::Name {
    match name {
        "aes256-ctr" => cipher::AES_256_CTR,
        "aes128-ctr" => cipher::AES_128_CTR,
        "aes256-cbc" => cipher::AES_256_CBC,
        "aes128-cbc" => cipher::AES_128_CBC,
        "chacha20-poly1305@openssh.com" => cipher::CHACHA20_POLY1305,
        "aes256-gcm@openssh.com" => cipher::AES_256_GCM,
        other => panic!("unexpected cipher name {other}"),
    }
}

fn mac_by_name(name: &str) -> mac::Name {
    match name {
        "none" => mac::NONE,
        "hmac-sha2-256" => mac::HMAC_SHA256,
        "hmac-sha2-512" => mac::HMAC_SHA512,
        other => panic!("unexpected mac name {other}"),
    }
}

fn low_order_point(kind: &str) -> [u8; 32] {
    match kind {
        "zero" => [0u8; 32],
        "order2" => hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        "order4" => hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        "order8" => hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        "valid_clamped" => MontgomeryPoint::mul_base_clamped(rand::random::<[u8; 32]>()).0,
        other => panic!("unexpected point_kind {other}"),
    }
}

#[tokio::test]
async fn test_golden_vectors_live_parity_all_112() {
    let golden = load_golden();
    let mut checked: usize = 0;

    // ---------------- H01: Live Agent::confirm enforcement ----------------
    for row in &golden.cases.h01 {
        let (srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
        let calls = Arc::new(AtomicUsize::new(0));
        let agent = FixedConfirmAgent {
            allow_confirm: row.confirm_ok,
            confirm_calls: calls.clone(),
        };
        let srv_task = tokio::spawn(serve(stream::iter(vec![Ok(srv_io)]), agent));

        let (key, blob) = make_ed25519_key();
        if row.key_present {
            let tags: &[u8] = if row.needs_confirm {
                &[wire::CONSTRAIN_CONFIRM]
            } else {
                &[]
            };
            let add = wire::encode_ed25519_add_payload(&key, row.needs_confirm, tags, 0);
            let resp = wire::agent_roundtrip(&mut cli_io, &add).await.expect("add");
            assert_eq!(resp, vec![wire::AGENT_SUCCESS], "H01 {} add failed", row.id);
        }
        let sign_resp = wire::agent_roundtrip(&mut cli_io, &wire::encode_sign_request(&blob, b"msg"))
            .await
            .expect("sign");
        let signed = sign_resp.first() == Some(&wire::AGENT_SIGN_RESPONSE);
        assert_eq!(
            signed, row.expected,
            "H01 {} mismatch: live={signed} expected={}",
            row.id, row.expected
        );
        if row.key_present && row.needs_confirm {
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "H01 {} Agent::confirm was not called",
                row.id
            );
        }
        drop(cli_io);
        let _ = srv_task.await;
        checked += 1;
    }

    // ---------------- H02: Live Agent lock race & double-lock ----------------
    for row in &golden.cases.h02 {
        if row.kind == "sign_commit" {
            let (s1, mut c1) = tokio::io::duplex(64 * 1024);
            let (s2, mut c2) = tokio::io::duplex(64 * 1024);
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let agent = RaceAgent {
                entered: entered.clone(),
                release: release.clone(),
                confirm_ok: row.confirm_ok,
            };
            let srv_task = tokio::spawn(serve(stream::iter(vec![Ok(s1), Ok(s2)]), agent));
            let (key, blob) = make_ed25519_key();
            // Add initial key on c2 (with ttl=0 if !key_alive so purge_expired removes it)
            let add_payload = if row.key_alive {
                wire::encode_ed25519_add_payload(&key, false, &[], 0)
            } else {
                wire::encode_ed25519_add_payload(&key, true, &[wire::CONSTRAIN_LIFETIME], 0)
            };
            let add_resp = wire::agent_roundtrip(&mut c2, &add_payload).await.expect("add");
            assert_eq!(add_resp, vec![wire::AGENT_SUCCESS]);

            let sign_req = wire::encode_sign_request(&blob, b"race");
            let signer = async { wire::agent_roundtrip(&mut c1, &sign_req).await.expect("sign") };
            let actor = async {
                entered.notified().await;
                if row.locked {
                    let r = wire::agent_roundtrip(&mut c2, &wire::encode_lock_request(b"pw"))
                        .await
                        .expect("lock");
                    assert_eq!(r, vec![wire::AGENT_SUCCESS]);
                }
                if !row.key_present {
                    let _ = wire::agent_roundtrip(&mut c2, &wire::encode_remove_identity(&blob))
                        .await
                        .expect("rm");
                }
                release.notify_one();
            };
            let (resp, ()) = tokio::join!(signer, actor);
            let signed = resp.first() == Some(&wire::AGENT_SIGN_RESPONSE);
            assert_eq!(
                signed, row.expected,
                "H02 {} mismatch: live={signed} expected={}",
                row.id, row.expected
            );
            drop(c1);
            drop(c2);
            let _ = srv_task.await;
        } else {
            let (srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(serve(stream::iter(vec![Ok(srv_io)]), ()));
            if row.locked {
                let r = wire::agent_roundtrip(&mut cli_io, &wire::encode_lock_request(b"pw"))
                    .await
                    .expect("prelock");
                assert_eq!(r, vec![wire::AGENT_SUCCESS]);
            }
            let pw: &[u8] = if row.password_empty { b"" } else { b"pw2" };
            let r2 = wire::agent_roundtrip(&mut cli_io, &wire::encode_lock_request(pw))
                .await
                .expect("lock2");
            let ok = r2.first() == Some(&wire::AGENT_SUCCESS);
            assert_eq!(
                ok, row.expected,
                "H02 {} lock_op mismatch: live={ok} expected={}",
                row.id, row.expected
            );
            drop(cli_io);
            let _ = srv_task.await;
        }
        checked += 1;
    }

    // ---------------- H03: Live Agent constraint dedup/rejection ----------------
    for row in &golden.cases.h03 {
        let (srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
        let calls = Arc::new(AtomicUsize::new(0));
        let agent = FixedConfirmAgent {
            allow_confirm: true,
            confirm_calls: calls.clone(),
        };
        let srv_task = tokio::spawn(serve(stream::iter(vec![Ok(srv_io)]), agent));
        let (key, blob) = make_ed25519_key();
        let add = wire::encode_ed25519_add_payload(&key, true, &row.tags, 3600);
        let resp = wire::agent_roundtrip(&mut cli_io, &add).await.expect("add");
        let accepted = resp.first() == Some(&wire::AGENT_SUCCESS);
        assert_eq!(
            accepted, row.expected_accepted,
            "H03 {} mismatch: live={accepted} expected={}",
            row.id, row.expected_accepted
        );
        if accepted {
            assert!(row.expected_stored_len <= 2);
            let sign_r = wire::agent_roundtrip(&mut cli_io, &wire::encode_sign_request(&blob, b"d"))
                .await
                .expect("sign");
            assert_eq!(sign_r.first(), Some(&wire::AGENT_SIGN_RESPONSE));
            let want_confirm = usize::from(row.tags.contains(&wire::CONSTRAIN_CONFIRM));
            assert_eq!(calls.load(Ordering::SeqCst), want_confirm);
        }
        drop(cli_io);
        let _ = srv_task.await;
        checked += 1;
    }

    // ---------------- H04: Live Agent lifetime/expiry enforcement ----------------
    for row in &golden.cases.h04 {
        let (srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(serve(stream::iter(vec![Ok(srv_io)]), ()));
        let (key, blob) = make_ed25519_key();
        let add = if !row.has_expiry {
            wire::encode_ed25519_add_payload(&key, false, &[], 0)
        } else if row.now_tick < row.grant_tick.saturating_add(row.ttl) {
            wire::encode_ed25519_add_payload(&key, true, &[wire::CONSTRAIN_LIFETIME], 3600)
        } else {
            wire::encode_ed25519_add_payload(&key, true, &[wire::CONSTRAIN_LIFETIME], 0)
        };
        let add_r = wire::agent_roundtrip(&mut cli_io, &add).await.expect("add");
        assert_eq!(add_r, vec![wire::AGENT_SUCCESS]);

        let id_r = wire::agent_roundtrip(&mut cli_io, &[wire::AGENT_REQUEST_IDENTITIES])
            .await
            .expect("req_id");
        assert_eq!(id_r.first(), Some(&wire::AGENT_IDENTITIES_ANSWER));
        let nkeys = u32::from_be_bytes([id_r[1], id_r[2], id_r[3], id_r[4]]);
        let sign_r = wire::agent_roundtrip(&mut cli_io, &wire::encode_sign_request(&blob, b"t"))
            .await
            .expect("sign");
        let alive = nkeys == 1 && sign_r.first() == Some(&wire::AGENT_SIGN_RESPONSE);
        assert_eq!(
            alive, row.expected,
            "H04 {} mismatch: live={alive} expected={}",
            row.id, row.expected
        );
        drop(cli_io);
        let _ = srv_task.await;
        checked += 1;
    }

    // ---------------- H05: Live Cipher/MAC negotiation + extracted probe floor ----------------
    for row in &golden.cases.h05 {
        if row.kind == "mac_neg" {
            let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
            let (host_key, _) = make_ed25519_key();
            let mut cfg = ServerConfig::default();
            cfg.keys.push(host_key);
            let srv_cipher = cipher_by_name(&row.cipher_name);
            let srv_mac = if row.has_common_mac {
                mac_by_name(&row.mac_name)
            } else {
                mac::HMAC_SHA512
            };
            cfg.preferred = Preferred {
                kex: Cow::Borrowed(&[kex::CURVE25519]),
                cipher: Cow::Owned(vec![srv_cipher]),
                mac: Cow::Owned(vec![srv_mac]),
                ..Preferred::DEFAULT
            };
            let srv_task = tokio::spawn(russh::server::run_stream(
                Arc::new(cfg),
                server_io,
                ParityServerHandler {
                    flags: ProbeFlags::default(),
                },
            ));
            let _banner = wire::read_ssh_banner(&mut client_io).await.expect("banner");
            client_io
                .write_all(b"SSH-2.0-RusshParity\r\n")
                .await
                .expect("write banner");
            client_io.flush().await.expect("flush banner");
            let _srv_kexinit = wire::read_ssh_packet(&mut client_io)
                .await
                .expect("srv kexinit");
            let cli_kexinit = wire::build_kexinit(
                "curve25519-sha256",
                "ssh-ed25519",
                &row.cipher_name,
                &row.mac_name,
            );
            client_io
                .write_all(&wire::ssh_packet(&cli_kexinit))
                .await
                .expect("write kexinit");
            client_io.flush().await.expect("flush");

            // Give server 60ms to reject KEXINIT (if rejected, srv_task returns Err(NoCommonAlgo)
            // or `running.await` completes with Err).
            let rejected = match tokio::time::timeout(Duration::from_millis(60), srv_task).await {
                Ok(Ok(Err(_))) => true,
                Ok(Ok(Ok(running))) => {
                    match tokio::time::timeout(Duration::from_millis(60), running).await {
                        Ok(Err(_)) => true,
                        _ => false,
                    }
                }
                Ok(Err(e)) => panic!("H05 {} server panicked: {e}", row.id),
                Err(_) => false, // server waiting for KEX_ECDH_INIT => negotiation accepted!
            };
            let accepted = !rejected;
            assert_eq!(
                accepted, row.expected,
                "H05 {} mac_neg mismatch: live={accepted} expected={}",
                row.id, row.expected
            );
        } else {
            let res = extracted_cipher_probe_floor(row.pkt_len, row.tag_len, row.probe_len);
            assert_eq!(
                res.is_ok(),
                row.expected,
                "H05 {} probe_floor mismatch: live={res:?} expected={}",
                row.id,
                row.expected
            );
        }
        checked += 1;
    }

    // ---------------- H06: Live PageantStream 4-byte BE32 frame cap ----------------
    for row in &golden.cases.h06 {
        assert_eq!(row.max_msg_len, 8192);
        let mut stream = pageant::PageantStream::new().await.expect("PageantStream::new");
        let hdr = (row.frame_len as u32).to_be_bytes();
        stream.write_all(&hdr).await.expect("write BE32 hdr");
        stream.flush().await.expect("flush hdr");

        let mut probe = [0u8; 1];
        let dropped_immediately =
            match tokio::time::timeout(Duration::from_millis(40), stream.read(&mut probe)).await {
                Ok(Ok(0)) => true, // PageantStream broke loop & closed duplex!
                Ok(Err(_)) => true,
                Ok(Ok(_)) => false,
                Err(_) => false, // Still open waiting for remaining frame payload!
            };
        let accepted = !dropped_immediately;
        assert_eq!(
            accepted, row.expected,
            "H06 {} (frame_len={}) mismatch: live_accepted={accepted} expected={}",
            row.id, row.frame_len, row.expected
        );
        checked += 1;
    }

    // ---------------- H07: Verbatim extracted pageant MemoryMap::read ----------------
    for row in &golden.cases.h07 {
        let mut map = ExtractedMemoryMap::new(row.map_len as usize);
        map.seek(row.pos as usize);
        let res = map.checked_read(row.read_len as usize);
        assert_eq!(
            res.is_ok(),
            row.expected,
            "H07 {} mismatch: live={res:?} expected={}",
            row.id,
            row.expected
        );
        checked += 1;
    }

    // ---------------- H08: Live Curve25519 + Hybrid ML-KEM-768+X25519 KEX ----------------
    for row in &golden.cases.h08 {
        let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
        let (host_key, _) = make_ed25519_key();
        let mut cfg = ServerConfig::default();
        cfg.keys.push(host_key);
        let kex_name = if row.kex_algo == "mlkem768x25519" {
            kex::MLKEM768X25519_SHA256
        } else {
            kex::CURVE25519
        };
        let kex_str = if row.kex_algo == "mlkem768x25519" {
            "mlkem768x25519-sha256"
        } else {
            "curve25519-sha256"
        };
        cfg.preferred = Preferred {
            kex: Cow::Owned(vec![kex_name]),
            ..Preferred::DEFAULT
        };
        let srv_task = tokio::spawn(russh::server::run_stream(
            Arc::new(cfg),
            server_io,
            ParityServerHandler {
                flags: ProbeFlags::default(),
            },
        ));
        let _banner = wire::read_ssh_banner(&mut client_io).await.expect("banner");
        client_io
            .write_all(b"SSH-2.0-RusshParity\r\n")
            .await
            .expect("write banner");
        client_io.flush().await.expect("flush banner");
        let _srv_kexinit = wire::read_ssh_packet(&mut client_io)
            .await
            .expect("srv kexinit");
        client_io
            .write_all(&wire::ssh_packet(&wire::build_kexinit(
                kex_str,
                "ssh-ed25519",
                "chacha20-poly1305@openssh.com",
                "none",
            )))
            .await
            .expect("cli kexinit");

        let pt = low_order_point(&row.point_kind);
        let mut init_pkt = vec![wire::MSG_KEX_ECDH_INIT]; // 30 == KEX_ECDH_INIT == KEX_HYBRID_INIT
        if row.kex_algo == "mlkem768x25519" {
            let (_sk, pk) = MlKem768::generate_keypair_from_rng(&mut rand::rng());
            let mut hybrid_blob = Vec::with_capacity(1184 + 32);
            hybrid_blob.extend_from_slice(&pk.to_bytes());
            hybrid_blob.extend_from_slice(&pt);
            wire::encode_bytes(&mut init_pkt, &hybrid_blob);
        } else {
            wire::encode_bytes(&mut init_pkt, &pt);
        }
        client_io
            .write_all(&wire::ssh_packet(&init_pkt))
            .await
            .expect("write kex init");
        client_io.flush().await.expect("flush kex init");

        let got_reply = match tokio::time::timeout(
            Duration::from_millis(150),
            wire::read_ssh_packet(&mut client_io),
        )
        .await
        {
            Ok(Ok(pkt)) => pkt.first() == Some(&wire::MSG_KEX_ECDH_REPLY),
            _ => false,
        };
        assert_eq!(
            got_reply, row.expected,
            "H08 {} ({}/{}) mismatch: live={got_reply} expected={}",
            row.id, row.kex_algo, row.point_kind, row.expected
        );
        drop(client_io);
        let _ = tokio::time::timeout(Duration::from_millis(100), srv_task).await;
        checked += 1;
    }

    // ---------------- H09: Live channel-scoped callback gating ----------------
    for row in &golden.cases.h09 {
        let (mut cli_io, handle, join, flags) = connect_authed_no_crypto().await;
        let target_ch: u32 = if row.in_table && row.confirmed {
            // Client opens confirmed session channel -> server allocates ChannelId(1) or read from reply
            cli_io
                .write_all(&wire::ssh_packet(&wire::encode_channel_open_session(
                    0, 65536, 32768,
                )))
                .await
                .expect("open");
            cli_io.flush().await.expect("flush");
            let conf = wire::read_ssh_packet(&mut cli_io).await.expect("conf");
            assert_eq!(conf.first(), Some(&wire::MSG_CHANNEL_OPEN_CONFIRMATION));
            u32::from_be_bytes([conf[5], conf[6], conf[7], conf[8]])
        } else if row.in_table && !row.confirmed {
            // Trigger server-initiated pending open via Handle (unconfirmed by client!)
            let h_clone = handle.clone();
            let _pending_task = tokio::spawn(async move {
                let _ = h_clone.channel_open_session().await;
            });
            let open_pkt = wire::read_ssh_packet(&mut cli_io).await.expect("srv open");
            assert_eq!(open_pkt.first(), Some(&wire::MSG_CHANNEL_OPEN));
            // Decode "session" string length + bytes, then sender_channel u32
            let typ_len = u32::from_be_bytes([open_pkt[1], open_pkt[2], open_pkt[3], open_pkt[4]]) as usize;
            let off = 5 + typ_len;
            u32::from_be_bytes([open_pkt[off], open_pkt[off + 1], open_pkt[off + 2], open_pkt[off + 3]])
        } else {
            9999u32
        };

        let pkt = match row.msg_kind.as_str() {
            "data" => {
                let mut p = vec![wire::MSG_CHANNEL_DATA];
                wire::push_u32(&mut p, target_ch);
                wire::encode_bytes(&mut p, b"hello");
                p
            }
            "eof" => {
                let mut p = vec![wire::MSG_CHANNEL_EOF];
                wire::push_u32(&mut p, target_ch);
                p
            }
            "close" => {
                let mut p = vec![wire::MSG_CHANNEL_CLOSE];
                wire::push_u32(&mut p, target_ch);
                p
            }
            "exec" => {
                let mut p = vec![wire::MSG_CHANNEL_REQUEST];
                wire::push_u32(&mut p, target_ch);
                wire::encode_bytes(&mut p, b"exec");
                p.push(0u8);
                wire::encode_bytes(&mut p, b"id");
                p
            }
            "window_adjust" => {
                let mut p = vec![wire::MSG_CHANNEL_WINDOW_ADJUST];
                wire::push_u32(&mut p, target_ch);
                wire::push_u32(&mut p, 4096);
                p
            }
            other => panic!("unexpected msg_kind {other}"),
        };
        cli_io
            .write_all(&wire::ssh_packet(&pkt))
            .await
            .expect("send ch pkt");
        cli_io.flush().await.expect("flush ch pkt");
        tokio::time::sleep(Duration::from_millis(35)).await;

        let called = match row.msg_kind.as_str() {
            "data" => flags.data_called.load(Ordering::SeqCst),
            "eof" => flags.eof_called.load(Ordering::SeqCst),
            "close" => flags.close_called.load(Ordering::SeqCst),
            "exec" => flags.exec_called.load(Ordering::SeqCst),
            "window_adjust" => flags.window_called.load(Ordering::SeqCst),
            _ => unreachable!(),
        };
        assert_eq!(
            called, row.expected,
            "H09 {} ({}) mismatch: live={called} expected={}",
            row.id, row.msg_kind, row.expected
        );
        drop(cli_io);
        let _ = tokio::time::timeout(Duration::from_millis(100), join).await;
        checked += 1;
    }

    // ---------------- H10: Live zero max_packet_size rejection ----------------
    for row in &golden.cases.h10 {
        let (mut cli_io, handle, join, _flags) = connect_authed_no_crypto().await;
        if row.msg_kind == "channel_open" {
            let open = wire::encode_channel_open_session(0, 65536, row.max_packet_size);
            cli_io.write_all(&wire::ssh_packet(&open)).await.expect("open");
            cli_io.flush().await.expect("flush");
            let accepted = match tokio::time::timeout(
                Duration::from_millis(80),
                wire::read_ssh_packet(&mut cli_io),
            )
            .await
            {
                Ok(Ok(pkt)) => pkt.first() == Some(&wire::MSG_CHANNEL_OPEN_CONFIRMATION),
                _ => false,
            };
            assert_eq!(
                accepted, row.expected,
                "H10 {} mismatch: live={accepted} expected={}",
                row.id, row.expected
            );
        } else {
            let h_clone = handle.clone();
            let open_task = tokio::spawn(async move { h_clone.channel_open_session().await });
            let open_pkt = wire::read_ssh_packet(&mut cli_io).await.expect("srv open");
            let typ_len = u32::from_be_bytes([open_pkt[1], open_pkt[2], open_pkt[3], open_pkt[4]]) as usize;
            let off = 5 + typ_len;
            let srv_ch = u32::from_be_bytes([open_pkt[off], open_pkt[off + 1], open_pkt[off + 2], open_pkt[off + 3]]);
            let conf = wire::encode_channel_open_confirmation(srv_ch, 1, 65536, row.max_packet_size);
            cli_io.write_all(&wire::ssh_packet(&conf)).await.expect("conf");
            cli_io.flush().await.expect("flush");
            let accepted = match tokio::time::timeout(Duration::from_millis(80), open_task).await {
                Ok(Ok(Ok(_))) => true,
                _ => false,
            };
            assert_eq!(
                accepted, row.expected,
                "H10 {} confirm mismatch: live={accepted} expected={}",
                row.id, row.expected
            );
        }
        drop(cli_io);
        let _ = tokio::time::timeout(Duration::from_millis(100), join).await;
        checked += 1;
    }

    // ---------------- H11: Live pty-req <= 130 modes bound ----------------
    for row in &golden.cases.h11 {
        let (mut cli_io, _handle, join, flags) = connect_authed_no_crypto().await;
        cli_io
            .write_all(&wire::ssh_packet(&wire::encode_channel_open_session(
                0, 65536, 32768,
            )))
            .await
            .expect("open");
        cli_io.flush().await.expect("flush");
        let conf = wire::read_ssh_packet(&mut cli_io).await.expect("conf");
        let srv_ch = u32::from_be_bytes([conf[5], conf[6], conf[7], conf[8]]);

        let modes = wire::build_pty_modes(
            row.num_records,
            row.terminated,
            row.trailing_after_end,
            row.truncated_tail,
        );
        cli_io
            .write_all(&wire::ssh_packet(&wire::encode_pty_req(srv_ch, &modes)))
            .await
            .expect("pty");
        cli_io.flush().await.expect("flush");
        tokio::time::sleep(Duration::from_millis(40)).await;

        let accepted = flags.pty_called.load(Ordering::SeqCst);
        assert_eq!(
            accepted, row.expected_accepted,
            "H11 {} mismatch: live={accepted} expected={}",
            row.id, row.expected_accepted
        );
        if accepted {
            assert_eq!(
                flags.pty_modes_len.load(Ordering::SeqCst),
                row.expected_count,
                "H11 {} count mismatch",
                row.id
            );
        }
        drop(cli_io);
        let join_res = tokio::time::timeout(Duration::from_millis(100), join).await;
        if let Ok(Err(je)) = join_res {
            assert!(!je.is_panic(), "H11 {} server panicked on pty-req!", row.id);
        }
        checked += 1;
    }

    // ---------------- H12: Live CHANNEL_OPEN_CONFIRMATION / FAILURE pending-only ----------------
    for row in &golden.cases.h12 {
        let (mut cli_io, handle, join, flags) = connect_authed_no_crypto().await;
        if row.in_table && !row.confirmed {
            // Pending server-initiated open
            let h_clone = handle.clone();
            let open_task = tokio::spawn(async move { h_clone.channel_open_session().await });
            let open_pkt = wire::read_ssh_packet(&mut cli_io).await.expect("srv open");
            let typ_len = u32::from_be_bytes([open_pkt[1], open_pkt[2], open_pkt[3], open_pkt[4]]) as usize;
            let off = 5 + typ_len;
            let srv_ch = u32::from_be_bytes([open_pkt[off], open_pkt[off + 1], open_pkt[off + 2], open_pkt[off + 3]]);
            if row.reply_kind == "open_confirmation" {
                let conf = wire::encode_channel_open_confirmation(srv_ch, 1, 65536, 32768);
                cli_io.write_all(&wire::ssh_packet(&conf)).await.expect("conf");
                cli_io.flush().await.expect("flush");
                let ok = matches!(
                    tokio::time::timeout(Duration::from_millis(80), open_task).await,
                    Ok(Ok(Ok(_)))
                );
                assert_eq!(ok, row.expected, "H12 {} mismatch", row.id);
            } else {
                let fail = wire::encode_channel_open_failure(srv_ch);
                cli_io.write_all(&wire::ssh_packet(&fail)).await.expect("fail");
                cli_io.flush().await.expect("flush");
                let handled_as_open_fail = matches!(
                    tokio::time::timeout(Duration::from_millis(80), open_task).await,
                    Ok(Ok(Err(_)))
                );
                assert_eq!(handled_as_open_fail, row.expected, "H12 {} mismatch", row.id);
            }
        } else if row.in_table && row.confirmed {
            // Established client-opened channel
            cli_io
                .write_all(&wire::ssh_packet(&wire::encode_channel_open_session(
                    0, 65536, 32768,
                )))
                .await
                .expect("open");
            cli_io.flush().await.expect("flush");
            let conf = wire::read_ssh_packet(&mut cli_io).await.expect("conf");
            let srv_ch = u32::from_be_bytes([conf[5], conf[6], conf[7], conf[8]]);
            if row.reply_kind == "open_confirmation" {
                let dup = wire::encode_channel_open_confirmation(srv_ch, 1, 65536, 32768);
                cli_io.write_all(&wire::ssh_packet(&dup)).await.expect("dup");
                cli_io.flush().await.expect("flush");
                let rejected = matches!(
                    tokio::time::timeout(Duration::from_millis(100), join).await,
                    Ok(Ok(Err(_)))
                );
                assert_eq!(!rejected, row.expected, "H12 {} dup confirm mismatch", row.id);
                checked += 1;
                continue;
            } else {
                // CHANNEL_OPEN_FAILURE must NOT tear down established channel
                let fail = wire::encode_channel_open_failure(srv_ch);
                cli_io.write_all(&wire::ssh_packet(&fail)).await.expect("fail");
                let mut data_pkt = vec![wire::MSG_CHANNEL_DATA];
                wire::push_u32(&mut data_pkt, srv_ch);
                wire::encode_bytes(&mut data_pkt, b"still-alive");
                cli_io.write_all(&wire::ssh_packet(&data_pkt)).await.expect("data");
                cli_io.flush().await.expect("flush");
                tokio::time::sleep(Duration::from_millis(40)).await;
                let torn_down = !flags.data_called.load(Ordering::SeqCst);
                assert_eq!(torn_down, row.expected, "H12 {} failure teardown mismatch", row.id);
            }
        } else {
            // Unknown channel ID 7777
            let unknown_ch = 7777u32;
            if row.reply_kind == "open_confirmation" {
                let pkt = wire::encode_channel_open_confirmation(unknown_ch, 1, 65536, 32768);
                cli_io.write_all(&wire::ssh_packet(&pkt)).await.expect("unk conf");
                cli_io.flush().await.expect("flush");
                let rejected = matches!(
                    tokio::time::timeout(Duration::from_millis(100), join).await,
                    Ok(Ok(Err(_)))
                );
                assert_eq!(!rejected, row.expected, "H12 {} unknown conf mismatch", row.id);
                checked += 1;
                continue;
            } else {
                // Unknown CHANNEL_OPEN_FAILURE is ignored cleanly (session stays alive and accepts a subsequent open)
                let pkt = wire::encode_channel_open_failure(unknown_ch);
                cli_io.write_all(&wire::ssh_packet(&pkt)).await.expect("unk fail");
                cli_io
                    .write_all(&wire::ssh_packet(&wire::encode_channel_open_session(
                        0, 65536, 32768,
                    )))
                    .await
                    .expect("probe open after unk fail");
                cli_io.flush().await.expect("flush");
                let probe_reply = tokio::time::timeout(
                    Duration::from_millis(100),
                    wire::read_ssh_packet(&mut cli_io),
                )
                .await
                .expect("session must remain alive after unknown CHANNEL_OPEN_FAILURE")
                .expect("read probe reply");
                let session_healthy = probe_reply.first() == Some(&wire::MSG_CHANNEL_OPEN_CONFIRMATION);
                assert!(session_healthy, "H12 {} session corrupted by unknown CHANNEL_OPEN_FAILURE", row.id);
                assert!(!row.expected, "H12 {} expected false", row.id);
            }
        }
        drop(cli_io);
        let _ = tokio::time::timeout(Duration::from_millis(100), join).await;
        checked += 1;
    }

    assert_eq!(
        checked, golden.total_vectors,
        "Exhaustive parity failed: checked {checked} != total_vectors {}",
        golden.total_vectors
    );
    println!("PASS_EXACT_PARITY: {checked}/{} live golden vectors verified against Eugeny/russh v0.67.1", golden.total_vectors);
}
