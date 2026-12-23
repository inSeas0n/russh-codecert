#![forbid(unsafe_code)]

//! Safe `#![forbid(unsafe_code)]` support library for `RusshCodeCert`.
//! Exposes:
//! 1. Verbatim `build.rs`-extracted upstream guards (`extracted_pageant_mmap` for H07 and
//!    `extracted_cipher_probe` for H05 hunk 2).
//! 2. Live SSH2 wire framing helpers for driving `russh::server::run_stream` and
//!    `russh::keys::agent::server::serve` directly over in-memory `tokio::io::duplex`.

pub mod extracted_pageant_mmap {
    include!(concat!(env!("OUT_DIR"), "/extracted_pageant_mmap.rs"));
}

pub mod extracted_cipher_probe {
    include!(concat!(env!("OUT_DIR"), "/extracted_cipher_probe.rs"));
}

pub mod wire {
    use byteorder::{BigEndian, ByteOrder};
    use ssh_encoding::Encode;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    pub const MSG_SERVICE_REQUEST: u8 = 5;
    pub const MSG_SERVICE_ACCEPT: u8 = 6;
    pub const MSG_KEXINIT: u8 = 20;
    pub const MSG_NEWKEYS: u8 = 21;
    pub const MSG_KEX_ECDH_INIT: u8 = 30;
    pub const MSG_KEX_ECDH_REPLY: u8 = 31;
    pub const MSG_USERAUTH_REQUEST: u8 = 50;
    pub const MSG_USERAUTH_SUCCESS: u8 = 52;
    pub const MSG_CHANNEL_OPEN: u8 = 90;
    pub const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
    pub const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
    pub const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
    pub const MSG_CHANNEL_DATA: u8 = 94;
    pub const MSG_CHANNEL_EOF: u8 = 96;
    pub const MSG_CHANNEL_CLOSE: u8 = 97;
    pub const MSG_CHANNEL_REQUEST: u8 = 98;

    // SSH Agent message constants (draft-miller-ssh-agent / russh::keys::agent::msg)
    pub const AGENT_FAILURE: u8 = 5;
    pub const AGENT_SUCCESS: u8 = 6;
    pub const AGENT_REQUEST_IDENTITIES: u8 = 11;
    pub const AGENT_IDENTITIES_ANSWER: u8 = 12;
    pub const AGENT_SIGN_REQUEST: u8 = 13;
    pub const AGENT_SIGN_RESPONSE: u8 = 14;
    pub const AGENT_ADD_IDENTITY: u8 = 17;
    pub const AGENT_REMOVE_IDENTITY: u8 = 18;
    pub const AGENT_LOCK: u8 = 22;
    pub const AGENT_ADD_ID_CONSTRAINED: u8 = 25;
    pub const CONSTRAIN_LIFETIME: u8 = 1;
    pub const CONSTRAIN_CONFIRM: u8 = 2;

    pub fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn encode_bytes(buf: &mut Vec<u8>, data: &[u8]) {
        push_u32(buf, data.len() as u32);
        buf.extend_from_slice(data);
    }

    /// Encode an unencrypted SSH binary packet (RFC 4253 §6).
    pub fn ssh_packet(payload: &[u8]) -> Vec<u8> {
        let block = 8usize;
        let mut pad_len = block - ((payload.len() + 5) % block);
        if pad_len < 4 {
            pad_len += block;
        }
        let pkt_len = (1 + payload.len() + pad_len) as u32;
        let mut out = Vec::with_capacity(4 + pkt_len as usize);
        push_u32(&mut out, pkt_len);
        out.push(pad_len as u8);
        out.extend_from_slice(payload);
        out.resize(out.len() + pad_len, 0u8);
        out
    }

    /// Read one unencrypted SSH binary packet payload.
    pub async fn read_ssh_packet<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf).await?;
        let pkt_len = BigEndian::read_u32(&len_buf) as usize;
        let mut body = vec![0u8; pkt_len];
        r.read_exact(&mut body).await?;
        let pad_len = *body.first().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "empty ssh packet")
        })? as usize;
        if 1 + pad_len > body.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid padding length",
            ));
        }
        Ok(body[1..body.len() - pad_len].to_vec())
    }

    /// Read the server's `SSH-2.0-...` identification banner line.
    pub async fn read_ssh_banner<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            r.read_exact(&mut b).await?;
            line.push(b[0]);
            if b[0] == b'\n' {
                return Ok(line);
            }
        }
    }

    /// Build a custom `SSH_MSG_KEXINIT` payload.
    pub fn build_kexinit(kex: &str, host_key: &str, cipher: &str, mac: &str) -> Vec<u8> {
        let mut buf = vec![MSG_KEXINIT];
        buf.extend_from_slice(&[0u8; 16]); // cookie
        encode_bytes(&mut buf, kex.as_bytes());
        encode_bytes(&mut buf, host_key.as_bytes());
        encode_bytes(&mut buf, cipher.as_bytes()); // c2s
        encode_bytes(&mut buf, cipher.as_bytes()); // s2c
        encode_bytes(&mut buf, mac.as_bytes()); // c2s
        encode_bytes(&mut buf, mac.as_bytes()); // s2c
        encode_bytes(&mut buf, b"none"); // comp c2s
        encode_bytes(&mut buf, b"none"); // comp s2c
        encode_bytes(&mut buf, b""); // lang c2s
        encode_bytes(&mut buf, b""); // lang s2c
        buf.push(0u8); // first_kex_packet_follows
        push_u32(&mut buf, 0); // reserved
        buf
    }

    /// Send a length-prefixed SSH agent frame and read the full reply payload.
    pub async fn agent_roundtrip<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        payload: &[u8],
    ) -> std::io::Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(4 + payload.len());
        push_u32(&mut frame, payload.len() as u32);
        frame.extend_from_slice(payload);
        stream.write_all(&frame).await?;
        stream.flush().await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        let resp_len = BigEndian::read_u32(&hdr) as usize;
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    }

    /// Encode an Ed25519 key payload for `ADD_IDENTITY` / `ADD_ID_CONSTRAINED`.
    pub fn encode_ed25519_add_payload(
        key: &russh::keys::PrivateKey,
        constrained: bool,
        tags: &[u8],
        lifetime_secs: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if constrained {
            AGENT_ADD_ID_CONSTRAINED
        } else {
            AGENT_ADD_IDENTITY
        });
        key.key_data().encode(&mut out).expect("encode key_data");
        String::new().encode(&mut out).expect("encode comment");
        if constrained {
            for &t in tags {
                out.push(t);
                if t == CONSTRAIN_LIFETIME {
                    lifetime_secs.encode(&mut out).expect("encode lifetime");
                }
            }
        }
        out
    }

    pub fn encode_sign_request(pubkey_blob: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = vec![AGENT_SIGN_REQUEST];
        encode_bytes(&mut out, pubkey_blob);
        encode_bytes(&mut out, data);
        push_u32(&mut out, 0);
        out
    }

    pub fn encode_lock_request(password: &[u8]) -> Vec<u8> {
        let mut out = vec![AGENT_LOCK];
        encode_bytes(&mut out, password);
        out
    }

    pub fn encode_remove_identity(pubkey_blob: &[u8]) -> Vec<u8> {
        let mut out = vec![AGENT_REMOVE_IDENTITY];
        encode_bytes(&mut out, pubkey_blob);
        out
    }

    pub fn encode_channel_open_session(sender: u32, window: u32, max_packet: u32) -> Vec<u8> {
        let mut out = vec![MSG_CHANNEL_OPEN];
        encode_bytes(&mut out, b"session");
        push_u32(&mut out, sender);
        push_u32(&mut out, window);
        push_u32(&mut out, max_packet);
        out
    }

    pub fn encode_channel_open_confirmation(
        recipient: u32,
        sender: u32,
        window: u32,
        max_packet: u32,
    ) -> Vec<u8> {
        let mut out = vec![MSG_CHANNEL_OPEN_CONFIRMATION];
        push_u32(&mut out, recipient);
        push_u32(&mut out, sender);
        push_u32(&mut out, window);
        push_u32(&mut out, max_packet);
        out
    }

    pub fn encode_channel_open_failure(recipient: u32) -> Vec<u8> {
        let mut out = vec![MSG_CHANNEL_OPEN_FAILURE];
        push_u32(&mut out, recipient);
        push_u32(&mut out, 2); // administratively prohibited
        encode_bytes(&mut out, b"denied");
        encode_bytes(&mut out, b"en");
        out
    }

    pub fn encode_pty_req(channel: u32, modes: &[u8]) -> Vec<u8> {
        let mut out = vec![MSG_CHANNEL_REQUEST];
        push_u32(&mut out, channel);
        encode_bytes(&mut out, b"pty-req");
        out.push(0u8); // want_reply = false
        encode_bytes(&mut out, b"xterm");
        push_u32(&mut out, 80);
        push_u32(&mut out, 24);
        push_u32(&mut out, 0);
        push_u32(&mut out, 0);
        encode_bytes(&mut out, modes);
        out
    }

    pub fn build_pty_modes(
        num_records: usize,
        terminated: bool,
        trailing_after_end: bool,
        truncated_tail: bool,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(num_records * 5 + 4);
        for _ in 0..num_records {
            out.push(1u8); // VINTR
            push_u32(&mut out, 3);
        }
        if truncated_tail {
            out.extend_from_slice(&[1u8, 0, 0]);
        } else if terminated {
            out.push(0u8); // TTY_OP_END
            if trailing_after_end {
                out.push(1u8);
            }
        }
        out
    }
}
