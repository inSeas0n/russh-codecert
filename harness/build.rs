#![forbid(unsafe_code)]

//! Safe build-time verbatim kernel extractor for two private upstream guards in `Eugeny/russh v0.67.1`:
//! 1. `pageant/src/wmmessage.rs` `MemoryMap::read` (`H07`, `CVE-2026-102820`): extracts the exact
//!    `fn read(&mut self, n: usize)` body between immutable anchors `impl MemoryMap {` and
//!    `impl Drop for MemoryMap {`, replacing only the raw Win32 `copy_nonoverlapping` block with a
//!    safe slice copy so the upstream bounds check executes verbatim under `#![forbid(unsafe_code)]`.
//! 2. `russh/src/cipher/mod.rs` `cipher::read` packet probe floor (`H05` hunk 2, `CVE-2026-102822`):
//!    extracts the exact length-floor guard between immutable anchors `if len > MAXIMUM_PACKET_LEN {`
//!    and `buffer.len = len + cipher.tag_len();`.

use std::env;
use std::fs;
use std::path::PathBuf;

fn extract_unique_between<'a>(src: &'a str, start_anchor: &str, end_anchor: &str, label: &str) -> &'a str {
    let start_matches: Vec<usize> = src.match_indices(start_anchor).map(|(i, _)| i).collect();
    assert_eq!(
        start_matches.len(),
        1,
        "{label}: expected unique start anchor {start_anchor:?}, found {}",
        start_matches.len()
    );
    let after_start = &src[start_matches[0] + start_anchor.len()..];
    let end_matches: Vec<usize> = after_start.match_indices(end_anchor).map(|(i, _)| i).collect();
    assert_eq!(
        end_matches.len(),
        1,
        "{label}: expected unique end anchor {end_anchor:?}, found {}",
        end_matches.len()
    );
    &after_start[..end_matches[0]]
}

fn generate_pageant_mmap(upstream_root: &PathBuf, out_dir: &PathBuf) {
    let wm_path = upstream_root.join("pageant").join("src").join("wmmessage.rs");
    println!("cargo:rerun-if-changed={}", wm_path.display());
    let raw = fs::read_to_string(&wm_path).expect("read pageant/src/wmmessage.rs");
    let src = raw.replace("\r\n", "\n");

    let impl_body = extract_unique_between(
        &src,
        "impl MemoryMap {\n",
        "impl Drop for MemoryMap {",
        "H07 MemoryMap",
    );

    let read_start = impl_body
        .find("    fn read(&mut self, n: usize)")
        .expect("locate fn read in MemoryMap");
    let read_fn_raw = &impl_body[read_start..];
    let read_fn_end = read_fn_raw
        .rfind("\n}\n")
        .expect("locate end of impl MemoryMap");
    let read_fn = &read_fn_raw[..read_fn_end];

    let is_result_sig = read_fn.contains("-> Result<Vec<u8>, Error>");

    // Replace only the raw pointer copy inside `unsafe { ... }` with a safe bounded-slice copy
    // while keeping EVERY upstream guard line verbatim.
    let unsafe_block_start = read_fn
        .find("        unsafe {")
        .expect("locate unsafe copy block in MemoryMap::read");
    let after_unsafe = &read_fn[unsafe_block_start..];
    let unsafe_block_rel_end = after_unsafe
        .find("        }\n")
        .expect("locate closing brace of unsafe copy block")
        + "        }\n".len();

    let safe_copy = "        out.copy_from_slice(&self.backing[self.pos..self.pos + n]);\n";
    let mut patched_fn = String::new();
    patched_fn.push_str(&read_fn[..unsafe_block_start]);
    patched_fn.push_str(safe_copy);
    patched_fn.push_str(&after_unsafe[unsafe_block_rel_end..]);
    // Make `out` mutable for `copy_from_slice` without altering any bounds guard.
    patched_fn = patched_fn.replacen("let out = vec![0; n];", "let mut out = vec![0; n];", 1);

    let wrapper = if is_result_sig {
        "    pub fn checked_read(&mut self, n: usize) -> Result<Vec<u8>, Error> { self.read(n) }\n"
    } else {
        "    pub fn checked_read(&mut self, n: usize) -> Result<Vec<u8>, Error> { Ok(self.read(n)) }\n"
    };

    let generated = format!(
        "#[derive(Debug, PartialEq, Eq)]\n\
         pub enum Error {{ Overflow }}\n\n\
         pub struct ExtractedMemoryMap {{\n\
             pub backing: Vec<u8>,\n\
             pub length: usize,\n\
             pub pos: usize,\n\
         }}\n\n\
         impl ExtractedMemoryMap {{\n\
             pub fn new(length: usize) -> Self {{\n\
                 Self {{ backing: vec![0xA5u8; length], length, pos: 0 }}\n\
             }}\n\
             pub fn seek(&mut self, pos: usize) {{ self.pos = pos; }}\n\
         {patched_fn}\n\
         {wrapper}\
         }}\n"
    );

    fs::write(out_dir.join("extracted_pageant_mmap.rs"), generated)
        .expect("write extracted_pageant_mmap.rs");
}

fn generate_cipher_probe(upstream_root: &PathBuf, out_dir: &PathBuf) {
    let cipher_path = upstream_root.join("russh").join("src").join("cipher").join("mod.rs");
    println!("cargo:rerun-if-changed={}", cipher_path.display());
    let raw = fs::read_to_string(&cipher_path).expect("read russh/src/cipher/mod.rs");
    let src = raw.replace("\r\n", "\n");

    let guard_block = extract_unique_between(
        &src,
        "            if len > MAXIMUM_PACKET_LEN {\n                return Err(Error::PacketSize(len));\n            }\n",
        "            buffer.len = len + cipher.tag_len();",
        "H05 cipher::read probe floor",
    );

    let generated = format!(
        "pub const PACKET_LENGTH_LEN: usize = 4;\n\
         #[derive(Debug, PartialEq, Eq)]\n\
         pub enum Error {{ PacketSize(usize) }}\n\
         pub struct ProbeCipher {{ pub tag: usize, pub probe: usize }}\n\
         impl ProbeCipher {{\n\
             pub fn tag_len(&self) -> usize {{ self.tag }}\n\
             pub fn packet_length_to_read_for_block_length(&self) -> usize {{ self.probe }}\n\
         }}\n\
         pub fn extracted_cipher_probe_floor(len: usize, tag: usize, probe: usize) -> Result<usize, Error> {{\n\
             let cipher = ProbeCipher {{ tag, probe }};\n\
         {guard_block}\n\
             Ok(len + cipher.tag_len())\n\
         }}\n"
    );

    fs::write(out_dir.join("extracted_cipher_probe.rs"), generated)
        .expect("write extracted_cipher_probe.rs");
}

fn main() {
    println!("cargo:rerun-if-env-changed=RUSSH_CODECERT_REBUILD_NONCE");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let upstream_root = manifest_dir
        .parent()
        .expect("harness parent")
        .join("third_party")
        .join("russh");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    generate_pageant_mmap(&upstream_root, &out_dir);
    generate_cipher_probe(&upstream_root, &out_dir);
}
