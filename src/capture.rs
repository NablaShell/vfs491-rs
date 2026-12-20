//! Swipe capture protocol and EP `0x82` scanline streaming (Milestone 3).
//!
//! Uses an established [`Session`] from `init.rs` to send TLS application-data
//! commands:
//! - `GetFingerprint` (`0x02`) with the `0x4` security-params flag omitted for
//!   plaintext EP `0x82` bring-up, plus an automatic retry with a runtime
//!   security blob (`06 00 6a 00`) and matching AES-CBC decryption if the
//!   sensor rejects plaintext capture;
//! - `GetFingerState` (`0x17`) polling while waiting for a touch;
//! - `AbortFingerprint` (`0x04`) on completion, error or timeout;
//! - EP `0x82` reads through the USB helper, followed by frame parsing and
//!   PGM reconstruction in `image.rs`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use rand::RngCore;

use crate::crypto::aes_cbc_decrypt;
use crate::image::{self, Image, ImageBuilder, RawFrame};
use crate::init::Session;
use crate::protocol;
use crate::usb;

pub const OPCODE_GET_FINGERPRINT: u8 = 0x02;
pub const OPCODE_ABORT_FINGERPRINT: u8 = 0x04;
pub const OPCODE_GET_FINGER_STATE: u8 = 0x17;

pub const SECURITY_BLOB_LEN: usize = 0x6e;
pub const SECURITY_BLOB_HEADER: [u8; 4] = [0x06, 0x00, 0x6a, 0x00];

/// Motion-cull TLV appended by the vendor when flag `0x20` is clear:
/// opcode `0x15`, length `0x0008`, default `motionParamCullControlImmediate`
/// value `0x2820` (little-endian).
const MOTION_BLOB: [u8; 12] = [
    0x15, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x28, 0x00, 0x00,
];

/// Config-reply TLV included by the vendor's final GetFingerprint command
/// (`flag 0x10`): id `0x17`, length 0. Requesting it makes the sensor return
/// the 2404-byte config reply instead of a bare 2-byte status ack.
const CONFIG_REPLY_BLOB: [u8; 4] = [0x17, 0x00, 0x00, 0x00];

/// Externally extracted print-config assertion blob (`flcn_print*.bin`).
#[derive(Debug, Clone)]
pub struct PrintConfig {
    pub name: String,
    pub data: Vec<u8>,
    pub param8: u16,
    pub mode: u16,
}

/// One vendor post-handshake prelude step.
#[derive(Debug, Clone)]
pub enum RawPreludeStep {
    /// Unload the active patch (`1a`) and download/run the given run-patch.
    Patch(Vec<u8>),
    /// Send a TLS GetFingerprint/config command, read its TLS reply, then drain
    /// `param8 * mode` EP 0x82 bytes if it is a `0x02` command.
    Config(Vec<u8>),
}

/// Vendor post-handshake prelude for the raw 272-byte plaintext capture path.
///
/// Mirrors the working vendor `getprint -doinit` sequence: E13 config warmup,
/// E15 calibration patch, E16-E22 calibration config commands, E24 command,
/// E12 raw-scan patch, E27 config reply command, E29 restore patch, then E12
/// raw-scan patch again before the minimal capture command.
#[derive(Debug, Clone, Default)]
pub struct RawPrelude {
    pub warmup_command: Option<Vec<u8>>,
    pub steps: Vec<RawPreludeStep>,
}

/// Load the full raw-capture prelude from `capture_dir`.
pub fn load_raw_prelude(capture_dir: &Path) -> Result<RawPrelude> {
    let read_required = |name: &str| -> Result<Vec<u8>> {
        let path = capture_dir.join(name);
        std::fs::read(&path).with_context(|| {
            format!(
                "failed to read required capture prelude asset {}",
                path.display()
            )
        })
    };
    let warmup_command = Some(read_required("warmup_e13.bin")?);
    let mut steps = Vec::new();
    steps.push(RawPreludeStep::Patch(read_required("cal_patch_e15.bin")?));
    for name in [
        "cal_16.bin",
        "cal_17.bin",
        "cal_18.bin",
        "cal_19.bin",
        "cal_20.bin",
        "cal_21.bin",
        "cal_22.bin",
        "cal_24.bin",
    ] {
        steps.push(RawPreludeStep::Config(read_required(name)?));
    }
    let raw_patch = read_required("runpatch_e12.bin")?;
    steps.push(RawPreludeStep::Patch(raw_patch.clone()));
    steps.push(RawPreludeStep::Config(read_required("cal_27.bin")?));
    steps.push(RawPreludeStep::Patch(read_required("runpatch_e29.bin")?));
    steps.push(RawPreludeStep::Patch(raw_patch));
    Ok(RawPrelude {
        warmup_command,
        steps,
    })
}

/// Load a VFS491 print-config blob from `assets_dir/capture/` (preferring the
/// VFS491 flex `0x13` entry used by the observed `GetFingerprint` command), or
/// from an explicit override path.
pub fn load_print_config(
    assets_dir: Option<&Path>,
    override_path: Option<&Path>,
    verbose: bool,
) -> Result<PrintConfig> {
    let path = if let Some(path) = override_path {
        path.to_path_buf()
    } else {
        // Existing resolution below prefers the E16 start config.
        let assets_dir = assets_dir.ok_or_else(|| {
            anyhow!("provide --assets-dir <dir> containing capture/flcn_print*.bin")
        })?;
        let capture_dir = assets_dir.join("capture");
        // E16 (`02 d0 00 38 00`, 2711 B) is the vendor command that streams
        // 56 x 208-byte swipe frames. Its config body is the 2694-byte payload
        // of the `flcn_calebaae8` rodata blob (after its 12-byte wrapper).
        // Older print-config assets (E13/E27) only yield calibration frames.
        let preferred = [
            "flcn_calebaae8.bin",
            "flcn_print2aeea8.bin",
            "flcn_print2b08c0.bin",
            "flcn_print2b1178.bin",
            "flcn_print2d3440.bin",
            "flcn_print26e788.bin",
        ];
        let mut found = preferred
            .iter()
            .map(|name| capture_dir.join(name))
            .find(|path| path.is_file());
        if found.is_none() {
            let entries = std::fs::read_dir(&capture_dir).with_context(|| {
                format!(
                    "failed to read capture config directory {} (run scripts/extract_assets.py --capture-configs)",
                    capture_dir.display()
                )
            })?;
            let mut candidates: Vec<PathBuf> = entries
                .filter_map(std::result::Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.starts_with("flcn_print") && name.ends_with(".bin")
                        })
                })
                .collect();
            candidates.sort();
            found = candidates.into_iter().next();
        }
        found.ok_or_else(|| {
            anyhow!(
                "no flcn_print*.bin config blob found in {}; extract assets with --capture-configs",
                capture_dir.display()
            )
        })?
    };

    load_print_config_path(&path, verbose)
}

fn load_print_config_path(path: &Path, verbose: bool) -> Result<PrintConfig> {
    let raw = std::fs::read(path)
        .with_context(|| format!("failed to read print config {}", path.display()))?;
    // `flcn_cale*` rodata blobs carry a container prefix before the TLV
    // payload (12 bytes for flcn_calebaae8/E16, 8 bytes for
    // flcn_calebbfb0/E17); strip it so the wire body matches the vendor
    // GetFingerprint command.
    let data = if raw.len() >= 16 && raw[..2] == [0x03, 0x80] {
        if raw[12..16] == [0x03, 0x00, 0x09, 0x00] {
            raw[12..].to_vec()
        } else if raw[8..12] == [0x03, 0x00, 0x09, 0x00] {
            raw[8..].to_vec()
        } else {
            raw
        }
    } else if raw.len() >= 12 && raw[..2] == [0x03, 0x80] && raw[8..12] == [0x03, 0x00, 0x09, 0x00]
    {
        raw[8..].to_vec()
    } else {
        raw
    };
    ensure!(
        data.len() >= 12 && data[..4] == [0x03, 0x00, 0x09, 0x00],
        "{} is not a VFS491 TLV print config blob (starts {})",
        path.display(),
        hex::encode(&data[..data.len().min(8)])
    );
    let (param8, mode) = match data.len() {
        2694 => (0x00d0, 0x0038),
        2294 | 2486 => (0x00d0, 0x0100),
        2204 => (0x0120, 0x0001),
        2220 => (0x0110, 0x0015),
        len => bail!(
            "unexpected print config length {len} bytes in {} \
             (expected 2694, 2486, 2294, 2204 or 2220)",
            path.display()
        ),
    };
    if verbose {
        println!(
            "print config: {} ({} B, param8=0x{:04x}, mode=0x{:04x})",
            path.display(),
            data.len(),
            param8,
            mode
        );
    }
    Ok(PrintConfig {
        name: path.display().to_string(),
        data,
        param8,
        mode,
    })
}

/// Load the vendor capture stage sequence.
///
/// The E16 command (`flcn_calebaae8`, mode 0x38) starts capture and streams
/// the initial 56 x 208-byte scanline batch. The follow-up E17 command
/// (`flcn_calebbfb0`, mode 0x100) streams the 256 x 208-byte main batch.
/// Together they provide the 150..300 active rows needed for a full swipe.
/// An explicit print-config override selects a single-stage capture.
pub fn load_capture_sequence(
    assets_dir: Option<&Path>,
    override_path: Option<&Path>,
    verbose: bool,
) -> Result<Vec<PrintConfig>> {
    if override_path.is_none() {
        // Real vendor capture path: minimal GetFingerprint command
        // (`02 20 01 ff 03` + motion TLV) streaming 288-byte plaintext
        // frames. No full print-config blob is sent on the wire.
        if verbose {
            println!(
                "print config: none (raw swipe: minimal GetFingerprint 02 20 01 ff 03 + motion TLV)"
            );
        }
        return Ok(vec![PrintConfig {
            name: "raw-swipe".to_string(),
            data: Vec::new(),
            param8: 0x0110,
            mode: 0xffff,
        }]);
    }
    Ok(vec![load_print_config(assets_dir, override_path, verbose)?])
}

/// Runtime-generated fingerprint-data security-params blob (`0x6e` bytes).
#[derive(Debug, Clone)]
pub struct FpSecurityParams {
    pub key: [u8; 32],
    pub iv: [u8; 16],
    pub key_len: usize,
    pub blob: Vec<u8>,
}

impl FpSecurityParams {
    /// Generate fresh random key/IV and build the vendor `06 00 6a 00` blob.
    pub fn generate(key_len: usize) -> Result<Self> {
        let key_len = normalize_key_len(key_len)?;
        let mut rng = rand::thread_rng();
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut iv);
        Self::from_key_iv(key, iv, key_len)
    }

    pub fn from_key_iv(key: [u8; 32], iv: [u8; 16], key_len: usize) -> Result<Self> {
        let key_len = normalize_key_len(key_len)?;
        let selector = match key_len {
            16 => 1u8,
            24 => 2u8,
            _ => 4u8,
        };
        let mut blob = vec![0u8; SECURITY_BLOB_LEN];
        blob[0..4].copy_from_slice(&SECURITY_BLOB_HEADER);
        blob[0x04..0x24].copy_from_slice(&key);
        blob[0x24..0x34].copy_from_slice(&iv);
        // +0x34..0x44: remaining 16 bytes of the vendor's 32-byte IV field
        // (unused by AES-CBC, kept zero), +0x44..0x64 seed (zero).
        blob[0x68..0x6c].copy_from_slice(&[0x00, 0x03, 0x00, 0x00]);
        blob[0x6c] = selector;
        blob[0x6d] = 0x01;
        Ok(Self {
            key,
            iv,
            key_len,
            blob,
        })
    }

    /// Decrypt an accumulated EP `0x82` ciphertext stream using the same
    /// key/IV embedded in the security blob (AES-CBC, chained IV).
    pub fn decrypt_stream(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            !ciphertext.is_empty() && ciphertext.len().is_multiple_of(16),
            "encrypted EP 0x82 stream length {} is not a non-zero AES block multiple",
            ciphertext.len()
        );
        let (plaintext, _) = aes_cbc_decrypt(&self.key[..self.key_len], &self.iv, ciphertext)
            .context("AES-CBC decrypt of EP 0x82 stream failed")?;
        Ok(plaintext)
    }
}

fn normalize_key_len(key_len: usize) -> Result<usize> {
    match key_len {
        16 | 24 | 32 => Ok(key_len),
        other => bail!("unsupported fingerprint AES key length {other}"),
    }
}

/// Build a `GetFingerprint` (`0x02`) command from the print-config blob and
/// optional runtime security blob.
pub fn build_get_fingerprint_command(
    config: Option<&PrintConfig>,
    param8: u16,
    mode: u16,
    security: Option<&FpSecurityParams>,
    disable_motion_blob: bool,
    include_config_reply: bool,
) -> Result<Vec<u8>> {
    let mut command = Vec::new();
    command.push(OPCODE_GET_FINGERPRINT);
    command.extend_from_slice(&param8.to_le_bytes());
    command.extend_from_slice(&mode.to_le_bytes());
    if let Some(config) = config {
        if !config.data.is_empty() {
            ensure!(
                config.data.len() >= 12,
                "print config blob is too short: {} bytes",
                config.data.len()
            );
            command.extend_from_slice(&config.data);
            if include_config_reply {
                command.extend_from_slice(&CONFIG_REPLY_BLOB);
            }
        }
    }
    if !disable_motion_blob {
        command.extend_from_slice(&MOTION_BLOB);
    }
    if let Some(security) = security {
        ensure!(
            security.blob.len() == SECURITY_BLOB_LEN,
            "security blob has unexpected length {}",
            security.blob.len()
        );
        command.extend_from_slice(&security.blob);
    }
    Ok(command)
}

/// Parse the 7-byte `GetFingerState` (`0x17`) reply into `(state, presence)`.
///
/// Accepts both the observed `[status:2][0x05][state][presence]...` layout and
/// a bare `[status:2][state][presence]...` layout.
pub fn parse_finger_state(raw: &[u8]) -> Result<(u8, u8)> {
    let reply = protocol::parse_reply(raw).context("malformed GetFingerState reply")?;
    if let Some(status) = reply.status {
        if status != 0 {
            bail!(
                "GetFingerState sensor status 0x{status:04x} (internal error 0x{:x})",
                protocol::sensor_status_internal_error(status)
            );
        }
    }
    let data = reply.payload;
    if data.len() >= 3 && data[0] == 0x05 {
        Ok((data[1], data[2]))
    } else if data.len() >= 2 {
        Ok((data[0], data[1]))
    } else {
        bail!(
            "GetFingerState reply payload too short: {} bytes ({})",
            data.len(),
            hex::encode(raw)
        )
    }
}

fn check_reply_status(raw: &[u8], label: &str) -> Result<()> {
    let reply = protocol::parse_reply(raw).with_context(|| format!("{label}: malformed reply"))?;
    if let Some(status) = reply.status {
        let internal = protocol::sensor_status_internal_error(status);
        if status != 0 && internal != 0 {
            bail!("{label}: sensor status 0x{status:04x} (internal error 0x{internal:x})");
        }
    }
    Ok(())
}

fn send_tls_command(
    session: &mut Session,
    payload: &[u8],
    label: &str,
    verbose: bool,
) -> Result<Vec<u8>> {
    session
        .send_app_data(payload)
        .with_context(|| format!("{label}: failed to send TLS app-data command"))?;
    let reply = session
        .receive_app_data()
        .with_context(|| format!("{label}: failed to receive TLS app-data reply"))?;
    if verbose {
        let preview_len = reply.len().min(128);
        println!(
            "  {label} reply ({} B): {}{}",
            reply.len(),
            hex::encode(&reply[..preview_len]),
            if reply.len() > preview_len { "..." } else { "" }
        );
    }
    Ok(reply)
}

/// Vendor post-handshake prelude for swipe capture: unload any active patch
/// (`1a`) and download/run the static capture patch (`06 02 00 20 00` + blob,
/// vendor trace E11/E12), then start `GetFingerprint` (E13).
fn load_run_patch_prelude(session: &mut Session, run_patch: &[u8], verbose: bool) -> Result<()> {
    ensure!(
        run_patch.len() > 5 && run_patch[0] == 0x06,
        "capture run-patch image is invalid (starts {})",
        hex::encode(&run_patch[..run_patch.len().min(8)])
    );
    let reply = send_tls_command(session, &[0x1a], "UnloadPatch", verbose)?;
    check_reply_status(&reply, "UnloadPatch")?;
    if verbose {
        println!(
            "  UnloadPatch (0x1a) acknowledged ({} B reply)",
            reply.len()
        );
    }
    let reply = send_tls_command(session, run_patch, "DownloadRunPatch", verbose)?;
    check_reply_status(&reply, "DownloadRunPatch")?;
    println!(
        "  capture run-patch loaded ({} B command, {} B reply)",
        run_patch.len(),
        reply.len()
    );
    Ok(())
}

fn start_capture(
    session: &mut Session,
    config: &PrintConfig,
    security: Option<&FpSecurityParams>,
    verbose: bool,
) -> Result<()> {
    let command = build_get_fingerprint_command(
        Some(config),
        config.param8,
        config.mode,
        security,
        false,
        false,
    )?;
    let encryption = security.is_some();
    if verbose {
        let preview_len = command.len().min(96);
        println!(
            "  GetFingerprint command ({} B, config={}, encryption={}): {}{}",
            command.len(),
            config.name,
            encryption,
            hex::encode(&command[..preview_len]),
            if command.len() > preview_len {
                "..."
            } else {
                ""
            }
        );
    }
    let reply = send_tls_command(session, &command, "GetFingerprint", verbose)?;
    check_reply_status(&reply, "GetFingerprint")?;
    let parsed = protocol::parse_reply(&reply)?;
    println!(
        "  GetFingerprint accepted ({} B TLS reply, payload {} B, encryption={})",
        reply.len(),
        parsed.payload.len(),
        encryption
    );
    Ok(())
}

fn abort_fingerprint(session: &mut Session, verbose: bool) -> Result<()> {
    let reply = send_tls_command(
        session,
        &[OPCODE_ABORT_FINGERPRINT],
        "AbortFingerprint",
        verbose,
    )?;
    check_reply_status(&reply, "AbortFingerprint")?;
    println!("  AbortFingerprint sent");
    Ok(())
}

fn command_ep82_drain_bytes(command: &[u8]) -> usize {
    if command.len() >= 5 && command[0] == OPCODE_GET_FINGERPRINT {
        let param8 = u16::from_le_bytes([command[1], command[2]]) as usize;
        let mode = u16::from_le_bytes([command[3], command[4]]) as usize;
        param8.saturating_mul(mode)
    } else {
        0
    }
}

fn drain_fp_bytes(session: &mut Session, mut remaining: usize, label: &str) -> Result<()> {
    if remaining == 0 {
        return Ok(());
    }
    let mut buf = vec![0u8; usb::FP_READ_CHUNK];
    let deadline = Instant::now() + Duration::from_secs(8);
    while remaining > 0 {
        let now = Instant::now();
        if now >= deadline {
            bail!("{label}: timed out draining EP 0x82 prelude data ({remaining} bytes left)");
        }
        let want = remaining.min(buf.len());
        let timeout = Duration::from_millis(1000).min(deadline.saturating_duration_since(now));
        match session
            .device
            .read_fp_timeout(&mut buf[..want], timeout)
            .with_context(|| format!("{label}: EP 0x82 drain read failed"))?
        {
            Some(n) if n > 0 => remaining -= n,
            _ => {}
        }
    }
    Ok(())
}

fn run_config_command(
    session: &mut Session,
    command: &[u8],
    label: &str,
    verbose: bool,
) -> Result<()> {
    let reply = send_tls_command(session, command, label, verbose)?;
    check_reply_status(&reply, label)?;
    let drain = command_ep82_drain_bytes(command);
    if drain > 0 {
        drain_fp_bytes(session, drain, label)?;
    }
    if verbose {
        println!(
            "  {label}: command {} B, TLS reply {} B, drained {} B EP 0x82",
            command.len(),
            reply.len(),
            drain
        );
    }
    Ok(())
}

/// Decrypt the accumulated stream (calibration frames may be plaintext while
/// the rest is AES-CBC encrypted) and report whether any swipe frames are
/// present yet. Used to avoid stopping on a chance `01 fe` pattern in ciphertext.
fn stream_has_swipe_frames(stream: &[u8], security: Option<&FpSecurityParams>) -> bool {
    if stream.is_empty() {
        return false;
    }
    let plain;
    let bytes: &[u8] = match security {
        Some(security) => {
            let prefix = plaintext_frames_end(stream);
            if prefix == stream.len() {
                stream
            } else {
                let tail = &stream[prefix..];
                if tail.is_empty() || !tail.len().is_multiple_of(16) {
                    return false;
                }
                match security.decrypt_stream(tail) {
                    Ok(decrypted) => {
                        let mut combined = stream[..prefix].to_vec();
                        combined.extend_from_slice(&decrypted);
                        plain = combined;
                        &plain
                    }
                    Err(_) => return false,
                }
            }
        }
        None => stream,
    };
    match image::split_frames(bytes) {
        Ok(frames) => frames.iter().any(|frame| {
            !frame.is_ignored_for_swipe()
                && frame.payload.len() >= image::PRIMARY_STRIP_LEN
                && frame.header.decode_mode() == 8
        }),
        Err(_) => false,
    }
}

/// Poll `GetFingerState` while continuously draining EP `0x82`.
///
/// The bulk IN read stays pending for up to 1 second, avoiding the USB/IP
/// unlink storm that short 50 ms timeouts produce. Whenever a read times out,
/// the finger state is polled once before re-arming the read.
fn expected_stage_bytes(config: &PrintConfig) -> Option<usize> {
    if config.mode == 0 || config.data.is_empty() {
        None
    } else {
        Some(config.mode as usize * image::SWIPE_FRAME_LEN)
    }
}

fn wait_and_read_fp_stream(
    session: &mut Session,
    stages: &[PrintConfig],
    deadline: Instant,
    security: Option<&FpSecurityParams>,
    verbose: bool,
) -> Result<Vec<u8>> {
    let mut stream = Vec::new();
    let mut buffer = vec![0u8; usb::FP_READ_CHUNK];
    let mut baseline: Option<(u8, u8)> = None;
    let mut finger_seen = false;
    let mut last_data: Option<Instant> = None;
    let mut last_state: Option<(u8, u8)> = None;
    let mut state_polls = 0usize;
    let mut stage_index = 0usize;
    let mut stage_target = expected_stage_bytes(&stages[0]);
    let raw_stage = stages.len() == 1 && stages[0].data.is_empty();
    let mut parse_pos = 0usize;
    let mut active_frames = 0usize;
    let mut inactive_after_active = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            if stream.is_empty() {
                bail!("timed out waiting for finger touch / EP 0x82 scanline data");
            }
            println!(
                "  timeout reached while reading EP 0x82; keeping {} captured bytes",
                stream.len()
            );
            break;
        }

        let read_timeout = Duration::from_millis(1000).min(deadline.saturating_duration_since(now));
        match session
            .device
            .read_fp_timeout(&mut buffer, read_timeout)
            .context("EP 0x82 read failed during capture")?
        {
            Some(n) if n > 0 => {
                stream.extend_from_slice(&buffer[..n]);
                last_data = Some(Instant::now());
                if verbose {
                    println!("  EP 0x82 read: {n} B (total {} B)", stream.len());
                }

                if raw_stage {
                    let frame_len = (stages[0].param8 as usize).max(image::FRAME_HEADER_LEN + 200);
                    while parse_pos + frame_len <= stream.len() {
                        let slice = &stream[parse_pos..parse_pos + frame_len];
                        let Ok(header) = image::FrameHeader::parse(slice) else {
                            parse_pos += 1;
                            continue;
                        };
                        let active = image::unpack_line(&header, &slice[image::FRAME_HEADER_LEN..])
                            .map(|row| image::is_active_row(&row))
                            .unwrap_or(false);
                        if active {
                            active_frames += 1;
                            inactive_after_active = 0;
                            if active_frames == 1 {
                                println!("Finger swipe data detected — capturing scanlines...");
                            }
                        } else if active_frames > 0 {
                            inactive_after_active += 1;
                            if inactive_after_active >= 200 {
                                println!(
                                    "  swipe capture complete: {active_frames} active rows ({} B read)",
                                    stream.len()
                                );
                                break;
                            }
                        }
                        parse_pos += frame_len;
                    }
                    if active_frames > 0 && inactive_after_active >= 200 {
                        break;
                    }
                }

                if let Some(target) = stage_target {
                    if stream.len() >= target {
                        if stage_index + 1 < stages.len() {
                            let completed = stage_index + 1;
                            stage_index += 1;
                            let next = &stages[stage_index];
                            println!(
                                "  capture stage {completed}/{} complete at {} B; starting stage {}/{} (mode=0x{:04x})",
                                stages.len(),
                                stream.len(),
                                stage_index + 1,
                                stages.len(),
                                next.mode
                            );
                            start_capture(session, next, security, verbose).with_context(|| {
                                format!("GetFingerprint stage {} failed", stage_index + 1)
                            })?;
                            stage_target = expected_stage_bytes(next)
                                .map(|remaining| stream.len() + remaining);
                        } else {
                            println!(
                                "  capture stage {}/{} complete at {} B",
                                stage_index + 1,
                                stages.len(),
                                stream.len()
                            );
                            break;
                        }
                    }
                }
            }
            _ => {
                // Read timed out: poll finger state once, then re-arm the read.
                if raw_stage {
                    if last_data.is_some_and(|last| last.elapsed() >= Duration::from_millis(800))
                        && !stream.is_empty()
                    {
                        println!("  EP 0x82 stream ended after {} bytes", stream.len());
                        break;
                    }
                    continue;
                }
                state_polls += 1;
                match send_tls_command(session, &[OPCODE_GET_FINGER_STATE], "GetFingerState", false)
                {
                    Ok(reply) => match parse_finger_state(&reply) {
                        Ok((state, presence)) => {
                            let changed = last_state != Some((state, presence));
                            if verbose && (changed || state_polls.is_multiple_of(10)) {
                                println!(
                                    "  finger state={state}, presence={presence}, raw={}",
                                    hex::encode(&reply)
                                );
                            }
                            last_state = Some((state, presence));
                            let base = *baseline.get_or_insert((state, presence));
                            let detected = presence != 0 || (state != 0 && state != base.0);
                            if detected && !finger_seen {
                                finger_seen = true;
                                println!("Finger detected — reading EP 0x82 scanlines...");
                            }
                        }
                        Err(err) => {
                            if verbose {
                                println!("  warning: {err:#}");
                            }
                        }
                    },
                    Err(err) => {
                        if verbose {
                            println!("  warning: {err:#}");
                        }
                    }
                }
            }
        }

        if let Some(last) = last_data {
            if last.elapsed() >= Duration::from_millis(800)
                && stream_has_swipe_frames(&stream, security)
            {
                if stage_index + 1 < stages.len() && stage_target.is_some() {
                    println!(
                        "  warning: capture stage {}/{} incomplete ({} B; target {} B); skipping remaining stages",
                        stage_index + 1,
                        stages.len(),
                        stream.len(),
                        stage_target.unwrap_or(0)
                    );
                } else {
                    println!("  EP 0x82 stream idle for 800 ms after swipe data");
                }
                break;
            }
        }
    }

    if !finger_seen {
        println!("  warning: GetFingerState did not report touch; using EP 0x82 stream data");
    }
    Ok(stream)
}

/// Length of the leading plaintext frame sequence, used when calibration frames
/// are plaintext while subsequent swipe data is AES-CBC encrypted.
fn plaintext_frames_end(stream: &[u8]) -> usize {
    let mut pos = 0usize;
    while pos + 8 <= stream.len() {
        if !(stream[pos] == 0x01 && (stream[pos + 1] == 0xfe || stream[pos + 1] == 0x01)) {
            break;
        }
        let mut chosen = None;
        for len in [image::SWIPE_FRAME_LEN, image::CALIB_FRAME_LEN] {
            let end = pos + len;
            if end == stream.len()
                || (end + 2 <= stream.len()
                    && stream[end] == 0x01
                    && (stream[end + 1] == 0xfe || stream[end + 1] == 0x01))
            {
                chosen = Some(len);
                break;
            }
        }
        match chosen {
            Some(len) => pos += len,
            None => break,
        }
    }
    pos
}

fn decrypt_if_needed(
    stream: Vec<u8>,
    security: Option<&FpSecurityParams>,
) -> Result<(Vec<u8>, bool)> {
    let Some(security) = security else {
        return Ok((stream, false));
    };
    let plain_prefix = plaintext_frames_end(&stream);
    if plain_prefix == stream.len() && !stream.is_empty() {
        println!("  warning: EP 0x82 stream is plaintext despite security blob; using as-is");
        return Ok((stream, false));
    }
    if plain_prefix > 0 {
        println!(
            "  EP 0x82 stream starts with {plain_prefix} B of plaintext frames; decrypting tail"
        );
    }
    let tail = &stream[plain_prefix..];
    if tail.is_empty() {
        return Ok((stream, false));
    }
    if !tail.len().is_multiple_of(16) {
        println!(
            "  warning: undecoded EP 0x82 tail ({} B) is not an AES block multiple; keeping stream as-is",
            tail.len()
        );
        return Ok((stream, false));
    }
    let plaintext_tail = security.decrypt_stream(tail)?;
    println!(
        "  decrypted EP 0x82 tail with runtime key/IV: {} -> {} B (first bytes {})",
        tail.len(),
        plaintext_tail.len(),
        hex::encode(&plaintext_tail[..plaintext_tail.len().min(8)])
    );
    let mut combined = stream[..plain_prefix].to_vec();
    combined.extend_from_slice(&plaintext_tail);
    Ok((combined, true))
}

/// Execute one capture on an initialized TLS session and return the
/// reconstructed grayscale image.
pub fn capture_image(
    session: &mut Session,
    stages: &[PrintConfig],
    run_patch: Option<&[u8]>,
    raw_prelude: Option<&RawPrelude>,
    timeout: Duration,
    verbose: bool,
    force_encrypt_fp: bool,
) -> Result<Image> {
    run_capture(
        session,
        stages,
        run_patch,
        raw_prelude,
        None,
        timeout,
        verbose,
        force_encrypt_fp,
    )
}

/// Execute one capture on an initialized TLS session and write the PGM output.
#[allow(clippy::too_many_arguments)]
pub fn capture_pgm(
    session: &mut Session,
    stages: &[PrintConfig],
    run_patch: Option<&[u8]>,
    raw_prelude: Option<&RawPrelude>,
    output: &Path,
    timeout: Duration,
    verbose: bool,
    force_encrypt_fp: bool,
) -> Result<()> {
    let image = run_capture(
        session,
        stages,
        run_patch,
        raw_prelude,
        Some(output),
        timeout,
        verbose,
        force_encrypt_fp,
    )?;
    println!("[capture 5/5] writing PGM");
    image
        .write_pgm(output)
        .with_context(|| format!("failed to write {}", output.display()))?;
    println!(
        "Wrote {} (P5, {}x{}, {} bytes pixel data)",
        output.display(),
        image.width,
        image.height,
        image.pixels.len()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_capture(
    session: &mut Session,
    stages: &[PrintConfig],
    run_patch: Option<&[u8]>,
    raw_prelude: Option<&RawPrelude>,
    dump_base: Option<&Path>,
    timeout: Duration,
    verbose: bool,
    force_encrypt_fp: bool,
) -> Result<Image> {
    ensure!(!stages.is_empty(), "no capture stages configured");
    let raw_stage = stages[0].data.is_empty();
    if let Some(run_patch) = run_patch {
        println!("[capture 0/5] loading capture run-patch prelude (0x1a + 0x06)");
        load_run_patch_prelude(session, run_patch, verbose)
            .context("capture run-patch prelude failed")?;
    }
    if raw_stage {
        if let Some(prelude) = raw_prelude {
            if let Some(command) = prelude.warmup_command.as_deref() {
                println!("  running E13 print-config warmup capture");
                run_config_command(session, command, "E13 warmup", verbose)
                    .context("E13 warmup capture failed")?;
            }
            for (index, step) in prelude.steps.iter().enumerate() {
                match step {
                    RawPreludeStep::Patch(patch) => {
                        load_run_patch_prelude(session, patch, verbose).with_context(|| {
                            format!(
                                "raw prelude patch step {}/{} failed",
                                index + 1,
                                prelude.steps.len()
                            )
                        })?;
                    }
                    RawPreludeStep::Config(command) => {
                        run_config_command(
                            session,
                            command,
                            &format!("prelude config {}/{}", index + 1, prelude.steps.len()),
                            verbose,
                        )
                        .with_context(|| {
                            format!(
                                "raw prelude config step {}/{} failed",
                                index + 1,
                                prelude.steps.len()
                            )
                        })?;
                    }
                }
            }
        }
    }
    println!(
        "[capture 1/5] starting GetFingerprint (0x02), stage 1/{}",
        stages.len()
    );
    let mut security: Option<FpSecurityParams> = None;

    if force_encrypt_fp {
        let params = FpSecurityParams::generate(session.key_len)
            .context("failed to generate fingerprint security params")?;
        println!(
            "  forcing fingerprint encryption (flag 0x4, runtime key selector {})",
            params.blob[0x6c]
        );
        start_capture(session, &stages[0], Some(&params), verbose)
            .context("forced encrypted GetFingerprint failed")?;
        security = Some(params);
    } else {
        match start_capture(session, &stages[0], None, verbose) {
            Ok(()) => {
                println!("  plaintext capture start accepted (no flag 0x4 / no security blob)");
            }
            Err(plain_err) => {
                println!("  plaintext capture start failed: {plain_err:#}");
                let _ = abort_fingerprint(session, verbose);
                println!("  retrying with runtime security-params blob (flag 0x4, 06 00 6a 00)");
                let params = FpSecurityParams::generate(session.key_len)
                    .context("failed to generate fingerprint security params")?;
                if let Err(enc_err) = start_capture(session, &stages[0], Some(&params), verbose) {
                    return Err(enc_err.context(format!(
                        "capture start failed both plaintext ({plain_err:#}) and encrypted"
                    )));
                }
                security = Some(params);
            }
        }
    }

    let deadline = Instant::now() + timeout;
    println!("Ready — swipe your finger across the sensor now...");
    io::stdout().flush().ok();

    let capture_result =
        wait_and_read_fp_stream(session, stages, deadline, security.as_ref(), verbose);

    let abort_result = abort_fingerprint(session, verbose);
    if let Err(err) = abort_result {
        println!("  warning: AbortFingerprint failed: {err:#}");
    }
    let raw_stream = capture_result?;
    if let Some(output) = dump_base {
        let raw_dump = output.with_extension("ep82.bin");
        if let Err(err) = std::fs::write(&raw_dump, &raw_stream) {
            println!(
                "  warning: failed to save raw EP 0x82 dump {}: {err}",
                raw_dump.display()
            );
        } else {
            println!("  raw EP 0x82 stream saved to {}", raw_dump.display());
        }
    }

    println!(
        "[capture 2/5] processing {} bytes from EP 0x82",
        raw_stream.len()
    );
    let (stream, used_encryption) = decrypt_if_needed(raw_stream, security.as_ref())?;
    if used_encryption {
        println!("  EP 0x82 data was AES-CBC decrypted with the runtime security key");
    }
    if let Some(output) = dump_base {
        let dec_dump = output.with_extension("dec.bin");
        if let Err(err) = std::fs::write(&dec_dump, &stream) {
            println!(
                "  warning: failed to save decrypted dump {}: {err}",
                dec_dump.display()
            );
        } else {
            println!("  decrypted EP 0x82 stream saved to {}", dec_dump.display());
        }
    }
    if verbose {
        let preview_len = stream.len().min(64);
        println!(
            "  stream preview ({} B): {}{}",
            stream.len(),
            hex::encode(&stream[..preview_len]),
            if stream.len() > preview_len {
                "..."
            } else {
                ""
            }
        );
    }

    println!("[capture 3/5] parsing EP 0x82 frames");
    let frames = image::split_frames(&stream).context("failed to parse EP 0x82 frames")?;
    let swipe_frames = frames
        .iter()
        .filter(|frame| !frame.is_ignored_for_swipe())
        .count();
    let calibration_frames = frames.iter().filter(|frame| frame.calibration).count();
    println!(
        "  frames: {} total ({} swipe 208 B, {} calibration 272 B)",
        frames.len(),
        swipe_frames,
        calibration_frames
    );
    ensure!(
        swipe_frames > 0,
        "EP 0x82 stream contained no 208-byte swipe frames ({} bytes captured)",
        stream.len()
    );

    println!("[capture 4/5] reconstructing 200-column grayscale image");
    let mut builder = ImageBuilder::new();
    for frame in &frames {
        builder
            .push_frame(frame)
            .context("failed to decode EP 0x82 scanline frame")?;
    }
    let raw_rows = builder.raw_row_count();
    let image = builder
        .finish(image::IMAGE_MAX_HEIGHT)
        .context("failed to reconstruct fingerprint image")?;
    ensure!(
        image.height >= 150,
        "swipe raster too short: {} rows (need 150..=300); swipe again",
        image.height
    );
    println!(
        "  decoded {raw_rows} raw rows -> {}x{} active raster",
        image.width, image.height
    );

    // Keep the parser/layout types exercised when verbose frame diagnostics
    // are requested.
    if verbose {
        log_frame_headers(&frames);
    }
    Ok(image)
}

fn log_frame_headers(frames: &[RawFrame]) {
    for (index, frame) in frames.iter().take(8).enumerate() {
        println!(
            "  frame[{index}]: marker=0x{:02x} seq={} status={:02x}/{:02x} mode_byte=0x{:02x} len={} calib={}",
            frame.header.marker,
            frame.header.sequence,
            frame.header.status_a,
            frame.header.status_b,
            frame.header.mode_byte,
            frame.payload.len(),
            frame.calibration
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aes_cbc_encrypt;

    fn dummy_config() -> PrintConfig {
        let mut data = vec![0u8; 2204];
        data[..4].copy_from_slice(&[0x03, 0x00, 0x09, 0x00]);
        PrintConfig {
            name: "dummy".to_string(),
            data,
            param8: 0x0120,
            mode: 0x0001,
        }
    }

    #[test]
    fn builds_plaintext_get_fingerprint_without_security_blob() {
        let config = dummy_config();
        let command = build_get_fingerprint_command(
            Some(&config),
            config.param8,
            config.mode,
            None,
            true,
            false,
        )
        .unwrap();
        assert_eq!(&command[..5], &[0x02, 0x20, 0x01, 0x01, 0x00]);
        assert_eq!(command.len(), 5 + 2204);
        assert_eq!(&command[5..9], &[0x03, 0x00, 0x09, 0x00]);
        let with_reply = build_get_fingerprint_command(
            Some(&config),
            config.param8,
            config.mode,
            None,
            true,
            true,
        )
        .unwrap();
        assert_eq!(with_reply.len(), 5 + 2204 + CONFIG_REPLY_BLOB.len());
        assert_eq!(
            &with_reply[5 + 2204..5 + 2204 + CONFIG_REPLY_BLOB.len()],
            &CONFIG_REPLY_BLOB
        );
        let security_pos = command
            .windows(SECURITY_BLOB_HEADER.len())
            .position(|window| window == SECURITY_BLOB_HEADER);
        assert!(security_pos.is_none());

        let with_motion = build_get_fingerprint_command(
            Some(&config),
            config.param8,
            config.mode,
            None,
            false,
            false,
        )
        .unwrap();
        assert_eq!(with_motion.len(), 5 + 2204 + 12);
        assert_eq!(
            &with_motion[5 + 2204..5 + 2204 + 12],
            &[0x15, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x28, 0x00, 0x00]
        );
    }

    #[test]
    fn builds_security_blob_and_encrypts_command_layout() {
        let config = dummy_config();
        let key = [0x11u8; 32];
        let iv = [0x22u8; 16];
        let security = FpSecurityParams::from_key_iv(key, iv, 32).unwrap();
        assert_eq!(security.blob.len(), SECURITY_BLOB_LEN);
        assert_eq!(&security.blob[0..4], &[0x06, 0x00, 0x6a, 0x00]);
        assert_eq!(&security.blob[4..36], &key);
        assert_eq!(&security.blob[36..52], &iv);
        assert_eq!(
            &security.blob[0x68..0x6e],
            &[0x00, 0x03, 0x00, 0x00, 0x04, 0x01]
        );

        let command = build_get_fingerprint_command(
            Some(&config),
            config.param8,
            config.mode,
            Some(&security),
            true,
            false,
        )
        .unwrap();
        assert_eq!(command.len(), 5 + 2204 + SECURITY_BLOB_LEN);
        let tail = &command[command.len() - SECURITY_BLOB_LEN..];
        assert_eq!(&tail[..4], &SECURITY_BLOB_HEADER);

        let plaintext = vec![0x5au8; 64];
        let (ciphertext, _) = aes_cbc_encrypt(&key, &iv, &plaintext).unwrap();
        let decrypted = security.decrypt_stream(&ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
        assert!(security.decrypt_stream(&ciphertext[..20]).is_err());
    }

    #[test]
    fn parses_finger_state_replies() {
        assert_eq!(
            parse_finger_state(&[0x00, 0x00, 0x05, 0x01, 0x01, 0x00, 0x00]).unwrap(),
            (1, 1)
        );
        assert_eq!(
            parse_finger_state(&[0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00]).unwrap(),
            (0, 0)
        );
        assert_eq!(
            parse_finger_state(&[0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00]).unwrap(),
            (2, 1)
        );
        assert!(parse_finger_state(&[0x04, 0x04, 0x05, 0x00, 0x00]).is_err());
        assert!(parse_finger_state(&[0x00]).is_err());
    }

    #[test]
    fn security_blob_offsets_match_vendor_layout() {
        let security = FpSecurityParams::from_key_iv([0xabu8; 32], [0xcdu8; 16], 24).unwrap();
        assert_eq!(security.blob[0x6c], 2);
        assert_eq!(security.blob[0x6d], 1);
        assert_eq!(&security.blob[0x24..0x34], &[0xcdu8; 16]);
        assert!(security.blob[0x34..0x44].iter().all(|&byte| byte == 0));
    }
}
