//! VFS491 cold initialization and mutual RSA-TLS handshake (Milestone 2).
//!
//! Implements the live-verified sequence from `re_docs/HANDOFF.md`:
//! `GetVersion` -> `GetStartInfo` (`0x19`) -> `patch1.bin` -> verify
//! `ver[0x18] == 0x15` -> SPI reads (`0x1f`, 128 B and 4096 B) -> EAT parse
//! and partition `0xd` GSK decryption -> `patch2.bin` -> `GetVersion` ->
//! RSA mutual TLS handshake with strict server Finished verification.

use anyhow::{anyhow, bail, ensure, Context, Result};
use rand::RngCore;

use crate::crypto::{
    cipher_key_len, decrypt_partition_d, hs_hash_finish, is_rsa_cipher_suite, key_block,
    master_secret, plaintext_record, rsa_public_encrypt, split_records, ClientPrivateKey,
    KeyMaterial, RecordCipher, HANDSHAKE_CERTIFICATE, HANDSHAKE_CERTIFICATE_REQUEST,
    HANDSHAKE_CERTIFICATE_VERIFY, HANDSHAKE_CLIENT_HELLO, HANDSHAKE_CLIENT_KEY_EXCHANGE,
    HANDSHAKE_FINISHED, HANDSHAKE_SERVER_HELLO, HANDSHAKE_SERVER_HELLO_DONE, LABEL_CLIENT_FINISHED,
    LABEL_SERVER_FINISHED, RECORD_ALERT, RECORD_APPLICATION_DATA, RECORD_CHANGE_CIPHER_SPEC,
    RECORD_HANDSHAKE,
};
use crate::device::DeviceProfile;
use crate::protocol::{self, VersionInfo, GET_VERSION_REPLY_LEN, GET_VERSION_REQUEST};
use crate::usb::UsbDevice;

/// Wire length of `patch1.bin` (`06 02 00 00 01` + 688-byte body).
pub const PATCH1_EXPECTED_LEN: usize = 693;
/// Wire length of `patch2.bin` (`06 02 00 00 01` + 1520-byte body).
pub const PATCH2_EXPECTED_LEN: usize = 1525;
/// Initial `DownloadPatch` wire header shared by both patch images.
pub const PATCH_WIRE_PREFIX: [u8; 5] = [0x06, 0x02, 0x00, 0x00, 0x01];

/// Fixed part of the `SPIBulkRead` command (`len = arg2 + 0x73`).
pub const SPI_COMMAND_HEADER_LEN: usize = 0x73;
/// Base SPI offset covered by the captured 4096-byte dump.
pub const SPI_DUMP_BASE: u32 = 0x1000;

/// Validate an externally extracted wire patch image.
pub fn validate_patch_image(data: &[u8], expected_len: usize, name: &str) -> Result<()> {
    ensure!(
        data.len() == expected_len,
        "{name}: unexpected length {} (expected {expected_len})",
        data.len()
    );
    ensure!(
        data.get(..PATCH_WIRE_PREFIX.len()) == Some(PATCH_WIRE_PREFIX.as_slice()),
        "{name}: missing 5-byte DownloadPatch wire prefix 06 02 00 00 01"
    );
    Ok(())
}

/// One parsed EAT record from the 4096-byte SPI dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageEntry {
    pub id: u8,
    pub offset: u32,
    pub length: u32,
    pub data: Option<Vec<u8>>,
}

/// EAT table parsed from the SPI dump starting at offset `0x0e`.
#[derive(Debug, Clone, Default)]
pub struct SpiStorage {
    pub entries: Vec<StorageEntry>,
}

impl SpiStorage {
    /// Parse EAT records: `[id:u8][offset:u32 LE][length:u32 LE][pad:u8]`,
    /// stride 10 bytes, terminated by `id == 0xff`.
    pub fn parse_eat(dump: &[u8]) -> Result<Self> {
        ensure!(
            dump.len() >= 0x0e + 10,
            "SPI dump too short for EAT header: {} bytes",
            dump.len()
        );
        ensure!(
            dump.get(..4) == Some(b"EAT\"".as_slice()),
            "SPI dump header mismatch: expected 45 41 54 22 (EAT\"), got {}",
            hex::encode(dump.get(..4).unwrap_or_default())
        );

        let mut entries = Vec::new();
        let mut cursor = 0x0e_usize;
        while cursor.saturating_add(10) <= dump.len() {
            let Some(record) = dump.get(cursor..cursor.saturating_add(10)) else {
                break;
            };
            let &[id, o0, o1, o2, o3, l0, l1, l2, l3, _pad] = record else {
                break;
            };
            if id == 0xff {
                break;
            }
            let offset = u32::from_le_bytes([o0, o1, o2, o3]);
            let length = u32::from_le_bytes([l0, l1, l2, l3]);
            let data = offset.checked_sub(SPI_DUMP_BASE).and_then(|relative| {
                let start = usize::try_from(relative).ok()?;
                let len = usize::try_from(length).ok()?;
                let end = start.checked_add(len)?;
                dump.get(start..end).map(<[u8]>::to_vec)
            });
            entries.push(StorageEntry {
                id,
                offset,
                length,
                data,
            });
            cursor = cursor.saturating_add(10);
        }
        ensure!(!entries.is_empty(), "SPI EAT contains no records");
        Ok(Self { entries })
    }

    #[allow(dead_code)]
    pub fn get(&self, id: u8) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|entry| entry.id == id)
            .and_then(|entry| entry.data.as_deref())
    }

    pub fn require(&self, id: u8, min_len: usize) -> Result<&[u8]> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| anyhow!("SPI EAT missing storage item 0x{id:02x}"))?;
        let data = entry.data.as_deref().ok_or_else(|| {
            anyhow!(
                "SPI EAT item 0x{id:02x} (offset 0x{:x}, length 0x{:x}) lies outside the 4 KiB dump",
                entry.offset,
                entry.length
            )
        })?;
        ensure!(
            data.len() >= min_len,
            "SPI item 0x{id:02x} too short: got {} bytes, need at least {min_len}",
            data.len()
        );
        Ok(data)
    }
}

/// Build the exact `scsSensorSendSPIBulkRead_V4` command.
///
/// `len = arg2 + 0x73`; `buf[0] = 0x1f`; LE32 `arg2` at bytes `1..=4`;
/// LE32 `field` at bytes `5..=8`; `arg2` trailing bytes at `buf + 0x73`.
pub fn build_spi_read_command(arg2: usize, field: u32, trailing: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        trailing.len() == arg2,
        "SPIBulkRead trailing length {} does not match arg2 {arg2}",
        trailing.len()
    );
    let arg2_u32 = u32::try_from(arg2).context("SPIBulkRead arg2 does not fit in u32")?;
    let len = SPI_COMMAND_HEADER_LEN
        .checked_add(arg2)
        .ok_or_else(|| anyhow!("SPIBulkRead command length overflow"))?;
    let mut buf = vec![0u8; len];
    if let Some(slot) = buf.first_mut() {
        *slot = 0x1f;
    }
    buf.get_mut(1..5)
        .context("SPIBulkRead command header out of bounds")?
        .copy_from_slice(&arg2_u32.to_le_bytes());
    buf.get_mut(5..9)
        .context("SPIBulkRead command header out of bounds")?
        .copy_from_slice(&field.to_le_bytes());
    buf.get_mut(SPI_COMMAND_HEADER_LEN..)
        .context("SPIBulkRead trailing range out of bounds")?
        .copy_from_slice(trailing);
    Ok(buf)
}

fn ensure_status_ok(raw: &[u8], label: &str) -> Result<()> {
    let reply = protocol::parse_reply(raw).with_context(|| format!("{label}: malformed reply"))?;
    if let Some(status) = reply.status {
        if status != 0 {
            bail!(
                "{label}: sensor status 0x{status:04x} (internal error 0x{:x})",
                protocol::sensor_status_internal_error(status)
            );
        }
    }
    Ok(())
}

fn get_version(device: &UsbDevice, label: &str, verbose: bool) -> Result<(Vec<u8>, VersionInfo)> {
    device
        .write_command(&GET_VERSION_REQUEST)
        .with_context(|| format!("{label}: GetVersion request failed"))?;
    let mut buf = [0u8; GET_VERSION_REPLY_LEN];
    let n = device
        .read_reply(&mut buf)
        .with_context(|| format!("{label}: GetVersion reply failed"))?;
    let raw = buf
        .get(..n)
        .context("GetVersion reply length exceeds buffer")?
        .to_vec();
    ensure!(
        raw.len() >= GET_VERSION_REPLY_LEN,
        "{label}: short GetVersion reply: got {} bytes, need {GET_VERSION_REPLY_LEN}",
        raw.len()
    );
    let reply = protocol::parse_reply(&raw).with_context(|| format!("{label}: bad reply"))?;
    if let Some(status) = reply.status {
        if status != 0 {
            bail!(
                "{label}: GetVersion sensor status 0x{status:04x} (internal error 0x{:x})",
                protocol::sensor_status_internal_error(status)
            );
        }
    }
    let version = VersionInfo::from_payload(reply.payload)
        .with_context(|| format!("{label}: bad payload"))?;
    if verbose {
        println!("  {label} raw reply: {}", hex::encode(&raw));
    }
    Ok((raw, version))
}

fn handshake_message(typ: u8, body: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(body.len()).context("handshake body too large")?;
    ensure!(len <= 0x00ff_ffff, "handshake body exceeds 24-bit length");
    let mut out = Vec::with_capacity(body.len().saturating_add(4));
    out.push(typ);
    let [_, len_hi, len_mid, len_lo] = len.to_be_bytes();
    out.push(len_hi);
    out.push(len_mid);
    out.push(len_lo);
    out.extend_from_slice(body);
    Ok(out)
}

fn build_client_hello(client_random: &[u8; 32], rsa_mode: bool) -> Result<(Vec<u8>, Vec<u8>)> {
    let suites: [u16; 3] = if rsa_mode {
        [0x0044, 0x0043, 0x0042]
    } else {
        [0x0032, 0x0031, 0x0030]
    };
    let mut body = Vec::with_capacity(51);
    body.extend_from_slice(&[0x03, 0x00]);
    body.extend_from_slice(client_random);
    body.push(7);
    body.extend_from_slice(&[0u8; 7]);
    body.extend_from_slice(&6u16.to_be_bytes());
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.push(0); // compression methods length
    ensure!(body.len() == 51, "unexpected ClientHello body length");
    let message = handshake_message(HANDSHAKE_CLIENT_HELLO, &body)?;
    let record = plaintext_record(RECORD_HANDSHAKE, &message)?;
    Ok((message, record))
}

fn wrap_handshake_transport(payload_after_prefix: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload_after_prefix.len())
        .context("handshake transport payload exceeds 16-bit length")?;
    let mut out = Vec::with_capacity(payload_after_prefix.len().saturating_add(3));
    out.push(0x11);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload_after_prefix);
    Ok(out)
}

struct ServerFlightInfo {
    server_random: [u8; 32],
    cipher_suite: u16,
    key_len: usize,
    transcript: Vec<u8>,
}

fn parse_server_hello(body: &[u8]) -> Result<([u8; 32], u16, usize)> {
    ensure!(
        body.len() >= 0x23,
        "ServerHello body too short: {} bytes",
        body.len()
    );
    let Some(&[version_major, version_minor]) = body.get(..2) else {
        bail!("ServerHello body too short: {} bytes", body.len());
    };
    ensure!(
        version_major == 0x03 && version_minor == 0x00,
        "ServerHello version mismatch: {version_major:02x}{version_minor:02x}"
    );
    let server_random: [u8; 32] = body
        .get(2..34)
        .context("ServerHello truncated before random")
        .and_then(|bytes| {
            bytes
                .try_into()
                .map_err(|_| anyhow!("invalid ServerHello random"))
        })?;
    let session_id_len = usize::from(
        *body
            .get(34)
            .ok_or_else(|| anyhow!("ServerHello truncated before session ID"))?,
    );
    let suite_offset = 35usize
        .checked_add(session_id_len)
        .ok_or_else(|| anyhow!("ServerHello session ID overflow"))?;
    ensure!(
        suite_offset.saturating_add(3) <= body.len(),
        "ServerHello truncated after session ID"
    );
    let suite_bytes = body
        .get(suite_offset..suite_offset.saturating_add(2))
        .context("ServerHello truncated before cipher suite")?;
    let cipher_suite = u16::from_be_bytes(
        suite_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ServerHello cipher suite"))?,
    );
    let key_len = cipher_key_len(cipher_suite)
        .ok_or_else(|| anyhow!("sensor selected unknown cipher suite 0x{cipher_suite:04x}"))?;
    ensure!(
        is_rsa_cipher_suite(cipher_suite),
        "sensor selected non-RSA cipher suite 0x{cipher_suite:04x}"
    );
    Ok((server_random, cipher_suite, key_len))
}

fn process_server_flight(flight: &[u8], client_hello_message: &[u8]) -> Result<ServerFlightInfo> {
    let records = split_records(flight).context("failed to split server handshake flight")?;
    let mut handshake_stream = Vec::new();
    for record in &records {
        match record.typ {
            RECORD_HANDSHAKE => handshake_stream.extend_from_slice(record.payload),
            RECORD_ALERT => bail!("server sent TLS alert: {}", hex::encode(record.payload)),
            other => bail!("unexpected record type 0x{other:02x} in server flight"),
        }
    }

    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset < handshake_stream.len() {
        let remaining = handshake_stream
            .get(offset..)
            .context("handshake offset out of bounds")?;
        ensure!(
            remaining.len() >= 4,
            "truncated handshake header in server flight"
        );
        let Some(&[typ, len_hi, len_mid, len_lo]) = remaining.get(..4) else {
            bail!("truncated handshake header in server flight");
        };
        let len = (usize::from(len_hi) << 16)
            | (usize::from(len_mid) << 8)
            | usize::from(len_lo);
        let header_end = offset
            .checked_add(4)
            .ok_or_else(|| anyhow!("handshake offset overflow"))?;
        let end = header_end
            .checked_add(len)
            .ok_or_else(|| anyhow!("handshake message length overflow"))?;
        ensure!(
            end <= handshake_stream.len(),
            "truncated handshake message 0x{typ:02x} in server flight"
        );
        let message = handshake_stream
            .get(offset..end)
            .context("handshake message out of bounds")?
            .to_vec();
        messages.push((typ, message));
        offset = end;
    }
    ensure!(
        !messages.is_empty(),
        "server flight does not start with ServerHello"
    );
    let first_message = messages
        .first()
        .ok_or_else(|| anyhow!("server flight does not start with ServerHello"))?;
    ensure!(
        first_message.0 == HANDSHAKE_SERVER_HELLO,
        "server flight does not start with ServerHello"
    );
    let hello_body = first_message
        .1
        .get(4..)
        .context("ServerHello message shorter than header")?;
    let (server_random, cipher_suite, key_len) = parse_server_hello(hello_body)?;

    let mut transcript = client_hello_message.to_vec();
    let mut saw_done = false;
    for (typ, message) in &messages {
        transcript.extend_from_slice(message);
        match *typ {
            HANDSHAKE_SERVER_HELLO
            | HANDSHAKE_CERTIFICATE
            | HANDSHAKE_CERTIFICATE_REQUEST => {}
            HANDSHAKE_SERVER_HELLO_DONE => saw_done = true,
            other => bail!("unexpected handshake message 0x{other:02x} in server flight"),
        }
    }
    ensure!(saw_done, "server flight missing ServerHelloDone");
    Ok(ServerFlightInfo {
        server_random,
        cipher_suite,
        key_len,
        transcript,
    })
}

fn build_certificate_message(client_cert_body: &[u8]) -> Result<Vec<u8>> {
    const CERT_HEADER: [u8; 14] = [
        0x00, 0x01, 0x15, 0x00, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    ];
    ensure!(
        client_cert_body.len() == 0x100,
        "client certificate storage item 0xc has unexpected length {}",
        client_cert_body.len()
    );
    let mut body = Vec::with_capacity(CERT_HEADER.len().saturating_add(client_cert_body.len()));
    body.extend_from_slice(&CERT_HEADER);
    body.extend_from_slice(client_cert_body);
    handshake_message(HANDSHAKE_CERTIFICATE, &body)
}

struct HandshakeResult {
    client_random: [u8; 32],
    server_random: [u8; 32],
    master_secret: [u8; 48],
    cipher_suite: u16,
    key_len: usize,
    write_cipher: RecordCipher,
    read_cipher: RecordCipher,
    post_handshake_app_data: Vec<Vec<u8>>,
}

fn begin_handshake(
    device: &UsbDevice,
    rng: &mut impl RngCore,
    verbose: bool,
) -> Result<([u8; 32], ServerFlightInfo)> {
    let mut client_random = [0u8; 32];
    rng.fill_bytes(&mut client_random);
    let (client_hello_message, client_hello_record) = build_client_hello(&client_random, true)?;
    let client_hello_wire = wrap_handshake_transport(&client_hello_record)?;
    if verbose {
        println!(
            "  ClientHello wire ({} B): {}",
            client_hello_wire.len(),
            hex::encode(&client_hello_wire)
        );
    } else {
        let prefix = client_hello_wire.get(1..3).unwrap_or_default();
        println!(
            "  ClientHello: {} B (transport prefix 11 {:02x} {:02x})",
            client_hello_wire.len(),
            prefix.first().copied().unwrap_or(0),
            prefix.get(1).copied().unwrap_or(0)
        );
    }
    device
        .write_command(&client_hello_wire)
        .context("ClientHello write failed")?;

    let mut server_buf = vec![0u8; 256];
    let n = device
        .read_reply(&mut server_buf)
        .context("server handshake flight read failed")?;
    let server_flight = server_buf
        .get(..n)
        .context("server handshake flight length exceeds buffer")?;
    if verbose {
        println!("  server flight ({} B): {}", n, hex::encode(server_flight));
    } else {
        println!("  server flight: {n} B");
    }
    let info = process_server_flight(server_flight, &client_hello_message)
        .context("failed to process server handshake flight")?;
    println!(
        "  ServerHello: cipher suite 0x{:04x} (key_len {}), server_random {}",
        info.cipher_suite,
        info.key_len,
        hex::encode(info.server_random)
    );
    Ok((client_random, info))
}

fn finish_handshake(
    device: &UsbDevice,
    keys: &KeyMaterial,
    expected_server_finished: &[u8; 36],
    verbose: bool,
) -> Result<(RecordCipher, Vec<Vec<u8>>)> {
    let mut flight2_buf = vec![0u8; 512];
    let n2 = device
        .read_reply(&mut flight2_buf)
        .context("server flight2 read failed")?;
    let server_flight2 = flight2_buf
        .get(..n2)
        .context("server flight2 length exceeds buffer")?;
    if verbose {
        println!(
            "  server flight2 ({} B): {}",
            n2,
            hex::encode(server_flight2)
        );
    } else {
        println!("  server flight2: {n2} B");
    }

    let mut read_cipher = RecordCipher::inactive();
    let mut activated = false;
    let mut server_finished_verified = false;
    let mut post_handshake_app_data = Vec::new();
    for record in split_records(server_flight2).context("failed to split server flight2")? {
        match record.typ {
            RECORD_CHANGE_CIPHER_SPEC => {
                ensure!(!activated, "duplicate ChangeCipherSpec in server flight2");
                ensure!(
                    record.payload == [0x01],
                    "unexpected ChangeCipherSpec payload {}",
                    hex::encode(record.payload)
                );
                read_cipher = RecordCipher::activate(
                    keys.server_key.clone(),
                    keys.server_mac,
                    keys.server_iv,
                )?;
                activated = true;
            }
            RECORD_HANDSHAKE => {
                ensure!(
                    activated,
                    "encrypted server Finished arrived before ChangeCipherSpec"
                );
                let opened = read_cipher
                    .open(record.raw)
                    .context("server Finished record open failed")?;
                ensure!(
                    opened.payload.len() == 40,
                    "unexpected server Finished message length {}",
                    opened.payload.len()
                );
                let finished_header = opened.payload.get(..4).unwrap_or_default();
                let Some(&[message_type, len_hi, len_mid, len_lo]) =
                    opened.payload.get(..4)
                else {
                    bail!("unexpected server Finished header {}", hex::encode(finished_header));
                };
                ensure!(
                    message_type == HANDSHAKE_FINISHED
                        && [len_hi, len_mid, len_lo] == [0x00, 0x00, 0x24],
                    "unexpected server Finished header {}",
                    hex::encode(finished_header)
                );
                let verify_data = opened
                    .payload
                    .get(4..40)
                    .context("unexpected server Finished header length")?;
                ensure!(
                    verify_data == expected_server_finished.as_slice(),
                    "server Finished verify_data mismatch"
                );
                server_finished_verified = true;
            }
            RECORD_APPLICATION_DATA => {
                ensure!(
                    activated,
                    "encrypted app-data arrived before ChangeCipherSpec"
                );
                let opened = read_cipher
                    .open(record.raw)
                    .context("post-handshake app-data record open failed")?;
                post_handshake_app_data.push(opened.payload);
            }
            RECORD_ALERT => {
                bail!("server sent TLS alert: {}", hex::encode(record.payload));
            }
            other => bail!("unexpected record type 0x{other:02x} in server flight2"),
        }
    }
    ensure!(activated, "server flight2 missing ChangeCipherSpec");
    ensure!(
        server_finished_verified,
        "server flight2 missing valid Finished message"
    );
    println!(
        "  server Finished verified strictly ({} post-handshake app-data record(s))",
        post_handshake_app_data.len()
    );
    Ok((read_cipher, post_handshake_app_data))
}

fn perform_handshake(
    device: &UsbDevice,
    storage: &SpiStorage,
    client_key: &ClientPrivateKey,
    verbose: bool,
) -> Result<HandshakeResult> {
    let server_modulus = storage.require(0x0a, 0x100)?;
    let server_signature = storage.require(0x0b, 0x100)?;
    let client_cert = storage.require(0x0c, 0x100)?;
    println!(
        "  storage keys: server_modulus={} B, server_signature={} B, client_cert={} B, client_key=decrypted",
        server_modulus.len(),
        server_signature.len(),
        client_cert.len()
    );
    println!(
        "  note: server certificate signature validation (gSSPubKeyList) is skipped for bring-up"
    );

    let mut rng = rand::thread_rng();
    let (client_random, info) = begin_handshake(device, &mut rng, verbose)?;

    let mut premaster = [0u8; 48];
    premaster[0] = 0x03;
    premaster[1] = 0x00;
    rng.fill_bytes(&mut premaster[2..]);
    let master = master_secret(&premaster, &client_random, &info.server_random);
    let block = key_block(&master, &info.server_random, &client_random, info.key_len)?;
    let keys = KeyMaterial::from_key_block(&block, info.key_len)?;

    let cert_message = build_certificate_message(client_cert)?;
    let mut transcript = info.transcript;
    transcript.extend_from_slice(&cert_message);

    let encrypted_premaster = rsa_public_encrypt(server_modulus, &premaster, &mut rng)
        .context("RSA PKCS#1 v1.5 ClientKeyExchange encryption failed")?;
    let cke_message = handshake_message(HANDSHAKE_CLIENT_KEY_EXCHANGE, &encrypted_premaster)?;
    transcript.extend_from_slice(&cke_message);

    let cv_digest = hs_hash_finish(&transcript, &master, 0);
    let cv_signature = client_key
        .sign_raw_digest(&cv_digest)
        .context("CertificateVerify RSA signing failed")?;
    let cv_message = handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &cv_signature)?;
    transcript.extend_from_slice(&cv_message);
    if verbose {
        println!("  CertificateVerify digest: {}", hex::encode(cv_digest));
    }

    let client_finished = hs_hash_finish(&transcript, &master, LABEL_CLIENT_FINISHED);
    let expected_server_finished = hs_hash_finish(&transcript, &master, LABEL_SERVER_FINISHED);
    if verbose {
        println!(
            "  client Finished verify_data: {}",
            hex::encode(client_finished)
        );
        println!(
            "  expected server Finished  : {}",
            hex::encode(expected_server_finished)
        );
    }

    let mut flight_body = Vec::new();
    let flight_handshake = plaintext_record(
        RECORD_HANDSHAKE,
        &[cert_message, cke_message, cv_message].concat(),
    )?;
    flight_body.extend_from_slice(&flight_handshake);
    flight_body.extend_from_slice(&plaintext_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01])?);

    let mut write_cipher = RecordCipher::activate(
        keys.client_key.clone(),
        keys.client_mac,
        keys.client_iv,
    )?;
    let finished_message = handshake_message(HANDSHAKE_FINISHED, &client_finished)?;
    let finished_record = write_cipher.seal(RECORD_HANDSHAKE, &finished_message)?;
    flight_body.extend_from_slice(&finished_record);

    let client_flight = wrap_handshake_transport(&flight_body)?;
    let client_prefix = client_flight.get(1..3).unwrap_or_default();
    println!(
        "  client flight: {} B (transport prefix 11 {:02x} {:02x}, handshake {} B, CCS, Finished {} B)",
        client_flight.len(),
        client_prefix.first().copied().unwrap_or(0),
        client_prefix.get(1).copied().unwrap_or(0),
        flight_handshake.len(),
        finished_record.len()
    );
    device
        .write_command(&client_flight)
        .context("client handshake flight write failed")?;

    let (read_cipher, post_handshake_app_data) = finish_handshake(
        device,
        &keys,
        &expected_server_finished,
        verbose,
    )?;

    Ok(HandshakeResult {
        client_random,
        server_random: info.server_random,
        master_secret: master,
        cipher_suite: info.cipher_suite,
        key_len: info.key_len,
        write_cipher,
        read_cipher,
        post_handshake_app_data,
    })
}

/// Inputs for [`initialize`].
pub struct InitOptions {
    pub vendor_id: u16,
    pub profile: DeviceProfile,
    pub bus: Option<u8>,
    pub address: Option<u8>,
    pub patch1: Vec<u8>,
    pub patch2: Vec<u8>,
    pub verbose: bool,
}

/// Initialized sensor with an established RSA TLS tunnel, reusable by later
/// capture milestones.
#[allow(dead_code)]
pub struct Session {
    pub device: UsbDevice,
    pub profile: DeviceProfile,
    pub version: VersionInfo,
    pub raw_version_reply: Vec<u8>,
    pub start_info: Vec<u8>,
    pub spi128: Vec<u8>,
    pub spi_storage: SpiStorage,
    pub client_random: [u8; 32],
    pub server_random: [u8; 32],
    pub master_secret: [u8; 48],
    pub cipher_suite: u16,
    pub key_len: usize,
    pub write_cipher: RecordCipher,
    pub read_cipher: RecordCipher,
    pub post_handshake_app_data: Vec<Vec<u8>>,
}

impl Session {
    /// Send one TLS application-data record on EP `0x01` (used by capture).
    pub fn send_app_data(&mut self, payload: &[u8]) -> Result<()> {
        let record = self.write_cipher.seal(RECORD_APPLICATION_DATA, payload)?;
        self.device.write_command(&record)?;
        Ok(())
    }

    /// Read one encrypted TLS app-data reply from EP `0x81`, decrypt it with
    /// the chained read cipher and return the concatenated payload bytes.
    pub fn receive_app_data(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; crate::crypto::MAX_RECORD_LEN + 5];
        let n = self
            .device
            .read_reply(&mut buf)
            .context("TLS app-data reply read failed")?;
        let raw = buf
            .get(..n)
            .context("TLS app-data reply length exceeds buffer")?;
        let mut payload = Vec::new();
        for record in split_records(raw).context("failed to split TLS app-data reply")? {
            match record.typ {
                RECORD_APPLICATION_DATA => {
                    let opened = self
                        .read_cipher
                        .open(record.raw)
                        .context("failed to open sensor TLS app-data record")?;
                    payload.extend_from_slice(&opened.payload);
                }
                RECORD_CHANGE_CIPHER_SPEC => {}
                RECORD_ALERT => {
                    bail!("sensor sent TLS alert: {}", hex::encode(record.payload));
                }
                other => bail!("unexpected TLS record type 0x{other:02x} in app-data reply"),
            }
        }
        ensure!(
            !payload.is_empty(),
            "sensor TLS reply contained no application-data payload"
        );
        Ok(payload)
    }
}

fn open_sensor(options: &InitOptions) -> Result<UsbDevice> {
    println!("[init 1/9] opening USB device");
    let device = UsbDevice::open(
        options.vendor_id,
        options.profile.product_id,
        options.bus,
        options.address,
    )
    .context("failed to open sensor")?;
    let summary = device.summary();
    println!(
        "  opened {:04x}:{:04x} at bus {:03} address {:03} (port path {})",
        summary.vendor_id,
        summary.product_id,
        summary.bus,
        summary.address,
        summary.port_path()
    );
    Ok(device)
}

fn download_patch1_and_probe(
    device: &UsbDevice,
    patch1: &[u8],
    verbose: bool,
) -> Result<Vec<u8>> {
    println!("[init 2/9] GetVersion (plaintext 0x01)");
    let (_raw_version_reply, version) = get_version(device, "initial", verbose)?;
    ensure!(
        version.passes_first_time_fw_check(),
        "unexpected firmware {} (target 0x{:02x}, major {}, minor 0x{:02x}); expected 4.60 ROM",
        version.firmware_version_string(),
        version.target,
        version.fw_major,
        version.fw_minor
    );
    ensure!(
        version.firmware_word() == 0x3c04,
        "unsupported firmware word 0x{:04x}; expected 0x3c04",
        version.firmware_word()
    );
    println!(
        "  firmware {}, serial {}, security bytes {}, ver[0x18]=0x{:02x} ({}), patch field 0x{:02x}",
        version.firmware_version_string(),
        version.serial_hex(),
        version.security_bytes_hex(),
        version.feature_byte,
        version.security_mode(),
        version.patch
    );

    println!("[init 3/9] GetStartInfo (0x19)");
    device
        .write_command(&[0x19])
        .context("GetStartInfo write failed")?;
    let mut start_buf = vec![0u8; 256];
    let start_len = device
        .read_reply(&mut start_buf)
        .context("GetStartInfo reply failed")?;
    let start_info = start_buf
        .get(..start_len)
        .context("GetStartInfo reply length exceeds buffer")?
        .to_vec();
    ensure_status_ok(&start_info, "GetStartInfo")?;
    ensure!(
        start_info.len() >= 2,
        "GetStartInfo reply too short: {} bytes",
        start_info.len()
    );
    println!(
        "  GetStartInfo reply: {} bytes (payload {} B)",
        start_info.len(),
        start_info.len().saturating_sub(2)
    );
    if verbose {
        println!("  start info raw: {}", hex::encode(&start_info));
    }

    println!("[init 4/9] patch1 download ({} bytes)", patch1.len());
    device
        .write_command(patch1)
        .context("patch1 write failed")?;
    let mut reply_buf = vec![0u8; 256];
    let patch1_reply_len = device
        .read_reply(&mut reply_buf)
        .context("patch1 reply failed")?;
    let patch1_reply = reply_buf
        .get(..patch1_reply_len)
        .context("patch1 reply length exceeds buffer")?
        .to_vec();
    ensure_status_ok(&patch1_reply, "patch1")?;
    if verbose {
        println!("  patch1 reply: {}", hex::encode(&patch1_reply));
    }

    println!("[init 5/9] GetVersion after patch1 (expect ver[0x18] == 0x15)");
    let (_, version_after_patch1) = get_version(device, "after patch1", verbose)?;
    ensure!(
        version_after_patch1.feature_byte == 0x15,
        "ver[0x18] after patch1 is 0x{:02x}, expected 0x15 (RSA mode)",
        version_after_patch1.feature_byte
    );
    println!(
        "  ver[0x18]=0x{:02x} ({}); patch field 0x{:02x}",
        version_after_patch1.feature_byte,
        version_after_patch1.security_mode(),
        version_after_patch1.patch
    );
    Ok(start_info)
}

fn load_spi_and_client_key(
    device: &UsbDevice,
    verbose: bool,
) -> Result<(Vec<u8>, SpiStorage, ClientPrivateKey)> {
    println!("[init 6/9] SPI read #1: 0x1f arg2=1 field=0x80 (128 bytes)");
    let spi128_cmd = build_spi_read_command(1, 0x80, &[0x9f])?;
    if verbose {
        println!(
            "  SPI cmd1 ({} B): {}",
            spi128_cmd.len(),
            hex::encode(&spi128_cmd)
        );
    }
    device
        .write_command(&spi128_cmd)
        .context("SPI read #1 command failed")?;
    let mut status_buf = vec![0u8; 16];
    let status_len = device
        .read_reply(&mut status_buf)
        .context("SPI read #1 status reply failed")?;
    let status_reply = status_buf
        .get(..status_len)
        .context("SPI read #1 status length exceeds buffer")?;
    ensure_status_ok(status_reply, "SPI read #1")?;
    let spi128 = device
        .read_fp_exact(128)
        .context("SPI read #1 EP 0x82 failed")?;
    println!(
        "  SPI128 received: {} bytes (first bytes {})",
        spi128.len(),
        hex::encode(spi128.get(..spi128.len().min(8)).unwrap_or_default())
    );
    // The vendor init work-item paces consecutive SPI bulk reads (~12 ms in
    // the live trace); issuing 0x1f back-to-back stalls EP 0x81.
    std::thread::sleep(std::time::Duration::from_millis(20));

    println!("[init 7/9] SPI read #2: 0x1f arg2=5 field=0x1000 (4096 bytes) + EAT parse");
    let spi4096_command = build_spi_read_command(5, 0x1000, &[0x0b, 0x00, 0x10, 0x00, 0x00])?;
    if verbose {
        println!(
            "  SPI cmd2 ({} B): {}",
            spi4096_command.len(),
            hex::encode(&spi4096_command)
        );
    }
    device
        .write_command(&spi4096_command)
        .context("SPI read #2 command failed")?;
    let status_len = device
        .read_reply(&mut status_buf)
        .context("SPI read #2 status reply failed")?;
    let status_reply = status_buf
        .get(..status_len)
        .context("SPI read #2 status length exceeds buffer")?;
    ensure_status_ok(status_reply, "SPI read #2")?;
    let spi4096 = device
        .read_fp_exact(4096)
        .context("SPI read #2 EP 0x82 failed")?;
    let storage = SpiStorage::parse_eat(&spi4096).context("failed to parse SPI EAT")?;
    println!("  EAT entries:");
    for entry in &storage.entries {
        println!(
            "    id 0x{:02x}: offset 0x{:08x}, length 0x{:08x}, captured {} B",
            entry.id,
            entry.offset,
            entry.length,
            entry.data.as_ref().map_or(0, Vec::len)
        );
    }
    let partition_d = storage.require(0x0d, 6 + 16 + 16)?.to_vec();
    let client_key_plaintext =
        decrypt_partition_d(&partition_d).context("failed to decrypt SPI partition 0xd")?;
    let client_key = ClientPrivateKey::from_decrypted_blob(&client_key_plaintext)
        .context("failed to parse client RSA private key from partition 0xd")?;
    println!(
        "  partition 0xd: CRC32 OK, decrypted {} bytes, client RSA key p*q==n OK",
        client_key_plaintext.len()
    );
    Ok((spi128, storage, client_key))
}

/// Execute the cold-init sequence and mutual RSA TLS handshake.
pub fn initialize(options: &InitOptions) -> Result<Session> {
    validate_patch_image(&options.patch1, PATCH1_EXPECTED_LEN, "patch1.bin")?;
    validate_patch_image(&options.patch2, PATCH2_EXPECTED_LEN, "patch2.bin")?;
    let verbose = options.verbose;
    if verbose {
        println!("device profile: {}", options.profile.describe());
    }

    let device = open_sensor(options)?;
    let start_info = download_patch1_and_probe(&device, &options.patch1, verbose)?;
    let (spi128, storage, client_key) = load_spi_and_client_key(&device, verbose)?;
    storage.require(0x0a, 0x100)?;
    storage.require(0x0b, 0x100)?;
    storage.require(0x0c, 0x100)?;

    println!(
        "[init 8/9] patch2 download ({} bytes)",
        options.patch2.len()
    );
    device
        .write_command(&options.patch2)
        .context("patch2 write failed")?;
    let mut reply_buf = vec![0u8; 256];
    let patch2_reply_len = device
        .read_reply(&mut reply_buf)
        .context("patch2 reply failed")?;
    let patch2_reply = reply_buf
        .get(..patch2_reply_len)
        .context("patch2 reply length exceeds buffer")?
        .to_vec();
    ensure_status_ok(&patch2_reply, "patch2")?;
    let patch2_parsed =
        protocol::parse_reply(&patch2_reply).context("patch2 reply parse failed")?;
    println!(
        "  patch2 reply: {} bytes, status OK, payload {} B ({})",
        patch2_reply.len(),
        patch2_parsed.payload.len(),
        hex::encode(patch2_parsed.payload)
    );
    let (raw_after_patch2, version_after_patch2) = get_version(&device, "after patch2", verbose)?;
    ensure!(
        raw_after_patch2.get(17) == Some(&0x07) && raw_after_patch2.get(37) == Some(&0x15),
        "unexpected GetVersion after patch2: raw[17]=0x{:02x} (expected 0x07), raw[37]=0x{:02x} (expected 0x15)",
        raw_after_patch2.get(17).copied().unwrap_or(0),
        raw_after_patch2.get(37).copied().unwrap_or(0)
    );
    println!(
        "  after patch2: raw[17]=0x{:02x}, raw[37]=0x{:02x}, firmware {}, patch 0x{:02x}",
        raw_after_patch2.get(17).copied().unwrap_or(0),
        raw_after_patch2.get(37).copied().unwrap_or(0),
        version_after_patch2.firmware_version_string(),
        version_after_patch2.patch
    );

    println!("[init 9/9] mutual RSA TLS handshake");
    let handshake = perform_handshake(&device, &storage, &client_key, verbose)?;

    println!("[init] complete: RSA TLS session established (suite 0x{:04x}, key_len {}, server Finished verified)", handshake.cipher_suite, handshake.key_len);
    Ok(Session {
        device,
        profile: options.profile,
        version: version_after_patch2,
        raw_version_reply: raw_after_patch2,
        start_info,
        spi128,
        spi_storage: storage,
        client_random: handshake.client_random,
        server_random: handshake.server_random,
        master_secret: handshake.master_secret,
        cipher_suite: handshake.cipher_suite,
        key_len: handshake.key_len,
        write_cipher: handshake.write_cipher,
        read_cipher: handshake.read_cipher,
        post_handshake_app_data: handshake.post_handshake_app_data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(buf: &mut [u8], offset: usize, data: &[u8]) {
        if let Some(end) = offset.checked_add(data.len()) {
            if let Some(dst) = buf.get_mut(offset..end) {
                dst.copy_from_slice(data);
            }
        }
    }

    fn put_byte(buf: &mut [u8], offset: usize, value: u8) {
        if let Some(slot) = buf.get_mut(offset) {
            *slot = value;
        }
    }

    #[test]
    fn builds_exact_spi_read_commands() -> anyhow::Result<()> {
        let cmd1 = build_spi_read_command(1, 0x80, &[0x9f])?;
        assert_eq!(cmd1.len(), 116);
        assert_eq!(
            cmd1.get(..9).map(hex::encode),
            Some("1f0100000080000000".to_string())
        );
        assert_eq!(cmd1.get(115), Some(&0x9f));
        assert!(cmd1
            .get(9..115)
            .is_some_and(|slice| slice.iter().all(|&b| b == 0)));

        let cmd2 = build_spi_read_command(5, 0x1000, &[0x0b, 0x00, 0x10, 0x00, 0x00])?;
        assert_eq!(cmd2.len(), 120);
        assert_eq!(
            cmd2.get(..9).map(hex::encode),
            Some("1f0500000000100000".to_string())
        );
        assert_eq!(
            cmd2.get(115..120),
            Some([0x0b, 0x00, 0x10, 0x00, 0x00].as_slice())
        );
        assert!(cmd2
            .get(9..115)
            .is_some_and(|slice| slice.iter().all(|&b| b == 0)));

        assert!(build_spi_read_command(2, 0, &[0]).is_err());
        Ok(())
    }

    #[test]
    fn parses_eat_records_and_extracts_dump_slices() -> anyhow::Result<()> {
        let mut dump = vec![0u8; 4096];
        put(&mut dump, 0, b"EAT\"");
        let records = [
            (0x0du8, 0x1100u32, 0x4b6u32),
            (0x0cu8, 0x15b6u32, 0x100u32),
            (0x0au8, 0x16b6u32, 0x100u32),
            (0x0bu8, 0x17b6u32, 0x100u32),
        ];
        let mut cursor = 0x0e;
        for (id, offset, length) in records {
            put_byte(&mut dump, cursor, id);
            put(&mut dump, cursor.saturating_add(1), &offset.to_le_bytes());
            put(&mut dump, cursor.saturating_add(5), &length.to_le_bytes());
            put_byte(&mut dump, cursor.saturating_add(9), 0xff);
            cursor = cursor.saturating_add(10);
        }
        put_byte(&mut dump, cursor, 0xff);
        let storage = SpiStorage::parse_eat(&dump)?;
        assert_eq!(storage.entries.len(), 4);
        assert_eq!(storage.require(0x0d, 0x4b6)?.len(), 0x4b6);
        assert_eq!(
            storage
                .get(0x0c)
                .ok_or_else(|| anyhow!("missing EAT item 0x0c"))?
                .len(),
            0x100
        );
        assert!(storage.get(0x0a).is_some());
        assert!(storage.require(0x0f, 1).is_err());

        let mut bad = dump.clone();
        put_byte(&mut bad, 0, 0);
        assert!(SpiStorage::parse_eat(&bad).is_err());
        Ok(())
    }

    #[test]
    fn builds_client_hello_and_handshake_headers() -> anyhow::Result<()> {
        let random = [0x11u8; 32];
        let (message, record) = build_client_hello(&random, true)?;
        assert_eq!(message.len(), 55);
        assert_eq!(
            message.get(..7).map(hex::encode),
            Some("01000033030011".to_string())
        );
        assert_eq!(record.len(), 60);
        assert_eq!(
            record.get(..5).map(hex::encode),
            Some("1603000037".to_string())
        );
        assert_eq!(record.get(5..), Some(message.as_slice()));
        let wire = wrap_handshake_transport(&record)?;
        assert_eq!(
            wire.get(..3).map(hex::encode),
            Some("113c00".to_string())
        );

        let cert = build_certificate_message(&[0x22u8; 0x100])?;
        assert_eq!(cert.len(), 274);
        assert_eq!(
            cert.get(..4).map(hex::encode),
            Some("0b00010e".to_string())
        );
        assert_eq!(
            cert.get(4..18),
            Some(
                [0x00, 0x01, 0x15, 0x00, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00]
                    .as_slice()
            )
        );

        let cke = handshake_message(HANDSHAKE_CLIENT_KEY_EXCHANGE, &[0x33u8; 256])?;
        assert_eq!(cke.len(), 260);
        assert_eq!(
            cke.get(..4).map(hex::encode),
            Some("10000100".to_string())
        );
        let cv = handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &[0x44u8; 256])?;
        assert_eq!(cv.len(), 260);
        assert_eq!(
            cv.get(..4).map(hex::encode),
            Some("0f000100".to_string())
        );
        Ok(())
    }

    #[test]
    fn parses_server_flight_and_transcript() -> anyhow::Result<()> {
        let client_random = [0x55u8; 32];
        let (hello_message, _) = build_client_hello(&client_random, true)?;
        let server_random = [0x66u8; 32];

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x00]);
        sh_body.extend_from_slice(&server_random);
        sh_body.push(7);
        sh_body.extend_from_slice(b"FALCSSL");
        sh_body.extend_from_slice(&0x0044u16.to_be_bytes());
        sh_body.push(0);
        let sh = handshake_message(HANDSHAKE_SERVER_HELLO, &sh_body)?;
        let cr = handshake_message(HANDSHAKE_CERTIFICATE_REQUEST, &[1, 1, 0, 0])?;
        let shd = handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[])?;
        let mut stream = Vec::new();
        stream.extend_from_slice(&sh);
        stream.extend_from_slice(&cr);
        stream.extend_from_slice(&shd);
        let record = plaintext_record(RECORD_HANDSHAKE, &stream)?;

        let info = process_server_flight(&record, &hello_message)?;
        assert_eq!(info.server_random, server_random);
        assert_eq!(info.cipher_suite, 0x0044);
        assert_eq!(info.key_len, 32);
        assert_eq!(info.transcript.len(), hello_message.len() + stream.len());
        Ok(())
    }
}
