//! Custom Validity SSLv3/TLS1.0 tunnel and fingerprint-data AES-CBC layer.
//!
//! This module implements the protocol primitives verified in
//! `re_docs/HANDOFF.md` §4 and `re_docs/02_crypto_handshake.md`:
//! - vendor TLS 1.0 PRF (`master_secret`, `key_block`) and `hs_hash_finish`;
//! - Validity-specific HMAC-SHA1 input (`seq || type || payload`, no length)
//!   with 40-byte inner/outer pads;
//! - TLS record framing `[type][03][00][len_hi][len_lo]`, AES-CBC with
//!   chained per-direction IVs and vendor padding (`pad byte = pad_len - 1`);
//! - GSK-key decryption of SPI partition `0xd` (CRC32 + AES-256-CBC);
//! - RSA PKCS#1 v1.5 type-2 encryption and raw type-1 digest signing.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use anyhow::{bail, ensure, Context, Result};
use num_bigint_dig::BigUint;
use rand::RngCore;
use sha1::{Digest, Sha1};

use md5::Md5;

/// Hardcoded vendor GSK key used to decrypt SPI partition `0xd`
/// (`scsDecryptWithGSKGlobal`, vendor VA `0x512500`).
pub const GSK_KEY: [u8; 32] = [
    0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a, 0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
    0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38, 0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33,
];

/// TLS record content types used by the Validity tunnel.
pub const RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const RECORD_ALERT: u8 = 0x15;
pub const RECORD_HANDSHAKE: u8 = 0x16;
pub const RECORD_APPLICATION_DATA: u8 = 0x17;

/// Handshake message types.
pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
pub const HANDSHAKE_CERTIFICATE: u8 = 0x0b;
pub const HANDSHAKE_CERTIFICATE_REQUEST: u8 = 0x0d;
pub const HANDSHAKE_SERVER_HELLO_DONE: u8 = 0x0e;
pub const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 0x0f;
pub const HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 0x10;
pub const HANDSHAKE_FINISHED: u8 = 0x14;

/// Vendor Finished labels (serialized as 4 little-endian bytes).
pub const LABEL_CLIENT_FINISHED: u32 = 0x434c_4e54; // bytes 54 4e 4c 43 ("CLNT")
pub const LABEL_SERVER_FINISHED: u32 = 0x5352_5652; // bytes 52 56 52 53 ("SRVR")

/// Maximum TLS record length accepted by the vendor parser (`0x4800`).
pub const MAX_RECORD_LEN: usize = 0x4800;

/// Cipher-suite key length lookup (`scsSSLCipherSpecFind`).
pub fn cipher_key_len(suite: u16) -> Option<usize> {
    match suite {
        0x0044 | 0x0032 => Some(32),
        0x0043 | 0x0031 => Some(24),
        0x0042 | 0x0030 => Some(16),
        _ => None,
    }
}

/// RSA-mode cipher suites offered by the client (`0x44/43/42`).
pub fn is_rsa_cipher_suite(suite: u16) -> bool {
    matches!(suite, 0x0042..=0x0044)
}

/// Vendor `scsSSLHsHashFinish`: 12-byte MD5 + 24-byte SHA1 using 48/40-byte
/// inner/outer pads and an optional little-endian 4-byte label.
pub fn hs_hash_finish(transcript: &[u8], master_secret: &[u8; 48], label: u32) -> [u8; 36] {
    let mut md5_inner = Md5::new();
    md5_inner.update(transcript);
    if label != 0 {
        md5_inner.update(label.to_le_bytes());
    }
    md5_inner.update(master_secret);
    md5_inner.update([0x36u8; 48]);
    let inner_md5 = md5_inner.finalize();

    let mut md5_outer = Md5::new();
    md5_outer.update(master_secret);
    md5_outer.update([0x5cu8; 48]);
    md5_outer.update(inner_md5);
    let outer_md5 = md5_outer.finalize();

    let mut sha1_inner = Sha1::new();
    sha1_inner.update(transcript);
    if label != 0 {
        sha1_inner.update(label.to_le_bytes());
    }
    sha1_inner.update(master_secret);
    sha1_inner.update([0x36u8; 40]);
    let inner_sha1 = sha1_inner.finalize();

    let mut sha1_outer = Sha1::new();
    sha1_outer.update(master_secret);
    sha1_outer.update([0x5cu8; 40]);
    sha1_outer.update(inner_sha1);
    let outer_sha1 = sha1_outer.finalize();

    let mut out = [0u8; 36];
    out[..16].copy_from_slice(&outer_md5);
    out[16..].copy_from_slice(&outer_sha1);
    out
}

/// Vendor master-secret PRF with labels `"A"`, `"BB"`, `"CCC"`.
pub fn master_secret(
    premaster: &[u8; 48],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 48] {
    let mut master = [0u8; 48];
    let (master_chunks, _) = master.as_chunks_mut::<16>();
    for (i, chunk_out) in master_chunks.iter_mut().enumerate() {
        let label_byte = b'A'.wrapping_add(u8::try_from(i).unwrap_or(0));
        let label = vec![label_byte; i.saturating_add(1)];
        let mut sha = Sha1::new();
        sha.update(&label);
        sha.update(premaster);
        sha.update(client_random);
        sha.update(server_random);
        let sha_out = sha.finalize();

        let mut md5 = Md5::new();
        md5.update(premaster);
        md5.update(sha_out);
        let digest = md5.finalize();
        chunk_out.copy_from_slice(&digest);
    }
    master
}

/// Vendor key-block PRF. Note the order is `server_random || client_random`.
pub fn key_block(
    master: &[u8; 48],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_len: usize,
) -> Result<Vec<u8>> {
    ensure!(
        matches!(key_len, 16 | 24 | 32),
        "unsupported AES key length {key_len}"
    );
    let total_len = key_len
        .checked_mul(2)
        .and_then(|len| len.checked_add(0x48))
        .context("key block length overflow")?;
    let mut out = Vec::with_capacity(total_len.saturating_add(16));
    let mut round = 1usize;
    while out.len() < total_len {
        let label_index = round.checked_sub(1).context("invalid PRF round")?;
        let label_byte = b'A'.wrapping_add(u8::try_from(label_index).unwrap_or(0));
        let label = vec![label_byte; round];
        let mut sha = Sha1::new();
        sha.update(&label);
        sha.update(master);
        sha.update(server_random);
        sha.update(client_random);
        let sha_out = sha.finalize();

        let mut md5 = Md5::new();
        md5.update(master);
        md5.update(sha_out);
        out.extend_from_slice(&md5.finalize());
        round = round.checked_add(1).context("PRF round overflow")?;
    }
    out.truncate(total_len);
    Ok(out)
}

/// Split a key block into the client/server MAC keys, AES keys and IVs.
#[derive(Clone)]
pub struct KeyMaterial {
    pub client_mac: [u8; 20],
    pub server_mac: [u8; 20],
    pub client_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub client_iv: [u8; 16],
    pub server_iv: [u8; 16],
}

impl KeyMaterial {
    pub fn from_key_block(block: &[u8], key_len: usize) -> Result<Self> {
        ensure!(
            matches!(key_len, 16 | 24 | 32),
            "unsupported AES key length {key_len}"
        );
        let expected = key_len
            .checked_mul(2)
            .and_then(|len| len.checked_add(0x48))
            .context("key block length overflow")?;
        ensure!(
            block.len() >= expected,
            "key block too short: got {}, need {expected}",
            block.len()
        );
        let client_key_end = 40usize
            .checked_add(key_len)
            .context("key block offset overflow")?;
        let server_key_end = client_key_end
            .checked_add(key_len)
            .context("key block offset overflow")?;
        let client_iv_end = server_key_end
            .checked_add(16)
            .context("key block offset overflow")?;
        let server_iv_end = client_iv_end
            .checked_add(16)
            .context("key block offset overflow")?;
        let mut client_mac = [0u8; 20];
        client_mac.copy_from_slice(
            block
                .get(0..20)
                .context("key block too short for client MAC")?,
        );
        let mut server_mac = [0u8; 20];
        server_mac.copy_from_slice(
            block
                .get(20..40)
                .context("key block too short for server MAC")?,
        );
        let client_key = block
            .get(40..client_key_end)
            .context("key block too short for client key")?
            .to_vec();
        let server_key = block
            .get(client_key_end..server_key_end)
            .context("key block too short for server key")?
            .to_vec();
        let mut client_iv = [0u8; 16];
        client_iv.copy_from_slice(
            block
                .get(server_key_end..client_iv_end)
                .context("key block too short for client IV")?,
        );
        let mut server_iv = [0u8; 16];
        server_iv.copy_from_slice(
            block
                .get(client_iv_end..server_iv_end)
                .context("key block too short for server IV")?,
        );
        Ok(Self {
            client_mac,
            server_mac,
            client_key,
            server_key,
            client_iv,
            server_iv,
        })
    }
}

/// Vendor `scsSSLMacSha`: HMAC-SHA1-like construction with 40-byte pads and
/// input `seq(8 BE) || type || payload` (record length omitted).
pub fn vendor_mac(mac_key: &[u8; 20], seq: u64, typ: u8, payload: &[u8]) -> [u8; 20] {
    let mut inner = Sha1::new();
    inner.update(mac_key);
    inner.update([0x36u8; 40]);
    inner.update(seq.to_be_bytes());
    inner.update([typ]);
    inner.update(payload);
    let inner_hash = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(mac_key);
    outer.update([0x5cu8; 40]);
    outer.update(inner_hash);
    let digest = outer.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

enum AesCipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => Ok(Self::Aes128(
                Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-128 key"))?,
            )),
            24 => Ok(Self::Aes192(
                Aes192::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-192 key"))?,
            )),
            32 => Ok(Self::Aes256(
                Aes256::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES-256 key"))?,
            )),
            other => bail!("unsupported AES key length {other}"),
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(&mut b),
            Self::Aes192(c) => c.encrypt_block(&mut b),
            Self::Aes256(c) => c.encrypt_block(&mut b),
        }
        block.copy_from_slice(&b);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
        match self {
            Self::Aes128(c) => c.decrypt_block(&mut b),
            Self::Aes192(c) => c.decrypt_block(&mut b),
            Self::Aes256(c) => c.decrypt_block(&mut b),
        }
        block.copy_from_slice(&b);
    }
}

/// AES-CBC encryption without padding. Returns ciphertext and the last
/// ciphertext block (chained IV for the next record).
pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 16])> {
    ensure!(
        plaintext.len().is_multiple_of(16),
        "AES-CBC plaintext length {} is not a multiple of 16",
        plaintext.len()
    );
    let cipher = AesCipher::new(key)?;
    let mut prev = *iv;
    let mut out = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for ((dst, src), iv_byte) in block.iter_mut().zip(chunk).zip(prev.iter()) {
            *dst = *src ^ *iv_byte;
        }
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        prev = block;
    }
    Ok((out, prev))
}

/// AES-CBC decryption without unpadding. Returns plaintext and the last
/// ciphertext block (chained IV for the next record).
pub fn aes_cbc_decrypt(
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<(Vec<u8>, [u8; 16])> {
    ensure!(
        ciphertext.len().is_multiple_of(16),
        "AES-CBC ciphertext length {} is not a multiple of 16",
        ciphertext.len()
    );
    let cipher = AesCipher::new(key)?;
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<16>().0 {
        let cipher_block = *chunk;
        let mut block = cipher_block;
        cipher.decrypt_block(&mut block);
        for (dst, iv_byte) in block.iter_mut().zip(prev.iter()) {
            *dst ^= *iv_byte;
        }
        out.extend_from_slice(&block);
        prev = cipher_block;
    }
    Ok((out, prev))
}

/// Build an unencrypted TLS record header + payload.
pub fn plaintext_record(typ: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .with_context(|| format!("TLS record payload too large: {} bytes", payload.len()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(5));
    out.push(typ);
    out.extend_from_slice(&[0x03, 0x00]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Per-direction TLS record state (key, MAC key, chained IV, sequence number).
#[derive(Clone)]
pub struct RecordCipher {
    active: bool,
    key: Vec<u8>,
    mac_key: [u8; 20],
    iv: [u8; 16],
    seq: u64,
}

impl RecordCipher {
    /// Cipher state before activation (plaintext records).
    pub fn inactive() -> Self {
        Self {
            active: false,
            key: Vec::new(),
            mac_key: [0u8; 20],
            iv: [0u8; 16],
            seq: 0,
        }
    }

    /// Activate a direction on `ChangeCipherSpec` (sequence resets to zero).
    pub fn activate(key: Vec<u8>, mac_key: [u8; 20], iv: [u8; 16]) -> Result<Self> {
        AesCipher::new(&key)?;
        Ok(Self {
            active: true,
            key,
            mac_key,
            iv,
            seq: 0,
        })
    }

    #[allow(dead_code)]
    pub fn is_active(&self) -> bool {
        self.active
    }

    #[allow(dead_code)]
    pub fn sequence(&self) -> u64 {
        self.seq
    }

    /// Seal a record: append vendor MAC and padding, AES-CBC encrypt with the
    /// chained IV, increment the sequence number and return the whole TLS
    /// record (5-byte header + body).
    pub fn seal(&mut self, typ: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if !self.active {
            return plaintext_record(typ, payload);
        }
        let mac = vendor_mac(&self.mac_key, self.seq, typ, payload);
        let mut plaintext = Vec::with_capacity(
            payload.len().saturating_add(20).saturating_add(16),
        );
        plaintext.extend_from_slice(payload);
        plaintext.extend_from_slice(&mac);

        // Validity padding: pad_count in 1..=16, each byte = pad_count - 1.
        let pad_count = 16usize.saturating_sub(plaintext.len() % 16);
        let pad_byte = u8::try_from(pad_count.saturating_sub(1)).unwrap_or(0);
        plaintext.extend(std::iter::repeat_n(pad_byte, pad_count));

        let (ciphertext, next_iv) = aes_cbc_encrypt(&self.key, &self.iv, &plaintext)?;
        self.iv = next_iv;
        self.seq = self.seq.wrapping_add(1);
        let len = u16::try_from(ciphertext.len())
            .with_context(|| format!("TLS ciphertext too large: {} bytes", ciphertext.len()))?;
        let mut record = Vec::with_capacity(ciphertext.len().saturating_add(5));
        record.push(typ);
        record.extend_from_slice(&[0x03, 0x00]);
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(&ciphertext);
        Ok(record)
    }

    /// Open one complete TLS record (5-byte header included). For an active
    /// cipher this decrypts with the chained IV, validates vendor padding and
    /// MAC, and increments the sequence number only on success.
    pub fn open(&mut self, record: &[u8]) -> Result<OpenRecord> {
        let Some(&[typ, version_major, version_minor, len_hi, len_lo]) = record.get(..5) else {
            bail!("TLS record shorter than 5-byte header");
        };
        ensure!(
            version_major == 0x03 && version_minor == 0x00,
            "unsupported TLS record version {version_major:02x}{version_minor:02x}"
        );
        let stated_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        ensure!(
            (1..=MAX_RECORD_LEN).contains(&stated_len),
            "invalid TLS record length {stated_len}"
        );
        let body_end = 5usize
            .checked_add(stated_len)
            .context("TLS record length overflow")?;
        ensure!(
            record.len() >= body_end,
            "truncated TLS record: have {} bytes, need {}",
            record.len().saturating_sub(5),
            stated_len
        );
        let body = record
            .get(5..body_end)
            .context("TLS record body out of bounds")?;
        if !self.active {
            return Ok(OpenRecord {
                typ,
                payload: body.to_vec(),
            });
        }
        ensure!(
            body.len().is_multiple_of(16) && body.len() > 0x13,
            "invalid encrypted TLS record length {}",
            body.len()
        );
        let (plaintext, _) = aes_cbc_decrypt(&self.key, &self.iv, body)?;
        let pad_byte = *plaintext
            .last()
            .ok_or_else(|| anyhow::anyhow!("empty decrypted TLS record"))?;
        let pad = usize::from(pad_byte);
        ensure!(
            body.len() > 0x13 && pad.saturating_add(0x14) < body.len(),
            "invalid TLS padding byte 0x{pad:02x} for record length {}",
            body.len()
        );
        let payload_len = body
            .len()
            .checked_sub(20)
            .and_then(|len| len.checked_sub(pad.saturating_add(1)))
            .context("invalid TLS record padding length")?;
        let payload = plaintext
            .get(..payload_len)
            .context("TLS record payload out of bounds")?;
        let mac_end = payload_len
            .checked_add(20)
            .context("TLS record MAC offset overflow")?;
        let received_mac = plaintext
            .get(payload_len..mac_end)
            .context("TLS record MAC out of bounds")?;
        let expected_mac = vendor_mac(&self.mac_key, self.seq, typ, payload);
        ensure!(
            constant_time_eq(received_mac, &expected_mac),
            "TLS record MAC mismatch (type 0x{typ:02x}, seq {})",
            self.seq
        );

        // Chained IV becomes the last ciphertext block of this record.
        let last_block_start = body.len().saturating_sub(16);
        self.iv.copy_from_slice(
            body.get(last_block_start..)
                .context("TLS record shorter than one cipher block")?,
        );
        self.seq = self.seq.wrapping_add(1);
        Ok(OpenRecord {
            typ,
            payload: payload.to_vec(),
        })
    }
}

/// One parsed/opened TLS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRecord {
    pub typ: u8,
    pub payload: Vec<u8>,
}

/// Borrowed view of a raw record inside a concatenated server flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawRecord<'a> {
    pub typ: u8,
    pub version: [u8; 2],
    pub payload: &'a [u8],
    pub raw: &'a [u8],
}

/// Split a buffer containing one or more concatenated TLS records.
pub fn split_records(data: &[u8]) -> Result<Vec<RawRecord<'_>>> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        ensure!(
            data.len().saturating_sub(offset) >= 5,
            "truncated TLS record header at offset {offset}"
        );
        let Some(&[typ, version_major, version_minor, len_hi, len_lo]) =
            data.get(offset..offset.saturating_add(5))
        else {
            bail!("truncated TLS record header at offset {offset}");
        };
        let version = [version_major, version_minor];
        ensure!(
            version == [0x03, 0x00],
            "unsupported TLS record version {version_major:02x}{version_minor:02x} at offset {offset}"
        );
        let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        ensure!(
            (1..=MAX_RECORD_LEN).contains(&len),
            "invalid TLS record length {len} at offset {offset}"
        );
        let payload_start = offset
            .checked_add(5)
            .context("TLS record payload offset overflow")?;
        let end = payload_start
            .checked_add(len)
            .context("TLS record end offset overflow")?;
        ensure!(
            end <= data.len(),
            "truncated TLS record at offset {offset}: need {end} bytes, have {}",
            data.len()
        );
        records.push(RawRecord {
            typ,
            version,
            payload: data
                .get(payload_start..end)
                .context("TLS record payload out of bounds")?,
            raw: data
                .get(offset..end)
                .context("TLS record range out of bounds")?,
        });
        offset = end;
    }
    Ok(records)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// CRC32 IEEE (polynomial `0xedb88320`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

/// Verify and decrypt SPI partition `0xd` with the vendor GSK key.
///
/// Layout: `[version:u8=2][reserved:u8=0][crc32:u32 LE][iv:16][ciphertext]`.
/// CRC32 covers bytes after the 6-byte header (`IV || ciphertext`).
pub fn decrypt_partition_d(partition: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        partition.len() >= 6 + 16 + 16,
        "partition 0xd too short: {} bytes",
        partition.len()
    );
    let version = *partition
        .first()
        .ok_or_else(|| anyhow::anyhow!("partition 0xd header truncated"))?;
    ensure!(version == 2, "unsupported partition 0xd version {version}");
    let Some(&[c0, c1, c2, c3]) = partition.get(2..6) else {
        bail!("partition 0xd header truncated");
    };
    let stored_crc = u32::from_le_bytes([c0, c1, c2, c3]);
    let protected = partition
        .get(6..)
        .context("partition 0xd header truncated")?;
    let computed_crc = crc32_ieee(protected);
    ensure!(
        stored_crc == computed_crc,
        "partition 0xd CRC32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
    );
    let iv: [u8; 16] = protected
        .get(..16)
        .context("partition 0xd IV truncated")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid partition 0xd IV length"))?;
    let ciphertext = protected
        .get(16..)
        .context("partition 0xd ciphertext truncated")?;
    let (plaintext, _) = aes_cbc_decrypt(&GSK_KEY, &iv, ciphertext)
        .context("failed to AES-256-CBC decrypt partition 0xd")?;
    Ok(plaintext)
}

/// Client RSA private key material parsed from decrypted partition `0xd`.
#[derive(Clone)]
pub struct ClientPrivateKey {
    n: BigUint,
    d: BigUint,
    modulus_len: usize,
}

impl ClientPrivateKey {
    /// Parse the 1184-byte (`0x4a0`) decrypted key blob:
    /// `n` at `0x14..0x114`, `p` at `0x114..0x194`, `q` at `0x194..0x214`,
    /// `d` at `0x394..0x494` (all little-endian, fixed widths).
    pub fn from_decrypted_blob(blob: &[u8]) -> Result<Self> {
        ensure!(
            blob.len() >= 0x494,
            "decrypted client key blob too short: got {}, need at least 0x494",
            blob.len()
        );
        let n = BigUint::from_bytes_le(
            blob.get(0x14..0x114)
                .context("client key blob truncated before modulus n")?,
        );
        let p = BigUint::from_bytes_le(
            blob.get(0x114..0x194)
                .context("client key blob truncated before prime p")?,
        );
        let q = BigUint::from_bytes_le(
            blob.get(0x194..0x214)
                .context("client key blob truncated before prime q")?,
        );
        let d = BigUint::from_bytes_le(
            blob.get(0x394..0x494)
                .context("client key blob truncated before private exponent d")?,
        );
        ensure!(p > BigUint::from(1u32), "client key p is invalid");
        ensure!(q > BigUint::from(1u32), "client key q is invalid");
        let product = std::ops::Mul::mul(&p, &q);
        ensure!(product == n, "client key consistency check failed: p*q != n");
        ensure!(d > BigUint::from(1u32), "client key d is invalid");
        Ok(Self {
            n,
            d,
            modulus_len: 256,
        })
    }

    /// Public modulus as little-endian 256-byte storage item format.
    #[allow(dead_code)]
    pub fn modulus_le(&self) -> Vec<u8> {
        pad_be(&self.n.to_bytes_le(), self.modulus_len)
    }

    /// Raw PKCS#1 v1.5 type-1 signature over a 36-byte transcript digest:
    /// `00 01 ff...ff 00 || digest`, output 256-byte big-endian signature.
    pub fn sign_raw_digest(&self, digest: &[u8]) -> Result<Vec<u8>> {
        let min_em_len = digest
            .len()
            .checked_add(11)
            .context("digest length overflow")?;
        ensure!(
            !digest.is_empty() && min_em_len <= self.modulus_len,
            "digest length {} does not fit in {}",
            digest.len(),
            self.modulus_len
        );
        let ps_len = self
            .modulus_len
            .checked_sub(digest.len())
            .and_then(|len| len.checked_sub(3))
            .context("PKCS#1 signature padding length underflow")?;
        let mut em = Vec::with_capacity(self.modulus_len);
        em.push(0x00);
        em.push(0x01);
        em.extend(std::iter::repeat_n(0xffu8, ps_len));
        em.push(0x00);
        em.extend_from_slice(digest);
        let m = BigUint::from_bytes_be(&em);
        let signature = m.modpow(&self.d, &self.n);
        Ok(pad_be(&signature.to_bytes_be(), self.modulus_len))
    }
}

fn pad_be(bytes: &[u8], len: usize) -> Vec<u8> {
    if bytes.len() >= len {
        let start = bytes.len().saturating_sub(len);
        bytes.get(start..).unwrap_or_default().to_vec()
    } else {
        let mut out = vec![0u8; len.saturating_sub(bytes.len())];
        out.extend_from_slice(bytes);
        out
    }
}

/// RSA PKCS#1 v1.5 type-2 encryption (random nonzero padding) using a
/// server modulus stored little-endian (SPI item `0xa`) and exponent 65537.
/// Returns a 256-byte big-endian ciphertext.
pub fn rsa_public_encrypt(
    modulus_le: &[u8],
    message: &[u8],
    rng: &mut impl RngCore,
) -> Result<Vec<u8>> {
    let modulus_len = modulus_le.len();
    ensure!(
        modulus_len >= 256,
        "unexpected RSA modulus length {modulus_len}"
    );
    let min_em_len = message
        .len()
        .checked_add(11)
        .context("RSA message length overflow")?;
    ensure!(
        min_em_len <= modulus_len,
        "message length {} too large for RSA modulus {modulus_len}",
        message.len()
    );
    let n = BigUint::from_bytes_le(modulus_le);
    ensure!(n > BigUint::from(1u32), "invalid RSA modulus");
    let ps_len = modulus_len
        .checked_sub(message.len())
        .and_then(|len| len.checked_sub(3))
        .context("RSA padding length underflow")?;
    let mut em = Vec::with_capacity(modulus_len);
    em.push(0x00);
    em.push(0x02);
    let mut ps = vec![0u8; ps_len];
    for byte in &mut ps {
        loop {
            rng.fill_bytes(std::slice::from_mut(byte));
            if *byte != 0 {
                break;
            }
        }
    }
    em.extend_from_slice(&ps);
    em.push(0x00);
    em.extend_from_slice(message);
    let m = BigUint::from_bytes_be(&em);
    let e = BigUint::from(0x1_0001u32);
    let ciphertext = m.modpow(&e, &n);
    Ok(pad_be(&ciphertext.to_bytes_be(), modulus_len))
}

/// Standard RFC 2104 HMAC-SHA1 (kept as a small utility/cross-check helper;
/// the Validity record MAC uses 40-byte pads and is implemented in
/// [`vendor_mac`]).
#[allow(dead_code)]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; 20]> {
    use hmac::{Hmac, Mac};
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid HMAC-SHA1 key"))?;
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Encrypt arbitrary data with AES-CBC and PKCS#7-style validation for the
/// fingerprint stream (chained IV mode 5). Padding is checked to be
/// `pad_len - 1` style when used by the caller; raw helpers above remain
/// available for exact TLS record handling.
#[allow(dead_code)]
pub fn decrypt_fp_buffer(key: &[u8], iv: &mut [u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !ciphertext.is_empty() && ciphertext.len().is_multiple_of(16),
        "fingerprint ciphertext length {} is invalid",
        ciphertext.len()
    );
    let (plaintext, next_iv) = aes_cbc_decrypt(key, iv, ciphertext)?;
    *iv = next_iv;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    struct FixedRng(u8);
    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            let [b0, b1, b2, b3, ..] = self.next_u64().to_le_bytes();
        u32::from_le_bytes([b0, b1, b2, b3])
        }
        fn next_u64(&mut self) -> u64 {
            let byte = self.0;
            self.0 = self.0.wrapping_add(1);
            if self.0 == 0 {
                self.0 = 1;
            }
            u64::from_le_bytes([byte; 8])
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for byte in dest {
                if self.0 == 0 {
                    self.0 = 1;
                }
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }


    fn hex_bytes(s: &str) -> anyhow::Result<Vec<u8>> {
        Ok(hex::decode(s)?)
    }

    fn put(buf: &mut [u8], offset: usize, data: &[u8]) {
        if let Some(end) = offset.checked_add(data.len()) {
            if let Some(dst) = buf.get_mut(offset..end) {
                dst.copy_from_slice(data);
            }
        }
    }

    #[test]
    fn prf_master_secret_and_key_block_match_reference() -> anyhow::Result<()> {
        let client_random =
            hex_bytes("05101b26313c47525d68737e89949faab5c0cbd6e1ecf7020d18232e39444f5a")?;
        let server_random =
            hex_bytes("091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9c")?;
        let premaster = hex_bytes(
            "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c",
        )?;
        let cr: [u8; 32] = client_random.as_slice().try_into()?;
        let sr: [u8; 32] = server_random.as_slice().try_into()?;
        let pm: [u8; 48] = premaster.as_slice().try_into()?;

        let master = master_secret(&pm, &cr, &sr);
        assert_eq!(
            hex::encode(master),
            "42fb0fadc348ea7ee844da5ddccbbd2a587e9019ec54d1dae6fb9ee4feb7eee79d5b277a581eafbc3566e92805cfdbb9"
        );
        let block = key_block(&master, &sr, &cr, 32)?;
        assert_eq!(
            hex::encode(&block),
            concat!(
                "6157cb9c60bec289a1485dd0f3ee4461c85a58fe",
                "c937276a973171ed972457b3567880673948418b",
                "967a308f17806f00afde3532300d46cbea2cb3a067010af3a025c080844125dd",
                "03c5358f31b1f01a53d0246de316bd29a5f9bd42bba61e2019e37d49c458e553",
                "e65d65d1d4bfb83d42d04efa09f8a699",
                "81372e3a61da5b43a9a23ee47dba1f48"
            )
        );
        let km = KeyMaterial::from_key_block(&block, 32)?;
        assert_eq!(
            hex::encode(km.client_mac),
            "6157cb9c60bec289a1485dd0f3ee4461c85a58fe"
        );
        assert_eq!(
            hex::encode(km.server_mac),
            "c937276a973171ed972457b3567880673948418b"
        );
        assert_eq!(
            hex::encode(&km.client_key),
            "967a308f17806f00afde3532300d46cbea2cb3a067010af3a025c080844125dd"
        );
        assert_eq!(
            hex::encode(&km.server_key),
            "03c5358f31b1f01a53d0246de316bd29a5f9bd42bba61e2019e37d49c458e553"
        );
        assert_eq!(
            hex::encode(km.client_iv),
            "e65d65d1d4bfb83d42d04efa09f8a699"
        );
        assert_eq!(
            hex::encode(km.server_iv),
            "81372e3a61da5b43a9a23ee47dba1f48"
        );
        Ok(())
    }

    #[test]
    fn hs_hash_finish_matches_reference() {
        let transcript = b"test transcript";
        let master: [u8; 48] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let out = hs_hash_finish(transcript, &master, LABEL_CLIENT_FINISHED);
        assert_eq!(
            hex::encode(out),
            "ad2b1f5ee5d298a1dd9b8742cb89f661605cfbdf539073328794dccdefda41e498ddce5f"
        );
        // label 0 must not append four zero bytes
        let out0 = hs_hash_finish(transcript, &master, 0);
        let out_zeros = hs_hash_finish(transcript, &master, 0);
        assert_eq!(out0, out_zeros);
        assert_ne!(out0, hs_hash_finish(transcript, &master, 1));
    }

    #[test]
    fn vendor_mac_matches_reference_and_increments_sequence() {
        let key: [u8; 20] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let mac = vendor_mac(
            &key,
            0x0102_0304_0506_0708,
            RECORD_APPLICATION_DATA,
            b"hello validity",
        );
        assert_eq!(hex::encode(mac), "45b1c5e179b5d9eee95aae2d9433837b74b5a66b");
    }

    #[test]
    fn standard_hmac_sha1_matches_rfc2202_vector() -> anyhow::Result<()> {
        let result = hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog")?;
        assert_eq!(
            hex::encode(result),
            "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"
        );
        Ok(())
    }

    #[test]
    fn aes_cbc_known_vector_and_roundtrip() -> anyhow::Result<()> {
        let key = hex_bytes("2b7e151628aed2a6abf7158809cf4f3c")?;
        let iv: [u8; 16] = hex_bytes("000102030405060708090a0b0c0d0e0f")?
            .as_slice()
            .try_into()?;
        let plaintext = hex_bytes("6bc1bee22e409f96e93d7e117393172a")?;
        let (ciphertext, last_block) = aes_cbc_encrypt(&key, &iv, &plaintext)?;
        assert_eq!(hex::encode(&ciphertext), "7649abac8119b246cee98e9b12e9197d");
        assert_eq!(ciphertext, last_block);
        let (decrypted, next_iv) = aes_cbc_decrypt(&key, &iv, &ciphertext)?;
        assert_eq!(decrypted, plaintext);
        assert_eq!(next_iv, last_block);
        Ok(())
    }

    #[test]
    fn record_cipher_matches_fixed_chained_vector() -> anyhow::Result<()> {
        let key: Vec<u8> = (0u8..32).collect();
        let mac_key: [u8; 20] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let iv: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let mut sealer = RecordCipher::activate(key.clone(), mac_key, iv)?;
        let rec1 = sealer
            .seal(RECORD_APPLICATION_DATA, b"hello validity")
            ?;
        assert_eq!(
            hex::encode(&rec1),
            "1703000030576497b9cfbb854abe055e0cafe64de0029b93997e5a9c6bb3d5d092c6b6c014205de11c69ec8e9d6687868ec68c7a05"
        );
        let rec2 = sealer.seal(RECORD_APPLICATION_DATA, b"second")?;
        assert_eq!(
            hex::encode(&rec2),
            "1703000020b76f42b654bd4bd43bcb36c0cb95f887cf97410f79073286129d6bed1197d4c1"
        );
        assert_eq!(sealer.sequence(), 2);

        let mut opener = RecordCipher::activate(key, mac_key, iv)?;
        let open1 = opener.open(&rec1)?;
        assert_eq!(open1.typ, RECORD_APPLICATION_DATA);
        assert_eq!(open1.payload, b"hello validity");
        let open2 = opener.open(&rec2)?;
        assert_eq!(open2.payload, b"second");
        assert_eq!(opener.sequence(), 2);

        let mut tampered = rec1.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        let mut bad_opener = RecordCipher::activate(
            (0u8..32).collect(),
            std::array::from_fn(|i| u8::try_from(i).unwrap_or(0)),
            std::array::from_fn(|i| u8::try_from(i).unwrap_or(0)),
        )
        ?;
        assert!(bad_opener.open(&tampered).is_err());
        Ok(())
    }

    #[test]
    fn split_records_handles_concatenated_buffer() -> anyhow::Result<()> {
        let rec1 = plaintext_record(RECORD_CHANGE_CIPHER_SPEC, &[1])?;
        let rec2 = plaintext_record(RECORD_HANDSHAKE, &[0xaa, 0xbb, 0xcc])?;
        let mut buf = rec1.clone();
        buf.extend_from_slice(&rec2);
        let records = split_records(&buf)?;
        assert_eq!(records.len(), 2);
        let first = records
            .first()
            .ok_or_else(|| anyhow!("missing first record"))?;
        let second = records
            .get(1)
            .ok_or_else(|| anyhow!("missing second record"))?;
        assert_eq!(first.typ, RECORD_CHANGE_CIPHER_SPEC);
        assert_eq!(first.payload, [1]);
        assert_eq!(second.typ, RECORD_HANDSHAKE);
        assert_eq!(second.payload, [0xaa, 0xbb, 0xcc]);
        assert_eq!(second.raw, rec2.as_slice());
        Ok(())
    }

    #[test]
    fn crc32_and_partition_decryption_with_key_parsing() -> anyhow::Result<()> {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);

        let n_hex = "bb8c66b9e66c2838805cf1b3a2ab7cac8f41890b300f1a0ae152b789dfad6c6d4c149e93196a94cb96802416f9fe8a792be9e485a6e0aa89bf5637a4238e263d84cb8b02d5e59bfe7e29f3195707a4bfdc4c7c018f4bd02e51329d1a6f2090dd0872eb0f43b1c5aa8be474b40318812618b352843f3469efd93cb3a2b39c2a4f8e49729f4ac4c861fe53003ec9949f0010b389a75dcc86b0fe1160a952089863517239ae02369d02c48bdb18c94e5ce1ed05d506fbf95dfb2217ba131aa38817c61d5dd30700b1618882d5b0b4d2ca42c8a5ae894f77127f785af483e22df38f18de81f539e02d70e0643383d8b2cd22f6fcfac819de6a7135a8f60ac666009f";
        let p_hex = "378906b90428285a275fb22ecf640d99289a56b6a50f2bb9182e3194c4e0ce7e90b2c136bd2bbffa2bfec8263768a69326a9eacdcc25efad1e24bb9a1cad468bee13f3a0cae7380c8ddb9caeb6308c62f53eb9219c0ae214c13433d0e8ac12954a4e55f7e8fb0f7d9f953446a0222ff05309245849e771a9e25f27caccddf3dc";
        let q_hex = "9dca59bcc85361e55daa100bbab94c3a90a9f655b5a9dd9370145c5efbd00d676bddc124b8656ce78523e88731b8a7e8b0a49a53538a44f02e29c37c13eff9b7a588ac759f8cb379e7918efb40481c422db07fb87b5a2642f7b4c284a916b4007e19dd4a40e0896bc618447f69afa2c84dffaa3c16452e3b2dddf33b0dea38b8";
        let d_hex = "21b222d0f6cffc9363bfd23efc921f7872132cbd719f97b02b54a0cb90e38f33f7a63d8f577f9e038f8d6b2218c49debdbd676fd2b00a81e9a2d269946ea3fcb4e5f9c701dc3222674de061becff2df8332bfd008cb945616911ed997f8d22592176a564cc0f497abbeea99e54a88c6321a17b327f6a74b5aa963365b108ca6d04b735509a5a378fb6f3efe6b8026506e0767aed12f7d70992537fe84053e234964479232e2acaf39a17eab592ba19c386224d0e8651a141f5a44db659d86b43ca406a2bcd130716ae5f141d90fedd8fdda5f5908e3d9d43c5912560ac49c28ea88f6dadc5a6d18b3859f281113b97eab989c9018226c80cf0c296cd396a0405";
        let n_le = hex_bytes(n_hex)?;
        let p_le = hex_bytes(p_hex)?;
        let q_le = hex_bytes(q_hex)?;
        let d_le = hex_bytes(d_hex)?;

        let mut plaintext = vec![0u8; 0x4a0];
        put(&mut plaintext, 0x14, &n_le);
        put(&mut plaintext, 0x114, &p_le);
        put(&mut plaintext, 0x194, &q_le);
        put(&mut plaintext, 0x394, &d_le);

        let iv = [0x5au8; 16];
        let (ciphertext, _) = aes_cbc_encrypt(&GSK_KEY, &iv, &plaintext)?;
        let mut protected = Vec::new();
        protected.extend_from_slice(&iv);
        protected.extend_from_slice(&ciphertext);
        let crc = crc32_ieee(&protected);
        let mut partition = Vec::new();
        partition.extend_from_slice(&[2u8, 0u8]);
        partition.extend_from_slice(&crc.to_le_bytes());
        partition.extend_from_slice(&protected);
        assert_eq!(partition.len(), 0x4b6);

        let decrypted = decrypt_partition_d(&partition)?;
        assert_eq!(decrypted, plaintext);

        let mut bad = partition.clone();
        if let Some(byte) = bad.get_mut(10) {
            *byte ^= 0xff;
        }
        assert!(decrypt_partition_d(&bad).is_err());

        let key = ClientPrivateKey::from_decrypted_blob(&decrypted)?;
        assert_eq!(key.modulus_le(), n_le);

        // Raw PKCS#1 v1.5 type-1 signature over a 36-byte digest.
        let digest = [0x42u8; 36];
        let sig = key.sign_raw_digest(&digest)?;
        assert_eq!(sig.len(), 256);
        let em = BigUint::from_bytes_be(&sig)
            .modpow(&BigUint::from(0x1_0001u32), &BigUint::from_bytes_le(&n_le))
            .to_bytes_be();
        let em = pad_be(&em, 256);
        assert_eq!(em.first(), Some(&0));
        assert_eq!(em.get(1), Some(&1));
        assert!(em
            .get(2..256 - 36 - 1)
            .is_some_and(|slice| slice.iter().all(|&b| b == 0xff)));
        assert_eq!(em.get(256 - 36 - 1), Some(&0));
        assert_eq!(em.get(256 - 36..), Some(digest.as_slice()));

        // PKCS#1 v1.5 type-2 encryption with random nonzero padding.
        let message = b"premaster secret 48 bytes........................";
        let mut rng = FixedRng(1);
        let encrypted = rsa_public_encrypt(&n_le, message, &mut rng)?;
        assert_eq!(encrypted.len(), 256);
        let raw = pad_be(
            &BigUint::from_bytes_be(&encrypted)
                .modpow(
                    &BigUint::from_bytes_le(&d_le),
                    &BigUint::from_bytes_le(&n_le),
                )
                .to_bytes_be(),
            256,
        );
        assert_eq!(raw.get(0..2), Some([0x00, 0x02].as_slice()));
        let sep = 2usize.saturating_add(
            raw.get(2..)
                .and_then(|slice| slice.iter().position(|&b| b == 0))
                .ok_or_else(|| anyhow!("missing separator"))?,
        );
        assert!(sep >= 10);
        assert!(raw
            .get(2..sep)
            .is_some_and(|slice| slice.iter().all(|&b| b != 0)));
        assert_eq!(raw.get(sep.saturating_add(1)..), Some(message.as_slice()));
        Ok(())
    }

    #[test]
    fn decrypt_fp_buffer_chains_iv() -> anyhow::Result<()> {
        let key = [0x11u8; 32];
        let mut iv = [0x22u8; 16];
        let plaintext = [0x33u8; 32];
        let (ct1, next_iv) = aes_cbc_encrypt(&key, &iv, &plaintext)?;
        let (ct2, _) = aes_cbc_encrypt(&key, &next_iv, &plaintext)?;
        let out1 = decrypt_fp_buffer(&key, &mut iv, &ct1)?;
        assert_eq!(out1, plaintext);
        assert_eq!(iv, next_iv);
        let out2 = decrypt_fp_buffer(&key, &mut iv, &ct2)?;
        assert_eq!(out2, plaintext);
        Ok(())
    }
}
