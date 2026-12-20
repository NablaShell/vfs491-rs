//! VFS491 wire protocol primitives.
//!
//! Milestone 1 implements plaintext `GetVersion` (opcode `0x01`), reply
//! status parsing and `VersionInfo` decoding. Capture opcodes and frame
//! handling live in `capture.rs` / `image.rs` (Milestones 3–4).

use std::fmt;

/// Wire opcode for `GetVersion`.
pub const GET_VERSION_OPCODE: u8 = 0x01;
/// Plaintext `GetVersion` request written verbatim to EP `0x01`.
pub const GET_VERSION_REQUEST: [u8; 1] = [GET_VERSION_OPCODE];
/// Reply buffer size requested by the vendor driver (`flags = 0x26`).
pub const GET_VERSION_REPLY_LEN: usize = 0x26;
/// Payload bytes consumed by `scsSensorGetVersionCB` (`0x24` bytes).
pub const VERSION_PAYLOAD_LEN: usize = 0x24;

/// Reply first bytes that mean "entire buffer is payload, no status prefix".
const PAYLOAD_ONLY_MARKERS: [u8; 2] = [0x11, 0x44];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    ReplyTooShort { got: usize, need: usize },
    SensorStatus(u16),
    VersionPayloadTooShort { got: usize, need: usize },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplyTooShort { got, need } => {
                write!(f, "reply too short: got {got} bytes, need at least {need}")
            }
            Self::SensorStatus(status) => write!(
                f,
                "sensor rejected GetVersion with status 0x{status:04x} (internal error 0x{:x})",
                sensor_status_internal_error(*status)
            ),
            Self::VersionPayloadTooShort { got, need } => write!(
                f,
                "GetVersion payload too short: got {got} bytes, need at least {need}"
            ),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Result of `scsSensorParseReply_V4` framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply<'a> {
    /// `None` when the first byte is `0x11` or `0x44` (no status prefix).
    pub status: Option<u16>,
    pub payload: &'a [u8],
}

/// Split a raw EP `0x81` reply into status and payload.
pub fn parse_reply(raw: &[u8]) -> Result<Reply<'_>, ProtocolError> {
    let first = *raw
        .first()
        .ok_or(ProtocolError::ReplyTooShort { got: 0, need: 2 })?;
    if PAYLOAD_ONLY_MARKERS.contains(&first) {
        return Ok(Reply {
            status: None,
            payload: raw,
        });
    }
    if raw.len() < 2 {
        return Err(ProtocolError::ReplyTooShort {
            got: raw.len(),
            need: 2,
        });
    }
    Ok(Reply {
        status: Some(u16::from_le_bytes([raw[0], raw[1]])),
        payload: &raw[2..],
    })
}

/// Map a sensor status word to the vendor driver's internal error code
/// (see `03_capture_protocol.md`, section 1.2).
pub fn sensor_status_internal_error(status: u16) -> u32 {
    match status {
        0x0000 => 0,
        0x0401 => 0x2a,
        0x0402 => 0x2e,
        0x0403 => 0x2c,
        0x0404 => 0x172,
        0x0405 => 0x2b,
        0x0406 => 0x31,
        0x0407 => 0x2f,
        0x0408 => 0x2c,
        0x0412 => 0,
        0x042b => 0x185,
        0x0430 => 0x16d,
        0x0431 => 0x17c,
        0x044f => 0x175,
        0x0450 => 0x2e,
        0x0451 => 0x16e,
        0x0452 => 0x16f,
        0x0457 => 0x170,
        0x0466 => 0x17d,
        0x0469 => 0x200,
        0x0491 => 0x2a,
        other if other & 0x0400 != 0 => 0x34,
        _ => 0,
    }
}

/// Security mode derived from `ver[0x18] & 0x0f`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    /// Low nibble 0: vendor init rejects the reply with error `0x212`.
    Unspecified,
    /// Low nibble 2: PSK mode (`sensor+0x4a4 = 1`).
    Psk,
    /// Low nibble 5: RSA mode (`sensor+0x49c = 1`).
    Rsa,
    Unknown(u8),
}

impl SecurityMode {
    pub fn from_feature_byte(feature_byte: u8) -> Self {
        match feature_byte & 0x0f {
            0 => Self::Unspecified,
            2 => Self::Psk,
            5 => Self::Rsa,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for SecurityMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unspecified => {
                write!(f, "unspecified (low nibble 0 -> init error 0x212)")
            }
            Self::Psk => write!(f, "PSK (low nibble 2 -> sensor+0x4a4 = 1)"),
            Self::Rsa => write!(f, "RSA (low nibble 5 -> sensor+0x49c = 1)"),
            Self::Unknown(nibble) => write!(f, "unknown (low nibble 0x{nibble:x})"),
        }
    }
}

/// EFI firmware resource selected by `scsGetEFIResourceIdAndSize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfiResource {
    pub id: u8,
    pub size: u32,
}

/// Select the EFI resource ID and size for a firmware word and PID.
///
/// The firmware word is `u16::from_le_bytes([ver[8], ver[9]])`, i.e.
/// `0x3c04` for firmware 4.60.
pub fn efi_resource_for(firmware_word: u16, product_id: u16) -> Option<EfiResource> {
    match (firmware_word, product_id) {
        (0x1504, _) => Some(EfiResource {
            id: 0x64,
            size: 0x40000,
        }),
        (0x2804, _) => Some(EfiResource {
            id: 0x66,
            size: 0x4e000,
        }),
        (0x3c04, 0x003d) => Some(EfiResource {
            id: 0x68,
            size: 0x4e000,
        }),
        (0x3c04, 0x003f) => Some(EfiResource {
            id: 0x6e,
            size: 0x4e000,
        }),
        (6, _) => Some(EfiResource {
            id: 0x6c,
            size: 0x10000,
        }),
        _ => None,
    }
}

/// Parsed `ver` struct (0x1c bytes) built by `scsSensorGetVersionCB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    /// `ver+0x00`, host u32 LE from payload `[0..3]`.
    pub build_time: u32,
    /// `ver+0x04`, host u32 LE from payload `[4..7]`.
    pub build_number: u32,
    /// `ver+0x08`, firmware major.
    pub fw_major: u8,
    /// `ver+0x09`, firmware minor.
    pub fw_minor: u8,
    /// `ver+0x0a`, target (`1` = ROM).
    pub target: u8,
    /// `ver+0x0b`, product (`3` = Falcon USB).
    pub product: u8,
    /// `ver+0x0c`, silicon revision.
    pub silicon_revision: u8,
    /// `ver+0x0d`, formal release.
    pub formal_release: u8,
    /// `ver+0x0e`, platform.
    pub platform: u8,
    /// `ver+0x0f`, patch.
    pub patch: u8,
    /// `ver+0x10..+0x15`, 6-byte serial.
    pub serial: [u8; 6],
    /// `ver+0x16..+0x17`, security bytes.
    pub security_bytes: [u8; 2],
    /// `ver+0x18`, taken from payload `[0x23]` (raw reply byte `0x25`).
    pub feature_byte: u8,
    /// `ver+0x1a`, host u16 LE from payload `[0x20..0x21]`.
    pub patch_signature: u16,
    /// Number of payload bytes actually supplied (clamped for diagnostics).
    pub payload_len: usize,
}

impl VersionInfo {
    /// Parse the `ver` fields from a `GetVersion` payload.
    pub fn from_payload(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() < VERSION_PAYLOAD_LEN {
            return Err(ProtocolError::VersionPayloadTooShort {
                got: payload.len(),
                need: VERSION_PAYLOAD_LEN,
            });
        }

        let u16_at = |offset: usize| u16::from_le_bytes([payload[offset], payload[offset + 1]]);
        let u32_at = |offset: usize| {
            u32::from_le_bytes([
                payload[offset],
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
            ])
        };

        let mut serial = [0u8; 6];
        serial.copy_from_slice(&payload[0x10..0x16]);

        Ok(Self {
            build_time: u32_at(0x00),
            build_number: u32_at(0x04),
            fw_major: payload[0x08],
            fw_minor: payload[0x09],
            target: payload[0x0a],
            product: payload[0x0b],
            silicon_revision: payload[0x0c],
            formal_release: payload[0x0d],
            platform: payload[0x0e],
            patch: payload[0x0f],
            serial,
            security_bytes: [payload[0x16], payload[0x17]],
            feature_byte: payload[0x23],
            patch_signature: u16_at(0x20),
            payload_len: payload.len(),
        })
    }

    /// Firmware word as stored by the vendor driver: bytes `[major, minor]`
    /// interpreted little-endian (`04 60` -> `0x3c04`).
    pub fn firmware_word(&self) -> u16 {
        u16::from_le_bytes([self.fw_major, self.fw_minor])
    }

    /// `scsSensorFormatVersionString`: `"%02u.%02u.%02u.%04u"`.
    pub fn firmware_version_string(&self) -> String {
        format!(
            "{:02}.{:02}.{:02}.{:04}",
            self.fw_major, self.fw_minor, self.patch, self.build_number
        )
    }

    pub fn security_mode(&self) -> SecurityMode {
        SecurityMode::from_feature_byte(self.feature_byte)
    }

    /// Family 1 first-time firmware check: `target == 1`, major 4,
    /// minor in `{0x28, 0x3c}`.
    pub fn passes_first_time_fw_check(&self) -> bool {
        self.target == 1 && self.fw_major == 4 && matches!(self.fw_minor, 0x28 | 0x3c)
    }

    pub fn serial_hex(&self) -> String {
        hex::encode(self.serial)
    }

    pub fn security_bytes_hex(&self) -> String {
        hex::encode(self.security_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_get_version_reply(feature_byte: u8) -> Vec<u8> {
        let mut payload = vec![0u8; VERSION_PAYLOAD_LEN];
        payload[0x00..0x04].copy_from_slice(&0x4d52_ef1au32.to_le_bytes());
        payload[0x04..0x08].copy_from_slice(&1234u32.to_le_bytes());
        payload[0x08] = 4;
        payload[0x09] = 0x3c;
        payload[0x0a] = 1;
        payload[0x0b] = 3;
        payload[0x0c] = 0;
        payload[0x0d] = 1;
        payload[0x0e] = 0x0b;
        payload[0x0f] = 0;
        payload[0x10..0x16].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        payload[0x16..0x18].copy_from_slice(&[0x01, 0x30]);
        payload[0x20..0x22].copy_from_slice(&0x1234u16.to_le_bytes());
        payload[0x23] = feature_byte;

        let mut raw = vec![0x00, 0x00];
        raw.extend_from_slice(&payload);
        raw
    }

    #[test]
    fn parses_normal_status_prefixed_get_version_reply() {
        let raw = sample_get_version_reply(0x05);
        assert_eq!(raw.len(), GET_VERSION_REPLY_LEN);

        let reply = parse_reply(&raw).unwrap();
        assert_eq!(reply.status, Some(0));
        assert_eq!(reply.payload.len(), VERSION_PAYLOAD_LEN);

        let version = VersionInfo::from_payload(reply.payload).unwrap();
        assert_eq!(version.build_time, 0x4d52_ef1a);
        assert_eq!(version.build_number, 1234);
        assert_eq!(version.firmware_version_string(), "04.60.00.1234");
        assert_eq!(version.firmware_word(), 0x3c04);
        assert_eq!(version.serial_hex(), "010203040506");
        assert_eq!(version.security_bytes_hex(), "0130");
        assert_eq!(version.feature_byte, 0x05);
        assert_eq!(version.patch_signature, 0x1234);
        assert_eq!(version.security_mode(), SecurityMode::Rsa);
        assert!(version.passes_first_time_fw_check());
    }

    #[test]
    fn parses_payload_only_reply_marker() {
        let mut raw = vec![0x11];
        raw.extend_from_slice(&[0xaa, 0xbb]);
        let reply = parse_reply(&raw).unwrap();
        assert_eq!(reply.status, None);
        assert_eq!(reply.payload, &raw[..]);

        let mut raw_d = vec![0x44];
        raw_d.extend_from_slice(&[0xcc]);
        assert_eq!(parse_reply(&raw_d).unwrap().status, None);
    }

    #[test]
    fn maps_security_modes_and_efi_resources() {
        assert_eq!(SecurityMode::from_feature_byte(0x02), SecurityMode::Psk);
        assert_eq!(
            SecurityMode::from_feature_byte(0x00),
            SecurityMode::Unspecified
        );
        assert_eq!(
            SecurityMode::from_feature_byte(0x07),
            SecurityMode::Unknown(7)
        );
        assert_eq!(
            efi_resource_for(0x3c04, 0x003d),
            Some(EfiResource {
                id: 0x68,
                size: 0x4e000
            })
        );
        assert_eq!(efi_resource_for(0x3c04, 0x003f).unwrap().id, 0x6e);
        assert_eq!(efi_resource_for(0x1504, 0x003d).unwrap().id, 0x64);
        assert_eq!(efi_resource_for(0x2804, 0x003d).unwrap().id, 0x66);
        assert_eq!(efi_resource_for(0x1234, 0x003d), None);
    }

    #[test]
    fn reports_sensor_status_and_short_payloads() {
        let reply = parse_reply(&[0x04, 0x04]).unwrap();
        assert_eq!(reply.status, Some(0x0404));
        assert_eq!(sensor_status_internal_error(0x0404), 0x172);
        assert_eq!(sensor_status_internal_error(0x0000), 0);
        assert_eq!(sensor_status_internal_error(0x04ff), 0x34);

        let err = VersionInfo::from_payload(&[0u8; 4]).unwrap_err();
        assert_eq!(
            err,
            ProtocolError::VersionPayloadTooShort { got: 4, need: 0x24 }
        );
        assert_eq!(
            parse_reply(&[]).unwrap_err(),
            ProtocolError::ReplyTooShort { got: 0, need: 2 }
        );
    }
}
