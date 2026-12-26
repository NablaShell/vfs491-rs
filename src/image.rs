//! DLI scanline parsing, descrambling and 200-column grayscale reconstruction.
//!
//! Implements the `VFS4xx_12A` 264-column layout/permutation and EP `0x82`
//! scanline framing from `re_docs/04_frame_format.md`:
//! - 8-byte DLI header (`01 fe` normal, `01 01` terminator);
//! - 208-byte swipe frames (8 + 200 pixels) and 272-byte calibration frames
//!   (8 + 264 pixels);
//! - 8-bit direct and 4-bit packed `UnpackLineRT` decode modes;
//! - trimming of empty/background rows and `0xff` padding;
//! - binary PGM (`P5`) output.

use std::path::Path;

use anyhow::{anyhow, bail, ensure, Context, Result};

use crate::device::DeviceProfile;

pub const IMAGE_WIDTH: usize = 200;
pub const IMAGE_MAX_HEIGHT: usize = 300;

pub const FRAME_HEADER_LEN: usize = 8;
pub const PRIMARY_STRIP_LEN: usize = 200;
pub const FULL_STRIP_LEN: usize = 264;
pub const SWIPE_FRAME_LEN: usize = FRAME_HEADER_LEN + PRIMARY_STRIP_LEN;
pub const CALIB_FRAME_LEN: usize = FRAME_HEADER_LEN + FULL_STRIP_LEN;
/// Extended 288-byte frame: 8-byte header + 264 pixels + 16 trailing metadata.
pub const EXTENDED_FRAME_LEN: usize = 288;
const VERTICAL_SCALE: f64 = 0.31;

/// Static layout column IDs for `VFS4xx_12A` (`PriPixelLayout || SecPixelLayout`).
/// Entries are layout IDs, not an input-to-output permutation.
#[allow(dead_code)]
pub const VFS4XX_12A_LAYOUT_COLUMNS: [u16; FULL_STRIP_LEN] = [
    26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
    50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73,
    74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97,
    98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
    117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135,
    136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154,
    155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173,
    174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192,
    193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211,
    212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 20, 19, 18, 17, 16, 15,
    14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 279, 278, 277, 276, 275, 274, 273, 272, 271,
    270, 269, 268, 267, 266, 265, 264, 263, 262, 261, 260, 259, 258, 257, 256, 255, 254, 253, 252,
    251, 250, 249, 248, 247, 246, 245, 244, 243, 242, 241, 240, 239, 238, 237,
];

/// Runtime input-index -> output-index permutation instance reported for the
/// VFS4xx/VFS495 264-column DLI path:
/// `199..=0, 262..=201, 263, 200`.
pub const VFS4XX_RUNTIME_PERM: [u16; FULL_STRIP_LEN] = build_runtime_perm();

// Hardware DLI permutation table: indices and arithmetic are bounded by the
// fixed 264-column layout, so keep the vendor permutation verbatim.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]
const fn build_runtime_perm() -> [u16; FULL_STRIP_LEN] {
    let mut perm = [0u16; FULL_STRIP_LEN];
    let mut i = 0usize;
    while i < PRIMARY_STRIP_LEN {
        perm[i] = (PRIMARY_STRIP_LEN - 1 - i) as u16;
        i += 1;
    }
    let mut j = 200usize;
    while j < 262 {
        perm[j] = (262 - (j - 200)) as u16;
        j += 1;
    }
    perm[262] = 263;
    perm[263] = 200;
    perm
}

/// Parsed 8-byte EP `0x82` line header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub marker: u8,
    pub sequence: u16,
    pub status_a: u8,
    pub status_b: u8,
    pub mode_byte: u8,
    pub flags: u8,
}

impl FrameHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let Some(&[delimiter, marker, seq_lo, seq_hi, status_a, status_b, mode_byte, flags]) =
            bytes.get(..FRAME_HEADER_LEN)
        else {
            bail!(
                "short EP 0x82 frame header: got {} bytes, need {FRAME_HEADER_LEN}",
                bytes.len()
            );
        };
        ensure!(
            delimiter == 0x01,
            "invalid EP 0x82 header delimiter 0x{delimiter:02x} (expected 0x01)"
        );
        ensure!(
            marker == 0xfe || marker == 0x01,
            "invalid EP 0x82 header marker 0x{marker:02x}"
        );
        Ok(Self {
            marker,
            sequence: u16::from_le_bytes([seq_lo, seq_hi]),
            status_a,
            status_b,
            mode_byte,
            flags,
        })
    }

    pub fn is_terminator(self) -> bool {
        self.marker == 0x01
            && self.sequence == 0
            && self.status_a == 0
            && self.status_b == 0
            && self.mode_byte == 0
            && self.flags == 0
    }

    pub fn decode_mode(self) -> u8 {
        self.mode_byte & 0x0f
    }
}

/// One EP `0x82` frame sliced from the capture stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
    pub calibration: bool,
}

impl RawFrame {
    /// True for a 272-byte service/calibration frame or a `01 01` end marker.
    pub fn is_ignored_for_swipe(&self) -> bool {
        self.calibration || self.header.is_terminator()
    }
}

fn is_sync(bytes: &[u8]) -> bool {
    let Some(&[delimiter, marker]) = bytes.get(..2) else {
        return false;
    };
    delimiter == 0x01 && (marker == 0xfe || marker == 0x01)
}

fn next_frame_is_sync(stream: &[u8], offset: usize) -> bool {
    if offset == stream.len() {
        return true;
    }
    offset.saturating_add(2) <= stream.len() && stream.get(offset..).is_some_and(is_sync)
}

fn next_frame_header_seq(stream: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(FRAME_HEADER_LEN)?;
    if end > stream.len() {
        return None;
    }
    let bytes = stream.get(offset..end)?;
    if !is_sync(bytes) {
        return None;
    }
    FrameHeader::parse(bytes).ok().map(|header| header.sequence)
}

/// Split a raw EP `0x82` byte stream into 208-byte swipe frames and 272-byte
/// calibration frames, skipping a `01 01` end marker and any leading noise.
pub fn split_frames(stream: &[u8]) -> Result<Vec<RawFrame>> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos.saturating_add(2) <= stream.len() {
        if !stream.get(pos..).is_some_and(is_sync) {
            pos = pos.saturating_add(1);
            continue;
        }
        if stream.len().saturating_sub(pos) < FRAME_HEADER_LEN {
            if frames.is_empty() {
                bail!(
                    "truncated EP 0x82 frame header at offset {pos}: only {} bytes left",
                    stream.len().saturating_sub(pos)
                );
            }
            break;
        }
        let header_end = pos
            .checked_add(FRAME_HEADER_LEN)
            .context("EP 0x82 frame header offset overflow")?;
        let header_bytes = stream
            .get(pos..header_end)
            .context("EP 0x82 frame header out of bounds")?;
        let header = FrameHeader::parse(header_bytes)?;
        let looks_extended = header.status_a == 0x04 && header.status_b == 0x0f;
        if header.is_terminator() {
            break;
        }
        // Pixel bytes can coincidentally contain a `01 fe` sync pattern at
        // offset 208 inside a 272-byte frame. Prefer the candidate whose next
        // header continues the line sequence number; fall back to plain sync.
        let mut frame_len = None;
        for require_seq in [true, false] {
            // 272-byte frames are full-width 264-column scanlines in the real
            // vendor capture (`status 07/07`); only status 06/06 marks the
            // synthetic calibration frame variant.
            let full_is_calibration = header.status_a == 0x06 && header.status_b == 0x06;
            for (len, calibration) in [
                (SWIPE_FRAME_LEN, false),
                (CALIB_FRAME_LEN, full_is_calibration),
                (EXTENDED_FRAME_LEN, false),
            ] {
                let end = pos
                    .checked_add(len)
                    .context("EP 0x82 frame end offset overflow")?;
                if end > stream.len() {
                    continue;
                }
                if end == stream.len() {
                    frame_len = Some((len, calibration));
                    break;
                }
                let matches = if require_seq {
                    next_frame_header_seq(stream, end) == Some(header.sequence.wrapping_add(1))
                } else {
                    next_frame_is_sync(stream, end)
                };
                if matches {
                    frame_len = Some((len, calibration));
                    break;
                }
            }
            if frame_len.is_some() {
                break;
            }
        }
        let (len, calibration) = match frame_len {
            Some(chosen) => chosen,
            None if looks_extended && !frames.is_empty() => break,
            None
                if stream.len().saturating_sub(pos) >= SWIPE_FRAME_LEN && !looks_extended =>
            {
                (SWIPE_FRAME_LEN, false)
            }
            None if !frames.is_empty() => break,
            None => bail!(
                "truncated EP 0x82 frame at offset {pos}: only {} bytes left",
                stream.len().saturating_sub(pos)
            ),
        };
        ensure!(
            stream.len().saturating_sub(pos) >= len,
            "truncated EP 0x82 frame at offset {pos}: need {len} bytes"
        );
        let payload_start = pos
            .checked_add(FRAME_HEADER_LEN)
            .context("EP 0x82 frame payload offset overflow")?;
        let payload_end = pos
            .checked_add(len)
            .context("EP 0x82 frame payload end overflow")?;
        let payload = stream
            .get(payload_start..payload_end)
            .context("EP 0x82 frame payload out of bounds")?
            .to_vec();
        frames.push(RawFrame {
            header,
            payload,
            calibration,
        });
        pos = payload_end;
    }
    Ok(frames)
}

/// Descramble one unpacked 264-column line and return the 200 primary pixels
/// using the default (VFS491) device profile's permutation table.
pub fn unpack_line(header: FrameHeader, payload: &[u8]) -> Result<[u8; PRIMARY_STRIP_LEN]> {
    unpack_line_with_profile(&DeviceProfile::default(), header, payload)
}

/// Descramble one unpacked line with a device profile's permutation table.
///
/// Uses the `UnpackLineRT` rule `out[perm[i]] = in[i]`. Secondary columns
/// (`200..264`) are discarded for the 200-column PGM output.
pub fn unpack_line_with_profile(
    profile: &DeviceProfile,
    header: FrameHeader,
    payload: &[u8],
) -> Result<[u8; PRIMARY_STRIP_LEN]> {
    let mode = header.decode_mode();
    let mut full = [0u8; FULL_STRIP_LEN];
    let runtime_perm = profile.runtime_perm;
    match mode {
        8 => {
            ensure!(
                payload.len() >= PRIMARY_STRIP_LEN,
                "8-bit line payload too short: got {} bytes, need at least {PRIMARY_STRIP_LEN}",
                payload.len()
            );
            for (&pixel, &perm) in payload
                .iter()
                .take(FULL_STRIP_LEN)
                .zip(runtime_perm.iter())
            {
                if let Some(slot) = full.get_mut(usize::from(perm)) {
                    *slot = pixel;
                }
            }
        }
        4 => {
            ensure!(
                payload.len() >= FULL_STRIP_LEN / 2,
                "4-bit line payload too short: got {} bytes, need at least {}",
                payload.len(),
                FULL_STRIP_LEN / 2
            );
            for (i, &byte) in payload.iter().take(FULL_STRIP_LEN / 2).enumerate() {
                let low_index = i.saturating_mul(2);
                let high_index = low_index.saturating_add(1);
                if let (Some(&low_perm), Some(&high_perm)) = (
                    runtime_perm.get(low_index),
                    runtime_perm.get(high_index),
                ) {
                    if let Some(slot) = full.get_mut(usize::from(low_perm)) {
                        *slot = byte << 4;
                    }
                    if let Some(slot) = full.get_mut(usize::from(high_perm)) {
                        *slot = byte & 0xf0;
                    }
                }
            }
        }
        other => bail!("unsupported EP 0x82 decode mode {other} (expected 8 or 4)"),
    }
    let primary: [u8; PRIMARY_STRIP_LEN] = full
        .get(..PRIMARY_STRIP_LEN)
        .and_then(|slice| slice.try_into().ok())
        .context("full strip shorter than primary strip")?;
    Ok(primary)
}

/// True if a row is pure `0xff` padding.
pub fn is_padding_row(row: &[u8; PRIMARY_STRIP_LEN]) -> bool {
    row.iter().all(|&pixel| pixel == 0xff)
}

/// Heuristic to discard empty/background lines before and after a finger
/// touch. A row is active when it is not padding, has enough dynamic range
/// and contains a meaningful number of pixels differing from its background
/// value (the most frequent byte).
pub fn is_active_row(row: &[u8; PRIMARY_STRIP_LEN]) -> bool {
    if is_padding_row(row) {
        return false;
    }
    let mut histogram = [0u16; 256];
    for &pixel in row {
        if let Some(count) = histogram.get_mut(usize::from(pixel)) {
            *count = count.saturating_add(1);
        }
    }
    let (background, _) = histogram
        .iter()
        .enumerate()
        .max_by_key(|(_, count)| **count)
        .map_or((0, 0), |(value, count)| {
            (u8::try_from(value).unwrap_or(0), *count)
        });
    let min_pixel = row.iter().copied().min().unwrap_or(0);
    let max_pixel = row.iter().copied().max().unwrap_or(0);
    let deviations = row
        .iter()
        .filter(|&&pixel| pixel.abs_diff(background) > 16)
        .count();
    deviations >= 10 && max_pixel.saturating_sub(min_pixel) >= 80
}

fn strip_len_f64() -> f64 {
    f64::from(u16::try_from(PRIMARY_STRIP_LEN).unwrap_or(u16::MAX))
}

fn row_std_dev(row: &[u8; PRIMARY_STRIP_LEN]) -> f64 {
    let mean = row.iter().map(|&p| f64::from(p)).sum::<f64>() / strip_len_f64();
    let variance = row
        .iter()
        .map(|&p| {
            let delta = f64::from(p) - mean;
            delta * delta
        })
        .sum::<f64>()
        / strip_len_f64();
    variance.sqrt()
}

// Preserve the floating-point vertical scaling used by reconstruction.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn scaled_height(row_count: usize, cap: usize) -> usize {
    let wanted = ((row_count as f64) * VERTICAL_SCALE).round() as usize;
    wanted.clamp(1, cap)
}

/// Reconstructed 8-bit grayscale fingerprint raster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ImageBuilder {
    rows: Vec<[u8; PRIMARY_STRIP_LEN]>,
    profile: DeviceProfile,
}

impl ImageBuilder {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_profile(profile: DeviceProfile) -> Self {
        Self {
            rows: Vec::new(),
            profile,
        }
    }

    /// Decode and append one non-calibration swipe frame.
    pub fn push_frame(&mut self, frame: &RawFrame) -> Result<()> {
        if frame.is_ignored_for_swipe() {
            return Ok(());
        }
        let row = unpack_line_with_profile(&self.profile, frame.header, &frame.payload)?;
        self.rows.push(row);
        Ok(())
    }

    pub fn raw_row_count(&self) -> usize {
        self.rows.len()
    }

    /// Filter background/padding rows and stitch the active rows into a
    /// 200-column image, capped at [`IMAGE_MAX_HEIGHT`] rows.
    pub fn finish(self, max_height: usize) -> Result<Image> {
        // While the finger rests on the sensor the scanline repeats with only
        // sensor noise. Keep only rows that advanced the image by a roughly
        // fixed physical motion step, normalizing the threshold by row
        // contrast so contact pressure does not change the vertical scale.
        const GATE_NOISE: f64 = 8.0;
        const GATE_CONTRAST: f64 = 0.105;

        let profile = self.profile;
        let cap = max_height.min(profile.image_max_height);
        let mut rows: Vec<[u8; PRIMARY_STRIP_LEN]> =
            self.rows.iter().copied().filter(is_active_row).collect();
        if rows.is_empty() {
            // Fallback for unusual/low-contrast captures: keep all non-padding
            // rows only if there is at least one.
            rows = self
                .rows
                .into_iter()
                .filter(|row| !is_padding_row(row))
                .collect();
        }
        ensure!(
            !rows.is_empty(),
            "no active swipe rows to reconstruct (all rows were padding/background)"
        );

        if rows.len() > 1 {
            let first_row = *rows
                .first()
                .ok_or_else(|| anyhow!("no active swipe rows to reconstruct"))?;
            let mut gated: Vec<[u8; PRIMARY_STRIP_LEN]> = Vec::with_capacity(rows.len());
            gated.push(first_row);
            let mut last_std = row_std_dev(&first_row);
            let mut last_row = first_row;
            for row in rows.into_iter().skip(1) {
                let std = row_std_dev(&row);
                let threshold = GATE_NOISE + GATE_CONTRAST * (std + last_std) / 2.0;
                let diff = row
                    .iter()
                    .zip(last_row.iter())
                    .map(|(&a, &b)| f64::from(a.abs_diff(b)))
                    .sum::<f64>()
                    / strip_len_f64();
                if diff >= threshold {
                    gated.push(row);
                    last_row = row;
                    last_std = std;
                }
            }
            rows = gated;
        }
        let height = scaled_height(rows.len(), cap);
        let span = rows.len();
        let mut resampled = Vec::with_capacity(height);
        for y in 0..height {
            let start = y
                .checked_mul(span)
                .and_then(|offset| offset.checked_div(height))
                .context("resample row overflow")?;
            let next = y.saturating_add(1);
            let end = next
                .checked_mul(span)
                .and_then(|offset| offset.checked_div(height))
                .context("resample row overflow")?
                .max(start.saturating_add(1))
                .min(span);
            let count = u32::try_from(end.saturating_sub(start)).context("invalid row span")?;
            let slice = rows
                .get(start..end)
                .context("resample row range out of bounds")?;
            let mut out = [0u8; PRIMARY_STRIP_LEN];
            for (x, pixel) in out.iter_mut().enumerate() {
                let sum: u32 = slice
                    .iter()
                    .map(|row| u32::from(row.get(x).copied().unwrap_or(0)))
                    .sum();
                let average = sum.checked_div(count).context("zero resample row count")?;
                *pixel = u8::try_from(average).unwrap_or(0);
            }
            resampled.push(out);
        }
        rows = resampled;
        let height = rows.len();
        let capacity = profile
            .image_width
            .checked_mul(height)
            .context("image dimensions overflow")?;
        let mut pixels = Vec::with_capacity(capacity);
        for row in rows {
            pixels.extend_from_slice(&row);
        }
        let mut image = Image {
            width: profile.image_width,
            height,
            pixels,
        };
        image.normalize_contrast();
        Ok(image)
    }
}

impl Image {
    /// Linearly stretch the grayscale raster to the full `0..=255` range.
    /// Flat images are left unchanged to avoid a division by zero.
    pub fn normalize_contrast(&mut self) {
        let Some(&min_pixel) = self.pixels.iter().min() else {
            return;
        };
        let max_pixel = self.pixels.iter().copied().max().unwrap_or(min_pixel);
        if max_pixel <= min_pixel {
            return;
        }
        let range = u32::from(max_pixel.saturating_sub(min_pixel));
        for pixel in &mut self.pixels {
            let scaled = u32::from(pixel.saturating_sub(min_pixel))
                .saturating_mul(255)
                .checked_div(range)
                .unwrap_or(0);
            *pixel = u8::try_from(scaled).unwrap_or(0);
        }
    }

    /// Serialize as binary PGM (`P5`) with maxval 255.
    pub fn to_pgm_bytes(&self) -> Vec<u8> {
        let header = format!("P5\n{} {}\n255\n", self.width, self.height);
        let mut out = Vec::with_capacity(header.len().saturating_add(self.pixels.len()));
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.pixels);
        out
    }

    pub fn write_pgm(&self, path: &Path) -> Result<()> {
        let bytes = self.to_pgm_bytes();
        std::fs::write(path, &bytes)
            .with_context(|| format!("failed to write PGM {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(marker: u8, seq: u16, mode_mode: u8) -> [u8; 8] {
        let seq = seq.to_le_bytes();
        let seq_lo = seq.first().copied().unwrap_or(0);
        let seq_hi = seq.get(1).copied().unwrap_or(0);
        [
            0x01,
            marker,
            seq_lo,
            seq_hi,
            0x06,
            0x06,
            0x10 | (mode_mode & 0x0f),
            0x00,
        ]
    }

    #[test]
    fn parses_frame_header_fields() -> anyhow::Result<()> {
        let raw = [0x01, 0xfe, 0x34, 0x12, 0x06, 0x07, 0x18, 0x08];
        let header = FrameHeader::parse(&raw)?;
        assert_eq!(header.marker, 0xfe);
        assert!(!header.is_terminator());
        assert_eq!(header.sequence, 0x1234);
        assert_eq!(header.status_a, 0x06);
        assert_eq!(header.status_b, 0x07);
        assert_eq!(header.mode_byte, 0x18);
        assert_eq!(header.decode_mode(), 8);
        assert_eq!(header.flags, 0x08);

        let term = FrameHeader::parse(&[0x01, 0x01, 0, 0, 0, 0, 0, 0])?;
        assert!(term.is_terminator());
        assert!(FrameHeader::parse(&[0x02, 0xfe, 0, 0, 0, 0, 0x18, 0]).is_err());
        assert!(FrameHeader::parse(&[0x01, 0x55, 0, 0, 0, 0, 0x18, 0]).is_err());
        Ok(())
    }

    #[test]
    fn splits_208_and_272_byte_frames_and_terminator() -> anyhow::Result<()> {
        let mut stream = Vec::new();
        for seq in 0..2u16 {
            stream.extend_from_slice(&header_bytes(0xfe, seq, 8));
            let fill = u8::try_from(seq).unwrap_or(0);
            stream.extend(std::iter::repeat_n(fill, PRIMARY_STRIP_LEN));
        }
        stream.extend_from_slice(&header_bytes(0xfe, 2, 8));
        stream.extend(std::iter::repeat_n(0x22u8, FULL_STRIP_LEN));
        stream.extend_from_slice(&[0x01, 0x01, 0, 0, 0, 0, 0, 0]);
        let frames = split_frames(&stream)?;
        assert_eq!(frames.len(), 3);
        let first = frames
            .first()
            .ok_or_else(|| anyhow!("missing first frame"))?;
        assert!(!first.calibration);
        assert_eq!(first.payload.len(), PRIMARY_STRIP_LEN);
        assert_eq!(first.header.sequence, 0);
        let third = frames
            .get(2)
            .ok_or_else(|| anyhow!("missing third frame"))?;
        assert!(third.calibration);
        assert_eq!(third.payload.len(), FULL_STRIP_LEN);
        Ok(())
    }

    #[test]
    fn layout_columns_and_runtime_permutation_match_docs() {
        assert_eq!(
            VFS4XX_12A_LAYOUT_COLUMNS.get(..4),
            Some([26u16, 27, 28, 29].as_slice())
        );
        assert_eq!(VFS4XX_12A_LAYOUT_COLUMNS.get(199), Some(&225));
        assert_eq!(VFS4XX_12A_LAYOUT_COLUMNS.get(200), Some(&20));
        assert_eq!(VFS4XX_12A_LAYOUT_COLUMNS.get(220), Some(&0));
        assert_eq!(VFS4XX_12A_LAYOUT_COLUMNS.get(221), Some(&279));
        assert_eq!(VFS4XX_12A_LAYOUT_COLUMNS.get(263), Some(&237));

        assert_eq!(VFS4XX_RUNTIME_PERM.first(), Some(&199));
        assert_eq!(VFS4XX_RUNTIME_PERM.get(199), Some(&0));
        assert_eq!(VFS4XX_RUNTIME_PERM.get(200), Some(&262));
        assert_eq!(VFS4XX_RUNTIME_PERM.get(261), Some(&201));
        assert_eq!(VFS4XX_RUNTIME_PERM.get(262), Some(&263));
        assert_eq!(VFS4XX_RUNTIME_PERM.get(263), Some(&200));
    }

    #[test]
    fn descrambles_8bit_line_by_reversing_primary_columns() -> anyhow::Result<()> {
        let header = FrameHeader::parse(&header_bytes(0xfe, 0, 8))?;
        let payload: Vec<u8> = (0..PRIMARY_STRIP_LEN)
            .map(|i| u8::try_from(i).unwrap_or(0).wrapping_add(1))
            .collect();
        let row = unpack_line(header, &payload)?;
        assert_eq!(row.first(), Some(&200));
        assert_eq!(row.get(1), Some(&199));
        assert_eq!(row.get(199), Some(&1));

        let full_payload: Vec<u8> = (0..FULL_STRIP_LEN)
            .map(|i| u8::try_from(i).unwrap_or(0))
            .collect();
        let row = unpack_line(header, &full_payload)?;
        assert_eq!(row.first(), Some(&199));
        assert_eq!(row.get(199), Some(&0));
        Ok(())
    }

    #[test]
    fn unpacks_4bit_line() -> anyhow::Result<()> {
        let header = FrameHeader::parse(&header_bytes(0xfe, 0, 4))?;
        let mut payload = vec![0u8; FULL_STRIP_LEN / 2];
        if let Some(first) = payload.first_mut() {
            *first = 0xab;
        }
        let row = unpack_line(header, &payload)?;
        // perm[0] = 199 and perm[1] = 198; vendor code shifts u8 left by 4.
        assert_eq!(row.get(199), Some(&0xb0));
        assert_eq!(row.get(198), Some(&0xa0));
        let short = payload
            .get(..10)
            .ok_or_else(|| anyhow!("short payload not available"))?;
        assert!(unpack_line(header, short).is_err());
        Ok(())
    }

    fn push_row(
        builder: &mut ImageBuilder,
        values: [u8; PRIMARY_STRIP_LEN],
    ) -> anyhow::Result<()> {
        let mut payload = values.to_vec();
        // Compensate the primary-column reversal so the reconstructed row
        // equals `values`.
        payload.reverse();
        let frame = RawFrame {
            header: FrameHeader {
                marker: 0xfe,
                sequence: 0,
                status_a: 6,
                status_b: 6,
                mode_byte: 0x18,
                flags: 0,
            },
            payload,
            calibration: false,
        };
        builder.push_frame(&frame)
    }

    #[test]
    fn filters_background_and_padding_rows_and_builds_image() -> anyhow::Result<()> {
        let mut builder = ImageBuilder::new();
        push_row(&mut builder, [0xff; PRIMARY_STRIP_LEN])?;
        push_row(&mut builder, [0x80; PRIMARY_STRIP_LEN])?;
        for seed in 0..8u8 {
            let mut active = [0x40u8; PRIMARY_STRIP_LEN];
            for (index, pixel) in active.iter_mut().enumerate() {
                let mixed = index
                    .wrapping_mul(37)
                    .wrapping_add(usize::from(seed).wrapping_mul(71));
                *pixel = if mixed & 1 == 0 { 0x20 } else { 0x90 };
            }
            push_row(&mut builder, active)?;
        }
        push_row(&mut builder, [0x80; PRIMARY_STRIP_LEN])?;
        let image = builder.finish(IMAGE_MAX_HEIGHT)?;
        assert_eq!(image.width, 200);
        assert_eq!(image.height, 2);
        assert_eq!(image.pixels.len(), 400);
        Ok(())
    }

    #[test]
    fn gates_stationary_rows_and_resamples_tall_swipe() -> anyhow::Result<()> {
        let mut builder = ImageBuilder::new();
        let mut row = [0x40u8; PRIMARY_STRIP_LEN];
        if let Some(first) = row.first_mut() {
            *first = 0x10;
        }
        if let Some(second) = row.get_mut(1) {
            *second = 0xf0;
        }
        // Repeated identical scanlines are stationary and must collapse.
        for _ in 0..5 {
            push_row(&mut builder, row)?;
        }
        // Four distinct moving scanlines exceed a 2-row raster cap.
        for value in [0x60u8, 0xa0, 0xd0] {
            let mut next = row;
            if let Some(slice) = next.get_mut(2..102) {
                slice.fill(value);
            }
            push_row(&mut builder, next)?;
        }
        let image = builder.finish(2)?;
        assert_eq!(image.height, 1);
        assert_eq!(image.pixels.len(), PRIMARY_STRIP_LEN);
        Ok(())
    }

    #[test]
    fn normalizes_contrast_to_full_range_and_handles_flat_images() {
        let mut image = Image {
            width: 2,
            height: 2,
            pixels: vec![100, 120, 140, 160],
        };
        image.normalize_contrast();
        assert_eq!(image.pixels, vec![0, 85, 170, 255]);

        let mut flat = Image {
            width: 2,
            height: 1,
            pixels: vec![77, 77],
        };
        flat.normalize_contrast();
        assert_eq!(flat.pixels, vec![77, 77]);
    }

    #[test]
    fn writes_binary_p5_pgm() {
        let image = Image {
            width: 2,
            height: 2,
            pixels: vec![0, 1, 254, 255],
        };
        let pgm = image.to_pgm_bytes();
        assert!(pgm.starts_with(b"P5\n2 2\n255\n"));
        assert_eq!(
            pgm.get(11..).map(<[u8]>::to_vec),
            Some(vec![0, 1, 254, 255])
        );
    }
}
