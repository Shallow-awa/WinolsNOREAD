use crate::{FirmwareImage, Result, ToolError};

#[cfg(test)]
const HIDDEN_RECORD_ID: u16 = 0x59b3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureKind {
    Noread,
    Spi,
    Bdm2go,
    UserTag,
    SuperChips,
    Hidden { encoding: u8 },
}

impl SignatureKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Noread => "NOREAD",
            Self::Spi => "EVC.EVC.",
            Self::Bdm2go => "BDM2GO",
            Self::UserTag => "Tag:",
            Self::SuperChips => "SUPERCHIPS",
            Self::Hidden { .. } => "hidden",
        }
    }

    pub fn is_hidden(self) -> bool {
        matches!(self, Self::Hidden { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub kind: SignatureKind,
    pub address: u64,
    pub size: usize,
    pub account: Option<u32>,
    pub provider: Option<u8>,
    pub number: Option<u32>,
    pub text: Option<String>,
    pub hidden: Option<bool>,
    pub encoding: Option<u8>,
    pub record_id: Option<u16>,
    pub payload: Option<Vec<u8>>,
}

impl Signature {
    pub fn account_valid(&self) -> bool {
        self.account
            .is_some_and(|account| account >= 2 && account != 5 && account != u32::MAX)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanReport {
    pub records: Vec<Signature>,
}

impl ScanReport {
    pub fn noread_count(&self) -> usize {
        self.records
            .iter()
            .filter(|record| record.kind == SignatureKind::Noread)
            .count()
    }

    pub fn hidden_count(&self) -> usize {
        self.records
            .iter()
            .filter(|record| record.kind.is_hidden())
            .count()
    }

    pub fn plain_count(&self) -> usize {
        self.records.len() - self.hidden_count()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CleanResult {
    pub modified_records: usize,
    pub modified_bytes: usize,
    pub remaining: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestoreResult {
    pub cells: usize,
    pub modified_bytes: usize,
}

pub fn scan(image: &FirmwareImage) -> ScanReport {
    let mut records = Vec::new();
    for segment in &image.segments {
        scan_plain(segment.start, &segment.bytes, &mut records);
        scan_hidden(segment.start, &segment.bytes, &mut records);
    }
    records.sort_by(|left, right| {
        right
            .size
            .cmp(&left.size)
            .then_with(|| left.address.cmp(&right.address))
            .then_with(|| left.kind.label().cmp(right.kind.label()))
    });

    let mut deduplicated: Vec<Signature> = Vec::new();
    for record in records {
        let record_start = record.address;
        let record_end = record.address + record.size as u64;
        let overlaps = deduplicated.iter().any(|previous| {
            record_start < previous.address + previous.size as u64 && record_end > previous.address
        });
        if !overlaps {
            deduplicated.push(record);
        }
    }
    deduplicated.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then_with(|| left.kind.label().cmp(right.kind.label()))
    });
    ScanReport {
        records: deduplicated,
    }
}

pub fn clean(
    image: &mut FirmwareImage,
    report: &ScanReport,
    keep_hidden: bool,
) -> Result<CleanResult> {
    let mut modified_records = 0usize;
    let mut modified_ranges: Vec<(u64, u64)> = Vec::new();

    for record in &report.records {
        if keep_hidden && record.kind.is_hidden() {
            continue;
        }
        let segment = image
            .segments
            .iter_mut()
            .find(|segment| {
                record.address >= segment.start
                    && record.address + record.size as u64 <= segment.end_exclusive()
            })
            .ok_or_else(|| {
                ToolError::new(format!(
                    "signature at 0x{:08X} does not fit any data segment",
                    record.address
                ))
            })?;
        let offset = (record.address - segment.start) as usize;
        let (modified_address, modified_size) =
            if let SignatureKind::Hidden { encoding } = record.kind {
                let relative = neutralize_hidden_record(&mut segment.bytes, offset, encoding)?;
                (record.address + relative as u64, 1)
            } else {
                segment.bytes[offset..offset + record.size].fill(0xff);
                (record.address, record.size)
            };
        modified_records += 1;
        let modified_end = modified_address + modified_size as u64;
        if let Some(previous) = modified_ranges.last_mut()
            && modified_address <= previous.1
        {
            previous.1 = previous.1.max(modified_end);
        } else {
            modified_ranges.push((modified_address, modified_end));
        }
    }
    let modified_bytes = modified_ranges
        .iter()
        .map(|(start, end)| (end - start) as usize)
        .sum();

    let verification = scan(image);
    if keep_hidden {
        if verification.plain_count() != 0 {
            return Err(ToolError::new(format!(
                "cleanup verification failed: {} plain signatures remain",
                verification.plain_count()
            )));
        }
    } else if !verification.records.is_empty() {
        return Err(ToolError::new(format!(
            "cleanup verification failed: {} signatures remain",
            verification.records.len()
        )));
    }

    Ok(CleanResult {
        modified_records,
        modified_bytes,
        remaining: verification.records.len(),
    })
}

/// Restore the exact byte/bit lane overwritten by WinOLS Sign Hexdump.
///
/// `cells` is the map cell count recovered from the project or map metadata.
/// The encoding comes from the decoded signature. Original values are copied
/// only through the mask that WinOLS overwrote, so unrelated bits and bytes
/// outside the selected lane are left untouched.
pub fn restore_hidden_signature(
    image: &mut FirmwareImage,
    original: &FirmwareImage,
    record: &Signature,
    cells: usize,
) -> Result<RestoreResult> {
    let SignatureKind::Hidden { encoding } = record.kind else {
        return Err(ToolError::new(format!(
            "signature at 0x{:08X} is not a modern WinOLS map signature",
            record.address
        )));
    };
    restore_map_lane(image, original, record.address, cells, encoding)
}

/// Restore a WinOLS map lane using explicit project metadata.
///
/// This variant does not require a still-valid signature record. It is used
/// when the signature was disturbed or when the caller already knows the map
/// data organization from project metadata.
pub fn restore_map_lane(
    image: &mut FirmwareImage,
    original: &FirmwareImage,
    start: u64,
    cells: usize,
    encoding: u8,
) -> Result<RestoreResult> {
    if cells == 0 {
        return Err(ToolError::new("map cell count must be greater than zero"));
    }

    let mut changes = Vec::new();
    for index in 0..cells {
        let (relative, mask) = match encoding {
            1 => (index, 0x01u8),
            2 => ((index / 2) * 4 + if index & 1 == 0 { 1 } else { 3 }, 0x0f),
            3 => ((index / 2) * 4 + if index & 1 == 0 { 0 } else { 2 }, 0x0f),
            4 => (index * 4 + 3, 0xff),
            5 => (index * 4, 0xff),
            _ => {
                return Err(ToolError::new(format!(
                    "unsupported hidden signature encoding {encoding}"
                )));
            }
        };
        let address = start
            .checked_add(relative as u64)
            .ok_or_else(|| ToolError::new("restoration carrier address overflow"))?;
        let current_byte = read_image_byte(image, address)?;
        let original_byte = read_image_byte(original, address)?;
        let restored = (current_byte & !mask) | (original_byte & mask);
        changes.push((address, current_byte, restored));
    }

    let mut modified_bytes = 0usize;
    for (address, current_byte, restored) in changes {
        if current_byte == restored {
            continue;
        }
        let segment = image
            .segments
            .iter_mut()
            .find(|segment| address >= segment.start && address < segment.end_exclusive())
            .ok_or_else(|| ToolError::new("restoration target is outside the image"))?;
        segment.bytes[(address - segment.start) as usize] = restored;
        modified_bytes += 1;
    }
    Ok(RestoreResult {
        cells,
        modified_bytes,
    })
}

fn read_image_byte(image: &FirmwareImage, address: u64) -> Result<u8> {
    let segment = image
        .segments
        .iter()
        .find(|segment| address >= segment.start && address < segment.end_exclusive())
        .ok_or_else(|| {
            ToolError::new(format!(
                "address 0x{address:08X} is outside the source image"
            ))
        })?;
    Ok(segment.bytes[(address - segment.start) as usize])
}

/// Invalidate a modern WinOLS hidden signature with the smallest additional
/// carrier change. WinOLS itself overwrites a whole map lane with a
/// pseudo-random stream, so filling the detected record with `FF` would cause
/// extra damage without restoring calibration values. Flipping one carrier
/// bit in decoded magic byte 1 makes the fixed-header and checksum chain fail.
fn neutralize_hidden_record(carrier: &mut [u8], offset: usize, encoding: u8) -> Result<usize> {
    let relative = match encoding {
        1 => 8,
        2 => 5,
        3 => 4,
        4 => 7,
        5 => 4,
        _ => {
            return Err(ToolError::new(format!(
                "unsupported hidden signature encoding {encoding}"
            )));
        }
    };
    let position = offset
        .checked_add(relative)
        .ok_or_else(|| ToolError::new("hidden signature carrier address overflow"))?;
    let byte = carrier.get_mut(position).ok_or_else(|| {
        ToolError::new("hidden signature magic carrier is outside the data segment")
    })?;
    *byte ^= 1;
    Ok(relative)
}

fn scan_plain(base: u64, data: &[u8], output: &mut Vec<Signature>) {
    find_all(data, b"NOREAD", |offset| {
        if offset + 16 <= data.len() {
            let account = u32::from_le_bytes(data[offset + 12..offset + 16].try_into().unwrap());
            output.push(Signature {
                kind: SignatureKind::Noread,
                address: base + offset as u64,
                size: 16,
                account: Some(account),
                provider: None,
                number: None,
                text: None,
                hidden: None,
                encoding: None,
                record_id: None,
                payload: None,
            });
        }
    });

    find_all(data, b"EVC.EVC.", |offset| {
        if offset + 16 <= data.len() {
            output.push(simple_signature(SignatureKind::Spi, base, offset, 16));
        }
    });

    find_all(data, b"BDM2GO", |offset| {
        if offset + 16 <= data.len() {
            let account = (data[offset + 11] == b'/')
                .then(|| u32::from_le_bytes(data[offset + 12..offset + 16].try_into().unwrap()));
            output.push(Signature {
                kind: SignatureKind::Bdm2go,
                address: base + offset as u64,
                size: 16,
                account,
                provider: Some(data[offset + 6]),
                number: Some(u32::from_le_bytes(
                    data[offset + 7..offset + 11].try_into().unwrap(),
                )),
                text: None,
                hidden: None,
                encoding: None,
                record_id: None,
                payload: None,
            });
        }
    });

    find_all(data, b"Tag:", |offset| {
        if offset + 32 <= data.len() {
            let field = &data[offset + 4..offset + 32];
            let length = field
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(field.len());
            let mut text = Signature {
                kind: SignatureKind::UserTag,
                address: base + offset as u64,
                size: 32,
                account: None,
                provider: None,
                number: None,
                text: None,
                hidden: None,
                encoding: None,
                record_id: None,
                payload: None,
            };
            text.text = Some(String::from_utf8_lossy(&field[..length]).into_owned());
            output.push(text);
        }
    });

    find_all(data, b"SUPERCHIPS", |offset| {
        if offset + 16 <= data.len() {
            output.push(simple_signature(
                SignatureKind::SuperChips,
                base,
                offset,
                16,
            ));
        }
    });
}

fn simple_signature(kind: SignatureKind, base: u64, offset: usize, size: usize) -> Signature {
    Signature {
        kind,
        address: base + offset as u64,
        size,
        account: None,
        provider: None,
        number: None,
        text: None,
        hidden: None,
        encoding: None,
        record_id: None,
        payload: None,
    }
}

fn scan_hidden(base: u64, data: &[u8], output: &mut Vec<Signature>) {
    for offset in 0..data.len() {
        let Some(encoding) = detect_hidden_kind(data, offset) else {
            continue;
        };
        let Some((hidden, record_id, payload, size)) = decode_hidden(data, offset, encoding) else {
            continue;
        };
        output.push(Signature {
            kind: SignatureKind::Hidden { encoding },
            address: base + offset as u64,
            size,
            account: None,
            provider: None,
            number: None,
            text: None,
            hidden: Some(hidden),
            encoding: Some(encoding),
            record_id: Some(record_id),
            payload: Some(payload),
        });
    }
}

fn detect_hidden_kind(data: &[u8], offset: usize) -> Option<u8> {
    if offset + 16 > data.len() {
        return None;
    }
    if offset + 32 <= data.len() {
        let read = |relative: usize| {
            u64::from_le_bytes(
                data[offset + relative..offset + relative + 8]
                    .try_into()
                    .unwrap(),
            )
        };
        let (q0, q1, q2, q3) = (read(0), read(8), read(16), read(24));
        const MASK: u64 = 0x0101_0101_0101_0101;
        if ((q1 ^ q0) & MASK) == 0x0100_0100_0101_0101
            && ((q2 ^ q0) & MASK) == 0x0101_0000_0000_0101
            && ((q3 ^ q0) & MASK) == 0x0000_0100_0001_0000
        {
            return Some(1);
        }
    }

    let word = |relative: usize| {
        u32::from_le_bytes(
            data[offset + relative..offset + relative + 4]
                .try_into()
                .unwrap(),
        )
    };
    let (d0, d1, d2, d3) = (word(0), word(4), word(8), word(12));
    let diff = d0 ^ d1;
    if (diff & 0x0f00_0f00) == 0x0f00_0500
        && ((d2 ^ d0) & 0x0f00_0f00) == 0x0c00_0300
        && ((d3 ^ d0) & 0x0f00_0f00) == 0x0200_0400
    {
        return Some(2);
    }
    if (diff & 0x000f_000f) == 0x000f_0005
        && ((d2 ^ d0) & 0x000f_000f) == 0x000c_0003
        && ((d3 ^ d0) & 0x000f_000f) == 0x0002_0004
    {
        return Some(3);
    }
    if (diff & 0xff) == 0xf5 && ((d2 ^ d0) & 0xff) == 0xc3 && ((d3 ^ d0) & 0xff) == 0x24 {
        return Some(5);
    }
    let seed = data[offset + 3];
    if (data[offset + 7] ^ seed) == 0xf5
        && (data[offset + 11] ^ seed) == 0xc3
        && (data[offset + 15] ^ seed) == 0x24
    {
        Some(4)
    } else {
        None
    }
}

fn decode_hidden(data: &[u8], offset: usize, encoding: u8) -> Option<(bool, u16, Vec<u8>, usize)> {
    let available = &data[offset..];
    let logical_count = if encoding == 1 {
        available.len().min(256)
    } else {
        (available.len() / 4).min(256)
    };
    if logical_count < 8 {
        return None;
    }

    let mut decoded = [0u8; 256];
    if encoding == 1 {
        for (bit, byte) in available[..logical_count * 8].iter().enumerate() {
            decoded[bit >> 3] |= (byte & 1) << (7 - (bit & 7));
        }
    } else {
        for (index, byte) in decoded[..logical_count].iter_mut().enumerate() {
            let cursor = offset + index * 4;
            *byte = match encoding {
                2 => (data[cursor + 1] & 0x0f) | ((data[cursor + 3] & 0x0f) << 4),
                3 => (data[cursor] & 0x0f) | ((data[cursor + 2] & 0x0f) << 4),
                4 => data[cursor + 3],
                _ => data[cursor],
            };
        }
    }
    let seed = decoded[0];
    for byte in &mut decoded[1..logical_count] {
        *byte ^= seed;
    }
    if decoded[1..4] != [0xf5, 0xc3, 0x24] {
        return None;
    }
    let length = usize::from(decoded[4] & 0x7f);
    if !(1..=127).contains(&length) {
        return None;
    }
    if 8 + length > logical_count {
        return None;
    }
    let hidden = decoded[4] & 0x80 != 0;
    let record_id = u16::from_le_bytes([decoded[5], decoded[6]]);
    if hidden_checksum(&decoded) != decoded[7] {
        return None;
    }
    // WinOLS writes this record at the start of a map-wide pseudo-random lane.
    // Only these bytes belong to the validated record. The rest of the lane is
    // random padding whose boundary depends on map metadata, not the record.
    let size = if encoding == 1 {
        (8 + length) * 8
    } else {
        (8 + length) * 4
    };
    Some((hidden, record_id, decoded[8..8 + length].to_vec(), size))
}

fn hidden_checksum(decoded: &[u8; 256]) -> u8 {
    let mut value = decoded[4] ^ decoded[6] ^ decoded[5] ^ decoded[3] ^ decoded[2] ^ decoded[1];
    for (index, byte) in decoded[8..8 + usize::from(decoded[4] & 0x7f)]
        .iter()
        .enumerate()
    {
        value ^= ((257u16 * u16::from(*byte)) >> (index & 7)) as u8;
    }
    value
}

fn find_all(haystack: &[u8], needle: &[u8], mut visitor: impl FnMut(usize)) {
    if needle.is_empty() || needle.len() > haystack.len() {
        return;
    }
    let mut cursor = 0usize;
    while cursor + needle.len() <= haystack.len() {
        let Some(relative) = haystack[cursor..]
            .windows(needle.len())
            .position(|window| window == needle)
        else {
            break;
        };
        let found = cursor + relative;
        visitor(found);
        cursor = found + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{ContainerFormat, FormatChoice, Segment, parse};

    #[test]
    fn removes_plain_signatures_and_preserves_neighboring_data() {
        let mut bytes = vec![0x55; 0x300];
        let mut noread = [0u8; 16];
        noread[..6].copy_from_slice(b"NOREAD");
        noread[12..].copy_from_slice(&22905u32.to_le_bytes());
        bytes[0x40..0x50].copy_from_slice(&noread);
        bytes[0x50..0x60].copy_from_slice(b"EVC.EVC.\0\0\0\0\0\0\0\0");
        bytes[0x60..0x70].copy_from_slice(&[
            b'B', b'D', b'M', b'2', b'G', b'O', 3, 1, 2, 3, 4, b'/', 0x45, 0xaa, 3, 0,
        ]);
        bytes[0x70..0x74].copy_from_slice(b"Tag:");
        bytes[0x74..0x79].copy_from_slice(b"local");
        bytes[0x100..0x10a].copy_from_slice(b"SUPERCHIPS");
        bytes[0x180] = 0x7e;
        let mut image = FirmwareImage {
            format: ContainerFormat::Raw,
            segments: vec![Segment { start: 0, bytes }],
        };

        let report = scan(&image);
        assert_eq!(report.records.len(), 5);
        assert_eq!(report.noread_count(), 1);
        let result = clean(&mut image, &report, false).unwrap();
        assert_eq!(result.remaining, 0);
        assert!(
            image.segments[0].bytes[0x40..0x90]
                .iter()
                .all(|byte| *byte == 0xff)
        );
        assert!(
            image.segments[0].bytes[0x100..0x110]
                .iter()
                .all(|byte| *byte == 0xff)
        );
        assert_eq!(image.segments[0].bytes[0x180], 0x7e);
    }

    #[test]
    fn recognizes_bdm_marker_even_when_its_separator_is_missing() {
        let mut bytes = vec![0x55; 0x40];
        bytes[0x10..0x16].copy_from_slice(b"BDM2GO");
        bytes[0x1b] = b'X';
        let mut image = FirmwareImage {
            format: ContainerFormat::Raw,
            segments: vec![Segment { start: 0, bytes }],
        };
        let report = scan(&image);
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].kind, SignatureKind::Bdm2go);
        assert_eq!(report.records[0].account, None);
        let result = clean(&mut image, &report, false).unwrap();
        assert_eq!(result.remaining, 0);
        assert!(
            image.segments[0].bytes[0x10..0x20]
                .iter()
                .all(|byte| *byte == 0xff)
        );
    }

    #[test]
    fn decodes_and_removes_all_five_hidden_record_encodings() {
        let mut bytes = Vec::new();
        for encoding in 1..=5 {
            bytes.extend_from_slice(&hidden_fixture(encoding));
            bytes.extend_from_slice(&[0xaa; 64]);
        }
        let mut image = parse("hidden.bin", &bytes, FormatChoice::Raw).unwrap();
        let report = scan(&image);
        assert_eq!(report.hidden_count(), 5);
        for record in &report.records {
            assert_eq!(record.payload.as_deref(), Some(b"NOREAD".as_slice()));
        }
        let mut preserved = image.clone();
        let preserved_result = clean(&mut preserved, &report, true).unwrap();
        assert_eq!(preserved_result.modified_records, 0);
        assert_eq!(preserved_result.remaining, 5);
        assert_eq!(preserved, image);

        let result = clean(&mut image, &report, false).unwrap();
        assert_eq!(result.remaining, 0);
    }

    #[test]
    fn reports_record_span_and_neutralizes_one_carrier_byte() {
        for encoding in 1..=5 {
            let bytes = hidden_fixture(encoding);
            let mut image = parse("modern-signature.bin", &bytes, FormatChoice::Raw).unwrap();
            let report = scan(&image);
            assert_eq!(report.records.len(), 1);
            let record = &report.records[0];
            let expected_span = if encoding == 1 {
                (8 + b"NOREAD".len()) * 8
            } else {
                (8 + b"NOREAD".len()) * 4
            };
            assert_eq!(record.size, expected_span);
            assert!(record.size < if encoding == 1 { 2048 } else { 1024 });

            let before = image.segments[0].bytes.clone();
            let result = clean(&mut image, &report, false).unwrap();
            assert_eq!(result.remaining, 0);
            assert_eq!(result.modified_bytes, 1);
            let changed = before
                .iter()
                .zip(&image.segments[0].bytes)
                .filter(|(left, right)| left != right)
                .count();
            assert_eq!(changed, 1, "encoding {encoding}");
        }
    }

    #[test]
    fn accepts_foreign_hidden_record_ids_like_winols_description_scan() {
        let mut logical = [0u8; 256];
        logical[1..4].copy_from_slice(&[0xf5, 0xc3, 0x24]);
        logical[4] = 0x80 | b"NOREAD".len() as u8;
        logical[5..7].copy_from_slice(&0x1234u16.to_le_bytes());
        logical[8..14].copy_from_slice(b"NOREAD");
        logical[7] = hidden_checksum(&logical);
        logical[0] = 0x35;
        for byte in &mut logical[1..] {
            *byte ^= 0x35;
        }
        let mut carrier = vec![0xfe; 2048];
        for (bit, byte) in carrier.iter_mut().enumerate() {
            *byte |= (logical[bit >> 3] >> (7 - (bit & 7))) & 1;
        }
        let image = parse("foreign-hidden.bin", &carrier, FormatChoice::Raw).unwrap();
        let report = scan(&image);
        assert_eq!(report.hidden_count(), 1);
        assert_eq!(report.records[0].record_id, Some(0x1234));
    }

    #[test]
    fn restores_exact_map_lane_from_original_for_all_encodings() {
        for (encoding, cells) in [(1, 128usize), (2, 32), (3, 32), (4, 16), (5, 16)] {
            let protected = hidden_fixture(encoding);
            let mut original = protected.clone();
            let image = parse("protected-map.bin", &protected, FormatChoice::Raw).unwrap();
            let report = scan(&image);
            assert_eq!(report.hidden_count(), 1);

            for index in 0..cells {
                let (relative, mask) = match encoding {
                    1 => (index, 0x01u8),
                    2 => ((index / 2) * 4 + if index & 1 == 0 { 1 } else { 3 }, 0x0f),
                    3 => ((index / 2) * 4 + if index & 1 == 0 { 0 } else { 2 }, 0x0f),
                    4 => (index * 4 + 3, 0xff),
                    _ => (index * 4, 0xff),
                };
                original[relative] =
                    (0x91u8.wrapping_add((index * 13) as u8) & mask) | (original[relative] & !mask);
            }
            let original_image = parse("original-map.bin", &original, FormatChoice::Raw).unwrap();
            let mut restored = image.clone();
            let result =
                restore_hidden_signature(&mut restored, &original_image, &report.records[0], cells)
                    .unwrap();
            assert_eq!(result.cells, cells);
            for index in 0..cells {
                let (relative, mask) = match encoding {
                    1 => (index, 0x01u8),
                    2 => ((index / 2) * 4 + if index & 1 == 0 { 1 } else { 3 }, 0x0f),
                    3 => ((index / 2) * 4 + if index & 1 == 0 { 0 } else { 2 }, 0x0f),
                    4 => (index * 4 + 3, 0xff),
                    _ => (index * 4, 0xff),
                };
                assert_eq!(
                    restored.segments[0].bytes[relative] & mask,
                    original[relative] & mask,
                    "encoding {encoding}, cell {index}"
                );
            }
            assert_eq!(scan(&restored).hidden_count(), 0);
        }
    }

    #[test]
    fn explicit_map_metadata_restores_a_disturbed_signature() {
        let mut protected = hidden_fixture(4);
        let mut original = protected.clone();
        for index in 0..16 {
            let position = index * 4 + 3;
            original[position] = 0x80u8.wrapping_add(index as u8);
            protected[position] = original[position] ^ 0x55;
        }
        let mut image = parse("disturbed.bin", &protected, FormatChoice::Raw).unwrap();
        let original_image = parse("disturbed-original.bin", &original, FormatChoice::Raw).unwrap();
        assert_eq!(scan(&image).hidden_count(), 0);

        restore_map_lane(&mut image, &original_image, 0, 16, 4).unwrap();
        for index in 0..16 {
            let position = index * 4 + 3;
            assert_eq!(image.segments[0].bytes[position], original[position]);
        }
    }

    #[test]
    fn does_not_double_report_a_marker_inside_user_tag_text() {
        let mut bytes = vec![0x55; 0x80];
        bytes[0x10..0x14].copy_from_slice(b"Tag:");
        bytes[0x14..0x1a].copy_from_slice(b"NOREAD");
        let image = FirmwareImage {
            format: ContainerFormat::Raw,
            segments: vec![Segment { start: 0, bytes }],
        };
        let report = scan(&image);
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].kind, SignatureKind::UserTag);
    }

    #[test]
    fn optional_real_hex_regression() {
        let Some(path) = std::env::var_os("WINOLS_NOREAD_SAMPLE_HEX") else {
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        let mut image = parse("sample.hex", &bytes, FormatChoice::Auto).unwrap();
        let original_segments: Vec<_> = image
            .segments
            .iter()
            .map(|segment| (segment.start, segment.end_exclusive()))
            .collect();
        let report = scan(&image);
        assert!(report.noread_count() >= 11);
        let result = clean(&mut image, &report, false).unwrap();
        assert_eq!(result.remaining, 0);
        assert_eq!(
            original_segments,
            image
                .segments
                .iter()
                .map(|segment| (segment.start, segment.end_exclusive()))
                .collect::<Vec<_>>()
        );
        let encoded = image.encode().unwrap();
        let parsed = parse("cleaned.hex", &encoded, FormatChoice::IntelHex).unwrap();
        assert!(scan(&parsed).records.is_empty());
    }

    fn hidden_fixture(encoding: u8) -> Vec<u8> {
        let payload = b"NOREAD";
        let mut logical = [0u8; 256];
        logical[1..4].copy_from_slice(&[0xf5, 0xc3, 0x24]);
        logical[4] = 0x80 | payload.len() as u8;
        logical[5..7].copy_from_slice(&HIDDEN_RECORD_ID.to_le_bytes());
        logical[8..8 + payload.len()].copy_from_slice(payload);
        logical[7] = hidden_checksum(&logical);
        let seed = 0x35;
        logical[0] = seed;
        for byte in &mut logical[1..] {
            *byte ^= seed;
        }
        if encoding == 1 {
            let mut output = vec![0xfe; 2048];
            for (bit, byte) in output.iter_mut().enumerate() {
                *byte |= (logical[bit >> 3] >> (7 - (bit & 7))) & 1;
            }
            return output;
        }
        let mut output = vec![0xff; 1024];
        for (index, byte) in logical.iter().enumerate() {
            let at = index * 4;
            match encoding {
                2 => {
                    output[at + 1] = (output[at + 1] & 0xf0) | (byte & 0x0f);
                    output[at + 3] = (output[at + 3] & 0xf0) | (byte >> 4);
                }
                3 => {
                    output[at] = (output[at] & 0xf0) | (byte & 0x0f);
                    output[at + 2] = (output[at + 2] & 0xf0) | (byte >> 4);
                }
                4 => output[at + 3] = *byte,
                _ => output[at] = *byte,
            }
        }
        output
    }
}
