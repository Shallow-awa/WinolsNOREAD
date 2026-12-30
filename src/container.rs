use crate::{Result, ToolError};

const MAX_ADDRESS: u64 = u32::MAX as u64 + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerFormat {
    Raw,
    IntelHex,
    SRecord,
}

impl ContainerFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Raw => "BIN",
            Self::IntelHex => "Intel HEX",
            Self::SRecord => "Motorola S-record",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FormatChoice {
    Auto,
    Raw,
    IntelHex,
    SRecord,
}

impl FormatChoice {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "bin" | "raw" => Ok(Self::Raw),
            "hex" | "ihex" | "ihx" => Ok(Self::IntelHex),
            "s19" | "s28" | "s37" | "srec" | "mot" => Ok(Self::SRecord),
            _ => Err(ToolError::new(format!(
                "unsupported format {value:?}; use auto, bin, hex, or s19"
            ))),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
    pub start: u64,
    pub bytes: Vec<u8>,
}

impl Segment {
    pub fn end_exclusive(&self) -> u64 {
        self.start + self.bytes.len() as u64
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirmwareImage {
    pub format: ContainerFormat,
    pub segments: Vec<Segment>,
}

impl FirmwareImage {
    pub fn addressable_bytes(&self) -> usize {
        self.segments
            .iter()
            .map(|segment| segment.bytes.len())
            .sum()
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        match self.format {
            ContainerFormat::Raw => encode_raw(self),
            ContainerFormat::IntelHex => encode_intel_hex(self),
            ContainerFormat::SRecord => encode_s_record(self),
        }
    }
}

pub fn parse(name: &str, bytes: &[u8], choice: FormatChoice) -> Result<FirmwareImage> {
    if bytes.is_empty() {
        return Err(ToolError::new("input file is empty"));
    }
    let format = choose_format(name, bytes, choice)?;
    let segments = match format {
        ContainerFormat::Raw => vec![Segment {
            start: 0,
            bytes: bytes.to_vec(),
        }],
        ContainerFormat::IntelHex => parse_intel_hex(bytes)?,
        ContainerFormat::SRecord => parse_s_record(bytes)?,
    };
    if segments.is_empty() || segments.iter().all(|segment| segment.bytes.is_empty()) {
        return Err(ToolError::new("input contains no addressable data"));
    }
    Ok(FirmwareImage { format, segments })
}

fn choose_format(name: &str, bytes: &[u8], choice: FormatChoice) -> Result<ContainerFormat> {
    if choice != FormatChoice::Auto {
        return Ok(match choice {
            FormatChoice::Raw => ContainerFormat::Raw,
            FormatChoice::IntelHex => ContainerFormat::IntelHex,
            FormatChoice::SRecord => ContainerFormat::SRecord,
            FormatChoice::Auto => unreachable!(),
        });
    }

    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    if let Some(extension) = extension.as_deref() {
        match extension {
            "bin" | "raw" | "eol" => return Ok(ContainerFormat::Raw),
            "hex" | "ihex" | "ihx" => return Ok(ContainerFormat::IntelHex),
            "s19" | "s28" | "s37" | "srec" | "mot" => {
                return Ok(ContainerFormat::SRecord);
            }
            _ => {}
        }
    }

    let prefix = bytes
        .iter()
        .copied()
        .skip_while(|byte| byte.is_ascii_whitespace())
        .take(2)
        .collect::<Vec<_>>();
    if prefix.first() == Some(&b':') {
        Ok(ContainerFormat::IntelHex)
    } else if prefix.len() == 2 && prefix[0] == b'S' && prefix[1].is_ascii_digit() {
        Ok(ContainerFormat::SRecord)
    } else {
        Ok(ContainerFormat::Raw)
    }
}

fn parse_intel_hex(bytes: &[u8]) -> Result<Vec<Segment>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ToolError::new("Intel HEX input is not valid ASCII/UTF-8 text"))?;
    let mut segments = Vec::new();
    let mut base = 0u64;
    let mut saw_eof = false;

    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if saw_eof {
            return Err(ToolError::new(format!(
                "Intel HEX line {line_number}: data found after EOF record"
            )));
        }
        let record = decode_hex_line(line).map_err(|message| {
            ToolError::new(format!("Intel HEX line {line_number}: {message}"))
        })?;
        if record.len() < 5 {
            return Err(ToolError::new(format!(
                "Intel HEX line {line_number}: record is too short"
            )));
        }
        let count = usize::from(record[0]);
        if record.len() != count + 5 {
            return Err(ToolError::new(format!(
                "Intel HEX line {line_number}: byte count does not match record length"
            )));
        }
        let checksum_sum = record.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        if checksum_sum != 0 {
            return Err(ToolError::new(format!(
                "Intel HEX line {line_number}: checksum mismatch"
            )));
        }

        let offset = u16::from_be_bytes([record[1], record[2]]) as u64;
        let record_type = record[3];
        let payload = &record[4..4 + count];
        match record_type {
            0x00 => {
                let start = base.checked_add(offset).ok_or_else(|| {
                    ToolError::new(format!("Intel HEX line {line_number}: address overflow"))
                })?;
                let end = start.checked_add(payload.len() as u64).ok_or_else(|| {
                    ToolError::new(format!("Intel HEX line {line_number}: address overflow"))
                })?;
                if end > MAX_ADDRESS {
                    return Err(ToolError::new(format!(
                        "Intel HEX line {line_number}: address exceeds 32-bit range"
                    )));
                }
                if !payload.is_empty() {
                    segments.push(Segment {
                        start,
                        bytes: payload.to_vec(),
                    });
                }
            }
            0x01 => {
                if !payload.is_empty() {
                    return Err(ToolError::new(format!(
                        "Intel HEX line {line_number}: EOF record contains data"
                    )));
                }
                saw_eof = true;
            }
            0x02 => {
                if payload.len() != 2 {
                    return Err(ToolError::new(format!(
                        "Intel HEX line {line_number}: invalid extended segment address"
                    )));
                }
                base = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 4;
            }
            0x03 => {
                if payload.len() != 4 {
                    return Err(ToolError::new(format!(
                        "Intel HEX line {line_number}: invalid start segment address"
                    )));
                }
            }
            0x04 => {
                if payload.len() != 2 {
                    return Err(ToolError::new(format!(
                        "Intel HEX line {line_number}: invalid extended linear address"
                    )));
                }
                base = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 16;
            }
            0x05 => {
                if payload.len() != 4 {
                    return Err(ToolError::new(format!(
                        "Intel HEX line {line_number}: invalid start linear address"
                    )));
                }
            }
            other => {
                return Err(ToolError::new(format!(
                    "Intel HEX line {line_number}: unsupported record type 0x{other:02X}"
                )));
            }
        }
    }

    if !saw_eof {
        return Err(ToolError::new("Intel HEX input has no EOF record"));
    }
    normalize_segments(segments)
}

fn decode_hex_line(line: &str) -> std::result::Result<Vec<u8>, String> {
    let encoded = line
        .strip_prefix(':')
        .ok_or_else(|| "record does not start with ':'".to_owned())?;
    if encoded.len() % 2 != 0 {
        return Err("record contains an odd number of hex digits".into());
    }
    let mut output = Vec::with_capacity(encoded.len() / 2);
    let bytes = encoded.as_bytes();
    for [high, low] in bytes.as_chunks::<2>().0 {
        let high = hex_value(*high).ok_or_else(|| "record contains non-hex data".to_owned())?;
        let low = hex_value(*low).ok_or_else(|| "record contains non-hex data".to_owned())?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn parse_s_record(bytes: &[u8]) -> Result<Vec<Segment>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ToolError::new("S-record input is not valid ASCII/UTF-8 text"))?;
    let mut segments = Vec::new();
    let mut saw_termination = false;

    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if saw_termination {
            return Err(ToolError::new(format!(
                "S-record line {line_number}: data found after termination record"
            )));
        }
        let record = decode_s_record_line(line)
            .map_err(|message| ToolError::new(format!("S-record line {line_number}: {message}")))?;
        if record.is_empty() {
            return Err(ToolError::new(format!(
                "S-record line {line_number}: empty record"
            )));
        }
        let count = usize::from(record[0]);
        if record.len() != count + 1 {
            return Err(ToolError::new(format!(
                "S-record line {line_number}: byte count does not match record length"
            )));
        }
        let sum = record[..record.len() - 1]
            .iter()
            .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        let expected = 0xffu8.wrapping_sub(sum);
        if record[record.len() - 1] != expected {
            return Err(ToolError::new(format!(
                "S-record line {line_number}: checksum mismatch"
            )));
        }

        let record_type = line.as_bytes()[1];
        match record_type {
            b'0' => {
                validate_s_record_layout(&record, 2)?;
            }
            b'1' | b'2' | b'3' => {
                let address_bytes = match record_type {
                    b'1' => 2,
                    b'2' => 3,
                    b'3' => 4,
                    _ => unreachable!(),
                };
                validate_s_record_layout(&record, address_bytes)?;
                let address = record[1..1 + address_bytes]
                    .iter()
                    .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
                let payload = &record[1 + address_bytes..record.len() - 1];
                if !payload.is_empty() {
                    segments.push(Segment {
                        start: address,
                        bytes: payload.to_vec(),
                    });
                }
            }
            b'5' => validate_s_record_layout(&record, 2)?,
            b'6' => validate_s_record_layout(&record, 3)?,
            b'7' => {
                validate_s_record_layout(&record, 4)?;
                saw_termination = true;
            }
            b'8' => {
                validate_s_record_layout(&record, 3)?;
                saw_termination = true;
            }
            b'9' => {
                validate_s_record_layout(&record, 2)?;
                saw_termination = true;
            }
            b'4' => {
                return Err(ToolError::new(format!(
                    "S-record line {line_number}: reserved S4 record is unsupported"
                )));
            }
            other => {
                return Err(ToolError::new(format!(
                    "S-record line {line_number}: unsupported record type S{}",
                    char::from(other)
                )));
            }
        }
    }

    if !saw_termination {
        return Err(ToolError::new("S-record input has no termination record"));
    }
    normalize_segments(segments)
}

fn decode_s_record_line(line: &str) -> std::result::Result<Vec<u8>, String> {
    let bytes = line.as_bytes();
    if bytes.len() < 4
        || bytes[0] != b'S'
        || !bytes[1].is_ascii_digit()
        || !(bytes.len() - 2).is_multiple_of(2)
    {
        return Err("record must begin with S and a digit, followed by whole hex bytes".into());
    }
    let encoded = &line[2..];
    let mut output = Vec::with_capacity(encoded.len() / 2);
    for [high, low] in encoded.as_bytes().as_chunks::<2>().0 {
        let high = hex_value(*high).ok_or_else(|| "record contains non-hex data".to_owned())?;
        let low = hex_value(*low).ok_or_else(|| "record contains non-hex data".to_owned())?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn validate_s_record_layout(record: &[u8], address_bytes: usize) -> Result<()> {
    let minimum_count = address_bytes + 1;
    if record.len() - 1 < minimum_count {
        return Err(ToolError::new("S-record is shorter than its address field"));
    }
    Ok(())
}

fn normalize_segments(mut segments: Vec<Segment>) -> Result<Vec<Segment>> {
    segments.retain(|segment| !segment.bytes.is_empty());
    segments.sort_by_key(|segment| segment.start);
    let mut output: Vec<Segment> = Vec::new();

    for segment in segments {
        if segment.end_exclusive() > MAX_ADDRESS {
            return Err(ToolError::new(
                "record address range exceeds the supported 32-bit space",
            ));
        }
        let Some(previous) = output.last_mut() else {
            output.push(segment);
            continue;
        };
        if segment.start > previous.end_exclusive() {
            output.push(segment);
            continue;
        }

        let overlap_end = previous.end_exclusive().min(segment.end_exclusive());
        let previous_offset = (segment.start - previous.start) as usize;
        let overlap_length = (overlap_end - segment.start) as usize;
        let existing = &previous.bytes[previous_offset..previous_offset + overlap_length];
        let incoming = &segment.bytes[..overlap_length];
        if existing != incoming {
            return Err(ToolError::new(format!(
                "overlapping records disagree at address 0x{:08X}",
                segment.start
            )));
        }
        if segment.end_exclusive() > previous.end_exclusive() {
            let append_from = (previous.end_exclusive() - segment.start) as usize;
            previous
                .bytes
                .extend_from_slice(&segment.bytes[append_from..]);
        }
    }
    Ok(output)
}

fn encode_raw(image: &FirmwareImage) -> Result<Vec<u8>> {
    if image.segments.len() != 1 || image.segments[0].start != 0 {
        return Err(ToolError::new(
            "BIN output requires one segment beginning at address zero",
        ));
    }
    Ok(image.segments[0].bytes.clone())
}

fn encode_intel_hex(image: &FirmwareImage) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut current_upper = None;

    for segment in &image.segments {
        let mut offset = 0usize;
        while offset < segment.bytes.len() {
            let address = segment.start + offset as u64;
            if address >= MAX_ADDRESS {
                return Err(ToolError::new(
                    "Intel HEX output address exceeds the 32-bit range",
                ));
            }
            let upper = (address >> 16) as u16;
            if current_upper != Some(upper) {
                push_intel_hex_record(&mut output, 0, 0x04, &upper.to_be_bytes());
                current_upper = Some(upper);
            }
            let lower = (address & 0xffff) as usize;
            let until_boundary = 0x10000usize.saturating_sub(lower);
            let length = (segment.bytes.len() - offset).min(32).min(until_boundary);
            let payload = &segment.bytes[offset..offset + length];
            push_intel_hex_record(&mut output, lower as u16, 0x00, payload);
            offset += length;
        }
    }
    push_intel_hex_record(&mut output, 0, 0x01, &[]);
    Ok(output)
}

fn push_intel_hex_record(output: &mut Vec<u8>, address: u16, record_type: u8, payload: &[u8]) {
    let mut record = Vec::with_capacity(payload.len() + 5);
    record.push(payload.len() as u8);
    record.extend_from_slice(&address.to_be_bytes());
    record.push(record_type);
    record.extend_from_slice(payload);
    let checksum = 0u8.wrapping_sub(record.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    record.push(checksum);

    output.push(b':');
    for byte in record {
        output.push(hex_digit(byte >> 4));
        output.push(hex_digit(byte & 0x0f));
    }
    output.push(b'\n');
}

fn encode_s_record(image: &FirmwareImage) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    push_s_record(&mut output, b'0', 2, 0, b"winols-noread");
    for segment in &image.segments {
        if segment.end_exclusive() > MAX_ADDRESS {
            return Err(ToolError::new(
                "S-record output address exceeds the 32-bit range",
            ));
        }
        for (index, chunk) in segment.bytes.chunks(32).enumerate() {
            let address = segment.start + (index * 32) as u64;
            push_s_record(&mut output, b'3', 4, address, chunk);
        }
    }
    push_s_record(&mut output, b'7', 4, 0, &[]);
    Ok(output)
}

fn push_s_record(
    output: &mut Vec<u8>,
    record_type: u8,
    address_bytes: usize,
    address: u64,
    payload: &[u8],
) {
    let count = address_bytes + payload.len() + 1;
    output.push(b'S');
    output.push(record_type);
    output.push(hex_digit((count >> 4) as u8));
    output.push(hex_digit(count as u8));
    let mut bytes = Vec::with_capacity(address_bytes + payload.len());
    for shift in (0..address_bytes).rev() {
        bytes.push((address >> (shift * 8)) as u8);
    }
    bytes.extend_from_slice(payload);
    let sum = bytes
        .iter()
        .fold(count as u8, |sum, byte| sum.wrapping_add(*byte));
    bytes.push(!sum);
    for byte in bytes {
        output.push(hex_digit(byte >> 4));
        output.push(hex_digit(byte & 0x0f));
    }
    output.push(b'\n');
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_digit(value: u8) -> u8 {
    b"0123456789ABCDEF"[usize::from(value & 0x0f)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intel_hex_roundtrips_sparse_32_bit_segments() {
        let original = FirmwareImage {
            format: ContainerFormat::IntelHex,
            segments: vec![
                Segment {
                    start: 0x1040008,
                    bytes: (0..97).map(|value| value as u8).collect(),
                },
                Segment {
                    start: 0x9140000,
                    bytes: (0..257).map(|value| (value * 7) as u8).collect(),
                },
            ],
        };
        let encoded = original.encode().unwrap();
        let parsed = parse("roundtrip.hex", &encoded, FormatChoice::Auto).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn s_record_roundtrips_without_losing_addresses() {
        let original = FirmwareImage {
            format: ContainerFormat::SRecord,
            segments: vec![
                Segment {
                    start: 0x1000,
                    bytes: (0..90).map(|value| value as u8).collect(),
                },
                Segment {
                    start: 0x12340000,
                    bytes: (0..45).map(|value| (255 - value) as u8).collect(),
                },
            ],
        };
        let encoded = original.encode().unwrap();
        let parsed = parse("roundtrip.s19", &encoded, FormatChoice::Auto).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn rejects_corrupt_intel_hex_checksum() {
        let bytes = b":020000040000FA\n:01000000AA56\n:00000001FF\n";
        let error = parse("bad.hex", bytes, FormatChoice::Auto).unwrap_err();
        assert!(error.to_string().contains("checksum"));
    }
}
