use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use winols_noread::file_ops::{atomic_write, ensure_distinct_paths, read_image};
use winols_noread::signatures::{Signature, restore_hidden_signature, restore_map_lane};
use winols_noread::{
    ContainerFormat, FormatChoice, Result, ScanReport, SignatureKind, ToolError, clean, inspect,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<()> {
    let mut arguments = env::args_os().skip(1);
    let Some(command) = arguments.next() else {
        print_help();
        return Ok(());
    };
    match command.to_string_lossy().as_ref() {
        "help" | "-h" | "--help" => {
            print_help();
            Ok(())
        }
        "version" | "-V" | "--version" => {
            println!("winols-noread {VERSION}");
            Ok(())
        }
        "inspect" => run_inspect(arguments.collect()),
        "clean" => run_clean(arguments.collect()),
        "restore" => run_restore(arguments.collect()),
        other => Err(ToolError::new(format!(
            "unknown command {other:?}; run with --help for usage"
        ))),
    }
}

fn run_inspect(arguments: Vec<OsString>) -> Result<()> {
    let mut input = None;
    let mut format = FormatChoice::Auto;
    let mut index = 0usize;
    while index < arguments.len() {
        let argument = arguments[index].to_string_lossy();
        match argument.as_ref() {
            "--format" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--format requires a value"))?
                    .to_string_lossy();
                format = FormatChoice::parse(&value)?;
            }
            value if value.starts_with('-') => {
                return Err(ToolError::new(format!("unknown inspect option {value:?}")));
            }
            _ => {
                if input.replace(PathBuf::from(&arguments[index])).is_some() {
                    return Err(ToolError::new("inspect accepts exactly one input file"));
                }
            }
        }
        index += 1;
    }
    let input = input.ok_or_else(|| ToolError::new("inspect requires an input file"))?;
    let image = read_image(&input, format)?;
    let report = inspect(&image);
    print_image_summary(&image.format, &image.segments, &report);
    Ok(())
}

fn parse_number(value: &str, label: &str) -> Result<u64> {
    let compact = value.replace('_', "");
    let parsed = if let Some(hex) = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        compact.parse::<u64>()
    };
    parsed.map_err(|_| ToolError::new(format!("invalid {label}: {value:?}")))
}

fn parse_carrier(value: &str) -> Result<(u64, usize, Option<u8>)> {
    let parts: Vec<_> = value.split(':').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err(ToolError::new(format!(
            "carrier must be START:CELLS[:TYPE], got {value:?}"
        )));
    }
    let start = parse_number(parts[0], "carrier start")?;
    let cells = parse_number(parts[1], "carrier cell count")?;
    let cells = usize::try_from(cells)
        .map_err(|_| ToolError::new("carrier cell count is too large for this platform"))?;
    if cells == 0 {
        return Err(ToolError::new(
            "carrier cell count must be greater than zero",
        ));
    }
    let encoding = if let Some(value) = parts.get(2) {
        let encoding = parse_number(value, "carrier encoding")?;
        if !(1..=5).contains(&encoding) {
            return Err(ToolError::new(format!(
                "carrier encoding must be 1..5, got {encoding}"
            )));
        }
        Some(encoding as u8)
    } else {
        None
    };
    Ok((start, cells, encoding))
}

fn run_restore(arguments: Vec<OsString>) -> Result<()> {
    let mut input = None;
    let mut original = None;
    let mut output = None;
    let mut format = FormatChoice::Auto;
    let mut original_format = FormatChoice::Auto;
    let mut force = false;
    let mut carriers = BTreeMap::<u64, (usize, Option<u8>)>::new();
    let mut index = 0usize;

    while index < arguments.len() {
        let argument = arguments[index].to_string_lossy();
        match argument.as_ref() {
            "--original" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--original requires a path"))?;
                only_once(&mut original, PathBuf::from(value), "--original")?;
            }
            "--output" | "-o" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--output requires a path"))?;
                only_once(&mut output, PathBuf::from(value), "--output")?;
            }
            "--carrier" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--carrier requires START:CELLS"))?
                    .to_string_lossy();
                let (start, cells, encoding) = parse_carrier(&value)?;
                if carriers.insert(start, (cells, encoding)).is_some() {
                    return Err(ToolError::new(format!(
                        "duplicate carrier start 0x{start:08X}"
                    )));
                }
            }
            "--format" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--format requires a value"))?
                    .to_string_lossy();
                format = FormatChoice::parse(&value)?;
            }
            "--original-format" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--original-format requires a value"))?
                    .to_string_lossy();
                original_format = FormatChoice::parse(&value)?;
            }
            "--force" => force = true,
            value if value.starts_with('-') => {
                return Err(ToolError::new(format!("unknown restore option {value:?}")));
            }
            _ => {
                only_once(&mut input, PathBuf::from(&arguments[index]), "input")?;
            }
        }
        index += 1;
    }

    let input = input.ok_or_else(|| ToolError::new("restore requires an input file"))?;
    let original = original.ok_or_else(|| ToolError::new("restore requires --original <path>"))?;
    let output = output.ok_or_else(|| ToolError::new("restore requires --output <path>"))?;
    if carriers.is_empty() {
        return Err(ToolError::new(
            "restore requires at least one --carrier START:CELLS[:TYPE]",
        ));
    }
    ensure_distinct_paths(&input, &output)?;
    if output.exists() && !force {
        return Err(ToolError::new(format!(
            "output already exists: {} (use --force to replace it)",
            output.display()
        )));
    }

    let mut image = read_image(&input, format)?;
    let original_image = read_image(&original, original_format)?;
    let report = inspect(&image);
    let mut restored_maps = 0usize;
    let mut modified_bytes = 0usize;
    for (start, (cells, explicit_encoding)) in carriers {
        let result = if let Some(encoding) = explicit_encoding {
            restore_map_lane(&mut image, &original_image, start, cells, encoding)?
        } else {
            let matching: Vec<_> = report
                .records
                .iter()
                .filter(|record| record.address == start && record.kind.is_hidden())
                .collect();
            if matching.len() != 1 {
                return Err(ToolError::new(format!(
                    "carrier 0x{start:08X} matched {} modern signatures; expected exactly one; \
                     provide START:CELLS:TYPE to restore a disturbed signature",
                    matching.len()
                )));
            }
            restore_hidden_signature(&mut image, &original_image, matching[0], cells)?
        };
        restored_maps += 1;
        modified_bytes += result.modified_bytes;
    }
    let remaining = inspect(&image).records.len();
    let encoded = image.encode()?;
    atomic_write(&output, &encoded, force)?;

    println!("input: {}", input.display());
    println!("original: {}", original.display());
    println!("output: {}", output.display());
    println!("restored map lanes: {restored_maps}");
    println!("restored carrier bytes: {modified_bytes}");
    println!("signatures after: {remaining}");
    Ok(())
}

fn only_once<T>(slot: &mut Option<T>, value: T, label: &str) -> Result<()> {
    if slot.replace(value).is_some() {
        return Err(ToolError::new(format!(
            "{label} may be specified only once"
        )));
    }
    Ok(())
}

fn run_clean(arguments: Vec<OsString>) -> Result<()> {
    let mut input = None;
    let mut output = None;
    let mut format = FormatChoice::Auto;
    let mut force = false;
    let mut keep_hidden = false;
    let mut index = 0usize;
    while index < arguments.len() {
        let argument = arguments[index].to_string_lossy();
        match argument.as_ref() {
            "--output" | "-o" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--output requires a path"))?;
                if output.replace(PathBuf::from(value)).is_some() {
                    return Err(ToolError::new("--output may be specified only once"));
                }
            }
            "--format" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| ToolError::new("--format requires a value"))?
                    .to_string_lossy();
                format = FormatChoice::parse(&value)?;
            }
            "--force" => force = true,
            "--keep-hidden" => keep_hidden = true,
            value if value.starts_with('-') => {
                return Err(ToolError::new(format!("unknown clean option {value:?}")));
            }
            _ => {
                if input.replace(PathBuf::from(&arguments[index])).is_some() {
                    return Err(ToolError::new("clean accepts exactly one input file"));
                }
            }
        }
        index += 1;
    }

    let input = input.ok_or_else(|| ToolError::new("clean requires an input file"))?;
    let output = output.ok_or_else(|| ToolError::new("clean requires --output <path>"))?;
    ensure_distinct_paths(&input, &output)?;
    if output.exists() && !force {
        return Err(ToolError::new(format!(
            "output already exists: {} (use --force to replace it)",
            output.display()
        )));
    }

    let mut image = read_image(&input, format)?;
    let report = inspect(&image);
    let before = report.records.len();
    let result = clean(&mut image, &report, keep_hidden)?;
    let encoded = image.encode()?;
    atomic_write(&output, &encoded, force)?;

    println!("input: {}", input.display());
    println!("output: {}", output.display());
    println!("format: {}", image.format.label());
    println!("signatures before: {before}");
    println!("invalidated records: {}", result.modified_records);
    println!("modified bytes: {}", result.modified_bytes);
    println!("signatures after: {}", result.remaining);
    if before != result.remaining {
        println!(
            "note: modern WinOLS map signatures are invalidated with a minimal carrier change; \
             this does not reconstruct the map-wide original lane values"
        );
    }
    if keep_hidden && result.remaining != 0 {
        println!("note: modern WinOLS map signatures were preserved by --keep-hidden");
    }
    Ok(())
}

fn print_image_summary(
    format: &ContainerFormat,
    segments: &[winols_noread::Segment],
    report: &ScanReport,
) {
    let addressable_bytes: usize = segments.iter().map(|segment| segment.bytes.len()).sum();
    println!("format: {}", format.label());
    println!("segments: {}", segments.len());
    println!("addressable bytes: {addressable_bytes}");
    for segment in segments {
        println!(
            "segment: 0x{:08X}..0x{:08X} ({} bytes)",
            segment.start,
            segment.end_exclusive(),
            segment.bytes.len()
        );
    }
    println!("signatures: {}", report.records.len());
    println!("plain: {}", report.plain_count());
    println!("hidden: {}", report.hidden_count());
    for record in &report.records {
        print_record(record);
    }
}

fn print_record(record: &Signature) {
    print!(
        "  {} at 0x{:08X}, {} bytes",
        record.kind.label(),
        record.address,
        record.size
    );
    if let Some(account) = record.account {
        print!(", account={account} (0x{account:08X})");
        if !record.account_valid() {
            print!(" [placeholder or invalid]");
        }
    }
    if let (Some(provider), Some(number)) = (record.provider, record.number) {
        print!(", provider={provider}, number={number}");
    }
    if let Some(text) = &record.text {
        print!(", text={:?}", text);
    }
    if let SignatureKind::Hidden { encoding } = record.kind {
        print!(", encoding={encoding}");
    }
    if let Some(record_id) = record.record_id {
        print!(", record_id=0x{record_id:04X}");
    }
    if let Some(hidden) = record.hidden {
        print!(", hidden={hidden}");
    }
    println!();
    if let Some(payload) = &record.payload {
        println!("    payload: {}", escape_bytes(payload));
    }
}

fn escape_bytes(bytes: &[u8]) -> String {
    let mut output = String::new();
    for byte in bytes {
        if byte.is_ascii_graphic() || *byte == b' ' {
            output.push(char::from(*byte));
        } else {
            output.push_str(&format!("\\x{byte:02X}"));
        }
    }
    output
}

fn print_help() {
    println!(
        "\
winols-noread {VERSION}

Inspect or invalidate protection signatures in ECU data files.
The tool works on files only and never attaches to another process.

USAGE
  winols-noread inspect <INPUT> [--format auto|bin|hex|s19]
  winols-noread clean <INPUT> --output <OUTPUT> [OPTIONS]
  winols-noread restore <INPUT> --original <ORIGINAL> --output <OUTPUT>
                            --carrier <START>:<CELLS>[:<TYPE>] [--carrier ...] [OPTIONS]
  winols-noread --version

CLEAN OPTIONS
  -o, --output <OUTPUT>   Write a new cleaned file
      --force             Replace an existing output file
      --keep-hidden       Preserve modern WinOLS map hidden signatures
      --format <FORMAT>   auto, bin, hex, or s19

RESTORE OPTIONS
  -o, --output <OUTPUT>   Write the exact original-lane restoration
      --original <FILE>   WinOLS original version / pre-signature image
      --carrier START:CELLS[:TYPE]
                          Start, map cell count and optional type 1..5 from metadata
      --format <FORMAT>   Input/output carrier format
      --original-format <FORMAT>
                          Original image format
      --force             Replace an existing output file

EXAMPLES
  winols-noread inspect calibration.bin
  winols-noread clean calibration.hex --output calibration-clean.hex
  winols-noread clean data.bin -o data-clean.bin --force
  winols-noread restore signed.bin --original original.bin -o restored.bin \
      --carrier 0x006852:545
"
    );
    println!(
        "\
MODERN SIGNATURE BOUNDARY
  WinOLS 5.x Sign Hexdump writes one validated record at the start of a
  pseudo-random map byte lane and randomizes the rest of that lane. The tool
  can invalidate the record with one carrier-byte change. It cannot recover
  the original map-wide lane values without the original calibration or the
  project's original-version metadata."
    );
}
