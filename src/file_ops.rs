use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{FirmwareImage, FormatChoice, Result, ToolError, parse_image};

pub fn read_image(path: &Path, format: FormatChoice) -> Result<FirmwareImage> {
    let bytes = fs::read(path)
        .map_err(|error| ToolError::new(format!("cannot read {}: {error}", path.display())))?;
    parse_image(&path.to_string_lossy(), &bytes, format)
}

pub fn ensure_distinct_paths(input: &Path, output: &Path) -> Result<()> {
    let input_absolute = fs::canonicalize(input)
        .map_err(|error| ToolError::new(format!("cannot resolve {}: {error}", input.display())))?;
    let output_absolute = if output.exists() {
        fs::canonicalize(output).map_err(|error| {
            ToolError::new(format!("cannot resolve {}: {error}", output.display()))
        })?
    } else {
        let parent = output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = fs::canonicalize(parent)
            .map_err(|error| ToolError::new(format!("cannot resolve output directory: {error}")))?;
        parent.join(
            output
                .file_name()
                .ok_or_else(|| ToolError::new("output path has no file name"))?,
        )
    };
    if input_absolute == output_absolute {
        return Err(ToolError::new(
            "input and output refer to the same file; choose a separate output path",
        ));
    }
    Ok(())
}

pub fn atomic_write(output: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|error| {
            ToolError::new(format!("cannot create {}: {error}", parent.display()))
        })?;
    }
    if output.exists() && !force {
        return Err(ToolError::new(format!(
            "output already exists: {}",
            output.display()
        )));
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let name = output
        .file_name()
        .ok_or_else(|| ToolError::new("output path has no file name"))?
        .to_string_lossy();
    let temporary = output.with_file_name(format!(".{name}.{}.{nonce}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| {
            ToolError::new(format!(
                "cannot create temporary output {}: {error}",
                temporary.display()
            ))
        })?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temporary);
        return Err(ToolError::new(format!(
            "cannot write {}: {error}",
            temporary.display()
        )));
    }
    drop(file);

    if output.exists() {
        let backup =
            output.with_file_name(format!(".{name}.{}.{nonce}.backup", std::process::id()));
        fs::rename(output, &backup).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            ToolError::new(format!(
                "cannot prepare existing output {}: {error}",
                output.display()
            ))
        })?;
        if let Err(error) = fs::rename(&temporary, output) {
            let _ = fs::rename(&backup, output);
            let _ = fs::remove_file(&temporary);
            return Err(ToolError::new(format!(
                "cannot replace {}: {error}",
                output.display()
            )));
        }
        let _ = fs::remove_file(backup);
    } else if let Err(error) = fs::rename(&temporary, output) {
        let _ = fs::remove_file(&temporary);
        return Err(ToolError::new(format!(
            "cannot move output into {}: {error}",
            output.display()
        )));
    }
    Ok(())
}

pub fn suggested_output_path(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .unwrap_or_else(|| std::ffi::OsStr::new("firmware"));
    let extension = input.extension();
    for index in 1..10_000u32 {
        let suffix = if index == 1 {
            "clean".to_owned()
        } else {
            format!("clean-{index}")
        };
        let mut name = stem.to_os_string();
        name.push("-");
        name.push(suffix);
        if let Some(extension) = extension {
            name.push(".");
            name.push(extension);
        }
        let candidate = input.with_file_name(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    input.with_file_name("firmware-clean.bin")
}
