pub mod macho;
pub mod pe;
mod reader;

use macho::MachoInfo;
use pe::PeInfo;
use serde::Serialize;
use std::{fmt::Write as _, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detected {
    Elf,
    Pe,
    MachO,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum ForeignImage {
    Pe { pe: PeInfo },
    Macho { macho: MachoInfo },
}

pub fn detect(data: &[u8]) -> Detected {
    if data.starts_with(b"\x7fELF") {
        return Detected::Elf;
    }
    if data.starts_with(b"MZ") {
        return Detected::Pe;
    }
    if data.len() >= 4 {
        let magic = u32::from_be_bytes(data[..4].try_into().unwrap());
        if matches!(
            magic,
            0xfeedface
                | 0xcefaedfe
                | 0xfeedfacf
                | 0xcffaedfe
                | 0xcafebabe
                | 0xbebafeca
                | 0xcafebabf
                | 0xbfbafeca
        ) {
            return Detected::MachO;
        }
    }
    Detected::Unknown
}

pub fn parse_foreign(data: &[u8]) -> Result<ForeignImage, String> {
    match detect(data) {
        Detected::Pe => Ok(ForeignImage::Pe {
            pe: pe::parse(data)?,
        }),
        Detected::MachO => Ok(ForeignImage::Macho {
            macho: macho::parse(data)?,
        }),
        Detected::Elf => Err("ELF images use the ELF inspector".into()),
        Detected::Unknown => {
            Err("not a recognized executable: expected ELF, PE, or Mach-O".into())
        }
    }
}

pub fn format_name(image: &ForeignImage) -> &'static str {
    match image {
        ForeignImage::Pe { .. } => "pe",
        ForeignImage::Macho { macho } if macho.fat => "macho_fat",
        ForeignImage::Macho { .. } => "macho",
    }
}

pub fn declared_libraries(image: &ForeignImage) -> Vec<String> {
    match image {
        ForeignImage::Pe { pe } => {
            let mut names = pe.imports.clone();
            names.extend(pe.delay_imports.iter().cloned());
            names.sort();
            names.dedup();
            names
        }
        ForeignImage::Macho { macho } => {
            let mut names: Vec<String> = macho
                .slices
                .iter()
                .flat_map(|slice| slice.dylibs.iter().map(|d| d.name.clone()))
                .collect();
            names.sort();
            names.dedup();
            names
        }
    }
}

pub fn sha256(image: &ForeignImage) -> &str {
    match image {
        ForeignImage::Pe { pe } => &pe.sha256,
        ForeignImage::Macho { macho } => &macho.sha256,
    }
}

pub fn inspection_json(path: &Path, image: &ForeignImage) -> serde_json::Value {
    let mut value = serde_json::json!({
        "schema_version": 1,
        "kind": "inspection",
        "file": path,
        "compatibility": "not_assessed",
        "format": format_name(image),
    });
    match image {
        ForeignImage::Pe { pe } => value["pe"] = serde_json::to_value(pe).unwrap(),
        ForeignImage::Macho { macho } => value["macho"] = serde_json::to_value(macho).unwrap(),
    }
    value
}

pub fn inspection_text(path: &Path, image: &ForeignImage) -> String {
    let mut out = String::new();
    match image {
        ForeignImage::Pe { pe } => {
            writeln!(out, "ExeViewer static PE inspection").unwrap();
            writeln!(out, "File: {path:?}").unwrap();
            writeln!(out, "SHA-256: {}", pe.sha256).unwrap();
            writeln!(out, "Kind: {}", pe.kind).unwrap();
            writeln!(out, "Format: {}", pe.pe_format).unwrap();
            writeln!(out, "Machine: {} ({})", pe.machine_name, pe.machine).unwrap();
            writeln!(
                out,
                "Subsystem: {}",
                pe.subsystem_name.as_deref().unwrap_or("not declared")
            )
            .unwrap();
            writeln!(
                out,
                "Entry point: {}",
                pe.entry_point
                    .map(|v| format!("{v:#x}"))
                    .unwrap_or_else(|| "not declared".into())
            )
            .unwrap();
            writeln!(
                out,
                "Image base: {}",
                pe.image_base
                    .map(|v| format!("{v:#x}"))
                    .unwrap_or_else(|| "not declared".into())
            )
            .unwrap();
            writeln!(out, "OS version: {:?}", pe.os_version).unwrap();
            writeln!(out, "Subsystem version: {:?}", pe.subsystem_version).unwrap();
            writeln!(out, "Export name: {:?}", pe.export_name).unwrap();
            writeln!(out, "Imports: {:?}", pe.imports).unwrap();
            writeln!(out, "Delay-load imports: {:?}", pe.delay_imports).unwrap();
            writeln!(out, "Managed CLR image: {}", pe.managed).unwrap();
            writeln!(out, "Certificate table: {}", pe.certificate_table).unwrap();
            writeln!(out, "Sections: {:?}", pe.sections).unwrap();
            writeln!(out, "Notes: {:?}", pe.notes).unwrap();
        }
        ForeignImage::Macho { macho } => {
            writeln!(out, "ExeViewer static Mach-O inspection").unwrap();
            writeln!(out, "File: {path:?}").unwrap();
            writeln!(out, "SHA-256: {}", macho.sha256).unwrap();
            writeln!(
                out,
                "Container: {}",
                if macho.fat { "universal/fat" } else { "thin" }
            )
            .unwrap();
            writeln!(out, "Slices: {}", macho.slices.len()).unwrap();
            for (index, slice) in macho.slices.iter().enumerate() {
                writeln!(out, "\nSlice {index}:").unwrap();
                writeln!(out, "  Offset: {} size: {}", slice.offset, slice.size).unwrap();
                writeln!(
                    out,
                    "  CPU: {} ({:#x}) {}-bit {}",
                    slice.cpu, slice.cpu_type, slice.bits, slice.endian
                )
                .unwrap();
                writeln!(
                    out,
                    "  File type: {} ({})",
                    slice.file_type_name, slice.file_type
                )
                .unwrap();
                writeln!(out, "  UUID: {:?}", slice.uuid).unwrap();
                writeln!(out, "  Identifier: {:?}", slice.identifier).unwrap();
                writeln!(out, "  Platform: {:?}", slice.platform).unwrap();
                writeln!(out, "  Minimum OS: {:?}", slice.minimum_os).unwrap();
                writeln!(out, "  SDK: {:?}", slice.sdk).unwrap();
                writeln!(
                    out,
                    "  Entry offset: {}",
                    slice
                        .entry_offset
                        .map(|v| format!("{v:#x}"))
                        .unwrap_or_else(|| "not declared".into())
                )
                .unwrap();
                writeln!(out, "  RPATH: {:?}", slice.rpaths).unwrap();
                writeln!(out, "  Code signature: {}", slice.code_signature).unwrap();
                writeln!(out, "  Dylibs:").unwrap();
                if slice.dylibs.is_empty() {
                    writeln!(out, "    none declared").unwrap();
                }
                for dylib in &slice.dylibs {
                    writeln!(
                        out,
                        "    [{}] {} current {} compatibility {}",
                        dylib.kind, dylib.name, dylib.current_version, dylib.compatibility_version
                    )
                    .unwrap();
                }
                writeln!(out, "  Notes: {:?}", slice.notes).unwrap();
            }
        }
    }
    writeln!(out, "Compatibility: NOT ASSESSED").unwrap();
    writeln!(
        out,
        "Static declarations only. No target execution or loader invocation."
    )
    .unwrap();
    writeln!(
        out,
        "Windows and dyld library search are not modeled; declared imports are not resolved."
    )
    .unwrap();
    out
}
