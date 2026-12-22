//! Compatibility layer for executable inspection.
//!
//! Callers talk to this module. ELF, PE and Mach-O parsing is delegated to
//! the `elf`, `pelite` and `schnauzer` backends.

pub mod macho;
mod macho_backend;
pub mod model;
mod elf_backend;
pub mod pe;
mod pe_backend;

use macho::MachoInfo;
use model::{FormatParser, ImageModel};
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
pub enum ParsedImage {
    Elf {
        sha256: String,
        interpreter: Option<String>,
        model: ImageModel,
        diagnosis: crate::diagnose::elf_info::ElfInfo,
    },
    Pe {
        pe: PeInfo,
        model: ImageModel,
    },
    Macho {
        macho: MachoInfo,
        model: ImageModel,
    },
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

pub fn open(data: &[u8]) -> Result<ParsedImage, String> {
    match detect(data) {
        Detected::Elf => elf_backend::ElfBackend.parse(data),
        Detected::Pe => pe_backend::PeBackend.parse(data),
        Detected::MachO => macho_backend::MachoBackend.parse(data),
        Detected::Unknown => {
            Err("not a recognized executable: expected ELF, PE, or Mach-O".into())
        }
    }
}

pub fn parse_foreign(data: &[u8]) -> Result<ParsedImage, String> {
    match open(data)? {
        image @ (ParsedImage::Pe { .. } | ParsedImage::Macho { .. }) => Ok(image),
        ParsedImage::Elf { .. } => Err("ELF images use the ELF backend".into()),
    }
}

pub fn format_name(image: &ParsedImage) -> &'static str {
    match image {
        ParsedImage::Elf { .. } => "elf",
        ParsedImage::Pe { .. } => "pe",
        ParsedImage::Macho { macho, .. } if macho.fat => "macho_fat",
        ParsedImage::Macho { .. } => "macho",
    }
}

pub fn parser_name(image: &ParsedImage) -> &str {
    &image.model().parser
}

pub fn declared_libraries(image: &ParsedImage) -> Vec<String> {
    let mut names: Vec<String> = image
        .model()
        .dependencies
        .iter()
        .map(|dep| dep.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

pub fn sha256(image: &ParsedImage) -> &str {
    match image {
        ParsedImage::Elf { sha256, .. } => sha256,
        ParsedImage::Pe { pe, .. } => &pe.sha256,
        ParsedImage::Macho { macho, .. } => &macho.sha256,
    }
}

impl ParsedImage {
    pub fn model(&self) -> &ImageModel {
        match self {
            ParsedImage::Elf { model, .. }
            | ParsedImage::Pe { model, .. }
            | ParsedImage::Macho { model, .. } => model,
        }
    }
}

pub fn inspection_json(path: &Path, image: &ParsedImage) -> serde_json::Value {
    let mut value = serde_json::json!({
        "schema_version": 1,
        "kind": "inspection",
        "file": path,
        "compatibility": "not_assessed",
        "format": format_name(image),
        "parser": parser_name(image),
        "image": image.model(),
    });
    match image {
        ParsedImage::Elf { diagnosis, .. } => {
            value["elf"] = serde_json::to_value(diagnosis).unwrap();
        }
        ParsedImage::Pe { pe, .. } => value["pe"] = serde_json::to_value(pe).unwrap(),
        ParsedImage::Macho { macho, .. } => value["macho"] = serde_json::to_value(macho).unwrap(),
    }
    value
}

pub fn inspection_text(path: &Path, image: &ParsedImage) -> String {
    let model = image.model();
    let mut out = String::new();
    writeln!(
        out,
        "ExeViewer static {} inspection",
        format_name(image).to_uppercase()
    )
    .unwrap();
    writeln!(out, "File: {path:?}").unwrap();
    writeln!(out, "SHA-256: {}", sha256(image)).unwrap();
    writeln!(out, "Parser: {}", model.parser).unwrap();
    writeln!(out, "Architecture: {}", model.architecture).unwrap();
    writeln!(out, "Kind: {}", model.kind).unwrap();
    writeln!(
        out,
        "Entry: {}",
        model
            .entry
            .map(|v| format!("{v:#x}"))
            .unwrap_or_else(|| "not declared".into())
    )
    .unwrap();
    writeln!(out, "Sections:").unwrap();
    if model.sections.is_empty() {
        writeln!(out, "  none listed").unwrap();
    }
    for section in &model.sections {
        writeln!(
            out,
            "  {} address {:#x} size {}",
            section.name, section.address, section.size
        )
        .unwrap();
    }
    writeln!(out, "Dependencies:").unwrap();
    if model.dependencies.is_empty() {
        writeln!(out, "  none declared").unwrap();
    }
    for dep in &model.dependencies {
        writeln!(out, "  [{}] {}", dep.kind, dep.name).unwrap();
        for symbol in &dep.symbols {
            writeln!(out, "    {symbol}").unwrap();
        }
    }
    writeln!(out, "Symbols: {} (use --format json for the full list)", model.symbols.len()).unwrap();
    match image {
        ParsedImage::Elf {
            interpreter,
            diagnosis,
            ..
        } => {
            writeln!(out, "Interpreter: {:?}", interpreter).unwrap();
            writeln!(out, "NEEDED: {:?}", diagnosis.needed).unwrap();
            writeln!(out, "SONAME: {:?}", diagnosis.soname).unwrap();
            writeln!(out, "RPATH: {:?}", diagnosis.rpath).unwrap();
            writeln!(out, "RUNPATH: {:?}", diagnosis.runpath).unwrap();
        }
        ParsedImage::Pe { pe, .. } => {
            writeln!(out, "PE format: {}", pe.pe_format).unwrap();
            writeln!(out, "Subsystem: {:?}", pe.subsystem_name).unwrap();
            writeln!(out, "Image base: {:?}", pe.image_base.map(|v| format!("{v:#x}"))).unwrap();
            writeln!(out, "Export name: {:?}", pe.export_name).unwrap();
            writeln!(out, "Imports: {:?}", pe.imports).unwrap();
        }
        ParsedImage::Macho { macho, .. } => {
            writeln!(
                out,
                "Container: {}",
                if macho.fat { "universal/fat" } else { "thin" }
            )
            .unwrap();
            for (index, slice) in macho.slices.iter().enumerate() {
                writeln!(out, "Slice {index} RPATH: {:?}", slice.rpaths).unwrap();
                writeln!(out, "Slice {index} UUID: {:?}", slice.uuid).unwrap();
                writeln!(out, "Slice {index} minimum OS: {:?}", slice.minimum_os).unwrap();
            }
        }
    }
    writeln!(out, "Notes: {:?}", model.notes).unwrap();
    writeln!(out, "Compatibility: NOT ASSESSED").unwrap();
    writeln!(
        out,
        "Static declarations only. No target execution or loader invocation."
    )
    .unwrap();
    out
}
