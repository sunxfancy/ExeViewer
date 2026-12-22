use super::macho::{DylibNeed, MachoInfo, MachoSlice};
use super::model::{sha256_hex, Dependency, FormatParser, ImageModel, Section, Symbol};
use super::ParsedImage;
use schnauzer::{LcVariant, MachObject, ObjectType, Parser};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

pub struct MachoBackend;

impl FormatParser for MachoBackend {
    fn parser_name(&self) -> &'static str {
        "schnauzer"
    }

    fn parse(&self, data: &[u8]) -> Result<ParsedImage, String> {
        // schnauzer's public parser reads from a filesystem path.
        let path = spill(data)?;
        let parsed = catch_unwind(AssertUnwindSafe(|| parse_path(&path, data, self.parser_name())))
            .unwrap_or_else(|_| Err("schnauzer rejected a malformed Mach-O image".into()));
        let _ = fs::remove_file(&path);
        parsed
    }
}

fn spill(data: &[u8]) -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join(format!(
        "exeviewer-macho-{}-{}.bin",
        std::process::id(),
        sha256_hex(data)
    ));
    fs::write(&path, data).map_err(|e| e.to_string())?;
    Ok(path)
}

fn parse_path(path: &Path, data: &[u8], parser: &str) -> Result<ParsedImage, String> {
    let object = Parser::build(path)
        .and_then(Parser::parse)
        .map_err(|e| format!("schnauzer: {e}"))?;
    let fat = matches!(object, ObjectType::Fat(_));
    let mut slices = Vec::new();
    let mut sections = Vec::new();
    let mut symbols = Vec::new();
    let mut dependencies = Vec::new();
    let mut architecture = "unknown".to_string();
    let mut kind = "unknown".to_string();
    let mut entry = None;

    for (index, macho) in object.mach_objects().into_iter().enumerate() {
        let slice = read_slice(&macho, data)?;
        if index == 0 {
            architecture = slice.cpu.clone();
            kind = slice.file_type_name.clone();
            entry = slice.entry_offset;
        }
        sections.extend(slice_sections(&macho));
        symbols.extend(slice_symbols(&macho));
        for dylib in &slice.dylibs {
            dependencies.push(Dependency {
                name: dylib.name.clone(),
                kind: dylib.kind.clone(),
                symbols: vec![],
            });
        }
        slices.push(slice);
    }

    let info = MachoInfo {
        sha256: sha256_hex(data),
        fat,
        slices,
    };
    let model = ImageModel {
        format: if fat { "macho_fat".into() } else { "macho".into() },
        parser: parser.into(),
        architecture,
        kind,
        entry,
        sections,
        symbols,
        dependencies,
        notes: vec![],
    };
    Ok(ParsedImage::Macho { macho: info, model })
}

fn read_slice(macho: &MachObject, data: &[u8]) -> Result<MachoSlice, String> {
    let header = macho.header();
    let mut slice = MachoSlice {
        sha256: sha256_hex(data),
        offset: macho.file_offset(),
        size: data.len() as u64,
        bits: if header.magic.is_64() { 64 } else { 32 },
        endian: if header.magic.is_reverse() {
            "little".into()
        } else {
            "big".into()
        },
        cpu: header
            .printable_cpu()
            .map(|cpu| cpu.to_string())
            .unwrap_or_else(|| format!("{:?}", header.cputype)),
        cpu_type: header.cputype.0,
        cpu_subtype: 0,
        file_type: 0,
        file_type_name: format!("{:?}", header.filetype).to_lowercase(),
        flags: 0,
        uuid: None,
        identifier: None,
        platform: None,
        minimum_os: None,
        sdk: None,
        entry_offset: None,
        dylibs: vec![],
        rpaths: vec![],
        code_signature: false,
        notes: vec![],
    };

    for command in macho.load_commands_iterator() {
        match command.variant {
            LcVariant::LoadDylib(dylib)
            | LcVariant::LoadWeakDylib(dylib)
            | LcVariant::ReexportDylib(dylib) => {
                let kind = match command.cmd & !0x8000_0000 {
                    0x18 => "weak",
                    0x1f => "reexport",
                    0x20 => "lazy",
                    0x23 => "upward",
                    _ => "load",
                };
                slice.dylibs.push(DylibNeed {
                    name: dylib.name.load_string().map_err(|e| e.to_string())?,
                    kind: kind.into(),
                    current_version: dylib.current_version.to_string(),
                    compatibility_version: dylib.compatibility_version.to_string(),
                });
            }
            LcVariant::IdDylib(dylib) => {
                slice.identifier = Some(dylib.name.load_string().map_err(|e| e.to_string())?);
            }
            LcVariant::Rpath(rpath) => {
                slice
                    .rpaths
                    .push(rpath.path.load_string().map_err(|e| e.to_string())?);
            }
            LcVariant::Uuid(uuid) => {
                slice.uuid = Some(format!("{:?}", uuid.uuid));
            }
            LcVariant::EntryPoint(main) => slice.entry_offset = Some(main.entryoff),
            LcVariant::CodeSignature(_) => slice.code_signature = true,
            LcVariant::VersionMinMacOsx(version) => {
                slice.platform = Some("macos".into());
                slice.minimum_os = Some(version.version.to_string());
                slice.sdk = Some(version.sdk.to_string());
            }
            LcVariant::VersionMinIphoneOs(version) => {
                slice.platform = Some("ios".into());
                slice.minimum_os = Some(version.version.to_string());
                slice.sdk = Some(version.sdk.to_string());
            }
            LcVariant::BuildVersion(version) => {
                slice.platform = Some(platform_name(version.platform).into());
                slice.minimum_os = Some(version.minos.to_string());
                slice.sdk = Some(version.sdk.to_string());
            }
            _ => {}
        }
    }
    Ok(slice)
}

fn slice_sections(macho: &MachObject) -> Vec<Section> {
    let mut sections = Vec::new();
    for command in macho.load_commands_iterator() {
        let segment = match command.variant {
            LcVariant::Segment32(segment) | LcVariant::Segment64(segment) => segment,
            _ => continue,
        };
        for section in segment.sections_iterator() {
            sections.push(Section {
                name: format!("{},{}", section.segname, section.sectname),
                address: section.addr.0,
                size: section.size.0,
            });
        }
    }
    sections
}

fn slice_symbols(macho: &MachObject) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    for command in macho.load_commands_iterator() {
        let LcVariant::Symtab(symtab) = command.variant else {
            continue;
        };
        for nlist in symtab.nlist_iterator() {
            if let Some(name) = nlist.name {
                if let Ok(name) = name.load_string() {
                    if !name.is_empty() {
                        symbols.push(Symbol {
                            name,
                            defined: !nlist.n_type.is_undefined(),
                        });
                    }
                }
            }
        }
    }
    symbols
}

fn platform_name(platform: u32) -> &'static str {
    match platform {
        1 => "macos",
        2 => "ios",
        3 => "tvos",
        4 => "watchos",
        6 => "maccatalyst",
        _ => "unknown",
    }
}
