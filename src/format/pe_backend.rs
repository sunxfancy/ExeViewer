use super::model::{sha256_hex, Dependency, FormatParser, ImageModel, Section, Symbol};
use super::pe::PeInfo;
use super::ParsedImage;
use pelite::image::{
    IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,
    IMAGE_DIRECTORY_ENTRY_SECURITY, IMAGE_FILE_DLL,
};
use pelite::pe64::imports::Import;
use pelite::{PeFile, Wrap};

pub struct PeBackend;

impl FormatParser for PeBackend {
    fn parser_name(&self) -> &'static str {
        "pelite"
    }

    fn parse(&self, data: &[u8]) -> Result<ParsedImage, String> {
        let file = PeFile::from_bytes(data).map_err(|e| format!("pelite: {e}"))?;
        let header = file.file_header();
        let (pe_format, entry, image_base, os_version, subsystem_version, subsystem) =
            match file.optional_header() {
                Wrap::T32(optional) => (
                    "pe32",
                    optional.AddressOfEntryPoint,
                    optional.ImageBase as u64,
                    format!(
                        "{}.{}",
                        optional.OperatingSystemVersion.Major, optional.OperatingSystemVersion.Minor
                    ),
                    format!(
                        "{}.{}",
                        optional.SubsystemVersion.Major, optional.SubsystemVersion.Minor
                    ),
                    optional.Subsystem,
                ),
                Wrap::T64(optional) => (
                    "pe32+",
                    optional.AddressOfEntryPoint,
                    optional.ImageBase,
                    format!(
                        "{}.{}",
                        optional.OperatingSystemVersion.Major, optional.OperatingSystemVersion.Minor
                    ),
                    format!(
                        "{}.{}",
                        optional.SubsystemVersion.Major, optional.SubsystemVersion.Minor
                    ),
                    optional.Subsystem,
                ),
            };

        let mut notes = Vec::new();
        let mut sections = Vec::new();
        let mut section_names = Vec::new();
        for section in file.section_headers() {
            let name = section_name(&section.Name);
            section_names.push(name.clone());
            sections.push(Section {
                name,
                address: section.VirtualAddress as u64,
                size: section.VirtualSize as u64,
            });
        }

        let mut imports = Vec::new();
        let mut dependencies = Vec::new();
        let mut symbols = Vec::new();
        match file.imports() {
            Ok(directory) => {
                for desc in directory {
                    let dll = desc
                        .dll_name()
                        .map(|name| name.to_string())
                        .unwrap_or_else(|_| "<invalid import name>".into());
                    let mut imported = Vec::new();
                    if let Ok(names) = desc.int() {
                        for item in names {
                            match item {
                                Ok(Import::ByName { name, .. }) => {
                                    let symbol = name.to_string();
                                    imported.push(symbol.clone());
                                    symbols.push(Symbol {
                                        name: format!("{dll}!{symbol}"),
                                        defined: false,
                                    });
                                }
                                Ok(Import::ByOrdinal { ord }) => {
                                    let symbol = format!("#{ord}");
                                    imported.push(symbol.clone());
                                    symbols.push(Symbol {
                                        name: format!("{dll}!{symbol}"),
                                        defined: false,
                                    });
                                }
                                Err(error) => notes.push(format!("import in {dll}: {error}")),
                            }
                        }
                    }
                    imports.push(dll.clone());
                    dependencies.push(Dependency {
                        name: dll,
                        kind: "import".into(),
                        symbols: imported,
                    });
                }
            }
            Err(pelite::Error::Null) => {}
            Err(error) => notes.push(format!("import directory: {error}")),
        }
        imports.sort();
        imports.dedup();

        let mut export_name = None;
        match file.exports() {
            Ok(exports) => {
                export_name = exports.dll_name().ok().map(|name| name.to_string());
                if let Ok(by) = exports.by() {
                    for (name, _) in by.iter_names() {
                        if let Ok(name) = name {
                            symbols.push(Symbol {
                                name: name.to_string(),
                                defined: true,
                            });
                        }
                    }
                }
            }
            Err(pelite::Error::Null) => {}
            Err(error) => notes.push(format!("export directory: {error}")),
        }

        let directories = file.data_directory();
        let delay_imports = if directories
            .get(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
            .is_some_and(|dir| dir.VirtualAddress != 0 && dir.Size != 0)
        {
            notes.push(
                "delay-load directory is present; pelite exposes ordinary imports, delay-load names are not expanded here"
                    .into(),
            );
            Vec::new()
        } else {
            Vec::new()
        };
        let certificate_table = directories
            .get(IMAGE_DIRECTORY_ENTRY_SECURITY)
            .is_some_and(|dir| dir.VirtualAddress != 0 && dir.Size != 0);
        let managed = directories
            .get(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
            .is_some_and(|dir| dir.VirtualAddress != 0 && dir.Size != 0);
        if managed {
            notes.push("CLR/.NET metadata is present; managed dependencies are not enumerated".into());
        }

        let dll = header.Characteristics & IMAGE_FILE_DLL != 0;
        let info = PeInfo {
            sha256: sha256_hex(data),
            kind: if dll { "dll".into() } else { "exe".into() },
            pe_format: pe_format.into(),
            machine: header.Machine,
            machine_name: machine_name(header.Machine).into(),
            characteristics: header.Characteristics,
            subsystem: Some(subsystem),
            subsystem_name: Some(subsystem_name(subsystem).into()),
            entry_point: Some(entry),
            image_base: Some(image_base),
            os_version: Some(os_version),
            subsystem_version: Some(subsystem_version),
            dll,
            managed,
            certificate_table,
            export_name,
            imports,
            delay_imports,
            sections: section_names,
            notes: notes.clone(),
        };
        let model = ImageModel {
            format: "pe".into(),
            parser: self.parser_name().into(),
            architecture: info.machine_name.clone(),
            kind: info.kind.clone(),
            entry: info.entry_point.map(u64::from),
            sections,
            symbols,
            dependencies,
            notes,
        };
        Ok(ParsedImage::Pe { pe: info, model })
    }
}

fn section_name(raw: &[u8; 8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "i386",
        0x8664 => "x86-64",
        0x01c0 => "ARM",
        0x01c4 => "ARM Thumb-2",
        0xaa64 => "ARM64",
        _ => "unknown",
    }
}

fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "windows-gui",
        3 => "windows-console",
        10 => "efi-application",
        _ => "unknown",
    }
}
