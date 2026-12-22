use super::model::{sha256_hex, Dependency, FormatParser, ImageModel, Section, Symbol};
use super::ParsedImage;
use elf::abi;
use elf::endian::AnyEndian;
use elf::ElfBytes;

pub struct ElfBackend;

impl FormatParser for ElfBackend {
    fn parser_name(&self) -> &'static str {
        "elf"
    }

    fn parse(&self, data: &[u8]) -> Result<ParsedImage, String> {
        let file = ElfBytes::<AnyEndian>::minimal_parse(data).map_err(|e| e.to_string())?;
        let mut notes = Vec::new();
        let mut sections = Vec::new();
        if let Ok((headers, strings)) = file.section_headers_with_strtab() {
            if let (Some(headers), Some(strings)) = (headers, strings) {
                for header in headers.iter() {
                    let name = strings
                        .get(header.sh_name as usize)
                        .unwrap_or("")
                        .to_string();
                    sections.push(Section {
                        name,
                        address: header.sh_addr,
                        size: header.sh_size,
                    });
                }
            }
        } else {
            notes.push("ELF section headers are unavailable".into());
        }

        let mut symbols = Vec::new();
        match file.dynamic_symbol_table() {
            Ok(Some((table, strings))) => {
                for symbol in table.iter().skip(1) {
                    if let Ok(name) = strings.get(symbol.st_name as usize) {
                        if !name.is_empty() {
                            symbols.push(Symbol {
                                name: name.to_string(),
                                defined: !symbol.is_undefined(),
                            });
                        }
                    }
                }
            }
            Ok(None) => notes.push("ELF dynamic symbol table is absent".into()),
            Err(error) => notes.push(format!("ELF dynamic symbols: {error}")),
        }

        let mut dependencies = Vec::new();
        let mut interpreter = None;
        if let Some(segments) = file.segments() {
            for segment in segments {
                if segment.p_type == abi::PT_INTERP {
                    if let Ok(bytes) = file.segment_data(&segment) {
                        interpreter = std::str::from_utf8(bytes.strip_suffix(&[0]).unwrap_or(bytes))
                            .ok()
                            .map(str::to_string);
                    }
                }
            }
        }
        match file.dynamic() {
            Ok(Some(dynamic)) => {
                let dynstr = file
                    .section_header_by_name(".dynstr")
                    .ok()
                    .flatten()
                    .and_then(|header| file.section_data(&header).ok())
                    .map(|(bytes, _)| elf::string_table::StringTable::new(bytes));
                if let Some(strings) = dynstr {
                    for entry in dynamic.iter() {
                        if entry.d_tag == abi::DT_NEEDED {
                            if let Ok(name) = strings.get(entry.d_val() as usize) {
                                dependencies.push(Dependency {
                                    name: name.to_string(),
                                    kind: "needed".into(),
                                    symbols: vec![],
                                });
                            }
                        }
                    }
                } else {
                    notes.push("ELF .dynstr is absent; DT_NEEDED names are unavailable".into());
                }
            }
            Ok(None) => {}
            Err(error) => notes.push(format!("ELF dynamic table: {error}")),
        }

        // Keep the existing inspect contract: unsupported or malformed ELF64
        // headers remain errors even if the `elf` crate can still read them.
        let diagnosis = crate::diagnose::elf_info::parse_bytes(data.to_vec())?;
        let model = ImageModel {
            format: "elf".into(),
            parser: self.parser_name().into(),
            architecture: machine_name(file.ehdr.e_machine).into(),
            kind: elf_type_name(file.ehdr.e_type).into(),
            entry: Some(file.ehdr.e_entry),
            sections,
            symbols,
            dependencies,
            notes,
        };
        Ok(ParsedImage::Elf {
            sha256: sha256_hex(data),
            interpreter,
            model,
            diagnosis,
        })
    }
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        62 => "x86-64",
        40 => "ARM",
        183 => "ARM64",
        _ => "unknown",
    }
}

fn elf_type_name(kind: u16) -> &'static str {
    match kind {
        1 => "relocatable",
        2 => "executable",
        3 => "shared",
        4 => "core",
        _ => "unknown",
    }
}
