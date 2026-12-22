use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Section {
    pub name: String,
    pub address: u64,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Symbol {
    pub name: String,
    pub defined: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Dependency {
    pub name: String,
    pub kind: String,
    pub symbols: Vec<String>,
}

/// Format-neutral view produced by the compatibility layer.
#[derive(Clone, Debug, Serialize)]
pub struct ImageModel {
    pub format: String,
    pub parser: String,
    pub architecture: String,
    pub kind: String,
    pub entry: Option<u64>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub dependencies: Vec<Dependency>,
    pub notes: Vec<String>,
}

pub trait FormatParser {
    fn parser_name(&self) -> &'static str;
    fn parse(&self, data: &[u8]) -> Result<super::ParsedImage, String>;
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(data))
}
