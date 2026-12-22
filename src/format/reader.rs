//! Bounded little/big-endian reads over an in-memory executable image.

pub struct Reader<'a> {
    pub data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn bytes(&self, offset: usize, n: usize) -> Result<&'a [u8], String> {
        self.data
            .get(offset..offset.checked_add(n).ok_or("offset overflow")?)
            .ok_or_else(|| "truncated executable data".into())
    }

    pub fn u16(&self, offset: usize, le: bool) -> Result<u16, String> {
        let b = self.bytes(offset, 2)?.try_into().unwrap();
        Ok(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    pub fn u32(&self, offset: usize, le: bool) -> Result<u32, String> {
        let b = self.bytes(offset, 4)?.try_into().unwrap();
        Ok(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    pub fn u64(&self, offset: usize, le: bool) -> Result<u64, String> {
        let b = self.bytes(offset, 8)?.try_into().unwrap();
        Ok(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    pub fn cstr(&self, offset: usize, max: usize) -> Result<String, String> {
        let slice = self.bytes(offset, 1)?;
        let available = self
            .data
            .get(offset..)
            .ok_or_else(|| "truncated executable data".to_string())?;
        let limit = available.len().min(max);
        let end = available[..limit]
            .iter()
            .position(|&c| c == 0)
            .ok_or("unterminated string")?;
        let _ = slice;
        String::from_utf8(available[..end].to_vec()).map_err(|_| "non-UTF8 name is unsupported".into())
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(data))
}
