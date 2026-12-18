//! A minimal zip writer (deflate, no zip64): enough for the usage-log export, whose files are
//! a few megabytes, without another dependency.

use std::io::Write;

use flate2::Compression;
use flate2::write::DeflateEncoder;

/// Builds zip archives in memory.
#[derive(Debug, Default)]
pub struct ZipWriter {
    out: Vec<u8>,
    central: Vec<u8>,
    entries: u16,
}

impl ZipWriter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes written so far (compressed data and headers).
    pub fn len(&self) -> usize {
        self.out.len() + self.central.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Compressed size `data` would add, to decide whether it still fits.
    pub fn compress(data: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        // Writing to a Vec can't fail.
        let _ = enc.write_all(data);
        enc.finish().unwrap_or_default()
    }

    /// Adds a file. `name` uses `/` between folders. `compressed` is [`compress`]'s output
    /// for `data` (callers that checked the size already have it).
    ///
    /// [`compress`]: Self::compress
    pub fn add_compressed(&mut self, name: &str, data: &[u8], compressed: &[u8], dos_time: (u16, u16)) {
        let crc = crc32fast::hash(data);
        let offset = u32::try_from(self.out.len()).unwrap_or(u32::MAX);
        let name = name.as_bytes();
        let size = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let (time, date) = dos_time;

        // Local file header.
        let o = &mut self.out;
        o.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        o.extend_from_slice(&20u16.to_le_bytes()); // version needed
        o.extend_from_slice(&0x0800u16.to_le_bytes()); // flags: UTF-8 names
        o.extend_from_slice(&8u16.to_le_bytes()); // deflate
        o.extend_from_slice(&time.to_le_bytes());
        o.extend_from_slice(&date.to_le_bytes());
        o.extend_from_slice(&crc.to_le_bytes());
        o.extend_from_slice(&size(compressed.len()).to_le_bytes());
        o.extend_from_slice(&size(data.len()).to_le_bytes());
        o.extend_from_slice(&(name.len() as u16).to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes()); // extra length
        o.extend_from_slice(name);
        o.extend_from_slice(compressed);

        // Central directory entry.
        let c = &mut self.central;
        c.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        c.extend_from_slice(&20u16.to_le_bytes()); // version made by
        c.extend_from_slice(&20u16.to_le_bytes()); // version needed
        c.extend_from_slice(&0x0800u16.to_le_bytes());
        c.extend_from_slice(&8u16.to_le_bytes());
        c.extend_from_slice(&time.to_le_bytes());
        c.extend_from_slice(&date.to_le_bytes());
        c.extend_from_slice(&crc.to_le_bytes());
        c.extend_from_slice(&size(compressed.len()).to_le_bytes());
        c.extend_from_slice(&size(data.len()).to_le_bytes());
        c.extend_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(&[0; 8]); // extra and comment lengths, disk, internal attributes
        c.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        c.extend_from_slice(&offset.to_le_bytes());
        c.extend_from_slice(name);
        self.entries += 1;
    }

    pub fn add(&mut self, name: &str, data: &[u8], dos_time: (u16, u16)) {
        let compressed = Self::compress(data);
        self.add_compressed(name, data, &compressed, dos_time);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let offset = u32::try_from(self.out.len()).unwrap_or(u32::MAX);
        let size = u32::try_from(self.central.len()).unwrap_or(u32::MAX);
        self.out.append(&mut self.central);
        let o = &mut self.out;
        o.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        o.extend_from_slice(&[0; 4]); // disk numbers
        o.extend_from_slice(&self.entries.to_le_bytes());
        o.extend_from_slice(&self.entries.to_le_bytes());
        o.extend_from_slice(&size.to_le_bytes());
        o.extend_from_slice(&offset.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes()); // comment length
        self.out
    }
}

/// MS-DOS (time, date) of a UTC time, as zip stores it.
pub fn dos_time(t: std::time::SystemTime) -> (u16, u16) {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let u = oxiwg_ipc::utc_time(secs);
    let year = u16::try_from(u.year.clamp(1980, 2107) - 1980).unwrap_or(0);
    let time = (u.hour as u16) << 11 | (u.minute as u16) << 5 | (u.second as u16 / 2);
    let date = year << 9 | (u.month as u16) << 5 | u.day as u16;
    (time, date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_layout() {
        let mut z = ZipWriter::new();
        let t = dos_time(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000));
        z.add("a.txt", b"hello hello hello hello", t);
        z.add("dir/b.txt", b"", t);
        let bytes = z.finish();
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        let eocd = &bytes[bytes.len() - 22..];
        assert_eq!(&eocd[..4], b"PK\x05\x06");
        assert_eq!(u16::from_le_bytes([eocd[10], eocd[11]]), 2);
        // The central directory starts where the end record says.
        let cd = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as usize;
        assert_eq!(&bytes[cd..cd + 4], b"PK\x01\x02");
        // Its file name sits right after the fixed 46-byte part.
        assert_eq!(&bytes[cd + 46..cd + 51], b"a.txt");
        let next = cd + 46 + 5;
        assert_eq!(&bytes[next..next + 4], b"PK\x01\x02");
        assert_eq!(&bytes[next + 46..next + 55], b"dir/b.txt");
        // The first entry inflates back.
        let csize = u32::from_le_bytes(bytes[18..22].try_into().unwrap()) as usize;
        let data = &bytes[30 + 5..30 + 5 + csize];
        let mut out = Vec::new();
        let mut dec = flate2::write::DeflateDecoder::new(&mut out);
        dec.write_all(data).unwrap();
        dec.finish().unwrap();
        assert_eq!(out, b"hello hello hello hello");
    }
}
