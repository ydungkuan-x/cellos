//! Minimal pure-Rust POSIX ustar TAR archive generator.

pub struct TarArchive {
    data: Vec<u8>,
}

impl TarArchive {
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    pub fn append_file(&mut self, filename: &str, content: &[u8]) {
        let mut header = [0u8; 512];

        // 1. Filename (0..100)
        let name_bytes = filename.as_bytes();
        let name_len = name_bytes.len().min(99);
        header[..name_len].copy_from_slice(&name_bytes[..name_len]);

        // 2. Mode (100..108): "0000755\0"
        header[100..108].copy_from_slice(b"0000755\0");

        // 3. UID / GID (108..124)
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");

        // 4. File Size in octal (124..136): 11 octal digits + '\0'
        let size_str = format!("{:011o}\0", content.len());
        header[124..136].copy_from_slice(size_str.as_bytes());

        // 5. MTime (136..148)
        header[136..148].copy_from_slice(b"00000000000\0");

        // 6. Typeflag (156): '0' for regular file
        header[156] = b'0';

        // 7. Magic (257..263): "ustar\0"
        header[257..263].copy_from_slice(b"ustar\0");

        // 8. Version (263..265): "00"
        header[263..265].copy_from_slice(b"00");

        // 9. Compute Checksum (148..156) with checksum field treated as ASCII spaces (0x20)
        for i in 148..156 {
            header[i] = b' ';
        }
        let chksum: u32 = header.iter().map(|&b| b as u32).sum();
        let chksum_str = format!("{:06o}\0 ", chksum);
        header[148..156].copy_from_slice(chksum_str.as_bytes());

        // Append header and content
        self.data.extend_from_slice(&header);
        self.data.extend_from_slice(content);

        // Pad content to 512-byte boundary
        let remainder = content.len() % 512;
        if remainder != 0 {
            let padding = 512 - remainder;
            self.data.resize(self.data.len() + padding, 0);
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        // POSIX ustar standard requires two consecutive 512-byte zero blocks at the end
        self.data.resize(self.data.len() + 1024, 0);
        self.data
    }
}
