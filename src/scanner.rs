pub struct Signature {
    pub name: &'static str,
    pub magic: &'static [u8],
    pub offset: usize,
    pub confidence: &'static str,
}

pub fn get_signatures() -> Vec<Signature>{
    vec![
        Signature { name: "ELF Binary",       magic: b"\x7FELF",         offset: 0, confidence: "high" },
        Signature { name: "PNG Image",         magic: b"\x89PNG",         offset: 0, confidence: "high" },
        Signature { name: "JPEG Image",        magic: b"\xFF\xD8\xFF",    offset: 0, confidence: "high" },
        Signature { name: "gzip Archive",      magic: b"\x1F\x8B\x08",        offset: 0, confidence: "medium" },
        Signature { name: "ZIP Archive",       magic: b"PK\x03\x04",      offset: 0, confidence: "high" },
        Signature { name: "SquashFS (sqsh)",   magic: b"sqsh",            offset: 0, confidence: "high" },
        Signature { name: "SquashFS (hsqs)",   magic: b"hsqs",            offset: 0, confidence: "high" },
        Signature { name: "JFFS2 Filesystem",  magic: b"\x19\x85",        offset: 0, confidence: "low" },
        Signature { name: "U-Boot Image",      magic: b"\x27\x05\x19\x56", offset: 0, confidence: "high" },
        Signature { name: "Linux Kernel zImage", magic: b"\x1F\x8B\x08", offset: 0, confidence: "high" },
        Signature { name: "BZip2 Archive",     magic: b"BZh",             offset: 0, confidence: "medium" },
        Signature { name: "7-Zip Archive",     magic: b"7z\xBC\xAF\x27\x1C", offset: 0, confidence: "high" },
        Signature { name: "XZ Archive",        magic: b"\xFD7zXZ\x00",    offset: 0, confidence: "high" },
    ]
}

pub struct Match {
    pub offset: usize,
    pub name: &'static str,
    pub confidence: &'static str,
}

pub fn scan(
    bytes: &[u8],
    signatures: &[Signature],
) -> Vec<Match>{
    let mut matches = Vec::new();

    for i in 0..bytes.len(){
        for sig in signatures{
            let start = i + sig.offset;
            let end = start + sig.magic.len();

            if end > bytes.len(){
                continue;
            }
            if &bytes[start..end] == sig.magic{
                matches.push(Match {
                    offset: i,
                    name: sig.name,
                    confidence: sig.confidence
                });
        }
    }
}
    matches
}