use serde::Serialize;

#[derive(Serialize)]
pub struct Report {
    pub metadata: Metadata,
    pub signatures: Vec<SignatureMatch>,
    pub entropy_regions: Vec<EntropyRegion>,
    pub interesting_strings: Vec<ReportString>,
    pub firmware_map: Vec<FirmwareRegion>,
}

// File metadata
#[derive(Serialize)]
pub struct Metadata {
    pub file_path: String,
    pub file_size_bytes: usize,
    pub decompressed: bool,
    pub decompressed_size_bytes: Option<usize>,
}

// A signature match
#[derive(Serialize)]
pub struct SignatureMatch {
    pub offset: usize,
    pub offset_hex: String,
    pub name: String,
    pub confidence: String,
}

// An entropy region of interest
#[derive(Serialize)]
pub struct EntropyRegion {
    pub offset: usize,
    pub offset_hex: String,
    pub entropy: f64,
    pub classification: String, // "compressed", "encrypted", "structured", "empty"
}

// An interesting string
#[derive(Serialize)]
pub struct ReportString {
    pub offset: usize,
    pub offset_hex: String,
    pub value: String,
    pub category: String, // "path", "url", "credential_hint", "other"
}

// A region in the firmware map derived from signature positions
#[derive(Serialize)]
pub struct FirmwareRegion {
    pub start_offset: usize,
    pub start_hex: String,
    pub region_type: String,
    pub size_bytes: usize,
    pub notes: String,
}

// Classifies entropy value into a human readable category
pub fn classify_entropy(entropy: f64) -> &'static str {
    match entropy as u32 {
        0        => "empty",
        1..=3    => "structured",
        4..=6    => "mixed",
        7..=8    => "compressed_or_encrypted",
        _        => "unknown",
    }
}

// Categorises a string based on its content
pub fn categorise_string(value: &str) -> &'static str {
    if value.contains("http") || value.contains("ftp") {
        "url"
    } else if value.starts_with('/') || value.contains("../") {
        "path"
    } else if value.contains("password") || value.contains("passwd")
           || value.contains("secret")   || value.contains("token")
           || value.contains("admin")    || value.contains("root")
           || value.contains("key")      || value.contains(".pem") {
        "credential_hint"
    } else {
        "other"
    }
}

pub fn build_firmware_map(
    matches: &[crate::scanner::Match],
    total_size: usize
) -> Vec<FirmwareRegion> {
    let mut regions = Vec::new();

    // Only use high confidence matches for the map
    let mut high: Vec<_> = matches.iter()
        .filter(|m| m.confidence == "high")
        .collect();

    // Sort by offset
    high.sort_by_key(|m| m.offset);

    // Deduplicate — remove matches at the same offset keeping first
    high.dedup_by_key(|m| m.offset);

    for i in 0..high.len() {
        let current = &high[i];

        // Size is distance to next match, or to end of file for the last one
        let size = if i + 1 < high.len() {
            high[i + 1].offset - current.offset
        } else {
            total_size - current.offset
        };

        regions.push(FirmwareRegion {
            start_offset: current.offset,
            start_hex: format!("0x{:08X}", current.offset),
            region_type: current.name.to_string(),
            size_bytes: size,
            notes: format!("Detected via magic byte signature ({})", current.confidence),
        });
    }

    regions
}