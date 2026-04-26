use std::env;
use std::fs;
use std::process;

mod scanner;
mod decompress;
mod entropy;
mod strings;
mod report;

pub struct AnalysisResult<'a> {
    pub file_path: &'a str,
    pub file_size: usize,
    pub decompressed: bool,
    pub decompressed_size: Option<usize>,
    pub matches: &'a [scanner::Match],
    pub entropy_regions: Vec<report::EntropyRegion>,
    pub report_strings: Vec<report::ReportString>,
    pub total_size: usize,
}

fn print_hex_preview(bytes: &[u8]){
    let preview = &bytes[..16.min(bytes.len())];
    for (i, byte) in preview.iter().enumerate(){
        print!("{:02X} ", byte);
        if (i+1) % 8 ==0{
            println!();
        }

    }
    println!();
}

fn run_scan(bytes: &[u8], label: &str) -> Vec<scanner::Match>{
    println!("=============== {} ===============", label);
    let signatures = scanner::get_signatures();
    let matches = scanner::scan(bytes, &signatures);

    let high_scores: Vec<_> = matches.iter().filter(|m| m.confidence == "high").collect();
    let med_scores: Vec<_> = matches.iter().filter(|m| m.confidence == "medium").collect();
    let low_scores: Vec<_> = matches.iter().filter(|m| m.confidence == "low").collect();

    println!("Total matches: {}\n{} High Confidence Matches, {} Medium Confidence Matches, {} Low Confidence Matches",
                matches.len(), high_scores.len(), med_scores.len(), low_scores.len());

    

    if !high_scores.is_empty(){
        println!("=============== HIGH MATCHES ===============");
        for m in &high_scores{
            println!("[0x{:08x}] {}", m.offset, m.name);
        }
    }

    if !med_scores.is_empty(){
        println!("=============== MEDIUM MATCHES ===============");
        for m in &med_scores{
            println!("[0x{:08x}] {}", m.offset, m.name);
        }
    }

    if !low_scores.is_empty(){
        println!("=============== LOW MATCHES/NOISE ===============");
        for m in low_scores.iter().take(5){
            println!("[0x{:08x}] {}", m.offset, m.name);
        }
        if low_scores.len() > 5{
            println!("...and {} more", &low_scores.len()-5)
        }
        println!();
    }
    matches
}

fn run_entropy(bytes: &[u8], matches: &[scanner::Match]) -> Vec<report::EntropyRegion> {
        println!("=============== Entropy Analysis ===============");
        println!("Block Size: {} bytes | Scale 0.0 (Uniform) to 8.0 (Random) Entropy", entropy::BLOCK_SIZE);

        let blocks = entropy::analyse(bytes);
        let mut report_regions = Vec::new();


        let mut match_map: std::collections::HashMap<usize, &str> = std::collections::HashMap::new();

        for m in matches{
            if m.confidence == "high"{
                let block_offset = (m.offset / entropy::BLOCK_SIZE) * entropy::BLOCK_SIZE;
                match_map.insert(block_offset, m.name);
            }
        }

        let mut prev_entropy = -0.0f64;

        for block in &blocks{
            let label = match_map.get(&block.offset).copied().unwrap_or("");
            let significant_change = (block.entropy - prev_entropy).abs() > 1.5;
            let has_match = !label.is_empty();

            if has_match || significant_change{
                let bar = entropy::render_bar(block.entropy, 20);
                println!("  0x{:08X}  [{}]  {:.2}  {}",
                block.offset, bar, block.entropy, label);
                
                report_regions.push(report::EntropyRegion {
                    offset: block.offset,
                    offset_hex: format!("0x{:08X}", block.offset),
                    entropy: block.entropy,
                    classification: report::classify_entropy(block.entropy).to_string(),
            });

        }
        
        prev_entropy = block.entropy;
        
    }
    println!();
    
    report_regions

}

fn run_strings(bytes: &[u8]) -> Vec<report::ReportString> {
    println!("=============== STRING EXTRACTION ===============");
    println!("Minimum Characters Length: {}", strings::MIN_BYTES);

    let blocks = entropy::analyse(bytes);

    // Collect byte ranges where entropy is low enough to contain real strings
    let mut readable_offsets: Vec<(usize, usize)> = Vec::new(); // (start, end)

    for block in &blocks {
        if block.entropy < 4.0 {
            let start = block.offset;
            let end = (block.offset + entropy::BLOCK_SIZE).min(bytes.len());
            readable_offsets.push((start, end));
        }
    }

    println!("Low entropy regions: {} blocks ({} KB of readable data)\n",
        readable_offsets.len(),
        readable_offsets.len() * entropy::BLOCK_SIZE / 1024);

    // Extract strings only from those regions
    let mut all_strings: Vec<strings::ExtractedStrings> = Vec::new();

    for (start, end) in &readable_offsets {
        let chunk = &bytes[*start..*end];
        let mut chunk_strings = strings::extract(chunk);

        // Adjust offsets to be relative to the full file, not the chunk
        for s in &mut chunk_strings {
            s.offset += start;
        }

        all_strings.extend(chunk_strings);
    }

    let long_strings: Vec<_> = all_strings.iter().filter(|s| s.value.len() > 8).collect();
    let interesting: Vec<_> = long_strings.iter().filter(|s| {
        let v = &s.value;
        v.contains("/") ||
        v.contains("http") ||     // URLs
        v.contains("password") || // credential hints
        v.contains("passwd") ||
        v.contains("secret") ||
        v.contains("token") ||
        v.contains("key") ||
        v.contains("admin") ||
        v.contains("root") ||
        v.contains(".conf") ||    // config files
        v.contains(".pem") ||     // certificates
        v.contains("192.168") ||  // private IP addresses
        v.contains("10.0.")
    }).collect();

    println!("[FOUND INTERESTING STRINGS (Paths, URLs, Passwords) : {}]", interesting.len());
    for s in interesting.iter().take(50){
        println!("Offset: 0x{:08x} String: {}", s.offset, s.value);
    }

    if interesting.len() > 50{
        println!("... and {} more", interesting.len() - 50);
    }

    println!("[FOUND LONG STRINGS: {}]", long_strings.len());
    for s in long_strings.iter().take(20){
        println!("Offset: 0x{:08x} String: {}", s.offset, s.value);
    }

    if long_strings.len() > 20{
        println!("... and {} more", long_strings.len() - 20);
    }

    // Build report strings from interesting findings
    interesting.iter().map(|s| report::ReportString {
        offset: s.offset,
        offset_hex: format!("0x{:08X}", s.offset),
        value: s.value.clone(),
        category: report::categorise_string(&s.value).to_string(),
    }).collect()

}

fn build_and_save_report(
    result: AnalysisResult
) {
    println!("=============== Generating Report ===============");

    let firmware_map = report::build_firmware_map(result.matches, result.total_size);

    let full_report = report::Report {
        metadata: report::Metadata {
            file_path: result.file_path.to_string(),
            file_size_bytes: result.file_size,
            decompressed: result.decompressed,
            decompressed_size_bytes: result.decompressed_size,
        },
        signatures: result.matches.iter().map(|m| report::SignatureMatch {
            offset: m.offset,
            offset_hex: format!("0x{:08X}", m.offset),
            name: m.name.to_string(),
            confidence: m.confidence.to_string(),
        }).collect(),
        entropy_regions: result.entropy_regions,
        interesting_strings: result.report_strings,
        firmware_map,
    };

    // Serialise to pretty-printed JSON
    match serde_json::to_string_pretty(&full_report) {
        Ok(json) => {
            let output_path = format!("{}.report.json",result.file_path);
            match fs::write(&output_path, &json) {
                Ok(_) => println!("Report saved to: {}", output_path),
                Err(e) => eprintln!("Failed to save report: {}", e),
            }
        }
        Err(e) => eprintln!("Failed to serialise report: {}", e),
    }
}

fn main(){

    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        eprintln!("Usage: rust-analyzer <file-path>");
        process::exit(1);
    }

    let file_path = &args[1];
    let bytes = fs::read(file_path).unwrap_or_else(|err|{
        eprintln!("Error reading file {}: {}", file_path, err);
        process::exit(1);
    });
    let file_size = bytes.len();

    println!("File: {}", file_path);
    println!("Size: {} Bytes {:.2} Kilobytes", bytes.len(), bytes.len() as f64 / 1024.0);

    println!("First 16 Bytes Hex: ");
    print_hex_preview(&bytes);

    run_scan(&bytes, "Signature Scan (Raw)");
    
    println!("=============== Decompressed Scan ===============");
    match decompress::try_guzip(&bytes){
        Some(decompressed) => {
            println!("Gzip Decompression Successful!");
            let decompressed_size = decompressed.len();
            println!("Decompressed Size: {} ({:.2} MB)\n",
        decompressed_size, decompressed_size as f64 / 1024.0 /1024.0
        );
        println!("First 16 Bytes of Decompressed Text: ");
        print_hex_preview(&decompressed);
        let matches = run_scan(&decompressed, "Entropy Scan (Decompressed)");
        let entropy_regions: Vec<report::EntropyRegion> = run_entropy(&decompressed, &matches);
        let report_strings: Vec<report::ReportString> = run_strings(&decompressed);

        build_and_save_report(AnalysisResult { 
                file_path: (file_path), 
                file_size, 
                decompressed: (true), 
                decompressed_size: (Some(decompressed_size)), 
                matches: (&matches), 
                entropy_regions, 
                report_strings, 
                total_size: (decompressed_size) }); 
    }
        None => {
            println!("File is not gzip compressed or decompression failed");
            let matches = run_scan(&bytes, "Entropy Scan (Compressed)");
            let entropy_regions: Vec<report::EntropyRegion> = run_entropy(&bytes, &matches);
            let report_strings: Vec<report::ReportString> = run_strings(&bytes);

            build_and_save_report(AnalysisResult { 
                file_path: (file_path), 
                file_size, 
                decompressed: (false), 
                decompressed_size: (None), 
                matches: (&matches), 
                entropy_regions, 
                report_strings, 
                total_size: (file_size) });    
        }
    }
    
}


