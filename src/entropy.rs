pub const BLOCK_SIZE: usize = 4096;

pub fn shannon_entropy(bytes: &[u8]) -> f64{
    if bytes.is_empty(){
        return 0.0
    }

    let mut counts = [0u64; 256];
    for &byte in bytes{
        counts[byte as usize] += 1;
    }

    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;

    for &count in &counts{
        if count == 0{
            continue;
        }
        let probability = count as f64/len;
        entropy -= probability * probability.log2();
    }   
    entropy
}

pub struct EntropyBlock{
    pub offset: usize,
    pub entropy: f64,
}

pub fn analyse(bytes: &[u8])-> Vec<EntropyBlock>{
    let mut blocks = Vec::new();

    let mut offset = 0;
    while offset < bytes.len(){
        let end = offset + BLOCK_SIZE.min(bytes.len());
        let block = &bytes[offset..end];
        let entropy = shannon_entropy(block);
        
        blocks.push(EntropyBlock{offset, entropy});
        offset += BLOCK_SIZE;
    }
    blocks
}

pub fn render_bar(entropy: f64, width: usize) -> String{
    let mut filled = ((entropy/8.0) * width as f64).round() as usize;
    filled = filled.min(width);
    let empty = width - filled;

    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}