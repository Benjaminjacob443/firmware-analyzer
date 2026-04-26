use std::io::Read;
use flate2::read::GzDecoder;

pub fn try_guzip(bytes: &[u8]) -> Option<Vec<u8>>{
    let mut decoder = GzDecoder::new(bytes);
    let mut decompressed = Vec::new();

    match decoder.read_to_end(&mut decompressed){
       Ok(_) => Some(decompressed),
       Err(_) => None,
        
    }
}