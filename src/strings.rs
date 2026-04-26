pub const MIN_BYTES: usize = 4;

pub struct ExtractedStrings{
    pub offset: usize,
    pub value: String,
}

fn is_printable(byte: u8) -> bool{
    (32..=126).contains(&byte)
}

pub fn extract(bytes: &[u8]) -> Vec<ExtractedStrings>{
    let mut results = Vec::new();
    let mut current_string: Vec<u8> = Vec::new();

    let mut string_start: usize = 0;

    for (i, &byte) in bytes.iter().enumerate(){
        if is_printable(byte){
            if current_string.is_empty(){
                string_start = i;
            }
            current_string.push(byte);
        }
        else if current_string.len() >= MIN_BYTES {
            let string_value = String::from_utf8_lossy(&current_string).to_string();
            results.push(ExtractedStrings { offset: (string_start), value: (string_value) });
            current_string.clear();

        }
    }


    if current_string.len() >= MIN_BYTES{
            let string_value = String::from_utf8_lossy(&current_string).to_string();
            results.push(ExtractedStrings { offset: (string_start), value: (string_value) });
        }
    results
}