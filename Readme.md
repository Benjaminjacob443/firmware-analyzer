# firmware-analyzer

A firmware analysis tool built in Rust for identifying embedded structures,
measuring entropy, and extracting security-relevant strings from binary firmware images.

Built as a practical offensive security tool to automate the first stage of
firmware analysis — the kind of work done before vulnerability research on
embedded devices like routers, IoT sensors, and industrial controllers.

---

## What It Does

Takes a raw or gzip-compressed firmware image and produces:

- **Signature scan** — identifies known file formats (ELF, SquashFS, gzip,
  PNG, XZ, U-Boot) by magic byte pattern matching with confidence scoring
- **Entropy analysis** — measures Shannon entropy across the file in 4KB
  blocks to identify compressed, encrypted, and structured regions
- **String extraction** — pulls readable strings from low-entropy regions
  and categorises them as paths, URLs, or credential hints
- **Firmware map** — derives the structural layout of the firmware from
  signature positions and gap analysis
- **JSON report** — outputs all findings as a structured report for
  further processing or documentation

---

## Example Output

Running against a real OpenWrt x86-64 router firmware image:
File: openwrt.img.gz
Size: 11333679 bytes (11068.05 KB)
=============== Signature Scan (Decompressed) ===============
Total matches: 315 (196 high, 4 medium, 115 low)
[HIGH CONFIDENCE]
[0x000B9BA8]  XZ Archive
[0x0125E24D]  Linux Kernel zImage
[0x014ACC02]  SquashFS (hsqs)
[0x021AF000]  PNG Image
...
=============== String Extraction ===============
[INTERESTING STRINGS]
[0x000B50D9]  linux /boot/vmlinuz root=PARTUUID=7117db1b-02 ...
[0x0109C028]  /etc/ssl/certs/ca-certificates.crt
[0x01099D0B]  ../init.d/dropbear
[0x01099E0B]  ../init.d/uhttpd

---

## How It Works

### Magic Byte Scanning
Every known file format starts with a specific byte sequence. ELF binaries
start with `7F 45 4C 46`. SquashFS filesystems start with `73 71 73 68`.
The scanner checks every byte offset against a database of known signatures
and assigns confidence scores based on signature length and byte specificity.

### Entropy Analysis
Shannon entropy measures randomness in data on a scale of 0.0 to 8.0.
Compressed data scores near 8.0. Plain text scores around 4.5. Empty
regions score near 0. By computing entropy across 4KB blocks and correlating
drops with signature matches, the tool identifies structural boundaries
in the firmware.

### String Extraction
Only low-entropy regions (below 4.0) are scanned for strings — high entropy
regions are compressed and any matches would be noise. Strings above 4
characters are extracted and filtered by content into categories:
paths, URLs, credential hints, and other.

---

## Usage

```bash
# Build
cargo build --release

# Analyse a firmware image
cargo run -- firmware.bin

# Analyse a gzip-compressed image
cargo run -- firmware.img.gz
```

The tool automatically detects gzip compression and decompresses before
scanning. Output is printed to terminal and saved as `<filename>.report.json`.

---

## Project Structure
src/
├── main.rs         Entry point, argument handling, stage orchestration
├── scanner.rs      Magic byte signature scanning with confidence scoring
├── decompress.rs   Gzip decompression layer
├── entropy.rs      Shannon entropy analysis and visualisation
├── strings.rs      Printable string extraction and categorisation
└── report.rs       Structured JSON report generation

---

## Skills Demonstrated

- **Rust** — systems programming, ownership, borrowing, iterators, generics
- **Binary analysis** — magic bytes, file format identification, entropy analysis
- **Security research methodology** — firmware structure analysis, attack
  surface mapping, credential hunting
- **Offensive security tooling** — building analysis tools from scratch
  rather than relying on existing frameworks

---

## Tested Against

- OpenWrt 23.05.3 x86-64 router firmware

---

## Potential Extensions

- SquashFS extraction and mounting
- ELF binary version fingerprinting against CVE databases  
- Alignment-based confidence scoring
- Support for additional compression formats (LZMA, LZ4)
- Recursive decompression of nested compressed regions