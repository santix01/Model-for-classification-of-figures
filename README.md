# DLP Sentinel - Auditor de Fugas (PoC)

## Overview
DLP Sentinel is a Proof of Concept (PoC) tool designed to demonstrate compliance with **ISO 27001 Control A.8.2** (Information Classification and Handling). It recursively scans a target directory for files containing sensitive information, simulating a basic Data Loss Prevention (DLP) mechanism.

This project includes implementations in both **Bash** and **Python**.

## Features
- **Recursive Scanning:** Traverses directories to find text files.
- **Sensitive Data Detection:**
  - **Colombian ID (Cédula):** 7-10 digit sequences.
  - **Credit Cards:** 16-digit sequences (Visa/Mastercard patterns).
  - **Keywords:** Detects terms like "Confidencial", "Password", "Secret", "Presupuesto" (case-insensitive).
- **System Protection:** Automatically excludes system directories (`/proc`, `/sys`, `/dev`) to prevent errors and infinite loops.
- **Real-time Alerts:** Displays findings with file path and line number.
- **Summary Report:** Provides total files scanned and total threats found.

## Usage

### Bash Version (`dlp_scanner.sh`)

**Prerequisites:**
- Bash (4.0+)
- Standard utilities: `grep`, `find`, `cut`

**Running the scanner:**
```bash
chmod +x dlp_scanner.sh
./dlp_scanner.sh [directory]
```
*If no directory is specified, it defaults to the user's HOME directory.*

**Example:**
```bash
./dlp_scanner.sh /home/user/documents
```

### Python Version (`dlp_scanner.py`)

**Prerequisites:**
- Python 3.6+

**Running the scanner:**
```bash
python3 dlp_scanner.py [directory]
```
*If no directory is specified, it defaults to the user's HOME directory.*

**Example:**
```bash
python3 dlp_scanner.py /var/www/html
```

## Disclaimer
This tool is intended for educational and audit purposes only. Ensure you have authorization before scanning directories that may contain private or sensitive data.
