#!/bin/bash

# ==============================================================================
# Script Name: dlp_scanner.sh
# Description: PoC Data Loss Prevention (DLP) scanner for ISO 27001 Control A.8.2.
#              Scans directories for sensitive data (IDs, Credit Cards, Keywords).
# Author:      Jules (AI Senior Cybersecurity Engineer)
# Date:        October 2023
# ==============================================================================

# --- Configuration & Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# --- Regex Patterns ---
# 1. Colombian ID (Cédula): Sequences of 7 to 10 digits surrounded by word boundaries.
REGEX_CEDULA='\b[0-9]{7,10}\b'

# 2. Credit Cards: Standard patterns for Visa/Mastercard (16 digits).
#    Note: This is a basic pattern checking for 16 digits.
#    A more complex one for Visa/MC specific: \b(4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b
REGEX_CC='\b[0-9]{16}\b'

# 3. Keywords: Case-insensitive search.
REGEX_KEYWORDS='(Confidencial|Contraseña|Password|Secret|Presupuesto)'

# Combined Pattern for grep
# We use extended grep (-E)
FULL_REGEX="(${REGEX_CEDULA}|${REGEX_CC}|${REGEX_KEYWORDS})"

# --- Functions ---

print_header() {
    echo -e "${RED}"
    cat << "EOF"
      ,      ,
     /(.-""-.)\
 |\  \/      \/  /|
 | \ /        \ / |
 |  \   (  )   /  |
  \  \  \  /  /  /
   \  \      /  /
    \  \    /  /
     \  \  /  /    DLP SENTINEL
      \__\/__/     AUDITOR DE FUGAS
EOF
    echo -e "${NC}"
    echo -e "${CYAN}======================================================${NC}"
    echo -e "${CYAN}Starting DLP Scan...${NC}"
}

print_summary() {
    local scanned=$1
    local threats=$2
    echo -e "\n${CYAN}======================================================${NC}"
    echo -e "${CYAN}SCAN COMPLETE${NC}"
    echo -e "Total files scanned: ${GREEN}${scanned}${NC}"
    echo -e "Total threats found: ${RED}${threats}${NC}"
    echo -e "${CYAN}======================================================${NC}"
}

# --- Main Execution ---

# 1. Determine Target Directory
TARGET_DIR="${1:-$HOME}"

# Validate directory
if [ ! -d "$TARGET_DIR" ]; then
    echo -e "${RED}[ERROR] Directory '${TARGET_DIR}' not found.${NC}"
    exit 1
fi

print_header
echo -e "${CYAN}Target Directory: ${TARGET_DIR}${NC}\n"

FILES_SCANNED=0
THREATS_FOUND=0

# 2. Start Scanning
# We use 'find' to handle recursion and exclusions.
# -path /proc -prune: excludes these directories from traversal
# -type f: look for files only
# 2>/dev/null: suppress permission errors during find

while IFS= read -r file; do
    ((FILES_SCANNED++))

    # Use grep to search for patterns
    # -H: Print filename
    # -n: Print line number
    # -I: Ignore binary files
    # -i: Ignore case (for keywords)
    # -E: Extended regex
    # -o: Only matching part (Optional, but we want the line context usually?
    #     The requirements say "Pattern found", implies we might just want to know it exists
    #     or show the match. Requirement: "[ALERT] File: /path/to/file (Line: XX) -> Pattern found")

    # We will run grep and capture output.
    # We want to show every match? Or just the file?
    # "Display findings in real-time... File: ... (Line: XX) -> Pattern found"
    # This implies we show each hit.

    MATCHES=$(grep -nIiE "$FULL_REGEX" "$file" 2>/dev/null)

    if [ -n "$MATCHES" ]; then
        # Format the output
        # grep output format: line:content (since we are grepping one file at a time without -H)
        # We need to parse it to match the requirement: [ALERT] File: ... (Line: XX) -> Pattern found

        while IFS= read -r match_line; do
            ((THREATS_FOUND++))
            # Extract line number and content using cut or regex
            # Since filename is known ($file), we don't need grep to output it.

            # Let's clean it up for the UI
            line_num=$(echo "$match_line" | cut -d: -f1)
            # content=$(echo "$match_line" | cut -d: -f2-) # Optional: show content?
            # Prompt says "-> Pattern found". It doesn't explicitly ask for the content,
            # but it's usually helpful. However, for strict compliance to "Pattern found",
            # I'll output just that or the matching text.
            # Let's show the matched content snippet for clarity, or just "Pattern found" as requested.
            # Requirement: "[ALERT] File: /path/to/file (Line: XX) -> Pattern found"

            echo -e "${RED}[ALERT] File: ${file} (Line: ${line_num}) -> Pattern found${NC}"
        done <<< "$MATCHES"
    fi

done < <(find "$TARGET_DIR" -type d \( -path "/proc" -o -path "/sys" -o -path "/dev" \) -prune -o -type f -print 2>/dev/null)

# 3. Summary
print_summary "$FILES_SCANNED" "$THREATS_FOUND"
