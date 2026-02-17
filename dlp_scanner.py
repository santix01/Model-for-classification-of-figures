#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Script Name: dlp_scanner.py
Description: PoC Data Loss Prevention (DLP) scanner for ISO 27001 Control A.8.2.
             Recursively scans directories for sensitive data (IDs, Credit Cards, Keywords).
Author:      Jules (AI Senior Cybersecurity Engineer)
Date:        October 2023
"""

import os
import sys
import re
import argparse

# --- Configuration & Colors ---
RED = "\033[0;31m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
CYAN = "\033[0;36m"
NC = "\033[0m"  # No Color

# --- Regex Patterns ---
# 1. Colombian ID (Cédula): Sequences of 7 to 10 digits surrounded by word boundaries.
REGEX_CEDULA = r'\b[0-9]{7,10}\b'

# 2. Credit Cards: Standard patterns for Visa/Mastercard (16 digits).
REGEX_CC = r'\b[0-9]{16}\b'

# 3. Keywords: Case-insensitive search.
REGEX_KEYWORDS = r'(Confidencial|Contraseña|Password|Secret|Presupuesto)'

# Combined Pattern
FULL_REGEX = re.compile(f"({REGEX_CEDULA}|{REGEX_CC}|{REGEX_KEYWORDS})", flags=re.IGNORECASE)

# --- Excluded Directories ---
EXCLUDED_DIRS = {'/proc', '/sys', '/dev'}

def print_header():
    """Prints the ASCII Art Header."""
    print(f"{RED}")
    print(r"""      ,      ,
     /(.-""-.)\
 |\  \/      \/  /|
 | \ /        \ / |
 |  \   (  )   /  |
  \  \  \  /  /  /
   \  \      /  /
    \  \    /  /
     \  \  /  /    DLP SENTINEL
      \__\/__/     AUDITOR DE FUGAS""")
    print(f"{NC}")
    print(f"{CYAN}======================================================{NC}")
    print(f"{CYAN}Starting DLP Scan...{NC}")

def print_summary(scanned_count, threats_count):
    """Prints the scan summary."""
    print(f"\n{CYAN}======================================================{NC}")
    print(f"{CYAN}SCAN COMPLETE{NC}")
    print(f"Total files scanned: {GREEN}{scanned_count}{NC}")
    print(f"Total threats found: {RED}{threats_count}{NC}")
    print(f"{CYAN}======================================================{NC}")

def is_binary(file_path):
    """Checks if a file is binary (heuristic)."""
    try:
        with open(file_path, 'rb') as f:
            chunk = f.read(1024)
            if b'\0' in chunk:
                return True
    except Exception:
        return True  # Treat unreadable files as binary/skip
    return False

def scan_directory(target_dir):
    """Recursively scans the directory for sensitive patterns."""
    files_scanned = 0
    threats_found = 0

    target_dir = os.path.abspath(target_dir)

    for root, dirs, files in os.walk(target_dir, topdown=True):
        # Exclude system directories
        # os.walk modifies 'dirs' in-place to prune traversal
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in EXCLUDED_DIRS]

        # Also check if root itself is excluded (though unlikely if passed as arg, but good for safety)
        if any(root.startswith(ex_dir) for ex_dir in EXCLUDED_DIRS):
             continue

        for file in files:
            file_path = os.path.join(root, file)

            # Skip binary files or unreadable files
            if is_binary(file_path):
                continue

            files_scanned += 1

            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    for line_num, line in enumerate(f, 1):
                        match = FULL_REGEX.search(line)
                        if match:
                            threats_found += 1
                            print(f"{RED}[ALERT] File: {file_path} (Line: {line_num}) -> Pattern found{NC}")
            except (IOError, OSError):
                pass  # Skip files we can't read

    return files_scanned, threats_found

def main():
    parser = argparse.ArgumentParser(description="DLP Sentinel - Auditor de Fugas")
    parser.add_argument("directory", nargs='?', default=os.path.expanduser("~"), help="Directory to scan (default: HOME)")
    args = parser.parse_args()

    target_dir = args.directory

    if not os.path.isdir(target_dir):
        print(f"{RED}[ERROR] Directory '{target_dir}' not found.{NC}")
        sys.exit(1)

    print_header()
    print(f"{CYAN}Target Directory: {target_dir}{NC}\n")

    try:
        scanned, threats = scan_directory(target_dir)
        print_summary(scanned, threats)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[WARN] Scan interrupted by user.{NC}")
        sys.exit(0)

if __name__ == "__main__":
    main()
