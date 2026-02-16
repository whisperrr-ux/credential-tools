#!/usr/bin/env python3
"""
credential_finder.py - Search files for hardcoded credentials

Scans files for potential passwords, API keys, and secrets.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
import os
from pathlib import Path

# Patterns for credential detection
PATTERNS = {
    'password': [
        re.compile(r'password\s*[=:]\s*["\']([^"\']+)["\']', re.I),
        re.compile(r'passwd\s*[=:]\s*["\']([^"\']+)["\']', re.I),
        re.compile(r'pwd\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    ],
    'api_key': [
        re.compile(r'api[_-]?key\s*[=:]\s*["\']([^"\']+)["\']', re.I),
        re.compile(r'apikey\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    ],
    'secret': [
        re.compile(r'secret\s*[=:]\s*["\']([^"\']+)["\']', re.I),
        re.compile(r'client[_-]?secret\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    ],
    'token': [
        re.compile(r'token\s*[=:]\s*["\']([^"\']+)["\']', re.I),
        re.compile(r'auth[_-]?token\s*[=:]\s*["\']([^"\']+)["\']', re.I),
        re.compile(r'bearer\s+([a-zA-Z0-9_\-\.]+)', re.I),
    ],
    'aws': [
        re.compile(r'AKIA[0-9A-Z]{16}'),
        re.compile(r'aws[_-]?access[_-]?key[_-]?id\s*[=:]\s*["\']?([A-Z0-9]{20})["\']?', re.I),
        re.compile(r'aws[_-]?secret[_-]?access[_-]?key\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?', re.I),
    ],
    'private_key': [
        re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
    ],
    'connection_string': [
        re.compile(r'(?:mysql|postgresql|mongodb|redis)://[^\s<>"]+', re.I),
        re.compile(r'Server=.+;.*Password=[^;]+', re.I),
    ],
    'github': [
        re.compile(r'ghp_[a-zA-Z0-9]{36}'),
        re.compile(r'github[_-]?token\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    ],
    'slack': [
        re.compile(r'xox[baprs]-[0-9a-zA-Z-]+'),
    ],
    'jwt': [
        re.compile(r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*'),
    ],
}

SKIP_EXTENSIONS = {'.exe', '.dll', '.so', '.bin', '.png', '.jpg', '.gif', '.pdf', '.zip', '.gz', '.tar'}
SKIP_DIRS = {'.git', 'node_modules', '__pycache__', 'venv', '.venv', 'vendor'}

def scan_file(filepath):
    """Scan a single file for credentials"""
    findings = []
    
    try:
        with open(filepath, 'r', errors='ignore') as f:
            content = f.read()
        
        lines = content.split('\n')
        
        for cred_type, patterns in PATTERNS.items():
            for pattern in patterns:
                for match in pattern.finditer(content):
                    # Find line number
                    pos = match.start()
                    line_num = content[:pos].count('\n') + 1
                    line = lines[line_num - 1].strip()[:200]
                    
                    value = match.group(1) if match.lastindex else match.group(0)
                    
                    # Skip obvious false positives
                    if value.lower() in ['password', 'your_password', 'changeme', 'xxx', 'example']:
                        continue
                    if len(value) < 4:
                        continue
                    
                    findings.append({
                        'type': cred_type,
                        'file': str(filepath),
                        'line': line_num,
                        'value': value[:50] + ('...' if len(value) > 50 else ''),
                        'context': line[:100],
                    })
                    
    except Exception as e:
        pass
    
    return findings

def scan_directory(path, max_files=5000):
    """Scan directory recursively"""
    findings = []
    file_count = 0
    
    path = Path(path)
    
    for root, dirs, files in os.walk(path):
        # Skip directories
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        
        for filename in files:
            if file_count >= max_files:
                return findings
            
            filepath = Path(root) / filename
            
            # Skip by extension
            if filepath.suffix.lower() in SKIP_EXTENSIONS:
                continue
            
            # Skip large files
            try:
                if filepath.stat().st_size > 1024 * 1024:  # 1MB
                    continue
            except:
                continue
            
            file_findings = scan_file(filepath)
            findings.extend(file_findings)
            file_count += 1
    
    return findings

def main():
    parser = argparse.ArgumentParser(description="Credential finder")
    parser.add_argument("path", nargs='?', default='.', help="Path to scan")
    parser.add_argument("-f", "--file", help="Single file to scan")
    parser.add_argument("--max-files", type=int, default=5000, help="Max files to scan")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    if args.file:
        print(f"[*] Scanning file: {args.file}", file=sys.stderr)
        findings = scan_file(args.file)
    else:
        print(f"[*] Scanning directory: {args.path}", file=sys.stderr)
        findings = scan_directory(args.path, args.max_files)
    
    print(f"[*] Found {len(findings)} potential credentials", file=sys.stderr)
    
    if args.json:
        output = json.dumps(findings, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        if findings:
            print(f"\n{'='*60}")
            print(f"Credential Findings ({len(findings)})")
            print('='*60)
            
            by_type = {}
            for f in findings:
                if f['type'] not in by_type:
                    by_type[f['type']] = []
                by_type[f['type']].append(f)
            
            for cred_type, items in by_type.items():
                print(f"\n[{cred_type.upper()}] ({len(items)})")
                for item in items[:10]:
                    print(f"  {item['file']}:{item['line']}")
                    print(f"    Value: {item['value']}")
        else:
            print("\nNo credentials found.")

if __name__ == "__main__":
    main()
