#!/usr/bin/env python3
"""
hash_identifier.py - Hash type identifier

Identifies hash types based on length, format, and patterns.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re

# Hash patterns and types
HASH_PATTERNS = [
    # MD5
    {'name': 'MD5', 'length': 32, 'pattern': r'^[a-f0-9]{32}$', 'hashcat': 0},
    {'name': 'MD5 (Unix)', 'pattern': r'^\$1\$[./0-9A-Za-z]{8}\$[./0-9A-Za-z]{22}$', 'hashcat': 500},
    {'name': 'MD5 (APR)', 'pattern': r'^\$apr1\$[./0-9A-Za-z]{8}\$[./0-9A-Za-z]{22}$', 'hashcat': 1600},
    
    # SHA1
    {'name': 'SHA1', 'length': 40, 'pattern': r'^[a-f0-9]{40}$', 'hashcat': 100},
    
    # SHA256
    {'name': 'SHA256', 'length': 64, 'pattern': r'^[a-f0-9]{64}$', 'hashcat': 1400},
    {'name': 'SHA256 (Unix)', 'pattern': r'^\$5\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{43}$', 'hashcat': 7400},
    
    # SHA512
    {'name': 'SHA512', 'length': 128, 'pattern': r'^[a-f0-9]{128}$', 'hashcat': 1700},
    {'name': 'SHA512 (Unix)', 'pattern': r'^\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}$', 'hashcat': 1800},
    
    # NTLM / LM
    {'name': 'NTLM', 'length': 32, 'pattern': r'^[a-f0-9]{32}$', 'hashcat': 1000},
    {'name': 'LM', 'length': 32, 'pattern': r'^[A-F0-9]{32}$', 'hashcat': 3000},
    
    # Windows
    {'name': 'NetNTLMv1', 'pattern': r'^[a-f0-9]{48}:[a-f0-9]{48}$', 'hashcat': 5500},
    {'name': 'NetNTLMv2', 'pattern': r'^[a-zA-Z0-9]+::\w+:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]+$', 'hashcat': 5600},
    
    # Bcrypt
    {'name': 'bcrypt', 'pattern': r'^\$2[aby]?\$\d+\$[./A-Za-z0-9]{53}$', 'hashcat': 3200},
    
    # SHA-crypt
    {'name': 'SHA256crypt', 'pattern': r'^\$5\$rounds=\d+\$[^\$]+\$[./0-9A-Za-z]{43}$', 'hashcat': 7400},
    {'name': 'SHA512crypt', 'pattern': r'^\$6\$rounds=\d+\$[^\$]+\$[./0-9A-Za-z]{86}$', 'hashcat': 1800},
    
    # MySQL
    {'name': 'MySQL 4.x', 'length': 16, 'pattern': r'^[a-f0-9]{16}$', 'hashcat': 200},
    {'name': 'MySQL 5.x', 'length': 40, 'pattern': r'^\*[A-F0-9]{40}$', 'hashcat': 300},
    
    # PostgreSQL
    {'name': 'PostgreSQL MD5', 'pattern': r'^md5[a-f0-9]{32}$', 'hashcat': 12},
    
    # Kerberos
    {'name': 'Kerberos 5 AS-REQ', 'pattern': r'^\$krb5asrep\$23\$[^:]+:[a-f0-9]+\$[a-f0-9]+$', 'hashcat': 18200},
    {'name': 'Kerberos 5 TGS-REP', 'pattern': r'^\$krb5tgs\$23\$[^:]+:[a-f0-9]+\$[a-f0-9]+$', 'hashcat': 13100},
    
    # MSSQL
    {'name': 'MSSQL 2000', 'pattern': r'^0x0100[a-f0-9]{88}$', 'hashcat': 131},
    {'name': 'MSSQL 2005', 'pattern': r'^0x0100[a-f0-9]{40}$', 'hashcat': 132},
    
    # Oracle
    {'name': 'Oracle 11g', 'pattern': r'^S:[A-F0-9]{60}$', 'hashcat': 112},
    
    # Cisco
    {'name': 'Cisco IOS MD5', 'pattern': r'^\$1\$[A-Za-z0-9./]{4}\$[A-Za-z0-9./]{22}$', 'hashcat': 500},
    {'name': 'Cisco Type 5', 'pattern': r'^\$1\$[A-Za-z0-9./]{1,8}\$[A-Za-z0-9./]{22}$', 'hashcat': 500},
    {'name': 'Cisco Type 7', 'pattern': r'^[0-9]{2}[0-9A-F]{4,}$', 'hashcat': None},
    {'name': 'Cisco Type 8', 'pattern': r'^\$8\$[A-Za-z0-9./]{14}\$[A-Za-z0-9./]{43}$', 'hashcat': 9200},
    {'name': 'Cisco Type 9', 'pattern': r'^\$9\$[A-Za-z0-9./]{14}\$[A-Za-z0-9./]{43}$', 'hashcat': 9300},
    
    # Other common
    {'name': 'RIPEMD-160', 'length': 40, 'pattern': r'^[a-f0-9]{40}$', 'hashcat': 6000},
    {'name': 'Whirlpool', 'length': 128, 'pattern': r'^[a-f0-9]{128}$', 'hashcat': 6100},
    {'name': 'CRC32', 'length': 8, 'pattern': r'^[a-f0-9]{8}$', 'hashcat': None},
    
    # Domain Cached Credentials
    {'name': 'DCC', 'length': 32, 'pattern': r'^[a-f0-9]{32}$', 'hashcat': 1100},
    {'name': 'DCC2', 'pattern': r'^\$DCC2\$\d+#[^#]+#[a-f0-9]{32}$', 'hashcat': 2100},
]

def identify_hash(hash_str):
    """Identify hash type(s)"""
    hash_str = hash_str.strip()
    matches = []
    
    hash_lower = hash_str.lower()
    hash_len = len(hash_str)
    
    for pattern_info in HASH_PATTERNS:
        # Check pattern if exists
        if 'pattern' in pattern_info:
            regex = re.compile(pattern_info['pattern'], re.IGNORECASE)
            if regex.match(hash_str):
                matches.append({
                    'type': pattern_info['name'],
                    'hashcat_mode': pattern_info.get('hashcat'),
                    'confidence': 'high' if 'length' not in pattern_info else 'medium'
                })
        # Check length match
        elif 'length' in pattern_info and hash_len == pattern_info['length']:
            if re.match(r'^[a-f0-9]+$', hash_lower):
                matches.append({
                    'type': pattern_info['name'],
                    'hashcat_mode': pattern_info.get('hashcat'),
                    'confidence': 'low'
                })
    
    # Handle ambiguous cases
    if hash_len == 32 and re.match(r'^[a-f0-9]{32}$', hash_lower):
        # Could be MD5, NTLM, or DCC
        if hash_str == hash_str.upper():
            matches = [{'type': 'LM', 'hashcat_mode': 3000, 'confidence': 'medium'}]
        else:
            matches = [
                {'type': 'MD5', 'hashcat_mode': 0, 'confidence': 'medium'},
                {'type': 'NTLM', 'hashcat_mode': 1000, 'confidence': 'medium'},
            ]
    
    return matches

def process_hash_file(filepath):
    """Process file with one hash per line"""
    results = []
    
    with open(filepath, 'r') as f:
        for line in f:
            hash_str = line.strip()
            if hash_str and not hash_str.startswith('#'):
                # Handle user:hash format
                if ':' in hash_str:
                    parts = hash_str.split(':')
                    hash_str = parts[-1].strip()
                
                matches = identify_hash(hash_str)
                results.append({
                    'hash': hash_str[:64] + ('...' if len(hash_str) > 64 else ''),
                    'matches': matches
                })
    
    return results

def main():
    parser = argparse.ArgumentParser(description="Hash type identifier")
    parser.add_argument("hashes", nargs='*', help="Hash(es) to identify")
    parser.add_argument("-f", "--file", help="File with hashes")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    results = []
    
    if args.hashes:
        for h in args.hashes:
            matches = identify_hash(h)
            results.append({
                'hash': h[:64] + ('...' if len(h) > 64 else ''),
                'matches': matches
            })
    
    if args.file:
        results.extend(process_hash_file(args.file))
    
    if not results:
        # Read from stdin
        if not sys.stdin.isatty():
            for line in sys.stdin:
                h = line.strip()
                if h:
                    matches = identify_hash(h)
                    results.append({'hash': h[:64], 'matches': matches})
    
    if not results:
        parser.print_help()
        sys.exit(1)
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        for r in results:
            print(f"\nHash: {r['hash']}")
            if r['matches']:
                for m in r['matches']:
                    hc = f" (hashcat: {m['hashcat_mode']})" if m['hashcat_mode'] else ""
                    print(f"  -> {m['type']}{hc} [{m['confidence']}]")
            else:
                print("  -> Unknown hash type")

if __name__ == "__main__":
    main()
