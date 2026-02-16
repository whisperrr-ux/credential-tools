#!/usr/bin/env python3
"""
hash_cracker.py - Simple hash cracker using wordlists

Cracks common hash types using dictionary attacks.

Author: ByteCreeper

Note: For serious cracking, use hashcat or john the ripper.
"""

import argparse
import sys
import json
import hashlib
from concurrent.futures import ThreadPoolExecutor

HASH_FUNCTIONS = {
    'md5': lambda x: hashlib.md5(x.encode()).hexdigest(),
    'sha1': lambda x: hashlib.sha1(x.encode()).hexdigest(),
    'sha256': lambda x: hashlib.sha256(x.encode()).hexdigest(),
    'sha512': lambda x: hashlib.sha512(x.encode()).hexdigest(),
    'ntlm': lambda x: hashlib.new('md4', x.encode('utf-16-le')).hexdigest(),
}

def detect_hash_type(hash_str):
    """Auto-detect hash type by length"""
    length = len(hash_str)
    if length == 32:
        return ['md5', 'ntlm']
    elif length == 40:
        return ['sha1']
    elif length == 64:
        return ['sha256']
    elif length == 128:
        return ['sha512']
    return ['md5']

def crack_hash(target_hash, wordlist_path, hash_types=None, rules=False):
    """Attempt to crack a hash"""
    target_hash = target_hash.lower().strip()
    
    if hash_types is None:
        hash_types = detect_hash_type(target_hash)
    
    tried = 0
    
    try:
        with open(wordlist_path, 'r', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if not word:
                    continue
                
                candidates = [word]
                
                # Apply simple rules
                if rules:
                    candidates.extend([
                        word.capitalize(),
                        word.upper(),
                        word + '1',
                        word + '123',
                        word + '!',
                        word + '2024',
                        word.replace('a', '@'),
                        word.replace('e', '3'),
                        word.replace('o', '0'),
                    ])
                
                for candidate in candidates:
                    for hash_type in hash_types:
                        if hash_type in HASH_FUNCTIONS:
                            computed = HASH_FUNCTIONS[hash_type](candidate)
                            tried += 1
                            
                            if computed == target_hash:
                                return {
                                    'hash': target_hash,
                                    'type': hash_type,
                                    'plaintext': candidate,
                                    'tried': tried,
                                }
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}", file=sys.stderr)
        return None
    
    return {'hash': target_hash, 'plaintext': None, 'tried': tried}

def crack_multiple(hashes, wordlist_path, hash_types=None, rules=False, threads=4):
    """Crack multiple hashes"""
    results = []
    
    # Build lookup table
    hash_lookup = {h.lower().strip(): h for h in hashes}
    found = {}
    tried = 0
    
    if hash_types is None:
        hash_types = ['md5', 'sha1', 'sha256', 'ntlm']
    
    try:
        with open(wordlist_path, 'r', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if not word:
                    continue
                
                candidates = [word]
                if rules:
                    candidates.extend([word.capitalize(), word + '1', word + '123'])
                
                for candidate in candidates:
                    for hash_type in hash_types:
                        if hash_type in HASH_FUNCTIONS:
                            computed = HASH_FUNCTIONS[hash_type](candidate)
                            tried += 1
                            
                            if computed in hash_lookup and computed not in found:
                                found[computed] = {
                                    'hash': hash_lookup[computed],
                                    'type': hash_type,
                                    'plaintext': candidate,
                                }
                                print(f"[+] Cracked: {candidate}", file=sys.stderr)
                
                # Check if all found
                if len(found) == len(hash_lookup):
                    break
                    
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}", file=sys.stderr)
    
    # Build results
    for h in hashes:
        h_lower = h.lower().strip()
        if h_lower in found:
            results.append(found[h_lower])
        else:
            results.append({'hash': h, 'plaintext': None})
    
    return results, tried

def main():
    parser = argparse.ArgumentParser(description="Simple hash cracker")
    parser.add_argument("hashes", nargs='*', help="Hash(es) to crack")
    parser.add_argument("-w", "--wordlist", required=True, help="Wordlist file")
    parser.add_argument("-t", "--type", help="Hash type (md5, sha1, sha256, sha512, ntlm)")
    parser.add_argument("-f", "--file", help="File with hashes")
    parser.add_argument("-r", "--rules", action="store_true", help="Apply basic rules")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    hashes = list(args.hashes) if args.hashes else []
    
    if args.file:
        with open(args.file, 'r') as f:
            for line in f:
                h = line.strip()
                if h and not h.startswith('#'):
                    if ':' in h:
                        h = h.split(':')[-1].strip()
                    hashes.append(h)
    
    if not hashes:
        parser.print_help()
        sys.exit(1)
    
    hash_types = [args.type] if args.type else None
    
    print(f"[*] Cracking {len(hashes)} hash(es)...", file=sys.stderr)
    print(f"[*] Wordlist: {args.wordlist}", file=sys.stderr)
    
    if len(hashes) == 1:
        result = crack_hash(hashes[0], args.wordlist, hash_types, args.rules)
        results = [result] if result else []
        tried = result.get('tried', 0) if result else 0
    else:
        results, tried = crack_multiple(hashes, args.wordlist, hash_types, args.rules)
    
    cracked = [r for r in results if r and r.get('plaintext')]
    print(f"[*] Tried {tried:,} combinations", file=sys.stderr)
    print(f"[*] Cracked {len(cracked)}/{len(hashes)}", file=sys.stderr)
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*50}")
        print("Results")
        print('='*50)
        
        for r in results:
            if r and r.get('plaintext'):
                print(f"\n[+] {r['hash']}")
                print(f"    Type: {r.get('type', 'unknown')}")
                print(f"    Plaintext: {r['plaintext']}")
            elif r:
                print(f"\n[-] {r['hash']}: Not cracked")

if __name__ == "__main__":
    main()
