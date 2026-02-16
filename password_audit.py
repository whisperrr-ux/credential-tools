#!/usr/bin/env python3
"""
password_audit.py - Password strength and policy auditor

Checks passwords against common patterns, wordlists, and policies.

Author: ByteCreeper
"""

import argparse
import sys
import json
import hashlib
import re
import string
from pathlib import Path

# Common password patterns
WEAK_PATTERNS = [
    r'^password\d*$',
    r'^123456\d*$',
    r'^qwerty\d*$',
    r'^admin\d*$',
    r'^letmein\d*$',
    r'^welcome\d*$',
    r'^monkey\d*$',
    r'^dragon\d*$',
    r'^master\d*$',
    r'^[a-z]+123$',
    r'^[A-Z][a-z]+\d{1,4}$',  # Word + numbers
    r'^[a-z]+!$',  # Word + !
    r'^\d{4,8}$',  # Just numbers
    r'^(.)\1+$',  # Repeated characters
]

# Keyboard patterns
KEYBOARD_PATTERNS = [
    'qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', '1qaz2wsx',
    'qwertyuiop', 'asdfghjkl', '1234567890',
]

# Leet speak substitutions
LEET_MAP = {
    '4': 'a', '@': 'a', '3': 'e', '1': 'i', '!': 'i', 
    '0': 'o', '5': 's', '$': 's', '7': 't', '+': 't',
}

def deleet(password):
    """Convert leet speak back to letters"""
    result = password.lower()
    for leet, char in LEET_MAP.items():
        result = result.replace(leet, char)
    return result

def calculate_entropy(password):
    """Calculate password entropy in bits"""
    charset_size = 0
    
    if any(c in string.ascii_lowercase for c in password):
        charset_size += 26
    if any(c in string.ascii_uppercase for c in password):
        charset_size += 26
    if any(c in string.digits for c in password):
        charset_size += 10
    if any(c in string.punctuation for c in password):
        charset_size += 32
    if any(c == ' ' for c in password):
        charset_size += 1
    
    if charset_size == 0:
        return 0
    
    import math
    return len(password) * math.log2(charset_size)

def check_hibp(password):
    """Check if password appears in Have I Been Pwned database"""
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    
    try:
        import urllib.request
        url = f'https://api.pwnedpasswords.com/range/{prefix}'
        req = urllib.request.Request(url, headers={'User-Agent': 'PasswordAudit/1.0'})
        
        with urllib.request.urlopen(req, timeout=5) as response:
            data = response.read().decode()
        
        for line in data.split('\n'):
            if ':' in line:
                hash_suffix, count = line.strip().split(':')
                if hash_suffix == suffix:
                    return int(count)
        return 0
        
    except Exception:
        return None  # API unavailable

def audit_password(password, policy=None, check_breach=False, wordlist=None):
    """Audit a single password"""
    result = {
        'password': password[:3] + '*' * (len(password) - 3) if len(password) > 3 else '***',
        'length': len(password),
        'entropy': round(calculate_entropy(password), 2),
        'issues': [],
        'strength': 'unknown',
    }
    
    pwd_lower = password.lower()
    pwd_deleet = deleet(password)
    
    # Length check
    min_length = policy.get('min_length', 8) if policy else 8
    if len(password) < min_length:
        result['issues'].append(f'Too short (minimum {min_length})')
    
    # Character class checks
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)
    
    if policy:
        if policy.get('require_upper') and not has_upper:
            result['issues'].append('Missing uppercase letter')
        if policy.get('require_lower') and not has_lower:
            result['issues'].append('Missing lowercase letter')
        if policy.get('require_digit') and not has_digit:
            result['issues'].append('Missing digit')
        if policy.get('require_special') and not has_special:
            result['issues'].append('Missing special character')
    
    # Weak pattern check
    for pattern in WEAK_PATTERNS:
        if re.match(pattern, pwd_lower, re.I):
            result['issues'].append('Matches weak password pattern')
            break
    
    # Keyboard pattern check
    for kp in KEYBOARD_PATTERNS:
        if kp in pwd_lower or kp in pwd_deleet:
            result['issues'].append('Contains keyboard pattern')
            break
    
    # Repeated characters
    if re.search(r'(.)\1{2,}', password):
        result['issues'].append('Contains repeated characters')
    
    # Sequential characters
    for i in range(len(password) - 2):
        if ord(password[i]) + 1 == ord(password[i+1]) == ord(password[i+2]) - 1:
            result['issues'].append('Contains sequential characters')
            break
    
    # Wordlist check
    if wordlist:
        if pwd_lower in wordlist or pwd_deleet in wordlist:
            result['issues'].append('Found in wordlist')
    
    # HIBP check
    if check_breach:
        breach_count = check_hibp(password)
        if breach_count is None:
            result['breach_check'] = 'unavailable'
        elif breach_count > 0:
            result['issues'].append(f'Found in {breach_count:,} data breaches')
            result['breach_count'] = breach_count
        else:
            result['breach_check'] = 'not_found'
    
    # Calculate strength
    if len(password) < 6 or result['entropy'] < 25:
        result['strength'] = 'very_weak'
    elif len(result['issues']) >= 3 or result['entropy'] < 35:
        result['strength'] = 'weak'
    elif len(result['issues']) >= 1 or result['entropy'] < 50:
        result['strength'] = 'moderate'
    elif result['entropy'] < 60:
        result['strength'] = 'strong'
    else:
        result['strength'] = 'very_strong'
    
    return result

def load_wordlist(filepath):
    """Load wordlist file"""
    words = set()
    try:
        with open(filepath, 'r', errors='ignore') as f:
            for line in f:
                word = line.strip().lower()
                if word:
                    words.add(word)
    except Exception as e:
        print(f"[!] Error loading wordlist: {e}", file=sys.stderr)
    return words

def main():
    parser = argparse.ArgumentParser(description="Password strength auditor")
    parser.add_argument("passwords", nargs='*', help="Password(s) to audit")
    parser.add_argument("-f", "--file", help="File with passwords")
    parser.add_argument("-w", "--wordlist", help="Wordlist file for comparison")
    parser.add_argument("--hibp", action="store_true", help="Check against Have I Been Pwned")
    parser.add_argument("--min-length", type=int, default=8, help="Minimum length")
    parser.add_argument("--require-all", action="store_true", help="Require all character types")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    # Build policy
    policy = {
        'min_length': args.min_length,
        'require_upper': args.require_all,
        'require_lower': args.require_all,
        'require_digit': args.require_all,
        'require_special': args.require_all,
    }
    
    # Load wordlist
    wordlist = None
    if args.wordlist:
        print(f"[*] Loading wordlist...", file=sys.stderr)
        wordlist = load_wordlist(args.wordlist)
        print(f"[*] Loaded {len(wordlist)} words", file=sys.stderr)
    
    # Collect passwords
    passwords = list(args.passwords) if args.passwords else []
    
    if args.file:
        with open(args.file, 'r') as f:
            passwords.extend([l.strip() for l in f if l.strip()])
    
    if not passwords and not sys.stdin.isatty():
        passwords = [l.strip() for l in sys.stdin if l.strip()]
    
    if not passwords:
        parser.print_help()
        sys.exit(1)
    
    # Audit passwords
    results = []
    for pwd in passwords:
        result = audit_password(pwd, policy, args.hibp, wordlist)
        results.append(result)
    
    # Output
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        for r in results:
            strength_colors = {
                'very_weak': '!!',
                'weak': '!',
                'moderate': '~',
                'strong': '+',
                'very_strong': '++',
            }
            
            indicator = strength_colors.get(r['strength'], '?')
            print(f"\n[{indicator}] {r['password']} ({r['strength']})")
            print(f"    Length: {r['length']}, Entropy: {r['entropy']} bits")
            
            if r['issues']:
                print("    Issues:")
                for issue in r['issues']:
                    print(f"      - {issue}")

if __name__ == "__main__":
    main()
