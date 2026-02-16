# Credential Tools

Scripts for password analysis, hash identification, and credential extraction.

## Scripts

| Script | Description |
|--------|-------------|
| `hash_identifier.py` | Identify hash types (MD5, SHA, NTLM, bcrypt, etc.) |
| `hash_cracker.py` | Simple wordlist-based hash cracker |
| `password_audit.py` | Password strength and policy auditor |
| `wifi_passwords.py` | Extract saved WiFi passwords |
| `credential_finder.py` | Scan files for hardcoded credentials |

## Usage

### Hash Identifier
```bash
python hash_identifier.py 5f4dcc3b5aa765d61d8327deb882cf99
python hash_identifier.py -f hashes.txt --json
```

### Hash Cracker
```bash
python hash_cracker.py -w wordlist.txt 5f4dcc3b5aa765d61d8327deb882cf99
python hash_cracker.py -f hashes.txt -w rockyou.txt --rules
```

### Password Audit
```bash
python password_audit.py "MyP@ssw0rd"
python password_audit.py -f passwords.txt --hibp
python password_audit.py -w common_passwords.txt "password123"
```

### WiFi Passwords (Requires Admin)
```bash
python wifi_passwords.py
python wifi_passwords.py --json -o wifi.json
```

### Credential Finder
```bash
python credential_finder.py /path/to/code
python credential_finder.py -f config.py
```

## Notes

- **WiFi extraction** requires administrator/root privileges
- **Hash cracker** is for educational use; use hashcat for real work
- **Credential finder** helps identify secrets before committing code
- **HIBP check** requires internet access

## Legal Disclaimer

These tools are for authorized security testing only.
