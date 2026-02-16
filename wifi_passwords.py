#!/usr/bin/env python3
"""
wifi_passwords.py - WiFi password extractor

Extracts saved WiFi passwords from Windows and Linux systems.

Author: ByteCreeper

Note: Requires administrator/root privileges.
"""

import argparse
import sys
import json
import subprocess
import platform
import re

def run_cmd(cmd, shell=True):
    try:
        result = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=30)
        return result.stdout, result.returncode
    except Exception as e:
        return str(e), 1

def get_wifi_windows():
    """Extract WiFi passwords on Windows"""
    networks = []
    
    # Get list of profiles
    output, _ = run_cmd('netsh wlan show profiles')
    
    profiles = []
    for line in output.split('\n'):
        if 'All User Profile' in line or 'User Profile' in line:
            profile = line.split(':')[1].strip()
            if profile:
                profiles.append(profile)
    
    # Get password for each profile
    for profile in profiles:
        network = {
            'ssid': profile,
            'password': None,
            'auth': None,
            'cipher': None,
        }
        
        # Get profile details including password
        output, _ = run_cmd(f'netsh wlan show profile "{profile}" key=clear')
        
        for line in output.split('\n'):
            line = line.strip()
            
            if 'Key Content' in line:
                network['password'] = line.split(':')[1].strip()
            elif 'Authentication' in line:
                network['auth'] = line.split(':')[1].strip()
            elif 'Cipher' in line:
                network['cipher'] = line.split(':')[1].strip()
        
        networks.append(network)
    
    return networks

def get_wifi_linux():
    """Extract WiFi passwords on Linux"""
    networks = []
    
    # NetworkManager stores connections in /etc/NetworkManager/system-connections/
    nm_path = '/etc/NetworkManager/system-connections/'
    
    try:
        import os
        
        if os.path.exists(nm_path):
            for filename in os.listdir(nm_path):
                filepath = os.path.join(nm_path, filename)
                
                try:
                    with open(filepath, 'r') as f:
                        content = f.read()
                    
                    network = {
                        'ssid': filename,
                        'password': None,
                        'auth': None,
                    }
                    
                    # Parse the connection file
                    for line in content.split('\n'):
                        if line.startswith('ssid='):
                            network['ssid'] = line.split('=', 1)[1]
                        elif line.startswith('psk='):
                            network['password'] = line.split('=', 1)[1]
                        elif line.startswith('key-mgmt='):
                            network['auth'] = line.split('=', 1)[1]
                    
                    if network['password']:
                        networks.append(network)
                        
                except PermissionError:
                    pass
        
        # Also check wpa_supplicant
        wpa_conf = '/etc/wpa_supplicant/wpa_supplicant.conf'
        if os.path.exists(wpa_conf):
            try:
                with open(wpa_conf, 'r') as f:
                    content = f.read()
                
                # Parse network blocks
                network_blocks = re.findall(r'network\s*=\s*\{([^}]+)\}', content, re.DOTALL)
                
                for block in network_blocks:
                    network = {'ssid': None, 'password': None, 'auth': 'WPA'}
                    
                    ssid_match = re.search(r'ssid\s*=\s*"([^"]+)"', block)
                    psk_match = re.search(r'psk\s*=\s*"?([^"\n]+)"?', block)
                    
                    if ssid_match:
                        network['ssid'] = ssid_match.group(1)
                    if psk_match:
                        network['password'] = psk_match.group(1).strip('"')
                    
                    if network['ssid']:
                        networks.append(network)
                        
            except PermissionError:
                pass
                
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
    
    return networks

def get_wifi_macos():
    """Extract WiFi passwords on macOS"""
    networks = []
    
    # Get list of preferred networks
    output, _ = run_cmd('networksetup -listpreferredwirelessnetworks en0')
    
    for line in output.split('\n')[1:]:  # Skip header
        ssid = line.strip()
        if ssid:
            network = {'ssid': ssid, 'password': None}
            
            # Try to get password from keychain (requires GUI prompt)
            pwd_output, code = run_cmd(
                f'security find-generic-password -wa "{ssid}" 2>/dev/null'
            )
            
            if code == 0 and pwd_output.strip():
                network['password'] = pwd_output.strip()
            
            networks.append(network)
    
    return networks

def main():
    parser = argparse.ArgumentParser(description="WiFi password extractor")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    system = platform.system().lower()
    
    print(f"[*] Extracting WiFi passwords on {platform.system()}...", file=sys.stderr)
    
    if system == 'windows':
        networks = get_wifi_windows()
    elif system == 'linux':
        networks = get_wifi_linux()
    elif system == 'darwin':
        networks = get_wifi_macos()
    else:
        print(f"[!] Unsupported platform: {system}", file=sys.stderr)
        sys.exit(1)
    
    if not networks:
        print("[!] No WiFi networks found or insufficient privileges", file=sys.stderr)
        sys.exit(1)
    
    if args.json:
        output = json.dumps(networks, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*60}")
        print(f"WiFi Networks ({len(networks)} found)")
        print('='*60)
        
        for n in networks:
            print(f"\nSSID: {n['ssid']}")
            print(f"  Password: {n['password'] or '[not available]'}")
            if n.get('auth'):
                print(f"  Auth: {n['auth']}")
        
        if args.output:
            with open(args.output, 'w') as f:
                for n in networks:
                    f.write(f"{n['ssid']}:{n['password'] or ''}\n")
            print(f"\n[+] Saved to: {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
