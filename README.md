# Axios Compromise Checker

This script helps you quickly verify whether your machine may have been affected by the recent npm supply chain attack involving Axios.

In late March 2026, malicious versions of Axios (`1.14.1` and `0.30.4`) were published to npm. These versions reportedly included a hidden dependency (`plain-crypto-js`) designed to execute a remote access trojan on affected systems.

## What this script does

- Detects usage of the compromised Axios versions in project files and lockfiles
- Searches installed dependencies inside `node_modules`
- Identifies the presence of the malicious `plain-crypto-js` package
- Inspects dependency trees across multiple projects

## Safety

This script is read-only and does not modify any files on your system.

## Usage

```bash
chmod +x check_axios_compromise.sh
sudo ./check_axios_compromise.sh /
