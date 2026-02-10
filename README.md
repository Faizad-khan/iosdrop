# iOS DROP – Static IPA Security Analyzer

iOS DROP is a lightweight static analysis tool designed to identify common security issues in iOS applications (.ipa files).  
Built for Mobile Security Testing, VAPT, and Red Team assessments.

---

## Features

### Binary Hardening Checks
- PIE / ASLR detection
- Stack Canary verification
- ARC usage detection
- Binary encryption status

### Code Security Analysis
- Weak cryptography (MD5, SHA1)
- Insecure randomness usage
- Unsafe memory functions
- Format string risks

### Info.plist Security Checks
- App Transport Security (ATS) misconfiguration
- File sharing exposure
- Document access risks

### Additional Capabilities
- Automatic Mach-O detection
- Embedded URL extraction
- Third-party framework awareness
- Color-coded output
- Detailed report generation

---

## Installation

Clone the repository:

```bash
git clone https://github.com/Faizad-khan/iosdrop.git
cd iosdrop
chmod +x *.sh
sudo ./install.sh
