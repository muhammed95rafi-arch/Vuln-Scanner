# 🔍 Simple Vulnerability Scanner

> A lightweight Python-based web vulnerability scanner for security research and educational purposes.

**Author:** [muhammed95rafi-arch](https://github.com/muhammed95rafi-arch)  
**Language:** Python 3  
**Purpose:** Security Research & Learning

---

## ⚠️ Legal Disclaimer

This tool is intended **only** for:
- Systems you **own**
- Systems you have **written permission** to test
- Local lab environments (e.g., DVWA, HackTheBox, TryHackMe)

> Unauthorized scanning is **illegal**. The author is not responsible for misuse.

---

## 🚀 Features

| Feature | Description |
|---------|-------------|
| 🛡️ Security Headers | Detects missing HTTP security headers |
| 🔒 SSL/TLS Check | Verifies HTTPS configuration |
| 📁 Directory Enum | Scans for sensitive directories |
| ⚡ XSS Detection | Checks for Reflected XSS vulnerabilities |
| 💉 SQL Injection | Detects SQL error-based injection hints |
| 🔓 IDOR Hints | Identifies IDOR-prone parameters |

---

## 🛠️ Installation

```bash
# Clone the repository
git clone https://github.com/muhammed95rafi-arch/vuln-scanner.git
cd vuln-scanner

# Install dependencies
pip install requests
```

---

## 📖 Usage

### Full Scan (All Checks)
```bash
python3 vuln_scanner.py https://your-target.com
```

### Specific Checks Only
```bash
# Headers + SSL only
python3 vuln_scanner.py https://example.com --checks headers ssl

# XSS + SQLi only
python3 vuln_scanner.py https://example.com --checks xss sqli

# All checks
python3 vuln_scanner.py https://example.com --checks headers ssl dirs xss sqli idor
```

### Available Check Modules
```
headers  → Security header analysis
ssl      → SSL/TLS configuration
dirs     → Sensitive directory enumeration
xss      → Reflected XSS detection
sqli     → SQL injection detection
idor     → IDOR parameter hints
```

---

## 📸 Sample Output

```
╔═══════════════════════════════════════════╗
║       Simple Vulnerability Scanner       ║
║   For Research & Educational Use Only    ║
║        Author: muhammed95rafi            ║
║     github.com/muhammed95rafi            ║
╚═══════════════════════════════════════════╝

Target: https://example.com
Time  : 2024-01-01 10:00:00
──────────────────────────────────────────────

[*] Checking Security Headers...
  [✓] X-Frame-Options - Present
  [✗] Content-Security-Policy - MISSING
  [✗] Strict-Transport-Security - MISSING

[*] Checking SSL/TLS...
  [✓] HTTPS is enabled
  [✓] HTTP properly redirects to HTTPS

──────────────────────────────────────────────
  SCAN COMPLETE - SUMMARY
──────────────────────────────────────────────
  [!] SECURITY_HEADERS: 2 issue(s) found
  [✓] SSL: OK
  [✓] XSS: OK

  Total Issues Found: 2
──────────────────────────────────────────────
```

---

## 🧪 Safe Practice Environments

Test this tool legally on these platforms:

| Platform | URL | Type |
|----------|-----|------|
| DVWA | Local install | Vulnerable web app |
| HackTheBox | hackthebox.com | Legal CTF |
| TryHackMe | tryhackme.com | Legal Labs |
| PortSwigger Labs | portswigger.net/web-security | Web vuln labs |

---

## 🗺️ Roadmap

- [x] Security Headers Check
- [x] SSL/TLS Check
- [x] Directory Enumeration
- [x] XSS Detection
- [x] SQLi Detection
- [x] IDOR Hints
- [ ] JSON/HTML Report Export
- [ ] Multi-threading Support
- [ ] Custom Wordlist Support
- [ ] Cookie/Auth Header Support
- [ ] CSRF Detection

---

## 🤝 Contributing

Contributions are welcome!

```bash
# Fork the repo
# Create your feature branch
git checkout -b feature/new-check

# Commit your changes
git commit -m "Add: new vulnerability check"

# Push and create Pull Request
git push origin feature/new-check
```

---

## 📚 Learning Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [PortSwigger Web Academy](https://portswigger.net/web-security)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [TryHackMe SOC Path](https://tryhackme.com)

---

## 📄 License

MIT License – Free to use for educational purposes.

---

<p align="center">
Made with ❤️ by <a href="https://github.com/muhammed95rafi-arch">muhammed95rafi-arch</a>
</p>
