# 🛡️ DIG-ONE (54-Tools Security & Recon Suite)

A standalone, zero-API-key Python toolkit featuring 54 defensive security auditing, OSINT, network recon, web application testing, and Android static/dynamic inspection utilities.

---

## 📱 Termux (Android) Installation & Run Commands

Run these commands step-by-step in Termux:

### 1. Update Packages & Install System Dependencies
```bash
pkg update -y && pkg upgrade -y && pkg install git python nmap whois -y
```

### 2. Clone Repository & Open Folder
```bash
git clone [https://github.com/Mridul699/Agent.git](https://github.com/Mridul699/Agent.git) && cd Agent
```

### 3. Install Python Libraries
```bash
pip install -r requirements.txt
```

### 4. Run All 54 Tools (No API Key Required)
```bash
python toolkit.py scanme.nmap.org
```
*(Replace `scanme.nmap.org` with any authorized domain you have permission to audit. The full report will be saved automatically as `full_54_tools_report.md`.)*

---

## 💻 Linux / Kali / Ubuntu Installation
```bash
sudo apt update && sudo apt install -y git python3 python3-pip nmap whois
git clone [https://github.com/Mridul699/Agent.git](https://github.com/Mridul699/Agent.git) && cd Agent
pip3 install -r requirements.txt
python3 toolkit.py scanme.nmap.org
```

---

## ☁️ Run on GitHub Actions (Cloud)
1. Go to the **Actions** tab in this repository.
2. Select **DIG-ONE 54-Tools Direct Runner** from the left sidebar.
3. Click **Run workflow**, enter an authorized target domain, and click the green **Run workflow** button.
4. Download the generated `full_54_tools_report.md` from the **Artifacts** section once the run completes.

---

## 🛠️ Complete List of All 54 Tools (By Category)

### 🔍 Category 1: Core Recon & OSINT (Tools #01 to #12)
1. **`web_scraper` (#01)** — Extracts webpage title, clean text, and meta summary.
2. **`advanced_scanner` (#02)** — Audits HTTP Security Headers (CSP, HSTS, XFO, etc.).
3. **`osint_finder` (#03)** — Resolves target IP and performs Reverse DNS (PTR) lookup.
4. **`port_scanner` (#04)** — Scans top common network ports for active services.
5. **`ssl_checker` (#05)** — Verifies SSL/TLS certificate validity, issuer, and days left.
6. **`tech_detector` (#06)** — Detects server, CMS, CDN, and framework signatures.
7. **`subdomain_finder` (#07)** — Active DNS bruteforce enumeration for common subdomains.
8. **`netcat_banner` (#08)** — Port connection and service banner grabber (Netcat mode).
9. **`static_file_analyzer` (#09)** — Computes SHA-256 hash, entropy, and extracts strings.
10. **`yara_scanner` (#10)** — Scans local files against YARA rules / custom patterns.
11. **`hash_analyzer` (#11)** — Identifies hash types (MD5, SHA-1, SHA-256, bcrypt, etc.).
12. **`save_report` (#12)** — Formats and saves audit findings into Markdown reports.

### 🌐 Category 2: Advanced Network & Passive Recon (Tools #13 to #18)
13. **`dir_fuzzer` (#13)** — Scans for sensitive files and exposed paths (`.env`, `robots.txt`, admin).
14. **`dns_email_auditor` (#14)** — Checks DNS records (A, MX, NS, TXT) and SPF/DMARC spoof protection.
15. **`cve_lookup` (#15)** — Queries NVD REST API for known CVE vulnerabilities by service version.
16. **`cors_http_auditor` (#16)** — Audits allowed HTTP methods and CORS origin policies.
17. **`crtsh_subdomains` (#17)** — Passive subdomain discovery via public Certificate Transparency logs.
18. **`termux_net_tools` (#18)** — System wrapper for Nmap service scanning and Whois lookups.

### 🛡️ Category 3: Threat Intelligence & Blue Team Defense (Tools #19 to #22)
19. **`c2_beacon_detector` (#19)** — Analyzes HTTP responses for Command & Control (C2) patterns.
20. **`exploit_surface_auditor` (#20)** — Evaluates open ports and recommends defense hardening.
21. **`mobile_ioc_checker` (#21)** — Identifies malicious mobile indicators, spyware, and phishing patterns.
22. **`wifi_security_auditor` (#22)** — Assesses Wi-Fi encryption (WPA2/WPA3) and interface status.

### 🔬 Category 4: Forensics, API & Decoding Suite (Tools #23 to #28)
23. **`jwt_decoder` (#23)** — Decodes and inspects JSON Web Token headers, payloads, and security.
24. **`exif_metadata_extractor` (#24)** — Extracts embedded EXIF, GPS, and camera metadata from media.
25. **`wayback_machine_lookup` (#25)** — Fetches historical domain snapshots from Internet Archive.
26. **`security_txt_auditor` (#26)** — Checks for valid vulnerability disclosure policies (`security.txt`).
27. **`base64_hex_codec` (#27)** — Multi-mode decoder for Base64, Hex, and URL-encoded strings.
28. **`full_domain_audit` (#28)** — Master workflow triggering 6 core domain checks in one click.

### 🕵️‍♂️ Category 5: Secrets, APK & Threat Intel (Tools #29 to #35)
29. **`apk_security_auditor` (#29)** — Inspects Android APKs for DEX files, native libs, and hardcoded URLs.
30. **`typosquat_auditor` (#30)** — Generates and checks active malicious lookalike domains.
31. **`secret_leak_scanner` (#31)** — Scans files/webpages for exposed API keys, private keys, and tokens.
32. **`ip_threat_intel` (#32)** — Investigates IP location, ISP, ASN, hosting, and proxy/VPN indicators.
33. **`waf_detector` (#33)** — Identifies Web Application Firewalls (Cloudflare, Akamai, AWS, Imperva).
34. **`tls_cipher_auditor` (#34)** — Audits active TLS protocol versions and encryption cipher suites.
35. **`log_anomaly_scanner` (#35)** — Parses server log files for SQLi, XSS, and LFI attack traces.

### 🎯 Category 6: Bug Bounty Recon & Triage (Tools #36 to #40)
36. **`subdomain_takeover_checker` (#36)** — Detects dangling CNAMEs pointing to abandoned services.
37. **`js_endpoint_miner` (#37)** — Extracts hidden API routes and endpoints from JavaScript files.
38. **`param_reflection_auditor` (#38)** — Tests URL parameters for unencoded reflection (XSS surface).
39. **`open_redirect_auditor` (#39)** — Audits URL redirect parameters for unvalidated external redirects.
40. **`bug_bounty_report_builder` (#40)** — Auto-generates professional Markdown vulnerability reports.

### 📱 Category 7: Android Reverse Engineering & Audit (Tools #41 to #46)
41. **`jadx_decompiler_tool` (#41)** — JADX CLI wrapper & DEX class analyzer.
42. **`apktool_resource_tool` (#42)** — Unpacks APK resources and AndroidManifest XML.
43. **`dex2jar_inspector` (#43)** — Dex-to-Jar bytecode auditor and DEX header validator.
44. **`adb_device_auditor` (#44)** — Monitors connected devices, installed packages, and debugging flags.
45. **`drozer_surface_auditor` (#45)** — Audits exported Android IPC components (Activities, Providers).
46. **`proxydroid_traffic_auditor` (#46)** — Verifies MITM proxy listeners and HTTP_PROXY environment variables.

### 🌀 Category 8: DDoS & DoS Resilience (Tools #47 to #48)
47. **`ddos_resilience_auditor` (#47)** — Audits edge CDN caching, rate-limiting, and volumetric shielding.
48. **`dos_timeout_header_auditor` (#48)** — Tests Keep-Alive, timeouts, and Slowloris mitigation.

### 🛡️ Category 9: Web Application & Auth Audits (Tools #49 to #54)
49. **`hydra_auth_hardening_auditor` (#49)** — Audits login pages for rate-limiting, CAPTCHA, and lockout.
50. **`burp_intruder_fuzz_auditor` (#50)** — Probes boundary handling and response anomalies.
51. **`sqlmap_sqli_surface_auditor` (#51)** — Audits query parameters for verbose SQL database error leaks.
52. **`burp_suite_traffic_auditor` (#52)** — Inspects cookie security flags (HttpOnly, Secure, SameSite).
53. **`gobuster_dns_vhost_scanner` (#53)** — Scans for exposed API artifacts, config files, and endpoints.
54. **`dirb_wordlist_auditor` (#54)** — Checks administrative, test, staging, and backup directories.

---

## ⚠️ Legal Disclaimer
This toolkit is built strictly for educational purposes, authorized security auditing, and in-scope bug bounty reconnaissance. Only scan systems and domains you own or have explicit written permission to test.
