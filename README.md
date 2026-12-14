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

## ⚠️ Legal Disclaimer
This toolkit is built strictly for educational purposes, authorized security auditing, and in-scope bug bounty reconnaissance. Only scan systems and domains you own or have explicit written permission to test.






#!/bin/bash
echo "[*] Installing system tools and Python requirements..."
if command -v pkg &> /dev/null; then
    pkg update -y && pkg install python nmap whois -y
elif command -v apt-get &> /dev/null; then
    sudo apt-get update && sudo apt-get install -y python3 python3-pip nmap whois
fi
pip install -r requirements.txt
echo "[+] Setup complete! Run: python toolkit.py scanme.nmap.org"
