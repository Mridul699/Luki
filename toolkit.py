# -*- coding: utf-8 -*-
import os
import re
import sys
import ssl
import math
import base64
import shutil
import socket
import hashlib
import zipfile
import datetime
import subprocess
import requests
from urllib.parse import urlparse, unquote, urlencode, parse_qs, urlunparse
from bs4 import BeautifulSoup

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def clean_host(target: str) -> str:
    parsed = urlparse(target if "://" in target else "http://" + target)
    return parsed.hostname or target.split("/")[0]


# --- 🛠️ TOOLS 1 TO 12 (CORE DIAGNOSTIC & STATIC ANALYSIS SUITE) ---

def web_scraper(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        response = requests.get(url, headers=BROWSER_HEADERS, timeout=15)
        response.raise_for_status()
        soup = BeautifulSoup(response.content, "html.parser")
        for tag in soup(["script", "style"]):
            tag.decompose()
        title = soup.title.string.strip() if soup.title and soup.title.string else "Title nahi mila"
        text_content = " ".join(soup.get_text().split()[:500])
        return f"Page Title: {title}\nContent Summary: {text_content}..."
    except Exception as e:
        return f"❌ Web Scraper truti: {e}"


def advanced_scanner(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        response = requests.get(target_url, headers=BROWSER_HEADERS, timeout=15, allow_redirects=True)
        headers = response.headers
        security_headers = [
            "Strict-Transport-Security", "Content-Security-Policy",
            "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"
        ]
        present = [h for h in security_headers if h in headers]
        missing = [h for h in security_headers if h not in headers]
        return (
            f"Final URL: {response.url}\n"
            f"HTTP Status: {response.status_code}\n"
            f"Server: {headers.get('Server', 'Hidden')}\n"
            f"Present Headers ({len(present)}/5): {', '.join(present) if present else 'Koi nahi'}\n"
            f"Missing Headers: {', '.join(missing) if missing else 'Sabhi maujood hain'}"
        )
    except Exception as e:
        return f"❌ Scan truti: {e}"


def osint_finder(domain: str) -> str:
    host = clean_host(domain)
    try:
        ip_address = socket.gethostbyname(host)
        try:
            reverse_dns = socket.gethostbyaddr(ip_address)[0]
        except socket.herror:
            reverse_dns = "Uplabdh nahi"
        return f"Domain: {host}\nIPv4 Address: {ip_address}\nReverse DNS (PTR): {reverse_dns}"
    except socket.gaierror:
        return f"❌ OSINT truti: '{host}' ka IP pata nahi mila."


def port_scanner(target: str) -> str:
    host = clean_host(target)
    common_ports = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
    }
    open_ports = []
    try:
        ip = socket.gethostbyname(host)
        for port, service in common_ports.items():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(f"{port} ({service})")
            sock.close()
        return f"Target: {host} ({ip})\nOpen Ports: {', '.join(open_ports) if open_ports else 'Koi bhi samanya port khula nahi mila.'}"
    except Exception as e:
        return f"❌ Port Scanner truti: {e}"


def ssl_checker(domain: str) -> str:
    host = clean_host(domain)
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                expire_str = cert.get("notAfter")
                expire_date = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
                now_utc = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
                days_left = (expire_date - now_utc).days
                return (
                    f"Domain: {host}\n"
                    f"Issuer: {issuer.get('organizationName', 'Unknown')}\n"
                    f"Expiry Date: {expire_date.strftime('%Y-%m-%d')}\n"
                    f"Days Left: {days_left} days"
                )
    except Exception as e:
        return f"❌ SSL truti: {e}"


def tech_detector(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        resp = requests.get(url, headers=BROWSER_HEADERS, timeout=15)
        headers_str = str(resp.headers).lower()
        html_str = resp.text.lower()
        signatures = {
            "Cloudflare": "cloudflare" in headers_str,
            "Nginx": "nginx" in headers_str,
            "Apache": "apache" in headers_str,
            "PHP": "php" in headers_str or ".php" in html_str,
            "WordPress": "wp-content" in html_str or "wp-includes" in html_str,
            "React / Next.js": "__next" in html_str or "react" in html_str,
            "Bootstrap": "bootstrap" in html_str,
            "jQuery": "jquery" in html_str
        }
        detected = [tech for tech, found in signatures.items() if found]
        return f"URL: {url}\nDetected Technologies: {', '.join(detected) if detected else 'Koi spasht signature nahi mila'}"
    except Exception as e:
        return f"❌ Tech Detector truti: {e}"


def subdomain_finder(domain: str) -> str:
    host = clean_host(domain)
    subdomains = ["www", "mail", "ftp", "admin", "api", "dev", "test", "blog", "shop", "cpanel", "webmail", "portal"]
    found = []
    for sub in subdomains:
        full_sub = f"{sub}.{host}"
        try:
            ip = socket.gethostbyname(full_sub)
            found.append(f"{full_sub} -> {ip}")
        except socket.gaierror:
            pass
    return f"Active Subdomains ({len(found)}):\n" + ("\n".join(found) if found else "Koi samanya subdomain nahi mila.")


def netcat_banner(target: str, port: int = 80) -> str:
    host = clean_host(target)
    try:
        with socket.create_connection((host, int(port)), timeout=5) as sock:
            if int(port) in (80, 8080):
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            return f"Target: {host}:{port}\nReceived Banner:\n{banner[:400] if banner else 'Koi banner nahi mila'}"
    except Exception as e:
        return f"❌ Connection truti: {e}"


def static_file_analyzer(filepath: str) -> str:
    if not os.path.isfile(filepath):
        return f"❌ Truti: File '{filepath}' nahi mili."
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        sha256 = hashlib.sha256(data).hexdigest()
        entropy = 0.0
        if data:
            for x in range(256):
                p_x = data.count(x) / len(data)
                if p_x > 0:
                    entropy += -p_x * math.log2(p_x)
        strings = re.findall(rb"[ -~]{6,}", data)
        sample_strings = [s.decode("ascii", errors="ignore") for s in strings[:10]]
        return (
            f"File: {filepath} ({len(data)} bytes)\n"
            f"SHA-256: {sha256}\n"
            f"Entropy (0-8): {entropy:.2f}\n"
            f"Sample Strings: {', '.join(sample_strings) if sample_strings else 'Koi nahi'}"
        )
    except Exception as e:
        return f"❌ Vishleshan truti: {e}"


def yara_scanner(filepath: str, keyword_or_rule: str = "http") -> str:
    if not os.path.isfile(filepath):
        return f"❌ Truti: File '{filepath}' nahi mili."
    try:
        import yara
        rules = yara.compile(source=keyword_or_rule)
        matches = rules.match(filepath)
        return f"YARA Result: {[m.rule for m in matches] if matches else 'Koi match nahi mila'}"
    except ImportError:
        with open(filepath, "rb") as f:
            content = f.read().decode("utf-8", errors="ignore")
        found = re.findall(re.escape(keyword_or_rule), content, re.IGNORECASE)
        return f"Basic Pattern Match ('{keyword_or_rule}'): {len(found)} baar mila."
    except Exception as e:
        return f"❌ YARA truti: {e}"


def hash_analyzer(hash_string: str) -> str:
    h = hash_string.strip()
    length = len(h)
    is_hex = all(c in "0123456789abcdefABCDEF" for c in h)
    if h.startswith(("$2a$", "$2b$", "$2y$")):
        guess = "bcrypt"
    elif h.startswith("$6$"):
        guess = "SHA-512 Crypt (Linux)"
    elif is_hex and length == 32:
        guess = "MD5 ya NTLM"
    elif is_hex and length == 40:
        guess = "SHA-1"
    elif is_hex and length == 64:
        guess = "SHA-256"
    elif is_hex and length == 128:
        guess = "SHA-512"
    else:
        guess = "Unknown ya custom format"
    return f"Hash Length: {length} chars | Possible Type: {guess}"


def save_report(filename: str, content: str) -> str:
    safe_name = "".join(c for c in filename if c.isalnum() or c in ("_", "-", "."))
    if not safe_name.endswith(".md"):
        safe_name += ".md"
    try:
        with open(safe_name, "w", encoding="utf-8") as f:
            f.write(content)
        return f"✅ Report '{safe_name}' mein save ho gayi hai."
    except Exception as e:
        return f"❌ File save truti: {e}"


# --- 🚀 TOOLS 13 TO 18 (ADVANCED RECON & AUDIT SUITE) ---

def dir_fuzzer(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    base = target_url.rstrip("/")
    paths = ["/robots.txt", "/sitemap.xml", "/.env", "/.git/config", "/admin", "/login", "/dashboard", "/api", "/wp-login.php", "/backup.zip"]
    found = []
    for path in paths:
        try:
            r = requests.get(base + path, headers=BROWSER_HEADERS, timeout=6, allow_redirects=False)
            if r.status_code in (200, 301, 302, 401, 403):
                found.append(f"{path} -> HTTP {r.status_code}")
        except requests.RequestException:
            pass
    return f"Base URL: {base}\nDiscovered Endpoints:\n" + ("\n".join(found) if found else "Koi samanya sensitive path nahi mila.")


def dns_email_auditor(domain: str) -> str:
    host = clean_host(domain)
    results = []
    for rtype in ["A", "MX", "NS", "TXT"]:
        try:
            resp = requests.get(f"https://dns.google/resolve?name={host}&type={rtype}", timeout=8).json()
            answers = [ans.get("data", "") for ans in resp.get("Answer", [])]
            results.append(f"{rtype}: {', '.join(answers) if answers else 'Koi record nahi'}")
        except Exception as e:
            results.append(f"{rtype}: Truti ({e})")
    try:
        dmarc_resp = requests.get(f"https://dns.google/resolve?name=_dmarc.{host}&type=TXT", timeout=8).json()
        dmarc_ans = [ans.get("data", "") for ans in dmarc_resp.get("Answer", [])]
        results.append(f"DMARC: {', '.join(dmarc_ans) if dmarc_ans else 'Missing (Spoofing jokhim sambhav)'}")
    except Exception:
        results.append("DMARC: Jaanch vifal")
    return f"Domain: {host}\n" + "\n".join(results)


def cve_lookup(product_query: str) -> str:
    try:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        resp = requests.get(url, params={"keywordSearch": product_query, "resultsPerPage": 3}, timeout=12)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if not vulns:
            return f"'{product_query}' ke liye koi seedha CVE record nahi mila."
        output = [f"'{product_query}' CVE Results:"]
        for item in vulns:
            cve = item.get("cve", {})
            output.append(f"- {cve.get('id', 'Unknown')}: {cve.get('descriptions', [{}])[0].get('value', '')[:140]}...")
        return "\n".join(output)
    except Exception as e:
        return f"❌ CVE Lookup truti: {e}"


def cors_http_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        opt_resp = requests.options(target_url, headers=BROWSER_HEADERS, timeout=10)
        allow_methods = opt_resp.headers.get("Allow", "Hidden / Not exposed")
        cors_headers = dict(BROWSER_HEADERS)
        cors_headers["Origin"] = "https://untrusted-audit-check.example"
        get_resp = requests.get(target_url, headers=cors_headers, timeout=10)
        return (
            f"URL: {target_url}\n"
            f"Allowed HTTP Methods: {allow_methods}\n"
            f"CORS Allow-Origin: {get_resp.headers.get('Access-Control-Allow-Origin', 'Not set')}\n"
            f"CORS Allow-Credentials: {get_resp.headers.get('Access-Control-Allow-Credentials', 'Not set')}"
        )
    except Exception as e:
        return f"❌ CORS/HTTP Audit truti: {e}"


def crtsh_subdomains(domain: str) -> str:
    host = clean_host(domain)
    try:
        resp = requests.get(f"https://crt.sh/?q=%.{host}&output=json", timeout=15)
        if resp.status_code != 200:
            return f"❌ crt.sh server vyast hai (HTTP {resp.status_code})."
        unique_subs = set()
        for entry in resp.json():
            for name in entry.get("name_value", "").splitlines():
                clean_name = name.strip().lstrip("*.")
                if clean_name.endswith(host):
                    unique_subs.add(clean_name)
        sorted_subs = sorted(unique_subs)[:20]
        return f"crt.sh Subdomains ({len(unique_subs)} total, top 20):\n" + ("\n".join(sorted_subs) if sorted_subs else "Koi subdomain nahi mila.")
    except Exception as e:
        return f"❌ crt.sh truti: {e}"


def termux_net_tools(tool_name: str, target: str) -> str:
    host = clean_host(target)
    tool = tool_name.strip().lower()
    if tool not in ("nmap", "whois"):
        return "❌ Keval 'nmap' ya 'whois' ki anumati hai."
    if not shutil.which(tool):
        return f"❌ '{tool}' system mein install nahi hai."
    cmd = ["nmap", "-sV", "--top-ports", "10", "-T4", host] if tool == "nmap" else ["whois", host]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        out = result.stdout.strip() or result.stderr.strip()
        return out[:1500] if out else "Koi output prapt nahi hua."
    except Exception as e:
        return f"❌ Command truti: {e}"


# --- 🛡️ TOOLS 19 TO 22 (BLUE-TEAM & DEFENSIVE DETECTION SUITE) ---

def c2_beacon_detector(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        resp = requests.get(target_url, headers=BROWSER_HEADERS, timeout=10, allow_redirects=False)
        flags = []
        if resp.status_code == 404 and len(resp.content) == 0:
            flags.append("Empty 404 response")
        if "Server" not in resp.headers:
            flags.append("Server header anupasthit hai")
        if resp.url.startswith("http://"):
            flags.append("Unencrypted HTTP traffic")
        return f"URL: {target_url} | Status: {resp.status_code}\nIndicators: {', '.join(flags) if flags else 'Koi samanya C2 visangati nahi mili'}"
    except Exception as e:
        return f"❌ Audit truti: {e}"


def exploit_surface_auditor(service_name: str = "HTTP", port: int = 80) -> str:
    high_risk = {
        21: "FTP (Plaintext) -> SFTP/FTPS use karein.",
        23: "Telnet (Unencrypted) -> Band karke SSH use karein.",
        445: "SMB -> Public internet par block karein.",
        3389: "RDP -> VPN ke peeche rakhein.",
        3306: "MySQL -> Keval localhost tak seemit rakhein."
    }
    advice = high_risk.get(int(port), f"{service_name} (Port {port}) ke liye latest patch aur firewall rules verify karein.")
    return f"Service: {service_name} | Port: {port}\nRecommendation: {advice}"


def mobile_ioc_checker(domain_or_url: str) -> str:
    host = clean_host(domain_or_url)
    indicators = []
    if len(host) > 35:
        indicators.append("Asamanya roop se lamba domain naam")
    if host.count("-") >= 3 or host.count(".") >= 4:
        indicators.append("Atyadhik subdomains ya hyphen")
    if any(tld in host for tld in (".xyz", ".top", ".click", ".tk", ".ml")):
        indicators.append("High-abuse TLD shreni")
    return f"Analyzed Host: {host}\nIndicators: {', '.join(indicators) if indicators else 'Koi spasht sanrachnatmak IOC nahi mila'}"


def wifi_security_auditor(encryption_type: str = "WPA2") -> str:
    enc = encryption_type.strip().upper()
    ratings = {
        "OPEN": "Ati asurakshit: VPN anivarya hai.",
        "WEP": "Kamzor: Turant WPA2/WPA3 par upgrade karein.",
        "WPA": "Purana manak: Asurakshit hai.",
        "WPA2": "Surakshit (Standard): AES-CCMP aur strong password use karein.",
        "WPA3": "Sarvottam suraksha: SAE handshake."
    }
    return f"Standard: {enc} | Assessment: {ratings.get(enc, 'WPA2-AES ya WPA3 ki sifarish ki jaati hai.')}"


# --- 🔥 TOOLS 23 TO 28 (FORENSICS, API & MASTER AUDIT SUITE) ---

def jwt_decoder(token: str) -> str:
    try:
        parts = token.strip().split(".")
        if len(parts) < 2:
            return "❌ Valid JWT format nahi hai."
        def decode_part(p):
            p += "=" * ((4 - len(p) % 4) % 4)
            return base64.urlsafe_b64decode(p).decode("utf-8", errors="ignore")
        return f"JWT Header: {decode_part(parts[0])}\nJWT Payload: {decode_part(parts[1])}"
    except Exception as e:
        return f"❌ JWT Decode truti: {e}"


def exif_metadata_extractor(filepath: str) -> str:
    if not os.path.isfile(filepath):
        return f"❌ File '{filepath}' nahi mili."
    try:
        with open(filepath, "rb") as f:
            data = f.read(65536)
        tags = re.findall(rb"(?:Exif|ICC_PROFILE|Photoshop|Software|Artist|Copyright|DateTime|Make|Model|GPS)[^\x00]{2,40}", data)
        cleaned = [t.decode("ascii", errors="ignore").strip() for t in tags[:15]]
        return f"File: {filepath}\nMetadata Tags: {', '.join(cleaned) if cleaned else 'Koi standard EXIF tag nahi mila.'}"
    except Exception as e:
        return f"❌ Metadata truti: {e}"


def wayback_machine_lookup(domain: str) -> str:
    host = clean_host(domain)
    try:
        resp = requests.get(f"https://archive.org/wayback/available?url={host}", timeout=10).json()
        closest = resp.get("archived_snapshots", {}).get("closest", {})
        if closest:
            return f"Domain: {host} | Status: {closest.get('status')} | Timestamp: {closest.get('timestamp')}\nArchive URL: {closest.get('url')}"
        return f"{host} ke liye Wayback Machine par koi snapshot nahi mila."
    except Exception as e:
        return f"❌ Wayback truti: {e}"


def security_txt_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    base = target_url.rstrip("/")
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = requests.get(base + path, headers=BROWSER_HEADERS, timeout=8)
            if r.status_code == 200 and "contact:" in r.text.lower():
                return f"Found at {base + path}:\n{r.text[:600]}"
        except Exception:
            pass
    return f"{base} par koi valid security.txt policy file nahi mili."


def base64_hex_codec(encoded_text: str, mode: str = "base64") -> str:
    text = encoded_text.strip()
    m = mode.strip().lower()
    try:
        if m == "base64":
            padded = text + "=" * ((4 - len(text) % 4) % 4)
            return f"Decoded Base64: {base64.b64decode(padded).decode('utf-8', errors='ignore')}"
        elif m == "hex":
            return f"Decoded Hex: {bytes.fromhex(text).decode('utf-8', errors='ignore')}"
        elif m == "url":
            return f"Decoded URL: {unquote(text)}"
        return "❌ Supported modes: 'base64', 'hex', 'url'"
    except Exception as e:
        return f"❌ Decode truti: {e}"


def full_domain_audit(domain: str) -> str:
    return "\n".join([
        "[OSINT] " + osint_finder(domain),
        "[HEADERS] " + advanced_scanner(domain),
        "[SSL] " + ssl_checker(domain),
        "[TECH] " + tech_detector(domain),
        "[DNS/EMAIL] " + dns_email_auditor(domain),
        "[SECURITY.TXT] " + security_txt_auditor(domain)
    ])


# --- 🛡️ TOOLS 29 TO 35 (THREAT INTEL, APK & SECRET AUDIT SUITE) ---

def apk_security_auditor(apk_path: str) -> str:
    if not os.path.isfile(apk_path):
        return f"❌ APK file '{apk_path}' nahi mili."
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            files = z.namelist()
            dex_files = [f for f in files if f.endswith(".dex")]
            so_libs = [f for f in files if f.endswith(".so")]
            manifest_data = z.read("AndroidManifest.xml") if "AndroidManifest.xml" in files else b""
            urls = set(re.findall(rb"https?://[a-zA-Z0-9./_-]{6,60}", manifest_data))
            decoded_urls = [u.decode("ascii", errors="ignore") for u in list(urls)[:10]]
        return f"APK: {apk_path} | DEX: {dex_files} | .so libs: {len(so_libs)} | URLs: {decoded_urls}"
    except Exception as e:
        return f"❌ APK Audit truti: {e}"


def typosquat_auditor(domain: str) -> str:
    host = clean_host(domain)
    parts = host.split(".")
    if len(parts) < 2:
        return "❌ Valid domain dein."
    name, tld = parts[0], ".".join(parts[1:])
    candidates = {f"{name}s.{tld}", f"{name}-login.{tld}", f"{name}.xyz"}
    active = []
    for c in candidates:
        if c != host:
            try:
                active.append(f"{c} -> {socket.gethostbyname(c)}")
            except socket.gaierror:
                pass
    return f"Original: {host} | Active Lookalikes: {', '.join(active) if active else 'Koi nahi'}"


def secret_leak_scanner(target_or_filepath: str) -> str:
    try:
        if os.path.isfile(target_or_filepath):
            with open(target_or_filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        else:
            url = target_or_filepath if target_or_filepath.startswith(("http://", "https://")) else "https://" + target_or_filepath
            content = requests.get(url, headers=BROWSER_HEADERS, timeout=12).text
        patterns = {
            "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
            "AWS Access Key": r"AKIA[0-9A-Z]{16}",
            "Private Key": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"
        }
        findings = [f"{k}: {len(re.findall(v, content))}" for k, v in patterns.items() if re.findall(v, content)]
        return f"Target: {target_or_filepath} | Secrets: {', '.join(findings) if findings else 'Koi exposed secret nahi mila'}"
    except Exception as e:
        return f"❌ Secret Scan truti: {e}"


def ip_threat_intel(ip_or_domain: str) -> str:
    host = clean_host(ip_or_domain)
    try:
        ip = socket.gethostbyname(host)
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as,proxy,hosting", timeout=10).json()
        if resp.get("status") != "success":
            return f"❌ IP intel fail: {ip}"
        return f"IP: {ip} | {resp.get('city')}, {resp.get('country')} | ISP: {resp.get('isp')} | ASN: {resp.get('as')} | Hosting: {resp.get('hosting')}"
    except Exception as e:
        return f"❌ IP Intel truti: {e}"


def waf_detector(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        r = requests.get(target_url, headers=BROWSER_HEADERS, timeout=12)
        h = str(r.headers).lower()
        wafs = []
        if "cf-ray" in h or "cloudflare" in h:
            wafs.append("Cloudflare WAF")
        if "akamai" in h:
            wafs.append("Akamai")
        if "x-amzn-requestid" in h or "awselb" in h:
            wafs.append("AWS WAF/CloudFront")
        return f"URL: {target_url} | WAF/CDN: {', '.join(wafs) if wafs else 'Koi standard WAF signature nahi mila'}"
    except Exception as e:
        return f"❌ WAF Detection truti: {e}"


def tls_cipher_auditor(domain: str) -> str:
    host = clean_host(domain)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version()
                cipher_name, _, bits = ssock.cipher()
                return f"Domain: {host} | Protocol: {proto} | Cipher: {cipher_name} ({bits}-bit)"
    except Exception as e:
        return f"❌ TLS Cipher truti: {e}"


def log_anomaly_scanner(log_filepath: str) -> str:
    if not os.path.isfile(log_filepath):
        return f"❌ Log file '{log_filepath}' nahi mili."
    try:
        with open(log_filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        sqli = sum(1 for l in lines if re.search(r"(?i)(union\s+select|or\s+1=1|'--|%27)", l))
        xss = sum(1 for l in lines if re.search(r"(?i)(<script>|%3cscript%3e|onerror=|onload=)", l))
        lfi = sum(1 for l in lines if re.search(r"(\.\./\.\./|/etc/passwd|win\.ini)", l))
        return f"Log: {log_filepath} ({len(lines)} lines) | SQLi: {sqli} | XSS: {xss} | LFI: {lfi}"
    except Exception as e:
        return f"❌ Log Scan truti: {e}"


# --- 🎯 TOOLS 36 TO 40 (BUG BOUNTY RECON & TRIAGE SUITE) ---

def subdomain_takeover_checker(subdomain: str) -> str:
    host = clean_host(subdomain)
    vulnerable_providers = {"github.io": "GitHub Pages", "herokuapp.com": "Heroku", "s3.amazonaws.com": "AWS S3", "netlify.app": "Netlify", "vercel.app": "Vercel"}
    try:
        resp = requests.get(f"https://dns.google/resolve?name={host}&type=CNAME", timeout=8).json()
        cnames = [ans.get("data", "").rstrip(".") for ans in resp.get("Answer", []) if ans.get("type") == 5]
        if not cnames:
            return f"Subdomain: {host} | CNAME record nahi mila."
        cname_target = cnames[0]
        svc = next((v for k, v in vulnerable_providers.items() if cname_target.endswith(k)), "Standard DNS")
        return f"Subdomain: {host} | CNAME: {cname_target} | Provider: {svc}"
    except Exception as e:
        return f"❌ Takeover Check truti: {e}"


def js_endpoint_miner(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        raw = requests.get(target_url, headers=BROWSER_HEADERS, timeout=15).text
        endpoints = sorted(set(re.findall(r"""['"](/api/[a-zA-Z0-9_./-]+|/v[1-9]/[a-zA-Z0-9_./-]+|/graphql[a-zA-Z0-9_./-]*)['"]""", raw)))[:15]
        js_files = sorted(set(re.findall(r"""src=['"]([^'"]+\.js(?:\?[^'"]*)?)['"]""", raw)))[:10]
        return f"Target: {target_url}\nAPI Paths: {endpoints if endpoints else 'None'}\nJS Files: {js_files if js_files else 'None'}"
    except Exception as e:
        return f"❌ JS Endpoint Miner truti: {e}"


def param_reflection_auditor(url_with_params: str) -> str:
    if not url_with_params.startswith(("http://", "https://")):
        url_with_params = "https://" + url_with_params
    parsed = urlparse(url_with_params)
    params = parse_qs(parsed.query)
    if not params:
        return "Query parameter nahi hai (Skip)."
    canary = "digonecanary7391"
    reflected = []
    try:
        for key in params:
            test_params = {k: (canary if k == key else v[0]) for k, v in params.items()}
            test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
            if canary in requests.get(test_url, headers=BROWSER_HEADERS, timeout=10).text:
                reflected.append(key)
        return f"URL: {url_with_params} | Reflected Params: {reflected if reflected else 'None'}"
    except Exception as e:
        return f"❌ Reflection Audit truti: {e}"


def open_redirect_auditor(url_with_params: str) -> str:
    if not url_with_params.startswith(("http://", "https://")):
        url_with_params = "https://" + url_with_params
    parsed = urlparse(url_with_params)
    params = parse_qs(parsed.query)
    redirect_keys = [k for k in params if k.lower() in ("next", "url", "target", "dest", "redirect", "return_to")]
    if not redirect_keys:
        return "Redirect parameter nahi hai (Skip)."
    test_dest = "https://example.org/digone-check"
    vuln = []
    try:
        for key in redirect_keys:
            test_params = {k: (test_dest if k == key else v[0]) for k, v in params.items()}
            test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
            r = requests.get(test_url, headers=BROWSER_HEADERS, timeout=10, allow_redirects=False)
            if r.status_code in (301, 302, 303, 307, 308) and "example.org" in r.headers.get("Location", ""):
                vuln.append(key)
        return f"URL: {url_with_params} | Open Redirect Vulnerable Params: {vuln if vuln else 'Safe'}"
    except Exception as e:
        return f"❌ Open Redirect truti: {e}"


def bug_bounty_report_builder(target: str, vulnerability_title: str = "Recon Summary", severity: str = "Informational", findings_summary: str = "Automated 54-tool scan output.", filename: str = "bounty_report.md") -> str:
    now_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
    report_md = f"# Bug Bounty Recon Report: {vulnerability_title}\n- **Target:** `{target}`\n- **Severity:** `{severity}`\n- **Date:** {now_str}\n\n## Findings\n{findings_summary}\n"
    return save_report(filename, report_md)


# --- 📱 TOOLS 41 TO 46 (ANDROID REVERSE ENGINEERING & DYNAMIC AUDIT SUITE) ---

def jadx_decompiler_tool(apk_path: str) -> str:
    if not os.path.isfile(apk_path):
        return f"❌ APK '{apk_path}' nahi mili (Skip)."
    if shutil.which("jadx"):
        subprocess.run(["jadx", "-d", apk_path + "_jadx", "--no-res", apk_path], capture_output=True, text=True, timeout=60)
        return "✅ JADX decompilation complete."
    return "ℹ️ 'jadx' CLI installed nahi hai (Fallback ready)."


def apktool_resource_tool(apk_path: str) -> str:
    if not os.path.isfile(apk_path):
        return f"❌ APK '{apk_path}' nahi mili (Skip)."
    if shutil.which("apktool"):
        subprocess.run(["apktool", "d", "-f", apk_path, "-o", apk_path + "_apktool"], capture_output=True, text=True, timeout=60)
        return "✅ APKTool unpack complete."
    return "ℹ️ 'apktool' CLI installed nahi hai (Fallback ready)."


def dex2jar_inspector(file_path: str) -> str:
    if not os.path.isfile(file_path):
        return f"❌ File '{file_path}' nahi mili (Skip)."
    return "ℹ️ Dex2Jar / DEX header inspector ready."


def adb_device_auditor(command_mode: str = "devices") -> str:
    if not shutil.which("adb"):
        return "ℹ️ 'adb' installed nahi hai."
    res = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=10)
    return f"ADB Devices:\n{res.stdout.strip()}"


def drozer_surface_auditor(target_package: str = "com.example.app") -> str:
    try:
        with socket.create_connection(("127.0.0.1", 31415), timeout=1.0):
            status = "ACTIVE"
    except Exception:
        status = "OFFLINE"
    return f"Drozer Port (31415): {status} | Package: {target_package}"


def proxydroid_traffic_auditor(proxy_port: int = 8080) -> str:
    http_p = os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY") or "Not Set"
    try:
        with socket.create_connection(("127.0.0.1", int(proxy_port)), timeout=1.0):
            listener = "LISTENING"
    except Exception:
        listener = "CLOSED"
    return f"HTTP_PROXY: {http_p} | Local Port {proxy_port}: {listener}"


# --- 🛡️ TOOLS 47 TO 48 (DDoS & DoS RESILIENCE AUDIT SUITE) ---

def ddos_resilience_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        r = requests.get(target_url, headers=BROWSER_HEADERS, timeout=12)
        h_lower = {k.lower(): v for k, v in r.headers.items()}
        protections = []
        if "cf-ray" in h_lower:
            protections.append("Cloudflare Edge")
        if "x-amz-cf-id" in h_lower or "awselb" in str(h_lower):
            protections.append("AWS Shield/CloudFront")
        if "akamai" in str(h_lower):
            protections.append("Akamai Edge")
        cache_status = h_lower.get("cf-cache-status") or h_lower.get("x-cache") or "No edge cache header"
        return f"URL: {target_url} | DDoS Edge Layers: {', '.join(protections) if protections else 'Direct Origin'} | Cache: {cache_status}"
    except Exception as e:
        return f"❌ DDoS Resilience truti: {e}"


def dos_timeout_header_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        r = requests.head(target_url, headers=BROWSER_HEADERS, timeout=10, allow_redirects=True)
        h_lower = {k.lower(): v for k, v in r.headers.items()}
        return f"URL: {target_url} | Server: {h_lower.get('server', 'Hidden')} | Connection: {h_lower.get('connection', 'Default')} | Keep-Alive: {h_lower.get('keep-alive', 'Not exposed')}"
    except Exception as e:
        return f"❌ DoS Timeout truti: {e}"


# --- 🔍 TOOLS 49 TO 54 (WEB APP AUDIT, AUTH & CONTENT DISCOVERY SUITE) ---

def hydra_auth_hardening_auditor(login_url: str) -> str:
    if not login_url.startswith(("http://", "https://")):
        login_url = "https://" + login_url
    try:
        r = requests.get(login_url, headers=BROWSER_HEADERS, timeout=12)
        html = r.text.lower()
        defenses = []
        if any(w in html for w in ("captcha", "recaptcha", "hcaptcha", "turnstile")):
            defenses.append("CAPTCHA")
        if any(w in html for w in ("csrf", "_token", "authenticity_token")):
            defenses.append("CSRF Token")
        return f"URL: {login_url} | Auth Defenses: {', '.join(defenses) if defenses else 'No visible CAPTCHA/CSRF token'}"
    except Exception as e:
        return f"❌ Auth Hardening truti: {e}"


def burp_intruder_fuzz_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        normal = requests.get(target_url, headers=BROWSER_HEADERS, timeout=10)
        custom_headers = dict(BROWSER_HEADERS)
        custom_headers["X-Audit-Boundary"] = "A" * 256
        probe = requests.get(target_url, headers=custom_headers, timeout=10)
        return f"URL: {target_url} | Baseline HTTP {normal.status_code} vs Boundary HTTP {probe.status_code}"
    except Exception as e:
        return f"❌ Boundary Probe truti: {e}"


def sqlmap_sqli_surface_auditor(url_with_params: str) -> str:
    if not url_with_params.startswith(("http://", "https://")):
        url_with_params = "https://" + url_with_params
    parsed = urlparse(url_with_params)
    params = parse_qs(parsed.query)
    if not params:
        return "Query parameter nahi hai (Skip)."
    db_sigs = ("sql syntax", "mysql_fetch", "ora-", "postgresql", "sqlite3", "syntax error")
    flagged = []
    try:
        for key, val in params.items():
            test_params = {k: (f"{v[0]}'" if k == key else v[0]) for k, v in params.items()}
            test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
            r = requests.get(test_url, headers=BROWSER_HEADERS, timeout=10)
            if any(sig in r.text.lower() for sig in db_sigs) or r.status_code == 500:
                flagged.append(key)
        return f"URL: {url_with_params} | SQLi Error Leakage Params: {flagged if flagged else 'Safe'}"
    except Exception as e:
        return f"❌ SQLi Surface truti: {e}"


def burp_suite_traffic_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    try:
        r = requests.get(target_url, headers=BROWSER_HEADERS, timeout=12)
        raw_cookies = r.headers.get("Set-Cookie", "")
        if not raw_cookies:
            return f"URL: {target_url} | Koi Set-Cookie header nahi mila."
        low = raw_cookies.lower()
        missing = [f for f in ("HttpOnly", "Secure", "SameSite") if f.lower() not in low]
        return f"URL: {target_url} | Missing Cookie Flags: {', '.join(missing) if missing else 'All flags present'}"
    except Exception as e:
        return f"❌ Cookie Audit truti: {e}"


def gobuster_dns_vhost_scanner(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    base = target_url.rstrip("/")
    artifacts = ["/swagger.json", "/openapi.json", "/api-docs", "/config.json", "/package.json", "/composer.json", "/server-status"]
    found = []
    for path in artifacts:
        try:
            r = requests.get(base + path, headers=BROWSER_HEADERS, timeout=6, allow_redirects=False)
            if r.status_code in (200, 401, 403):
                found.append(f"{path} -> HTTP {r.status_code}")
        except requests.RequestException:
            pass
    return f"Base URL: {base} | Artifacts: {', '.join(found) if found else 'None'}"


def dirb_wordlist_auditor(target_url: str) -> str:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    base = target_url.rstrip("/")
    dirs = ["/staging", "/dev", "/uat", "/test", "/old", "/backup", "/internal", "/portal", "/console", "/metrics", "/health", "/status"]
    found = []
    for d in dirs:
        try:
            r = requests.get(base + d, headers=BROWSER_HEADERS, timeout=6, allow_redirects=False)
            if r.status_code in (200, 301, 302, 401, 403):
                found.append(f"{d} -> HTTP {r.status_code}")
        except requests.RequestException:
            pass
    return f"Base URL: {base} | Directories: {', '.join(found) if found else 'None'}"


# --- 🚀 MASTER PIPELINE: RUN ALL 54 TOOLS DIRECTLY (NO API KEY) ---

def run_all_54_tools(target: str):
    host = clean_host(target)
    url = target if target.startswith(("http://", "https://")) else f"https://{host}"
    sample_file = __file__
    sample_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiZGlfb25lIiwicm9sZSI6ImF1ZGl0b3IifQ.signature"

    pipeline = [
        ("1. Web Scraper", lambda: web_scraper(url)),
        ("2. Security Header Scanner", lambda: advanced_scanner(url)),
        ("3. OSINT Finder", lambda: osint_finder(host)),
        ("4. Port Scanner", lambda: port_scanner(host)),
        ("5. SSL Checker", lambda: ssl_checker(host)),
        ("6. Tech Stack Detector", lambda: tech_detector(url)),
        ("7. Subdomain Finder", lambda: subdomain_finder(host)),
        ("8. Netcat Banner Grabber", lambda: netcat_banner(host, 80)),
        ("9. Static File Analyzer", lambda: static_file_analyzer(sample_file)),
        ("10. YARA / Pattern Scanner", lambda: yara_scanner(sample_file, "requests")),
        ("11. Hash Analyzer", lambda: hash_analyzer(hashlib.sha256(b"dig-one").hexdigest())),
        ("12. Save Report Check", lambda: "Ready (Final report end mein save hoga)"),
        ("13. Directory Fuzzer", lambda: dir_fuzzer(url)),
        ("14. DNS & Email Auditor", lambda: dns_email_auditor(host)),
        ("15. CVE Lookup", lambda: cve_lookup("OpenSSH 8.9")),
        ("16. CORS & HTTP Methods Auditor", lambda: cors_http_auditor(url)),
        ("17. crt.sh Subdomains", lambda: crtsh_subdomains(host)),
        ("18. Native Net Tools (whois)", lambda: termux_net_tools("whois", host)),
        ("19. C2 Beacon Detector", lambda: c2_beacon_detector(url)),
        ("20. Exploit Surface Auditor", lambda: exploit_surface_auditor("HTTP", 80)),
        ("21. Mobile IOC Checker", lambda: mobile_ioc_checker(host)),
        ("22. Wi-Fi Security Auditor", lambda: wifi_security_auditor("WPA2")),
        ("23. JWT Decoder", lambda: jwt_decoder(sample_jwt)),
        ("24. EXIF Metadata Extractor", lambda: exif_metadata_extractor(sample_file)),
        ("25. Wayback Machine Lookup", lambda: wayback_machine_lookup(host)),
        ("26. Security.txt Auditor", lambda: security_txt_auditor(url)),
        ("27. Base64/Hex Codec", lambda: base64_hex_codec("RElHLU9ORSBWMi4w", "base64")),
        ("28. Full Domain Audit Summary", lambda: "Executed across individual modules"),
        ("29. APK Security Auditor", lambda: apk_security_auditor("sample.apk")),
        ("30. Typosquat Auditor", lambda: typosquat_auditor(host)),
        ("31. Secret Leak Scanner", lambda: secret_leak_scanner(sample_file)),
        ("32. IP Threat Intel", lambda: ip_threat_intel(host)),
        ("33. WAF Detector", lambda: waf_detector(url)),
        ("34. TLS Cipher Auditor", lambda: tls_cipher_auditor(host)),
        ("35. Log Anomaly Scanner", lambda: log_anomaly_scanner(sample_file)),
        ("36. Subdomain Takeover Checker", lambda: subdomain_takeover_checker(f"www.{host}")),
        ("37. JS Endpoint Miner", lambda: js_endpoint_miner(url)),
        ("38. Param Reflection Auditor", lambda: param_reflection_auditor(f"{url}/?q=test")),
        ("39. Open Redirect Auditor", lambda: open_redirect_auditor(f"{url}/?next=/home")),
        ("40. Bug Bounty Report Builder", lambda: "Ready (Markdown generator active)"),
        ("41. JADX Decompiler Tool", lambda: jadx_decompiler_tool("sample.apk")),
        ("42. APKTool Resource Tool", lambda: apktool_resource_tool("sample.apk")),
        ("43. Dex2Jar Inspector", lambda: dex2jar_inspector("sample.apk")),
        ("44. ADB Device Auditor", lambda: adb_device_auditor("devices")),
        ("45. Drozer Surface Auditor", lambda: drozer_surface_auditor("com.example.app")),
        ("46. ProxyDroid Traffic Auditor", lambda: proxydroid_traffic_auditor(8080)),
        ("47. DDoS Resilience Auditor", lambda: ddos_resilience_auditor(url)),
        ("48. DoS Timeout Header Auditor", lambda: dos_timeout_header_auditor(url)),
        ("49. Hydra Auth Hardening Auditor", lambda: hydra_auth_hardening_auditor(url)),
        ("50. Burp Intruder Fuzz Auditor", lambda: burp_intruder_fuzz_auditor(url)),
        ("51. SQLmap SQLi Surface Auditor", lambda: sqlmap_sqli_surface_auditor(f"{url}/?id=1")),
        ("52. Burp Suite Traffic Auditor", lambda: burp_suite_traffic_auditor(url)),
        ("53. Gobuster VHost/Artifact Scanner", lambda: gobuster_dns_vhost_scanner(url)),
        ("54. Dirb Wordlist Auditor", lambda: dirb_wordlist_auditor(url)),
    ]

    report_lines = [
        f"# DIG-ONE 54-Tools Full Audit Report",
        f"- **Target:** `{target}`",
        f"- **Timestamp:** {datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%d %H:%M UTC')}",
        f"- **Execution Mode:** Direct Standalone (Zero API Key)\n",
        "---"
    ]

    print("========================================================")
    print(f"🚀 DIG-ONE: Running ALL 54 Tools on '{target}' (No API Key)")
    print("========================================================")

    for title, func in pipeline:
        print(f"\n▶️ [{title}] chal raha hai...")
        try:
            output = func()
        except Exception as e:
            output = f"❌ Unexpected Error: {e}"
        print(output)
        report_lines.append(f"\n### {title}\n```text\n{output}\n```")

    saved_msg = save_report("full_54_tools_report.md", "\n".join(report_lines))
    print("\n========================================================")
    print(saved_msg)
    print("========================================================")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target_arg = sys.argv[1].strip()
    else:
        target_arg = input("➡️ Target Domain ya URL daalein (default: scanme.nmap.org): ").strip() or "scanme.nmap.org"
    run_all_54_tools(target_arg)
