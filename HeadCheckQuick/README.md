# HeadCheckQuick 🔍

A fast and lightweight CLI tool to check for common **HTTP Security Header flaws** and detect **exposed configuration or sensitive leftover files**.

```text
    __  __               __________              __   ____        _      __  
   / / / /__  ____ _____/ / ____/ /_  ___  _____/ /__/ __ \__  __(_)____/ /__
  / /_/ / _ \/ __ `/ __  / /   / __ \/ _ \/ ___/ //_/ / / / / / / / ___/ //_/
 / __  /  __/ /_/ / /_/ / /___/ / / /  __/ /__/ ,< / /_/ / /_/ / / /__/ ,<   
/_/ /_/\___/\__,_/\__,_/\____/_/ /_/\___/\___/_/|_|\___\_\__,_/_/\___/_/|_|  
```

---

## 🚀 Features

- **HTTPS Enforcement Check**: Verifies whether the target uses HTTPS or warns if running insecurely over HTTP.
- **Security Header Auditing**: Detects presence or absence of critical hardening headers:
  - `Strict-Transport-Security` (HSTS)
  - `X-Frame-Options`
  - `Referrer-Policy`
  - `Content-Security-Policy` (CSP)
- **Information Leak Detection**: Identifies server-disclosed tech stack details:
  - `Server`
  - `X-Powered-By`
- **Exposed Sensitive Files Discovery**: Scans target endpoints for unprotecting sensitive files:
  - Default scan: `.env`, `.git/HEAD`, `config.php`, `robots.txt`
  - Custom wordlist support: Flag any endpoint not returning `404` or `410`.

---

## 📦 Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/craterworldstudio/HeadCheckQuick.git
   cd HeadCheckQuick
   ```

2. **Create a virtual environment (optional but recommended):**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

---

## 💻 Usage

### 1. Basic Scan
Scan a target with default checks:
```bash
python HeadCheckQuick.py -u https://example.com
```

### 2. Custom Wordlist Scan
Scan using a wordlist for expanded path discovery:
```bash
python HeadCheckQuick.py -u https://example.com -w sampleworldlist.txt
```

### 3. Interactive Mode
Run the tool without arguments and enter the URL when prompted:
```bash
python HeadCheckQuick.py
```

---

## 📋 Example Output

```text
====================================================================================================
[-] Starting Scan....
[O] HTTPS Check Passed:		 URL uses 'https'.
[O] Connection Passed:		 Server Responded with 200
[-] Checking for security header flaws.... 
	 [X] Missing : Strict-Transport-Security
	 [O] Found :   X-Frame-Options = SAMEORIGIN
	 [O] Found :   Referrer-Policy = strict-origin-when-cross-origin
	 [X] Missing : Content-Security-Policy
[-] Checking for info leak header flaws.... 
	 [O] Found :   Server = Apache/2.4.52 (Ubuntu)
	 [O] Found :   X-Powered-By = PHP/8.1.2
Flagged Paths
robots.txt : 200
```

---

## ⚠️ Disclaimer

This tool is designed for educational purposes, security auditing, and assessing systems that you own or have explicit authorization to test. Use responsibly.
