# 🛠️ CyberSec-Tools

> A personal collection of security tools, network audit utilities, and protocol experiments built from first principles for learning and hands-on understanding.

This repository serves as an open lab notebook documenting custom-built tools, the underlying security concepts they explore, and local testbed environments used to verify them.

---

## 📂 Project Index

| Tool / Module | Category | Concepts Explored | Status |
| :--- | :--- | :--- | :--- |
| **[`HeadCheckQuick`](./HeadCheckQuick)** | Web Security | HTTP security headers (HSTS, CSP, X-Frame-Options), tech disclosure, sensitive path discovery | ✅ Active |
| **[`testbeds/mock_http_server`](./testbeds)** | Testing Lab | RFC HTTP methods (HEAD/GET), custom response headers, mDNS vs hosts resolution | ✅ Active |
| *More tools in progress...* | Networking / Crypto | Sockets, port scanning, hash auditing | 🚧 Coming Soon |

---

## 🗂️ Repository Structure

```text
.
├── HeadCheckQuick/             # Fast HTTP header & exposed file auditor
│   ├── HeadCheckQuick.py
│   ├── sampleworldlist.txt
│   ├── requirements.txt
│   └── README.md
├── testbeds/                   # Local mock servers & lab environments
│   └── mock_http_server.py
├── requirements.txt            # Global dependencies
└── README.md
```

---

## 🚀 Quick Start

### 1. Setup Environment
```bash
git clone https://github.com/craterworldstudio/CyberSec-Tools.git
cd CyberSec-Tools
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run a Local Test
Launch the mock vulnerable HTTP testbed:
```bash
python testbeds/mock_http_server.py --port 8080
```

In a separate terminal, run `HeadCheckQuick`:
```bash
python HeadCheckQuick/HeadCheckQuick.py -u http://127.0.0.1:8080 -w HeadCheckQuick/sampleworldlist.txt
```

---

## 🎯 Learning Goals & Principles

- **No Black Boxes:** Implement core scanning and auditing logic directly using standard libraries and clean Python.
- **Safe by Design:** Build companion mock testbeds to verify detections locally without sending unsolicited traffic to third parties.
- **Protocol Depth:** Learn how protocols (HTTP, TCP, DNS, TLS) behave at the socket and header level.

---

## ⚠️ Disclaimer

All scripts in this repository are written strictly for educational purposes, personal lab experiments, and authorized testing.
