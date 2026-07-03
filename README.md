# 🛡️ CodeAlpha Cyber Security Internship

<div align="center">

![CodeAlpha](https://img.shields.io/badge/CodeAlpha-Cyber%20Security%20Internship-red?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.7+-blue?style=for-the-badge&logo=python)
![Status](https://img.shields.io/badge/Status-Completed-green?style=for-the-badge)
![Tasks](https://img.shields.io/badge/Tasks%20Completed-4%20%2F%204-brightgreen?style=for-the-badge)

**Intern:** Kalle Johnknox &nbsp;|&nbsp; **ID:** CA/DF1/173669 &nbsp;|&nbsp; **Duration:** 1st July – 30th July 2026

</div>

---

## 📌 Overview

This repository contains all completed tasks for the **CodeAlpha Cyber Security Internship**. The internship focuses on hands-on cybersecurity skills including network analysis, threat detection, secure coding practices, and security awareness.

---

## 📂 Task List

| # | Task | File | Status |
|---|------|------|--------|
| 1 | Basic Network Sniffer | `task1_network_sniffer.py` | ✅ Complete |
| 2 | Phishing Awareness Training | `task2_phishing_awareness.pptx` | ✅ Complete |
| 3 | Secure Coding Review | `task3_secure_code_review.py` | ✅ Complete |
| 4 | Network Intrusion Detection System | `task4_nids.py` | ✅ Complete |

---

## 🔍 Task 1 — Basic Network Sniffer

### Description
A Python-based packet capture tool that monitors live network traffic, parses packet headers, and displays detailed information about each packet in real time.

### Features
- Captures and parses **Ethernet, IPv4, TCP, UDP, and ICMP** headers
- Displays **source/destination IPs, ports, TTL, TCP flags, checksums**
- Colour-coded output by protocol for quick readability
- Protocol filter (`--proto tcp/udp/icmp/all`)
- Optional **hex + ASCII payload dump** (`--verbose`)
- Session **statistics summary** on exit
- Save capture to log file (`--save`)

### Usage
```bash
# Capture 50 packets (default)
sudo python3 task1_network_sniffer.py

# Filter TCP only, show payload
sudo python3 task1_network_sniffer.py --proto tcp --verbose

# Capture 200 packets on eth0 and save log
sudo python3 task1_network_sniffer.py --iface eth0 --count 200 --save

# Infinite capture (Ctrl+C to stop)
sudo python3 task1_network_sniffer.py --count 0
```

### Requirements
```
Python 3.7+
Root / Administrator privileges
No external libraries required (uses built-in socket, struct)
```

### Sample Output
```
╔══════════════════════════════════════════════════╗
║   CodeAlpha Network Sniffer  |  Kalle Johnknox   ║
╚══════════════════════════════════════════════════╝
[14:32:01.452]  TCP   192.168.1.10:52341 → 142.250.80.46:443  Flags:[SYN] Seq:0
[14:32:01.453]  TCP   142.250.80.46:443 → 192.168.1.10:52341  Flags:[SYN+ACK] Seq:0
[14:32:01.821]  UDP   192.168.1.10:53421 → 8.8.8.8:53  Len:68 TTL:64
[14:32:02.104]  ICMP  192.168.1.10 → 8.8.8.8  Type:8 Code:0
```

---

## 📧 Task 2 — Phishing Awareness Training

### Description
A professional 10-slide PowerPoint presentation designed to educate users on identifying and avoiding phishing attacks.

### Slides Covered
1. Title Slide
2. What is Phishing? (6 types: Email, Spear, Whaling, Smishing, Clone, Pharming)
3. Anatomy of a Phishing Email (annotated mockup with red flags)
4. Real-World Phishing Case Studies (Bangladesh Bank, DNC Hack, Ubiquiti, COVID wave)
5. How to Spot a Fake Website
6. Social Engineering Tactics (Urgency, Authority, Fear, Scarcity, Reciprocity, Familiarity)
7. Best Practices — Do's & Don'ts
8. Interactive Quiz (3 scenario-based questions)
9. Incident Response — What to do if phished
10. Key Takeaways

### File
```
task2_phishing_awareness.pptx
```
Open with **Microsoft PowerPoint** or **Google Slides**.

---

## 🔐 Task 3 — Secure Coding Review

### Description
A static analysis tool that scans Python source files for common security vulnerabilities. Generates a detailed report with severity ratings, CWE references, and remediation guidance.

### Vulnerabilities Detected (14 Rules)

| Rule ID | Vulnerability | Severity | CWE |
|---------|--------------|----------|-----|
| PY001 | SQL Injection | CRITICAL | CWE-89 |
| PY002 | OS Command Injection | CRITICAL | CWE-78 |
| PY003 | Hardcoded Credentials | HIGH | CWE-798 |
| PY004 | Use of eval() | HIGH | CWE-95 |
| PY005 | Insecure Deserialization (pickle) | CRITICAL | CWE-502 |
| PY006 | Weak Hashing (MD5/SHA1) | MEDIUM | CWE-327 |
| PY007 | Insecure Random | MEDIUM | CWE-338 |
| PY008 | Path Traversal | HIGH | CWE-22 |
| PY009 | Debug Mode Enabled | MEDIUM | CWE-215 |
| PY010 | Insecure HTTP | LOW | CWE-319 |
| PY011 | SSL Verification Disabled | HIGH | CWE-295 |
| PY012 | XML External Entity (XXE) | HIGH | CWE-611 |
| PY013 | exec() Usage | HIGH | CWE-95 |
| PY014 | Sensitive Data in Logs | MEDIUM | CWE-532 |

### Usage
```bash
# Run built-in demo (scans a vulnerable test file)
python3 task3_secure_code_review.py

# Scan a specific file
python3 task3_secure_code_review.py myapp.py

# Scan an entire directory
python3 task3_secure_code_review.py ./src/

# Show fix examples + generate HTML report
python3 task3_secure_code_review.py myapp.py --fix --report html
```

### Requirements
```
Python 3.7+
No external libraries required
```

### Sample Output
```
╔═════════════════════════════════════════════════════╗
║    CodeAlpha Secure Code Review Report              ║
║    Kalle Johnknox  |  CA/DF1/173669                 ║
╚═════════════════════════════════════════════════════╝

  Total   : 11 finding(s)
  CRITICAL : 3    HIGH   : 4    MEDIUM : 3    LOW : 1

  [PY001] SQL Injection Risk
  File  : vulnerable_demo.py:11
  CWE   : CWE-89
  Fix   : Use parameterised queries
```

---

## 🚨 Task 4 — Network Intrusion Detection System (NIDS)

### Description
A real-time, lightweight Python NIDS that monitors network traffic and fires alerts when suspicious or malicious activity is detected. All alerts are logged as JSON for further analysis.

### Detection Rules

| Rule ID | Detection | Severity |
|---------|-----------|----------|
| NIDS-001 | Port Scan (horizontal SYN scan) | HIGH |
| NIDS-002 | Brute-force on SSH/FTP/RDP/VNC | HIGH |
| NIDS-003 | ICMP Flood | HIGH |
| NIDS-004 | Large ICMP Payload (Ping-of-Death) | MEDIUM |
| NIDS-005 | Stealth Scans (NULL / FIN / Xmas) | HIGH |
| NIDS-006 | Connection to Known Malicious Ports | CRITICAL |
| NIDS-007 | Large TCP Segment (data exfiltration) | MEDIUM |
| NIDS-008 | Suspicious HTTP Patterns (LFI/XSS/RCE) | HIGH |
| NIDS-009 | Oversized DNS Query (DNS tunneling) | MEDIUM |

### Usage
```bash
# Start NIDS with default settings
sudo python3 task4_nids.py

# Custom interface + lower scan threshold + print summary on exit
sudo python3 task4_nids.py --iface eth0 --thresh 10 --report

# Silent mode (log only, no console output)
sudo python3 task4_nids.py --silent --log /var/log/nids_alerts.log
```

### Requirements
```
Python 3.7+
Root / Administrator privileges
No external libraries required (uses built-in socket, struct)
```

### Alert Log Format (JSON)
```json
{
  "timestamp": "2026-07-15 14:32:01",
  "severity": "HIGH",
  "rule": "NIDS-001",
  "src": "192.168.1.50",
  "dst": "NETWORK",
  "message": "Port scan detected (22 ports in 5.0s)",
  "extra": "Ports sampled: [22, 80, 443, 3389, 8080]"
}
```

---

## 🗂️ Repository Structure

```
CodeAlpha-CyberSecurity-Internship/
│
├── task1_network_sniffer.py       # Task 1 — Network Sniffer
├── task2_phishing_awareness.pptx  # Task 2 — Phishing Presentation
├── task3_secure_code_review.py    # Task 3 — Secure Code Review Tool
├── task4_nids.py                  # Task 4 — Network Intrusion Detection
└── README.md                      # This file
```

---

## ⚙️ Setup & Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/CodeAlpha-CyberSecurity-Internship.git
cd CodeAlpha-CyberSecurity-Internship

# No pip installs needed — all tasks use Python standard library only
python3 --version   # Ensure Python 3.7+
```

> **Note:** Tasks 1 and 4 require **root/sudo** as they use raw sockets for packet capture.

---

## 🛠️ Technologies Used

- **Language:** Python 3.7+
- **Libraries:** `socket`, `struct`, `re`, `argparse`, `collections`, `json`, `pathlib` (all standard library)
- **Presentation:** PptxGenJS (Node.js) → `.pptx`
- **Platform:** Linux (Tasks 1 & 4 use `AF_PACKET` raw sockets)

---

## 📜 License

This project was created for educational purposes as part of the **CodeAlpha Cyber Security Internship**. All tools are for **authorised use only** on networks and systems you own or have explicit permission to test.

---

## 🙏 Acknowledgements

- **CodeAlpha** for the internship opportunity and mentorship
- **Swati Srivastava** (Founder & CEO, CodeAlpha) for the offer letter and program structure

---

<div align="center">

Made with 🔐 by **Kalle Johnknox** &nbsp;|&nbsp; CodeAlpha Cyber Security Intern &nbsp;|&nbsp; July 2026

</div>
