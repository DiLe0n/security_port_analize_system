# 🔐 Security Port Analyze System

A modular Python toolkit for network reconnaissance, port scanning, vulnerability auditing, and penetration testing. Designed for cybersecurity professionals and students to analyze the security posture of networks and hosts.

> ⚠️ **Legal Disclaimer:** This tool is intended for use only on systems you own or have explicit written permission to test. Unauthorized use against third-party systems is illegal and unethical.

---

## 📁 Project Structure

```
security_port_analize_system/
├── port_scanner.py       # TCP/UDP port scanning and service detection
├── network_scanner.py    # Host discovery and network mapping
├── explorer.py           # Service enumeration and banner grabbing
├── audit.py              # Security audit and vulnerability reporting
├── pentest.py            # Penetration testing utilities and attack vectors
└── .gitignore
```

---

## 🧩 Modules

### `port_scanner.py`
Scans a target host for open TCP/UDP ports. Supports custom port ranges and outputs service names for identified ports.

### `network_scanner.py`
Performs host discovery across a given subnet using ICMP probes and ARP requests. Builds a map of live hosts in the network.

### `explorer.py`
Connects to discovered open ports to grab banners and enumerate running services and their versions — key for fingerprinting a target.

### `audit.py`
Cross-references discovered services and open ports against known vulnerability patterns. Generates a structured security report highlighting potential risks.

### `pentest.py`
Provides penetration testing utilities including basic attack simulations to validate discovered vulnerabilities in a controlled environment.

---

## 🚀 Getting Started

### Requirements

- Python 3.8+
- Root / Administrator privileges (required for raw socket operations)

### Installation

```bash
git clone https://github.com/DiLe0n/security_port_analize_system.git
cd security_port_analize_system
pip install -r requirements.txt  # if applicable
```

### Usage Examples

```bash
# Scan ports on a target host
python port_scanner.py --target 192.168.1.1 --ports 1-1024

# Discover live hosts on a subnet
python network_scanner.py --subnet 192.168.1.0/24

# Enumerate services on open ports
python explorer.py --target 192.168.1.1

# Run a security audit
python audit.py --target 192.168.1.1

# Run penetration testing utilities
python pentest.py --target 192.168.1.1
```

---

## 🛠️ Tech Stack

- **Language:** Python 3
- **Core libraries:** `socket`, `scapy`, `subprocess`, `threading`

---

## 🎯 Use Cases

- Network security audits for internal infrastructure
- CTF (Capture The Flag) challenges
- Learning ethical hacking and network fundamentals
- Academic cybersecurity projects

---

## 👤 Author

**Diego De León** — [@DiLe0n](https://github.com/DiLe0n)

---

## 📄 License

This project is intended for educational and authorized security testing purposes only. Use responsibly.
