# Network Scanner

**Cyberwithsaif** — by Saif Khan, cybersecurity educator.
Instagram: [@cyberwithsaif](https://www.instagram.com/cyberwithsaif/) · DM **SOC** for training enquiries.

A defensive, educational TCP connect scanner in pure Python (no dependencies).
Use it to audit the attack surface of systems **you own** — your laptop, your
home router, your lab VM — and learn what an attacker sees first.

> ⚠️ **Authorised use only.** Scan systems you own or have written permission
> to test. Scanning systems you do not own may be illegal in your country.

## Features
- Scans 20 common ports (SSH, HTTP, SMB, RDP, MySQL, Redis, MongoDB...)
- Service names + risk warnings for dangerous exposures
  (Telnet, SMB, RDP, unauthenticated Redis/MongoDB)
- Optional banner grabbing, custom port lists, threaded for speed

## Usage
```bash
python3 network_scanner.py 127.0.0.1
python3 network_scanner.py 192.168.1.1 --banner
python3 network_scanner.py myserver.local --ports 22,80,443,3389
```

## Example output
```
Scanning 127.0.0.1 (127.0.0.1) — 20 ports

  22     OPEN   SSH
  8080   OPEN   HTTP-Alt

Done: 2 open / 20 scanned.
```

## SOC lesson
Every open port is a door. In a SOC we always ask: which port, which
direction, and is this normal for this system? Close what you don't need,
put admin access (SSH/RDP) behind VPN + MFA, and never expose databases
to the internet.

MIT License.
