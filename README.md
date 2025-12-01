# NEXUS-AUDITOR
### Network Reconnaissance & Attack Surface Mapping Engine

NEXUS-AUDITOR is a defensive reconnaissance tool that identifies open ports, infers running
services, and assigns risk levels to exposed services. It is designed to simulate how
a security engineer would review an organization's attack surface.

> For authorized security assessment, training, and portfolio demonstration only.

---

## 🔍 What It Does

- Scans one or more hosts for open TCP ports  
- Performs lightweight banner grabbing (where safe)  
- Guesses services based on port + banner  
- Scores each service with a risk level (CRITICAL / HIGH / MEDIUM / LOW)  
- Generates a human-readable exposure report  
- Optionally exports a JSON report for further processing  

---

## 🧠 Skills Demonstrated

- Network reconnaissance design  
- Safe TCP scanning with Python sockets  
- Basic service fingerprinting  
- Risk assessment modeling  
- Asset exposure inventory building  
- Report generation (text + JSON)  

---

## ⚙ Usage

```bash
pip install -r requirements.txt


## 🔍 What It Does

- Scans one or more hosts for open TCP ports  
- Performs lightweight banner grabbing (where safe)  
- Guesses services based on port + banner  
- Scores each service with a risk level (CRITICAL / HIGH / MEDIUM / LOW)  
- Generates a human-readable exposure report  
- Optionally exports a JSON report for further processing  

---

## 🧠 Skills Demonstrated

- Network reconnaissance design  
- Safe TCP scanning with Python sockets  
- Basic service fingerprinting  
- Risk assessment modeling  
- Asset exposure inventory building  
- Report generation (text + JSON)  

---

## ⚙ Usage

```bash
pip install -r requirements.txt

Scan localhost using default high-risk ports from config:

python -m cli.audit --target 127.0.0.1

Scan multiple targets from file:

python -m cli.audit --targets-file data/targets.txt

Specify custom ports:

python -m cli.audit --target 127.0.0.1 --ports 1-1024
python -m cli.audit --target 127.0.0.1 --ports 22,80,443,3389

Export JSON report:

python -m cli.audit --target 127.0.0.1 --output-json reports/nexus-report.json


---

⚠ Ethical & Legal Notice

This tool is intended for:

Learning network security concepts

Demonstrating security engineering skills

Assessing systems you own or have explicit permission to test


Do not use it against third-party systems without consent.


---

---

## 🚀 13) Install and run

From inside `nexus-auditor`:

```bash
pip install -r requirements.txt
python -m cli.audit --target 127.0.0.1

If you want JSON:

python -m cli.audit --target 127.0.0.1 --output-json reports/nexus-report.json
