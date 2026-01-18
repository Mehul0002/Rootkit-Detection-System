# 🛡️ Rootkit Detection System

A Linux-based **Rootkit Detection System** designed to identify **hidden processes, hidden files, and kernel-level rootkits** using **C, Python, and Linux Kernel Modules (LKM)**.  
The system includes a **GUI dashboard**, **integrity checking**, **scheduled scans**, and an **alert & logging mechanism**.

> ⚠️ This project is strictly for **educational and defensive security purposes only**.

---

## 📌 Features

✔ Detects hidden processes by comparing kernel task lists with user-space tools  
✔ Detects hidden files using filesystem comparison techniques  
✔ Kernel-level rootkit detection using Linux Kernel Modules  
✔ File integrity verification using cryptographic hashes (SHA-256)  
✔ GUI-based System Health Dashboard  
✔ Real-time alerts and logging  
✔ Scheduled automatic scans  
✔ Modular and secure architecture  

---

## 🧰 Technology Stack

| Component | Technology |
|---------|------------|
| Kernel Detection | C (Linux Kernel Modules) |
| Backend Scanner | Python |
| GUI | Python (Tkinter / PyQt5) |
| OS | Linux (Ubuntu / Debian) |
| Hashing | SHA-256 |
| IDE | VS Code |

---

## 🏗️ System Architecture

+--------------------+
| GUI Dashboard |
| (Python) |
+---------+----------+
|
v
+--------------------+
| User-Space Scanner |
| (Python) |
+---------+----------+
|
v
+--------------------+
| Kernel Module (C) |
| Rootkit Detection |
+--------------------+

yaml
Copy code

---

## 📂 Project Structure

rootkit_detector/
│── kernel_module/
│ ├── rootkit_scan.c
│ ├── Makefile
│
│── backend/
│ ├── scanner.py
│ ├── integrity_check.py
│ ├── scheduler.py
│
│── gui/
│ ├── dashboard.py
│ ├── alerts.py
│
│── logs/
│ └── rootkit_detector.log
│
│── README.md

yaml
Copy code

---

## 🔍 Detection Capabilities

### 🔹 Hidden Process Detection
- Compares kernel process list (`task_struct`) with `/proc`
- Identifies processes hidden by rootkits

### 🔹 Hidden File Detection
- Compares low-level directory traversal with standard user commands
- Detects stealth files not visible via `ls`

### 🔹 Kernel-Level Rootkit Detection
- Detects:
  - Hidden kernel modules
  - System call table hooking
  - Kernel tampering indicators

### 🔹 Integrity Checking
- Verifies system binaries using SHA-256 hashes
- Detects unauthorized modifications

---

## 🖥️ GUI Dashboard Features

- System Health Status (Safe / Warning / Infected)
- Scan Now button
- Scheduled Scan toggle
- Real-time logs
- Alert pop-ups
- Color-coded threat indicators:
  - 🟢 Green – Safe
  - 🟡 Yellow – Suspicious
  - 🔴 Red – Rootkit Detected

---

## 🚀 Installation & Usage

### 🔧 Prerequisites
- Linux OS (Ubuntu/Debian)
- Python 3.x
- GCC & Make
- Root privileges

### 🧩 Compile Kernel Module
```bash
cd kernel_module
make
sudo insmod rootkit_scan.ko
▶ Run Backend Scanner
bash
Copy code
sudo python3 backend/scanner.py
🖥️ Launch GUI
bash
Copy code
sudo python3 gui/dashboard.py
❌ Remove Kernel Module
bash
Copy code
sudo rmmod rootkit_scan
📜 Logs & Alerts
Log File Location:

lua
Copy code
/var/log/rootkit_detector.log
Alerts triggered on:

Hidden processes

Kernel tampering

File integrity violations

⚠️ Security Notice
Requires root privileges

Test only inside a Virtual Machine

Do NOT deploy on production systems

This tool does not remove rootkits, it only detects them

🎓 Use Cases
Cybersecurity academic projects

Linux internals learning

Rootkit detection research

Defensive security demonstrations

📜 License
This project is licensed under the MIT License.

🙌 Acknowledgments
Linux Kernel Documentation

Open-source security research

Academic references on rootkit detection

📬 Disclaimer
This project is intended only for learning and defensive security research.
The author is not responsible for misuse of this software.

markdown
Copy code
