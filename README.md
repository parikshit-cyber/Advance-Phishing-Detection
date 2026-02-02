# 🛡️ Advanced SOC Phishing Detection Tool

**Developed by:** Parikshit Singh Baghel  

This project is a hands-on phishing detection tool built in Python to simulate how phishing investigations are handled inside a real **Security Operations Center (SOC)**.  
It focuses on analyzing **malicious links** and **phishing emails (.eml files)** and presents the findings in a clear, SOC-style format.

The goal of this project is learning, practice, and showcasing practical SOC skills.

---

## 🔍 What This Project Does

This tool helps identify phishing activity by examining:
- Suspicious URLs
- Email headers and content
- Attachments
- Domain and IP intelligence

It provides **real-time analysis in the terminal** and also saves **structured JSON reports** for later review or SIEM-style usage.

---

## ✨ Features

### 🔗 Phishing Link Detection
- Checks for insecure (non-HTTPS) URLs  
- Detects URL shorteners  
- Flags suspicious TLDs  
- Identifies long or randomized URLs  
- Detects brand impersonation (e.g., fake Microsoft or Google domains)  
- Verifies domain age using WHOIS  
- Resolves IP address  
- Enriches IP with ASN, ISP, and country information  
- Assigns a risk score and severity level  

---

### 📧 Email Phishing Detection (`.eml` files)
- Parses real email files (`.eml`)  
- Checks SPF, DKIM, and DMARC results  
- Extracts and analyzes URLs from email body  
- Scans attachments for:
  - Dangerous file types
  - Macro-enabled documents
  - Double extensions  
- Combines all findings into a final verdict  

---

### 📄 Reporting
- Easy-to-read output in the terminal  
- Automatically saves reports as JSON  
- Reports are saved incrementally:
  - `output1.json`
  - `output2.json`
  - `output3.json`, and so on  

---

## ⚙️ Technologies Used

- Python 3  
- `requests`  
- `python-whois`  
- Standard Python libraries (`email`, `json`, `socket`, etc.)

---

## 📁 Project Structure

