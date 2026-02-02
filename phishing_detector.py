"""
Advanced SOC Phishing Detection Tool

Developed By: Parikshit Singh Baghel
"""

import re
import math
import socket
import os
import json
import requests
from datetime import datetime
import whois
from email import policy
from email.parser import BytesParser

# =========================================================
# Project Metadata
# =========================================================

PROJECT_NAME = "Advanced SOC Phishing Detection Tool"
DEVELOPER = "Parikshit Singh Baghel"
COUNTER_FILE = "counter.txt"

# =========================================================
# Detection Configuration
# =========================================================

SHORTENERS = ["bit.ly", "tinyurl.com", "t.co"]
SUSPICIOUS_TLDS = [".xyz", ".top", ".ru", ".tk"]

PHISHING_KEYWORDS = [
    "verify", "urgent", "suspend",
    "login", "password", "account"
]

IMPERSONATION_BRANDS = [
    "google", "microsoft", "paypal",
    "amazon", "apple", "bank"
]

HIGH_RISK_COUNTRIES = [
    "Russia", "China", "North Korea", "Iran"
]

DANGEROUS_EXT = [".exe", ".js", ".bat", ".scr", ".zip"]
MACRO_EXT = [".docm", ".xlsm", ".pptm"]

# =========================================================
# Utility Functions
# =========================================================

def entropy(text):
    """Calculate Shannon entropy to detect randomized URLs."""
    prob = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob)

def is_ip(val):
    """Check if a value is a valid IPv4 address."""
    try:
        socket.inet_aton(val)
        return True
    except:
        return False

def extract_domain(url):
    """Extract domain name from a URL."""
    return re.sub(r"https?://", "", url).split("/")[0].lower()

def resolve_ip(domain):
    """Resolve domain to IP address."""
    try:
        return socket.gethostbyname(domain)
    except:
        return None

def risk_level(score):
    """Map numeric score to SOC-style severity."""
    if score < 10: return "SAFE"
    if score < 30: return "LOW"
    if score < 50: return "MEDIUM"
    if score < 70: return "HIGH"
    return "CRITICAL"

def next_output_file():
    """Generate incremental JSON output file names."""
    if not os.path.exists(COUNTER_FILE):
        with open(COUNTER_FILE, "w") as f:
            f.write("1")

    with open(COUNTER_FILE, "r") as f:
        count = int(f.read())

    with open(COUNTER_FILE, "w") as f:
        f.write(str(count + 1))

    return f"output{count}.json"

# =========================================================
# IP / ASN / Geo Intelligence
# =========================================================

def ip_intelligence(ip):
    """
    Enrich IP address with ASN, ISP, and geographic data.
    Used as fallback when WHOIS fails or for deeper context.
    """
    intel = {}
    score = 0

    if not ip:
        intel["status"] = "IP resolution failed"
        return intel, 10

    try:
        response = requests.get(
            f"http://ip-api.com/json/{ip}",
            timeout=5
        )
        data = response.json()

        intel["ip"] = ip
        intel["country"] = data.get("country")
        intel["region"] = data.get("regionName")
        intel["isp"] = data.get("isp")
        intel["asn"] = data.get("as")

        if intel["country"] in HIGH_RISK_COUNTRIES:
            intel["geo_risk"] = "High-risk country"
            score += 20

        if "cloud" in (intel.get("isp", "").lower()):
            intel["hosting_risk"] = "Cloud hosting provider"
            score += 10

    except:
        intel["status"] = "IP intelligence lookup failed"
        score += 5

    return intel, score

# =========================================================
# Phishing Link Analysis
# =========================================================

def analyze_link(url):
    """
    Analyze a URL for phishing indicators using
    structure, entropy, WHOIS, and IP intelligence.
    """
    indicators = []
    score = 0

    domain = extract_domain(url)
    ip = resolve_ip(domain)

    if not url.startswith("https"):
        indicators.append("No HTTPS")
        score += 10

    if len(url) > 75:
        indicators.append("Long URL")
        score += 10

    if any(c in url for c in ["@", "//", "-"]):
        indicators.append("Suspicious URL characters")
        score += 10

    if any(s in url for s in SHORTENERS):
        indicators.append("URL shortener detected")
        score += 15

    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        indicators.append("Suspicious TLD")
        score += 15

    if entropy(url) > 4:
        indicators.append("High entropy URL")
        score += 10

    for brand in IMPERSONATION_BRANDS:
        if brand in domain and not domain.startswith(brand):
            indicators.append(f"Brand impersonation: {brand}")
            score += 20
            break

    try:
        w = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list):
            cd = cd[0]
        if cd and (datetime.now() - cd).days < 180:
            indicators.append("Newly registered domain")
            score += 25
    except:
        indicators.append("WHOIS lookup failed")

    ip_data, ip_score = ip_intelligence(ip)
    score += ip_score

    report = {
        "type": "phishing_link",
        "url": url,
        "domain": domain,
        "indicators": indicators,
        "ip_intelligence": ip_data,
        "risk_score": score,
        "risk_level": risk_level(score)
    }

    # Terminal Output
    print("\n🔗 PHISHING LINK ANALYSIS")
    print("-" * 70)
    print(f"URL        : {url}")
    print(f"Domain     : {domain}")
    print("Indicators :")
    for i in indicators:
        print(f"  • {i}")
    print("IP Intel   :", ip_data)
    print("-" * 70)
    print(f"Risk Score : {score}")
    print(f"Risk Level : {risk_level(score)}")
    print("-" * 70)

    return report

# =========================================================
# Email Phishing Detection (.eml)
# =========================================================

def analyze_eml(path):
    """
    Perform full email phishing investigation using a .eml file.
    Includes header, body, URL, and attachment analysis.
    """
    if not os.path.exists(path):
        print("❌ .eml file not found")
        return {}

    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    report = {
        "type": "email_phishing",
        "email_file": path,
        "header_analysis": {},
        "content_analysis": {},
        "attachment_analysis": [],
        "link_analysis": [],
        "final_score": 0,
        "risk_level": ""
    }

    score = 0

    # Header Analysis
    headers = "\n".join(
        [f"{k}: {v}" for k, v in msg.items()]
    ).lower()

    print("\n📧 EMAIL PHISHING ANALYSIS")
    print("-" * 70)
    print("🔍 Header Analysis")

    for check, points in [
        ("spf=fail", 15),
        ("dkim=fail", 15),
        ("dmarc=fail", 20)
    ]:
        key = check.split("=")[0].upper()
        if check in headers:
            report["header_analysis"][key] = "FAIL"
            score += points
            print(f"• {key} : FAIL")
        else:
            report["header_analysis"][key] = "PASS"
            print(f"• {key} : PASS")

    # Body & Attachments
    body = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))

            if ctype == "text/plain" and not body:
                body = part.get_content()

            if "attachment" in disp.lower() and part.get_filename():
                attachments.append(part.get_filename())
    else:
        body = msg.get_content()

    # URL Analysis
    print("\n🔗 URL Analysis")
    urls = re.findall(r"https?://[^\s]+", body)
    if urls:
        for u in urls:
            link_report = analyze_link(u)
            score += link_report["risk_score"]
            report["link_analysis"].append(link_report)
    else:
        print("• No URLs found")

    # Content Analysis
    print("\n📝 Content Analysis")
    keywords = [k for k in PHISHING_KEYWORDS if k in body.lower()]
    report["content_analysis"]["matched_keywords"] = keywords

    if keywords:
        print(f"• Phishing Keywords: {', '.join(keywords)}")
        score += len(keywords) * 3
    else:
        print("• No phishing keywords detected")

    # Attachment Analysis
    print("\n📎 Attachment Analysis")
    if attachments:
        for f in attachments:
            issues = []
            if f.lower().endswith(tuple(DANGEROUS_EXT)):
                issues.append("Dangerous file type")
                score += 20
            if f.lower().endswith(tuple(MACRO_EXT)):
                issues.append("Macro-enabled document")
                score += 25
            if re.search(r"\.\w+\.\w+$", f):
                issues.append("Double extension")
                score += 15

            print(f"• {f}: {', '.join(issues) if issues else 'No immediate threat'}")
            report["attachment_analysis"].append({
                "file": f,
                "issues": issues
            })
    else:
        print("• No attachments found")

    # Final Verdict
    report["final_score"] = score
    report["risk_level"] = risk_level(score)

    print("\n📊 FINAL EMAIL VERDICT")
    print("-" * 70)
    print(f"Total Risk Score : {score}")
    print(f"Risk Level       : {risk_level(score)}")
    print("-" * 70)

    return report

# =========================================================
# Main Program
# =========================================================

def main():
    print("\n" + "=" * 75)
    print(f"🛡️  {PROJECT_NAME}")
    print(f"👨‍💻 Developed By: {DEVELOPER}")
    print("=" * 75)

    print("1️⃣  Phishing Link Detection")
    print("2️⃣  Email Phishing Detection (.eml file)")

    choice = input("\nSelect option (1/2): ")

    output = {
        "project": PROJECT_NAME,
        "developer": DEVELOPER,
        "timestamp": str(datetime.now())
    }

    if choice == "1":
        url = input("\nEnter URL to analyze: ")
        output["result"] = analyze_link(url)

    elif choice == "2":
        path = input("\nEnter .eml file path: ")
        output["result"] = analyze_eml(path)

    else:
        print("❌ Invalid option selected")
        return

    filename = next_output_file()
    with open(filename, "w") as f:
        json.dump(output, f, indent=4)

    print("\n✅ Analysis Completed Successfully")
    print(f"📄 JSON report saved as: {filename}")
    print("=" * 75)

if __name__ == "__main__":
    main()
