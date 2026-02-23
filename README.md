<div align="center">

# 🛡️ Project 03 — Security Monitoring & Incident Response

![Security](https://img.shields.io/badge/Domain-Cybersecurity-red?style=for-the-badge&logo=shield&logoColor=white)
![SOC](https://img.shields.io/badge/Team-SOC%20Blue%20Team-blue?style=for-the-badge&logo=azure-devops&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.x-yellow?style=for-the-badge&logo=python&logoColor=white)
![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-orange?style=for-the-badge&logoColor=white)
![Target](https://img.shields.io/badge/Target-testphp.vulnweb.com-darkred?style=for-the-badge&logo=acm&logoColor=white)

> **Advanced Industry-Grade | Feb 19 – 28, 2024**  
> Giving students exposure to real-world security operations (SOC / Blue Team) — the way incidents are handled in companies.

</div>

---

## 📁 Project Files

| File | Type | Description |
|------|------|-------------|
| `detection_logic_vulnweb.py` | 🐍 Python | Automated detection engine — 5 rules, real attack patterns |
| `Deliverable1_Detection_Logic_VulnWeb.docx` | 📄 Word | Detection rules explained with MITRE mapping |
| `Deliverable2_Incident_Scenarios_VulnWeb.docx` | 📄 Word | 3 real attack scenarios with response playbooks |
| `Deliverable3_Future_Improvements_VulnWeb.docx` | 📄 Word | Improvement roadmap & priority matrix |

---

## 🔍 Understanding the Project

This project simulates a **real-world SOC (Security Operations Center)** investigation against `http://testphp.vulnweb.com/` — an **intentionally vulnerable PHP web application** built by Acunetix for security training purposes.

### 🎯 Target Application
```
URL    : http://testphp.vulnweb.com/
App    : Acunetix Art — Deliberately Vulnerable PHP Store
Stack  : PHP 5.6.40 / MySQL 8.0.22 / nginx 1.19.0 / Linux
Purpose: Security testing and education platform
```

### 🧠 What Was Done

The project covers the **complete SOC workflow** — from detecting an attack in logs, to classifying the incident, to responding and documenting it.

```
LOGS → DETECTION ENGINE → ALERTS → CLASSIFICATION → RESPONSE → DOCUMENTATION
```

---

## 📖 Reading the Files — Section by Section

### 🐍 `detection_logic_vulnweb.py`
> **Read this first** — it's the technical engine behind everything.

This Python script simulates a **SOC Detection Engine**. It processes web server log entries and applies 5 detection rules to generate prioritized security alerts.

**How to run it:**
```bash
python3 detection_logic_vulnweb.py
```

**What it outputs:**
```
SOC DETECTION ENGINE — testphp.vulnweb.com Assessment
[!] 6 UNIQUE ALERT TYPE(S) — 18 total events

ALERT #1 — SQL_INJECTION       | CRITICAL | T1190
ALERT #2 — BRUTE_FORCE         | CRITICAL | T1110
ALERT #3 — CROSS_SITE_SCRIPTING| HIGH     | T1059.007
ALERT #4 — SENSITIVE_PATH_ACCESS| HIGH    | T1083
ALERT #5 — CSRF_ATTEMPT        | MEDIUM   | T1185
```

**The 5 Detection Rules:**

| # | Rule | Trigger | Severity | MITRE |
|---|------|---------|----------|-------|
| 1 | SQL Injection | SQLi patterns in URL/POST (`'`, `UNION SELECT`, `ORDER BY`) | 🔴 CRITICAL | T1190 |
| 2 | XSS | Script tags / event handlers in input fields | 🟠 HIGH | T1059.007 |
| 3 | Brute Force | 5+ failed logins from same IP in 60 seconds | 🟠 HIGH → 🔴 CRITICAL | T1110 |
| 4 | Sensitive Path Access | HTTP 200 on `/admin/`, `/phpinfo.php`, `/index.zip` | 🟠 HIGH | T1083 |
| 5 | CSRF | POST from external/mismatched Referer header | 🟡 MEDIUM | T1185 |

---

### 📄 `Deliverable 1` — Detection Logic & Explanation

**What to read:** Open this to understand *why* each vulnerability was detected and *how* the detection logic works.

**Structure:**
- **Section 1 — Target Overview:** Tech stack, assessment type, scope
- **Section 2 — Vulnerabilities Identified:** Deep dive into each of the 5 rules
  - What the vulnerable endpoints are (real URLs on the site)
  - What payloads were used (real SQLi, XSS, brute force patterns)
  - Step-by-step detection logic explanation
  - Why it matters (business/security impact)
- **Section 3 — Alert Severity Table:** SLA response times for Critical/High/Medium/Low

**Key Findings Documented:**
```
✅ SQLi on /listproducts.php?cat=  →  11-column UNION SELECT → DB dump (passwords + credit cards)
✅ Stored XSS on /guestbook.php   →  Cookie theft for ALL visitors
✅ /index.zip publicly accessible  →  Full PHP source code downloadable
✅ /admin/ with NO authentication  →  Admin panel open to anyone
✅ login.php has NO rate limiting  →  Unlimited brute force allowed
```

---

### 📄 `Deliverable 2` — Incident Scenarios & Response Steps

**What to read:** This is your **incident response playbook** — 3 realistic attack stories with step-by-step SOC response procedures.

**Follows NIST SP 800-61 lifecycle:**
```
Preparation → Detection → Containment → Eradication → Recovery → Post-Incident
```

**Scenario 1 — SQL Injection + Database Dump** `INC-2024-001` 🔴 CRITICAL
```
Attacker uses sqlmap on /listproducts.php
→ Confirms 11-column structure via ORDER BY
→ Extracts DB name (acuart), version, user via UNION SELECT
→ Dumps usernames, passwords, credit card numbers from users table
→ Response: Block IP → Patch queries → Rotate DB credentials → Notify users
```

**Scenario 2 — Stored XSS + Session Hijacking** `INC-2024-002` 🟠 HIGH
```
Attacker injects cookie-stealing JavaScript into /guestbook.php
→ Every visitor executes the payload automatically
→ Session cookies forwarded to attacker's server
→ Attacker hijacks any authenticated session
→ Response: Delete guestbook entries → Invalidate all sessions → Add CSP header
```

**Scenario 3 — Directory Enumeration + Source Code Exposure** `INC-2024-003` 🟠 HIGH
```
Attacker runs DirBuster → finds 5 sensitive paths all returning HTTP 200
→ Downloads /index.zip → gets full source code + hardcoded DB credentials
→ Accesses /secured/phpinfo.php → full server configuration exposed
→ Enters /admin/ with no password required
→ Response: Block IP → Remove files → Rotate all credentials → Fix access controls
```

Each scenario has **15 response steps** covering detection, containment, investigation, eradication, recovery, and lessons learned.

---

### 📄 `Deliverable 3` — Future Improvement Scope

**What to read:** This is the **strategic roadmap** for improving the application's security posture.

**Structure:**
- **Section 1 — Current Assessment Summary:** Risk score = CRITICAL (all OWASP Top 10 present)
- **Section 2 — Immediate Fixes (Priority 1):** Must be done before going live
- **Section 3 — Medium-Term Improvements (Priority 2):** WAF, CSRF tokens, PHP upgrade
- **Section 4 — Long-Term SOC Improvements (Priority 3):** SIEM, automated scanning, developer training
- **Section 5 — Priority Matrix Table:** 10 improvements ranked by priority, effort, and risk reduction

**Top Immediate Fixes:**
```python
# BEFORE (vulnerable):
$sql = "SELECT * FROM products WHERE cat='" . $_GET['cat'] . "'";

# AFTER (secure):
$stmt = $pdo->prepare('SELECT * FROM products WHERE cat=?');
$stmt->execute([$_GET['cat']]);
```

```php
// XSS fix:
echo htmlspecialchars($user_input, ENT_QUOTES, 'UTF-8');

// Session security:
session_set_cookie_params(['httponly'=>true, 'secure'=>true, 'samesite'=>'Strict']);
```

---

## 🗂️ Core Scope Coverage

| Scope Item | Covered In | Status |
|-----------|-----------|--------|
| ✅ Activity & Log Analysis | `detection_logic_vulnweb.py` | Complete |
| ✅ Suspicious Behavior Detection Logic | Deliverable 1 | Complete |
| ✅ Incident Classification & Response | Deliverable 2 | Complete |
| ✅ Alert & Response Workflow | Deliverable 1 + 2 | Complete |

## 📦 Deliverables Checklist

| Deliverable | File | Status |
|------------|------|--------|
| ✅ Detection Logic & Explanation | Deliverable 1 | Complete |
| ✅ Incident Scenarios & Response Steps | Deliverable 2 | Complete |
| ✅ Future Improvement Scope Doc | Deliverable 3 | Complete |

---

## 🛠️ Tools & Technologies Used

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![SQLmap](https://img.shields.io/badge/SQLmap-Detection-red?style=flat-square)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-blue?style=flat-square)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-orange?style=flat-square)
![NIST](https://img.shields.io/badge/NIST-SP%20800--61-green?style=flat-square)
![Acunetix](https://img.shields.io/badge/Target-Acunetix%20VulnWeb-darkred?style=flat-square)

| Tool / Framework | Purpose |
|-----------------|---------|
| Python 3.x | Detection engine scripting |
| MITRE ATT&CK | Threat classification framework |
| NIST SP 800-61 | Incident response lifecycle |
| OWASP Top 10 | Vulnerability classification |
| sqlmap | SQL injection testing (simulated in logs) |
| DirBuster | Directory enumeration (simulated in logs) |
| testphp.vulnweb.com | Target application (Acunetix) |

---

## 👤 Connect with Author

<h1 align="center"> Kaif Tarasgar </h1>
<p align="center">
<a href="https://www.linkedin.com/in/kaif-tarasgar-0b5425326/"><img src="https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white"></a>
&nbsp;<b></b>&nbsp;
<a href="https://github.com/Kaif-T-200"><img src="https://img.shields.io/badge/GitHub-100000?style=for-the-badge&logo=github&logoColor=white"></a>
&nbsp;<b></b>&nbsp;
<a href="https://x.com/Kaif_T_200"><img src="https://img.shields.io/badge/Twitter-1DA1F2?style=for-the-badge&logo=twitter&logoColor=white"></a>
&nbsp;<b></b>&nbsp;
<a href="https://kaif-t-200.github.io/Portfolio/"><img src="https://img.shields.io/badge/Portfolio-FF5722?style=for-the-badge&logo=todoist&logoColor=white"></a>
&nbsp;<b></b>&nbsp;
</p>

---

<div align="center">

**Made with ❤️ by Kaif Tarasgar**

*Project 03 — Advanced Industry-Grade | Security Monitoring & Incident Response*

</div>
