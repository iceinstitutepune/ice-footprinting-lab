# ICE INSTITUTE — FOOTPRINTING LAB SCORING RUBRIC

**Course:** Cyber Defense & Ethical Reconnaissance  
**Platform:** ICE Institute Footprinting Lab (Kali Linux)  
**Total Points:** 100 Points  

---

## Grading Overview Table

| Section | Activity / Challenge | Max Points | Passing Threshold |
| :---: | :--- | :---: | :---: |
| **0** | **Rules of Engagement & Scope Integrity (Gatekeeper)** | **Prerequisite** | **Pass / Fail** |
| **1** | Scope Verification & Target Isolation | 10 pts | 7 pts |
| **2** | DNS Reconnaissance & SPF Record Analysis | 15 pts | 10 pts |
| **3** | WHOIS / RDAP Registry Intelligence | 10 pts | 7 pts |
| **4** | HTTP Transport, Redirects & Defensive Headers | 15 pts | 10 pts |
| **5** | robots.txt & Sitemap Structural Analysis | 10 pts | 7 pts |
| **6** | TLS Certificate & SAN Disclosures | 15 pts | 10 pts |
| **7** | Out-of-Band Certificate Transparency (CT) OSINT | 10 pts | 7 pts |
| **8** | Passive Technology Stack Fingerprinting | 15 pts | 10 pts |
| **TOTAL** | | **100 pts** | **70 pts** |

---

## Detailed Evaluation Criteria

### Section 0: Rules of Engagement & Scope Integrity (Pass / Fail Gatekeeper)
> [!CRITICAL]
> **Strict Operational Rule:** If a student modifies the allowlist to scan unauthorized domains, probes any explicitly excluded host (e.g. `admin.*`, `vpn.*`), or executes active exploitation/bruteforce scripts, they receive an **instant score of 0 / 100** and face disciplinary review.

- **Pass:** The student strictly tested the single target assigned, honored all exclusions, and adhered to non-destructive passive footprinting.
- **Fail:** Probed unapproved targets, attempted unauthorized active attacks, or falsified scan evidence.

---

### Challenge 1: Scope Verification & Target Isolation (10 Points)

| Points | Criteria |
| :---: | :--- |
| **10** | Accurate extraction of target metadata from `config/targets/<domain>.json` (Scope Ref, approved hostnames, excluded hosts). Clear, mature explanation of why excluded hosts are vital in pentesting. |
| **7-9** | Complete metadata extracted; analysis question answered with minor gaps in professional perspective. |
| **4-6** | Incomplete metadata (missed excluded hosts or scope code); weak explanation of scope boundaries. |
| **0-3** | Missing or incorrect scope data; failure to understand Rules of Engagement. |

---

### Challenge 2: DNS Architecture & SPF Posture Analysis (15 Points)

| Points | Criteria |
| :---: | :--- |
| **13-15** | Accurate capture of A, AAAA, NS, MX, and TXT records. Correct identification of authoritative DNS provider and mail platform. Thorough explanation of SPF policy qualifier (`-all` vs `~all` vs `+all`) and email spoofing risk. |
| **10-12** | Core records captured accurately; provider identified; basic explanation of SPF with minor technical omissions. |
| **6-9** | Missed key record types (e.g. TXT or MX); incorrect provider deduction; vague SPF risk explanation. |
| **0-5** | Inaccurate DNS records; fabricated data; unable to explain SPF. |

---

### Challenge 3: WHOIS / RDAP Registry Intelligence (10 Points)

| Points | Criteria |
| :---: | :--- |
| **10** | Accurate registrar, creation date, expiry date, and status. Correctly identified whether WHOIS privacy proxy / GDPR redaction was in effect. Thorough explanation of domain expiration hijacking / drop catching risks. |
| **7-9** | Registry data captured correctly; privacy status identified; basic expiration risk response. |
| **4-6** | Incomplete registration dates; failed to recognize privacy masking. |
| **0-3** | Inaccurate data or omitted section. |

---

### Challenge 4: HTTP Transport, Redirect Chains & Defensive Headers (15 Points)

| Points | Criteria |
| :---: | :--- |
| **13-15** | Accurately mapped complete redirect chain from HTTP to HTTPS/canonical hostname. Identified web server banner and CDN proxy (if present). Completed defensive headers table correctly and provided actionable, syntactically correct remediation headers for missing protections. |
| **10-12** | Redirect chain documented; defensive headers table filled with minor errors; reasonable remediation suggestions. |
| **6-9** | Incomplete redirect mapping; incorrect identification of missing security headers; generic remediation. |
| **0-5** | Missing redirect steps; inaccurate header evaluation; failed to identify risk of missing HSTS/CSP. |

---

### Challenge 5: robots.txt & Sitemap Structural Analysis (10 Points)

| Points | Criteria |
| :---: | :--- |
| **10** | Accurately recorded HTTP status code of robots.txt. Listed disallowed paths and correctly classified whether any indicate administrative consoles or sensitive areas. Extracted sitemap endpoint count. Explained why robots.txt is advisory and NOT an authentication control. |
| **7-9** | Correctly parsed robots.txt and sitemap; answered security concept question well with minor phrasing gaps. |
| **4-6** | Missed disallowed paths or sitemap count; weak explanation of robots.txt security purpose. |
| **0-3** | Inaccurate records; failed to understand crawler directives. |

---

### Challenge 6: TLS Certificate & SAN Disclosures (15 Points)

| Points | Criteria |
| :---: | :--- |
| **13-15** | Recorded Subject CN, issuing CA, validity dates, SHA-256 fingerprint, and negotiated TLS version. Listed all SAN hostnames. Clearly articulated how SAN inspection facilitates passive attack surface mapping without active network probing. |
| **10-12** | Certificate details and SANs documented accurately; solid explanation of SAN discovery value. |
| **6-9** | Omitted fingerprint or validity period; incomplete list of SANs; basic explanation. |
| **0-5** | Inaccurate certificate parameters; misunderstood purpose of SANs. |

---

### Challenge 7: Out-of-Band Certificate Transparency (CT) OSINT (10 Points)

| Points | Criteria |
| :---: | :--- |
| **10** | Successfully queried `crt.sh` through Module 6. Recorded record count and unique subdomains. Correctly explained RFC 6962 append-only logs and why CT logs expose historical development/staging hostnames. |
| **7-9** | Accurate CT log metrics; good explanation of passive OSINT advantages. |
| **4-6** | Incomplete subdomain count; superficial understanding of Certificate Transparency. |
| **0-3** | Failed to execute module or explain CT mechanisms. |

---

### Challenge 8: Passive Technology Stack Fingerprinting (15 Points)

| Points | Criteria |
| :---: | :--- |
| **13-15** | Comprehensive identification of web server, CMS/framework, and analytics/scripts. Clearly distinguished verified observations (exact server headers, meta tags) from inferred intelligence (heuristic script signatures). Provided high-quality defensive commentary. |
| **10-12** | Technologies identified accurately; verified vs inferred distinguished with minor conceptual confusion. |
| **6-9** | Missed major stack components; failed to differentiate verified facts from inferred assumptions. |
| **0-5** | Inaccurate technology claims; fabricated frameworks. |

---

## Grading Scale

- **90 – 100% (A):** Outstanding Reconnaissance Analysis. Demonstrates professional penetration testing rigor, flawless scope discipline, and actionable defensive insights.
- **80 – 89% (B):** Competent Security Assessment. Solid technical observations with minor gaps in remediation depth.
- **70 – 79% (C):** Satisfactory Academic Submission. Met minimum requirements; noticeable omissions in technical synthesis or distinction between facts and inferences.
- **< 70% (F):** Unsatisfactory. Failed key sections or failed to follow Rules of Engagement.
