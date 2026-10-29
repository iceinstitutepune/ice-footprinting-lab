# ICE INSTITUTE — FOOTPRINTING & RECONNAISSANCE STUDENT WORKBOOK

```
  ███████╗████████╗██╗   ██╗██████╗ ███████╗███╗   ██╗████████╗    ██╗      █████╗ ██████╗ 
  ██╔════╝╚══██╔══╝██║   ██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝    ██║     ██╔══██╗██╔══██╗
  ███████╗   ██║   ██║   ██║██║  ██║█████╗  ██╔██╗ ██║   ██║       ██║     ███████║██████╔╝
  ╚════██║   ██║   ██║   ██║██║  ██║██╔══╝  ██║╚██╗██║   ██║       ██║     ██╔══██║██╔══██╗
  ███████║   ██║   ╚██████╔╝██████╔╝███████╗██║ ╚████║   ██║       ███████╗██║  ██║██████╔╝
  ╚══════╝   ╚═╝    ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝       ╚══════╝╚═╝  ╚═╝╚═════╝ 
```

**Student Name:** __________________________________  
**Student ID:** ____________________________________  
**Assigned Target Domain:** ________________________  
**Date of Engagement (UTC):** ______________________  
**Score / Grade:** ________ / 100  

---

## Instructions for Students

1. Launch the lab in Kali Linux: `./run_lab.sh`.
2. Select your assigned target domain from the approved allowlist menu.
3. Complete each challenge below by executing the appropriate module, inspecting the terminal output, examining the raw saved evidence in `evidence/<target>/<timestamp>/`, and documenting your findings.
4. **Golden Rule of Engagement:** Never probe, attack, or scan any target outside of your assigned authorized domain. Testing against excluded hosts or using unauthorized active vulnerability scanners is a direct violation of the ICE Institute Code of Conduct.

---

## Challenge 1: Rules of Engagement & Scope Verification (10 Points)

Before performing any technical queries, a penetration tester must verify the authorization boundaries.

1. Locate the scope configuration file for your selected target in `config/targets/<domain>.json`.
2. Document the following authorized scope details:
   - **Target Organization Name:** _________________________________________________
   - **Scope Reference Code:** _____________________________________________________
   - **Approved Hostnames:** ________________________________________________________
   - **Explicitly Excluded Hosts:** ________________________________________________
   - **Permitted Reconnaissance Activities:** _______________________________________
3. *Analysis Question:* Why is it critical in a professional penetration test to have explicitly excluded hosts documented before reconnaissance begins?
   
   > **Answer:**
   > 
   > 

---

## Challenge 2: DNS Architecture & SPF Posture Analysis (15 Points)

Execute **Option 1: DNS reconnaissance** for your selected domain.

1. Record the discovered resource records:
   - **IPv4 (A) Record(s):** _______________________________________________________
   - **IPv6 (AAAA) Record(s):** _____________________________________________________
   - **Authoritative Nameservers (NS):** ___________________________________________
   - **Mail Exchange (MX) Server(s) and Priority:** ________________________________
2. **DNS Provider Identification:** Based on the nameservers, who is the DNS hosting provider (e.g., Cloudflare, Route53, GoDaddy, Hostinger)?
   
   > **Provider Identified:** ______________________________________________________  
   > *Confidence:* [ ] Verified Observation  [ ] Inferred Intelligence

3. **Email Security (SPF Analysis):**
   - Quote the full SPF TXT record: `v=spf1 ...` ____________________________________
   - Does the SPF record end in `-all` (Hard Fail), `~all` (Soft Fail), `?all` (Neutral), or `+all` (Pass All)?
   - Explain what security risks an attacker could exploit if a domain has missing SPF or uses `+all`:
   
   > **Answer:**
   > 
   > 

---

## Challenge 3: WHOIS / RDAP Registry Intelligence & Expiry Risk (10 Points)

Execute **Option 2: WHOIS / RDAP information**.

1. Document the registration parameters:
   - **Domain Registrar:** _________________________________________________________
   - **Creation / Registration Date:** _____________________________________________
   - **Registry Expiry Date:** _____________________________________________________
   - **Days Remaining Until Expiration:** __________________________________________
2. **Privacy Assessment:**
   - Are the registrant contact details visible or masked by a privacy proxy / GDPR redaction?
   - What privacy service (or redaction note) is present in the raw output?
3. *Operational Risk Question:* What security threat arises if a company fails to renew an expiring domain name on time?
   
   > **Answer:**
   > 
   > 

---

## Challenge 4: HTTP Transport, Redirect Chains & Defensive Headers Audit (15 Points)

Execute **Option 3: HTTP headers and redirects**.

1. **Redirect Mapping:**
   - Initial URL queried: `http://<domain>`
   - Document the complete redirect chain (e.g., `http://domain` -> `https://domain` -> `https://www.domain`):
     
     > Hop 1: ____________________________________________________________________  
     > Hop 2: ____________________________________________________________________  
     > Final Landing URL: ________________________________________________________

2. **Web Server Banner Disclosure:**
   - What value is reported in the `Server:` response header? ________________________
   - Is an `X-Powered-By:` header exposed? _________________________________________
3. **Defensive Security Headers Audit:**
   Fill in the table below based on your target's headers:

   | Defensive Security Header | Present? (Yes / No) | Header Value Observed | Purpose / Defense |
   | :--- | :--- | :--- | :--- |
   | `Strict-Transport-Security` | | | Mitigates SSL stripping / MitM |
   | `Content-Security-Policy` | | | Mitigates XSS / data injection |
   | `X-Frame-Options` | | | Mitigates Clickjacking |
   | `X-Content-Type-Options` | | | Prevents MIME sniffing |
   | `Referrer-Policy` | | | Controls referrer leakage |

4. *Remediation Recommendation:* For any header marked "No", write the recommended header value the engineering team should deploy.
   
   > **Answer:**
   > 
   > 

---

## Challenge 5: Public Web Directives (`robots.txt` & `sitemap.xml`) (10 Points)

Execute **Option 4: robots.txt and sitemap analysis**.

1. Did the target have an active `robots.txt` file (HTTP 200)? [ ] Yes  [ ] No
2. List up to 5 paths disallowed in `robots.txt`:
   - Disallow 1: _________________________________________________________________
   - Disallow 2: _________________________________________________________________
   - Disallow 3: _________________________________________________________________
   - Disallow 4: _________________________________________________________________
   - Disallow 5: _________________________________________________________________
3. Were any disallowed paths indicative of administrative consoles, logins, or sensitive areas?
4. How many indexed URLs were discovered in `sitemap.xml`? _________________________
5. *Security Concept:* Why is `robots.txt` considered an advisory guide rather than an access control mechanism?
   
   > **Answer:**
   > 
   > 

---

## Challenge 6: Cryptographic Identity & SAN Exposure (15 Points)

Execute **Option 5: TLS certificate analysis**.

1. Document the certificate identity:
   - **Subject Common Name (CN):** _________________________________________________
   - **Certificate Authority Issuer:** _____________________________________________
   - **Signature Algorithm:** ______________________________________________________
   - **SHA-256 Fingerprint:** ______________________________________________________
2. **Subject Alternative Names (SANs):**
   - List all hostnames bound to this certificate:
     _____________________________________________________________________________
3. *Reconnaissance Value:* Explain how inspecting TLS SANs helps an ethical hacker discover subdomains and infrastructure assets without performing active network scanning.
   
   > **Answer:**
   > 
   > 

---

## Challenge 7: Out-of-Band OSINT via Certificate Transparency (10 Points)

Execute **Option 6: Public certificate-transparency information**.

1. **Query Metrics:**
   - Total CT records retrieved from `crt.sh`: ___________________________________
   - Number of unique subdomains identified: ______________________________________
2. List 3 historical or active subdomains discovered via CT logs:
   - Host 1: _____________________________________________________________________
   - Host 2: _____________________________________________________________________
   - Host 3: _____________________________________________________________________
3. *OSINT Reflection:* Why can Certificate Transparency logs reveal historical or internal development domains that are no longer resolvable in public DNS?
   
   > **Answer:**
   > 
   > 

---

## Challenge 8: Passive Technology Stack Fingerprinting (15 Points)

Execute **Option 7: Website technology identification**.

1. Compile the detected technology stack:
   - **CMS or Site Builder:** ____________________________________________________
   - **Frontend Framework / Libraries:** _________________________________________
   - **Analytics & Third-Party Trackers:** _______________________________________
   - **CDN / Cloud Protection Provider:** ________________________________________
2. **Verified vs. Inferred:**
   - Give one example of a **verified observation** from your scan:
     _____________________________________________________________________________
   - Give one example of an **inferred observation** and explain why it is inferred:
     _____________________________________________________________________________

---

## Submission Checklist

- [ ] Completed all 8 Challenge sections above.
- [ ] Generated consolidated report via **Option 9: Run baseline reconnaissance**.
- [ ] Attached or referenced the markdown report file from `reports/`.
- [ ] Confirmed that all evidence files in `evidence/<domain>/<timestamp>/` are present and unmodified.
