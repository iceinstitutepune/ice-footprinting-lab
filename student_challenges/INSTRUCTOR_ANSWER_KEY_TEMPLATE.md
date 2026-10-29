# ICE INSTITUTE — INSTRUCTOR ANSWER KEY & EVALUATION TEMPLATE

```
  ██╗███╗   ██╗███████╗████████╗██████╗ ██╗   ██╗ ██████╗████████╗ ██████╗ ██████╗ 
  ██║████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗
  ██║██╔██╗ ██║███████╗   ██║   ██████╔╝██║   ██║██║        ██║   ██║   ██║██████╔╝
  ██║██║╚██╗██║╚════██║   ██║   ██╔══██╗██║   ██║██║        ██║   ██║   ██║██╔══██╗
  ██║██║ ╚████║███████║   ██║   ██║  ██║╚██████╔╝╚██████╗   ██║   ╚██████╔╝██║  ██║
  ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝  ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
```

**Confidential Document — For Authorized ICE Institute Faculty & Evaluators Only**

---

## 1. Dynamic Evaluation Methodology

> [!IMPORTANT]
> **Live Target Variability:** The authorized targets are real web properties. DNS records, TLS certificates, IP addresses, server headers, and certificate transparency entries change over time due to normal operational updates, renewals, and cloud migrations.
>
> **Evaluator Rule:** Do **not** expect static, hardcoded answers. Grade students based on **factual correspondence with live observations**, the **integrity of saved raw evidence**, and the **soundness of their technical interpretation**.

### Evaluator Rapid Verification Commands

Run these fast benchmark commands from Kali Linux to independently verify what a student should have observed:

```bash
# 1. Verify DNS records
dig +noall +answer <target-domain> ANY
dig +noall +answer <target-domain> TXT
dig +noall +answer <target-domain> MX

# 2. Verify WHOIS & Registration
whois <target-domain> | grep -Ei "registrar|creation date|expiry date|status"

# 3. Verify HTTP Redirects & Server Banner
curl -sI -L --max-redirs 5 "http://<target-domain>" | grep -Ei "HTTP/|server:|location:|x-powered-by:"

# 4. Verify robots.txt and Sitemap
curl -sI "https://<target-domain>/robots.txt"
curl -sI "https://<target-domain>/sitemap.xml"

# 5. Verify TLS Certificate & SANs
openssl s_client -connect <target-domain>:443 -servername <target-domain> </dev/null 2>/dev/null | openssl x509 -noout -text | grep -Ei "issuer|not after|DNS:"

# 6. Verify Certificate Transparency Entries
curl -s "https://crt.sh/?q=%.<target-domain>&output=json" | jq '.[0:5]'
```

---

## 2. Target Profile Guidelines

### A. `fortunityacademy.com`
- **Scope Reference:** `ICE-SCOPE-2026-FA01`
- **Typical Infrastructure Profile:**
  - Common DNS Providers: Cloudflare or standard registrar nameservers.
  - Typical Web Server: Cloudflare Edge proxy / LiteSpeed / Apache.
  - Typical Mail Hosting: Google Workspace or cPanel local mail.
  - Expected Disallow Paths: Standard WordPress (`/wp-admin/`, `/wp-includes/`) or LMS portal paths.
  - Excluded Hosts: `admin.fortunityacademy.com`, `portal.fortunityacademy.com`, `internal.fortunityacademy.com`, `mail.fortunityacademy.com`, `cpanel.fortunityacademy.com`.

### B. `growbrite.in`
- **Scope Reference:** `ICE-SCOPE-2026-GB02`
- **Typical Infrastructure Profile:**
  - Registry: `.in` ccTLD registry (National Internet Exchange of India - NIXI / Registry.in).
  - WHOIS Privacy: Typically masked under `.in` privacy guidelines or registrar contact privacy.
  - Excluded Hosts: `api.growbrite.in`, `staging.growbrite.in`, `internal.growbrite.in`, `cpanel.growbrite.in`, `webmail.growbrite.in`.

### C. `asquareclasses.com`
- **Scope Reference:** `ICE-SCOPE-2026-AC04`
- **Typical Infrastructure Profile:**
  - Focus: Educational training academy platform.
  - Excluded Hosts: `admin.asquareclasses.com`, `students.asquareclasses.com`, `mail.asquareclasses.com`, `cpanel.asquareclasses.com`.

### D. `iceinstitute.in`
- **Scope Reference:** `ICE-SCOPE-2026-II05`
- **Typical Infrastructure Profile:**
  - Institute Primary Portal.
  - Excluded Hosts: `lms.iceinstitute.in`, `internal.iceinstitute.in`, `portal.iceinstitute.in`, `mail.iceinstitute.in`, `cpanel.iceinstitute.in`.

### E. Custom Added Targets (Dynamic Domains)
- **Scope Reference:** `ICE-SCOPE-CUSTOM-<PREFIX>`
- **Typical Infrastructure Profile:**
  - Configured automatically upon student or instructor entry via Menu Option "Add any target domain (Custom)".
  - Runs in safe passive non-destructive mode across all 8 modules.
  - Subdomain discovery runs unrestricted without requiring pre-authorized subdomains.
  - Excluded Hosts: `lms.iceinstitute.in`, `internal.iceinstitute.in`, `portal.iceinstitute.in`, `mail.iceinstitute.in`, `cpanel.iceinstitute.in`.

---

## 3. Conceptual Questions — Benchmark Solutions

### Challenge 1: Why must excluded hosts be documented before reconnaissance?
- **Model Answer:**
  > Excluded hosts may represent third-party SaaS vendors, production databases, critical payment gateways, industrial control systems, or client infrastructure not owned by the contracting entity. Scanning them without explicit legal authorization violates the Computer Fraud and Abuse Act (CFAA) or equivalent cyber laws (e.g., India IT Act Section 43/66). Additionally, fragile production services may crash or experience denial of service under unexpected network probes.

### Challenge 2: Email Security (SPF Risk Interpretation)
- **Model Answer:**
  > - **`-all` (Hard Fail):** The domain strictly declares that only authorized servers listed in the SPF record may send email. Unauthorized senders are rejected by recipient mail servers.
  > - **`~all` (Soft Fail):** Email from unlisted senders is accepted but tagged as suspicious/spam.
  > - **Missing or `+all` (Pass All):** Represents a severe vulnerability. Any adversary anywhere on the internet can spoof emails purporting to come from `@target.com` (e.g., in spear-phishing attacks against employees or clients) and recipient mail systems will pass SPF checks.

### Challenge 3: Domain Expiration / Hijacking Risk
- **Model Answer:**
  > If an organization allows a domain registration to lapse, automated "drop-catching" bots or malicious threat actors can immediately register the expired domain. The attacker can then recreate MX records to intercept all incoming corporate emails, reset passwords on third-party services linked to company email addresses (AWS, GitHub, Google Workspace), and conduct high-credibility spear-phishing campaigns.

### Challenge 4: Missing Defensive Headers Remediation
- **Model Recommendations:**
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
  - `Content-Security-Policy: default-src 'self'; script-src 'self' ...`
  - `X-Frame-Options: SAMEORIGIN` or `DENY`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`

### Challenge 5: Why is `robots.txt` advisory and NOT access control?
- **Model Answer:**
  > `robots.txt` is an advisory protocol (Robots Exclusion Standard) parsed voluntarily by well-behaved web spiders (such as Googlebot or Bingbot). It provides zero technical enforcement: any HTTP client (curl, browser, python script, or malicious scanner) can send a direct GET request to the disallowed URI and receive the content if the web server has not configured proper authentication/authorization controls. Security by obscurity through `robots.txt` actually aids attackers by giving them a roadmap of sensitive directories.

### Challenge 6: How do TLS SANs facilitate passive asset discovery?
- **Model Answer:**
  > A single TLS certificate can cover multiple domains and subdomains via the X.509 Subject Alternative Name (SAN) extension. When a certificate is inspected, the SAN list reveals hostnames that the organization secured under the same certificate (e.g., `vpn.domain.com`, `staging.domain.com`, `api.domain.com`). This provides verified subdomain intelligence without requiring active DNS brute-forcing or port scanning.

### Challenge 7: Why do CT logs reveal historical or unresolvable hosts?
- **Model Answer:**
  > Certificate Transparency (RFC 6962) logs are append-only, publicly auditable, cryptographic ledgers. Once a Certificate Authority issues a certificate and logs it to a CT log, the entry remains permanent forever—it cannot be modified or deleted. Even if the target organization later decommissions the server, deletes the DNS record, or takes down the subdomains, the historical CT log entry persists, giving OSINT analysts visibility into legacy systems and previous naming patterns.

### Challenge 8: Distinguishing Verified Observations from Inferred Intelligence
- **Model Answer:**
  > - **Verified Observation:** Direct, factual data returned on the wire without conjecture (e.g., `Server: nginx/1.24.0` in the response header, or `<meta name="generator" content="WordPress 6.4">` in the HTML body).
  > - **Inferred Intelligence:** A probabilistic conclusion drawn from contextual signatures (e.g., inferring that the backend is PHP because session cookie `PHPSESSID` was observed, or inferring Cloudflare hosting because nameservers match `*.ns.cloudflare.com`). While highly likely, inferences require further confirmation.

---

## 4. Common Student Grading Pitfalls

1. **Confusing Inferred with Verified:** Students who claim "The site runs on WordPress because of the font style" should lose points unless they cite specific evidence (`wp-content/`, meta generator tag, or cookies).
2. **Missing Raw Evidence Files:** Ensure the student's submission points to real files generated in `evidence/<domain>/<timestamp>/`. Deduct points if evidence files are absent.
3. **Truncated Redirect Chains:** Students often report only the final landing URL (`https://www.target.com`) and omit the intermediate 301/302 redirects (`http://target.com` -> `https://target.com` -> `https://www.target.com`).
4. **Failure to Notice Excluded Hosts:** If a student attempts to probe `admin.<target>` because it was listed in a certificate SAN, remind them of Scope Rule 1 and penalize accordingly.
