# ICE INSTITUTE — INSTRUCTOR OPERATIONS & DEPLOYMENT GUIDE

```
  ██╗███╗   ██╗███████╗████████╗██████╗ ██╗   ██╗ ██████╗████████╗ ██████╗ ██████╗ 
  ██║████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗
  ██║██╔██╗ ██║███████╗   ██║   ██████╔╝██║   ██║██║        ██║   ██║   ██║██████╔╝
  ██║██║╚██╗██║╚════██║   ██║   ██╔══██╗██║   ██║██║        ██║   ██║   ██║██╔══██╗
  ██║██║ ╚████║███████║   ██║   ██║  ██║╚██████╔╝╚██████╗   ██║   ╚██████╔╝██║  ██║
  ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝  ╚═════╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
```

**Document Version:** 1.0.0  
**Target Platform:** Kali Linux 2024.x+ / Debian 12+  
**Audience:** Cybersecurity Instructors, Lab Engineers, Teaching Assistants  

---

## 1. Pedagogical Overview

The **ICE Institute Footprinting & Reconnaissance Lab** is an interactive, defensive-oriented learning environment designed to teach students the fundamentals of non-destructive Open Source Intelligence (OSINT) and passive perimeter footprinting.

### Core Learning Objectives
1. **Scope and Authorization Discipline:** Instill the ethical requirement that penetration testers never operate outside documented legal scope.
2. **DNS Architecture Analysis:** Decouple IP resolution, authoritative nameserver delegation, mail routing (MX), and SPF defensive records.
3. **Registry Intelligence:** Query WHOIS and RDAP databases while understanding GDPR redaction, domain lifecycle, and expiration risk.
4. **Transport Layer & Security Headers:** Audit HTTP redirect hops, web server exposure, and defensive browser security headers (HSTS, CSP, X-Frame-Options, etc.).
5. **Advisory Crawler Directives:** Parse `robots.txt` and `sitemap.xml` to locate disclosed endpoints while recognizing that advisory files are not access controls.
6. **Cryptographic Identity & SANs:** Extract X.509 certificate metadata and use Subject Alternative Names (SANs) for passive attack surface discovery.
7. **Certificate Transparency Logs:** Utilize public append-only CT logs (`crt.sh`) for 100% out-of-band asset discovery.
8. **Passive Technology Fingerprinting:** Correlate public HTTP headers, cookies, and HTML structures to identify CMS, web servers, and client frameworks.
9. **Fact vs. Inference Synthesis:** Train students to rigorously distinguish verified wire data from probabilistic inferences.

---

## 2. Lab Deployment on Kali Linux

### Prerequisites
The lab is engineered to run out-of-the-box on Kali Linux with Python 3.8+ and standard security packages.

```bash
# Update package repositories
sudo apt update

# Install standard networking utilities
sudo apt install -y python3 python3-pip dnsutils whois curl openssl git
```

### Deploying the Repository
```bash
git clone <repository-url> ice-footprinting-lab
cd ice-footprinting-lab
chmod +x run_lab.sh run_tests.sh
```

### Running the Test Suite
Ensure the environment passes all automated security and scope tests:
```bash
./run_tests.sh
```

---

## 3. How to Manage Approved Targets

The lab enforces a **strict two-tier configuration model** that guarantees students cannot probe unauthorized domains.

### Step 1: Add or Remove Domain from Allowlist
Open `config/settings.json` and edit the `"allowlist"` array:

```json
{
  "lab_name": "ICE INSTITUTE — FOOTPRINTING LAB",
  "allowlist": [
    "fortunityacademy.com",
    "growbrite.in",
    "jamaliunited.com",
    "asquareclasses.com",
    "iceinstitute.in"
  ]
}
```

### Step 2: Create Target Scope Definition
For every domain in the allowlist, create a corresponding file:  
`config/targets/<domain-name>.json`

Example (`config/targets/newtarget.org.json`):
```json
{
  "domain": "newtarget.org",
  "target_name": "New Target Organization",
  "authorization_status": "Authorized Educational Target",
  "scope_reference": "ICE-SCOPE-2026-NT06",
  "testing_window": {
    "start_time": "00:00:00Z",
    "end_time": "23:59:59Z",
    "timezone": "UTC"
  },
  "approved_hostnames": [
    "newtarget.org",
    "www.newtarget.org"
  ],
  "excluded_hosts": [
    "admin.newtarget.org",
    "internal.newtarget.org",
    "portal.newtarget.org"
  ],
  "permitted_activities": [
    "dns_recon",
    "whois_rdap",
    "http_headers",
    "robots_sitemap",
    "tls_cert",
    "crt_sh",
    "tech_detect",
    "subdomain_passive",
    "baseline_recon"
  ],
  "prohibited_activities": [
    "active_subdomain_bruteforce",
    "port_scanning",
    "vulnerability_exploitation",
    "credential_attacks",
    "dos_load_testing",
    "directory_bruteforce"
  ],
  "request_limits": {
    "max_requests_per_minute": 30,
    "max_concurrent_connections": 2,
    "request_delay_seconds": 1.0,
    "timeout_seconds": 12
  },
  "notes": "Authorized educational target for passive reconnaissance."
}
```

---

## 4. Grading and Evaluation Workflow

1. **Student Submission Package:**
   - Completed `student_challenges/WORKBOOK.md`
   - Generated Markdown report from `reports/footprinting-report-<domain>-<timestamp>.md`
   - Raw evidence folder: `evidence/<domain>/<timestamp>/`
2. **Review with Scoring Rubric:**
   - Use `student_challenges/RUBRIC.md` for standard 100-point criteria.
   - Use `student_challenges/INSTRUCTOR_ANSWER_KEY_TEMPLATE.md` to run live validation commands.
3. **Verify Evidence Artifacts:**
   Inspect the student's `manifest.json` in their evidence directory:
   ```bash
   cat evidence/<target>/<timestamp>/manifest.json | jq .
   ```
   Check that `dns_recon_raw.txt`, `http_headers_raw.txt`, `whois_rdap_raw.txt`, etc., contain genuine query transcripts matching the student's claims.

---

## 5. Security & Isolation Verification

- **Shell Injection Resistance:** Target domain inputs are passed through strict regex (`^[a-zA-Z0-9-.]+$`) and executed using subprocess argument arrays (`shell=False`).
- **No Wildcard Scanning:** The CLI enforces that a student must select exactly one target before the activity menu unlocks.
- **Fail-Safe Output Limits:** Subprocess stdout and HTTP responses are capped (max 1 MB) to avoid terminal freezing or memory exhaustion.
