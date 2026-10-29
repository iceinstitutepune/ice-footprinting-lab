# ICE Institute — Footprinting & Reconnaissance Lab

```
  ██╗ ██████╗███████╗   ██╗███╗   ██╗███████╗████████╗██╗████████╗██╗   ██╗████████╗███████╗
  ██║██╔════╝██╔════╝   ██║████╗  ██║██╔════╝╚══██╔══╝██║╚══██╔══╝██║   ██║╚══██╔══╝██╔════╝
  ██║██║     █████╗     ██║██╔██╗ ██║███████╗   ██║   ██║   ██║   ██║   ██║   ██║   █████╗  
  ██║██║     ██╔══╝     ██║██║╚██╗██║╚════██║   ██║   ██║   ██║   ██║   ██║   ██║   ██╔══╝  
  ██║╚██████╗███████╗   ██║██║ ╚████║███████║   ██║   ██║   ██║   ╚██████╔╝   ██║   ███████╗
  ╚═╝ ╚═════╝╚══════╝   ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝   ╚═╝    ╚═════╝    ╚═╝   ╚══════╝
              FOOTPRINTING & RECONNAISSANCE LABORATORY  •  KALI LINUX EDITION
```

[![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Debian-blue.svg)](https://www.kali.org)
[![Python](https://img.shields.io/badge/Python-3.8%2B-brightgreen.svg)](https://www.python.org)
[![Security Focus](https://img.shields.io/badge/Focus-OSINT%20%26%20Footprinting-orange.svg)]()
[![Tests](https://img.shields.io/badge/Tests-23%20Passing-success.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An educational command-line reconnaissance and footprinting laboratory built for **Kali Linux** under the **ICE Institute** brand.

Designed for cybersecurity students and ethical hacking trainees, this laboratory teaches professional, non-destructive Open Source Intelligence (OSINT) and passive perimeter footprinting. It emphasizes strict scope containment, ethical rules of engagement, and separating verified wire facts from inferred intelligence.

---

## 1. Key Features

- **Configurable Target Allowlist & Dynamic Custom Targets:**
  - Pre-configured with four default educational targets:
    - `fortunityacademy.com`
    - `growbrite.in`
    - `asquareclasses.com`
    - `iceinstitute.in`
  - **Add Custom Target Domains:** Direct menu option allows students or instructors to enter any target domain, which is automatically validated and provisioned with a non-destructive scope.
- **Single-Target Enforcement:** The lab **never** automatically runs against all targets or multi-scans. The student must explicitly select exactly one target from an interactive numbered menu before the activity menu unlocks.
- **Scope & Safety Controls:** Individual scope definition files (`config/targets/<domain>.json`) specify approved hostnames, excluded hosts, permitted modules, request limits, and testing windows. Prohibited attack vectors (port scans, bruteforce, exploits) are blocked.
- **Nine Modular Reconnaissance Activities:**
  1. **DNS Reconnaissance:** Queries A, AAAA, MX, NS, TXT, SOA, CAA records; identifies authoritative DNS and mail providers; evaluates SPF policies.
  2. **WHOIS / RDAP Information:** Examines registrar metadata, registration/expiry lifecycle, and GDPR/privacy proxy masking.
  3. **HTTP Headers & Redirects:** Tracks redirect chains, web server banners, and audits six defensive security headers (HSTS, CSP, X-Frame-Options, etc.).
  4. **robots.txt & Sitemap Analysis:** Discovers advisory crawler directives, sensitive administrative endpoints, and indexed URLs.
  5. **TLS Certificate Analysis:** Inspects X.509 cert issuers, validity windows, SHA-256 fingerprints, and Subject Alternative Names (SANs).
  6. **Certificate Transparency Information:** Queries public CT logs (`crt.sh`) for out-of-band certificate issuances and subdomains.
  7. **Website Technology Identification:** Passively fingerprints web servers, CMS platforms (WordPress, Joomla, Drupal), frameworks, and analytics.
  8. **Passive Subdomain Discovery (Unrestricted OSINT):** Discovers subdomains across public CT logs, SANs, and DNS records without requiring prior authorization restrictions.
  9. **Baseline Reconnaissance:** Executes the complete suite sequentially with rate-limiting and compiles a consolidated report.
- **Evidence Management & Automated Reporting:** Raw outputs are saved per target and execution run under `evidence/<domain>/<timestamp>/`, and comprehensive markdown reports are created in `reports/footprinting-report-<domain>-<timestamp>.md`.
- **Injection-Proof Engineering:** All commands use subprocess argument arrays (`shell=False`) with input regex sanitization and output limits.

---

## 2. Directory Structure

```
ice-footprinting-lab/
├── .gitignore                          # Git exclusions (preserves evidence & reports dirs)
├── LICENSE                             # MIT License
├── README.md                           # Master project documentation
├── requirements.txt                    # Python dependencies & notes
├── run_lab.sh                          # Executable launcher for Kali Linux
├── run_tests.sh                        # Automated test runner
├── setup.py                            # Package installer
├── config/
│   ├── settings.json                   # Global allowlist, user-agent, timeouts
│   └── targets/                        # Target scope definitions
│       ├── asquareclasses.com.json
│       ├── fortunityacademy.com.json
│       ├── growbrite.in.json
│       └── iceinstitute.in.json
├── docs/
│   ├── ARCHITECTURE.md                 # System design & threat model
│   ├── INSTRUCTOR_GUIDE.md             # Operations & grading guide
│   ├── SCOPE_SPECIFICATION.md          # Scope schema & rules of engagement
│   └── STUDENT_GUIDE.md                # Student manual & walkthrough
├── evidence/                           # Saved raw tool output per session
│   └── .gitkeep
├── ice_recon/                          # Core Python engine
│   ├── __init__.py
│   ├── cli.py                          # CLI interface & interactive menus
│   ├── evidence.py                     # Artifact & manifest manager
│   ├── reporter.py                     # Markdown report generator
│   ├── scope.py                        # Allowlist & scope validator
│   ├── ui.py                           # Kali-styled terminal UI & banners
│   └── modules/                        # Reconnaissance modules
│       ├── __init__.py
│       ├── base.py                     # Base class & safe subprocess executor
│       ├── baseline.py                 # Module 9: Baseline reconnaissance suite
│       ├── crt_sh.py                   # Module 6: Certificate Transparency
│       ├── dns_recon.py                # Module 1: DNS reconnaissance
│       ├── http_headers.py             # Module 3: HTTP headers & redirects
│       ├── robots_sitemap.py           # Module 4: robots.txt & sitemap
│       ├── subdomains.py               # Module 8: Passive subdomain discovery
│       ├── tech_detect.py              # Module 7: Technology identification
│       ├── tls_cert.py                 # Module 5: TLS certificate analysis
│       └── whois_rdap.py               # Module 2: WHOIS / RDAP query
├── reports/                            # Generated markdown reports
│   └── .gitkeep
├── student_challenges/
│   ├── INSTRUCTOR_ANSWER_KEY_TEMPLATE.md # Dynamic grading guide for faculty
│   ├── RUBRIC.md                       # 100-point evaluation rubric
│   └── WORKBOOK.md                     # Student lab exercises & worksheet
└── tests/                              # Automated test suite
    ├── __init__.py
    ├── test_evidence.py                # Evidence & manifest tests
    ├── test_input_validation.py        # Shell injection & syntax tests
    ├── test_modules.py                 # Individual module unit tests
    ├── test_reporter.py                # Markdown report structure tests
    ├── test_scope.py                   # Allowlist & scope policy tests
    └── test_target_selection.py        # Menu isolation tests
```

---

## 3. Installation & Launch (Kali Linux)

### System Dependencies
The lab uses standard networking tools available in Kali Linux repositories:

```bash
sudo apt update
sudo apt install -y python3 python3-pip dnsutils whois curl openssl git
```

### Launching the Lab
Execute the launcher script:

```bash
./run_lab.sh
```

Or run via Python directly:

```bash
export PYTHONPATH=".:${PYTHONPATH}"
python3 -m ice_recon.cli
```

### Running Tests
Execute the comprehensive automated test suite (21 unit tests covering scope, injection, modules, evidence, and reports):

```bash
./run_tests.sh
```

---

## 4. How Target Selection & Menus Work

### Target Selection Menu
When launched, the student is prompted to choose exactly one target domain:

```
ICE INSTITUTE — FOOTPRINTING LAB

Select Target:
──────────────────────────────────────────────────────────────────────
  1 . fortunityacademy.com
  2 . growbrite.in
  3 . asquareclasses.com
  4 . iceinstitute.in
  5 . Add any target domain (Custom)
  0 . Exit
──────────────────────────────────────────────────────────────────────
```

### Activity Menu
After selecting a target, the module options appear:

```
 [TARGET ACTIVE]  fortunityacademy.com (Fortunity Academy)  | Scope: ICE-SCOPE-2026-FA01 | Non-Destructive Mode

Activity Menu:
──────────────────────────────────────────────────────────────────────
  1 . DNS reconnaissance
  2 . WHOIS / RDAP information
  3 . HTTP headers and redirects
  4 . robots.txt and sitemap analysis
  5 . TLS certificate analysis
  6 . Public certificate-transparency information
  7 . Website technology identification
  8 . Passive subdomain discovery (Unrestricted OSINT)
  9 . Run baseline reconnaissance for the selected domain
  10. View saved evidence and reports
  11. Change target
  0 . Exit
──────────────────────────────────────────────────────────────────────
```

- Choose **1–8** to run an individual module and inspect findings immediately.
- Choose **9** to run all modules sequentially and generate a consolidated report.
- Choose **10** to inspect past evidence directories and generated reports.
- Choose **11** to return to the target selection menu and pick a different authorized target.
- Choose **0** to exit.

---

## 5. Scope Management: Adding or Modifying Targets

Target authorization is strictly enforced through configuration files:

1. **Update the Allowlist:** Edit `config/settings.json` to add or remove domains in the `"allowlist"` array.
2. **Define the Scope File:** Create `config/targets/<domain>.json` specifying:
   - `approved_hostnames`: Specific hostnames permitted for testing.
   - `excluded_hosts`: Sensitive, internal, or third-party hostnames that are strictly off-limits (e.g. `admin.*`, `portal.*`, `cpanel.*`).
   - `permitted_activities`: Enabled modules.
   - `prohibited_activities`: Disabled attack categories (active scanning, bruteforce, exploits).
   - `request_limits`: Rate limits and timeouts.

See [docs/SCOPE_SPECIFICATION.md](docs/SCOPE_SPECIFICATION.md) for full schema details.

---

## 6. Academic Materials & Challenges

- **Student Workbook:** [`student_challenges/WORKBOOK.md`](student_challenges/WORKBOOK.md) contains 8 practical challenges mapping to each module.
- **Scoring Rubric:** [`student_challenges/RUBRIC.md`](student_challenges/RUBRIC.md) provides a structured 100-point breakdown.
- **Instructor Answer Key Template:** [`student_challenges/INSTRUCTOR_ANSWER_KEY_TEMPLATE.md`](student_challenges/INSTRUCTOR_ANSWER_KEY_TEMPLATE.md) gives dynamic validation commands and benchmark model answers.

---

## 7. Security & Compliance Guarantee

- **No Exploits or Destructive Testing:** This lab is strictly passive. It does not perform port scanning, password cracking, denial of service, or vulnerability exploitation.
- **Subprocess Safety:** Every command is executed using parameter lists (`shell=False`), preventing command injection vulnerabilities.
- **Privacy Protection:** Generated reports and evidence manifests omit API tokens, student credentials, and private identity data.
