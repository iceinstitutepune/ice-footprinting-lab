# ICE INSTITUTE — STUDENT LAB USER GUIDE

```
  ███████╗████████╗██╗   ██╗██████╗ ███████╗███╗   ██╗████████╗     ██████╗ ██╗   ██╗██╗██████╗ ███████╗
  ██╔════╝╚══██╔══╝██║   ██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝    ██╔════╝ ██║   ██║██║██╔══██╗██╔════╝
  ███████╗   ██║   ██║   ██║██║  ██║█████╗  ██╔██╗ ██║   ██║       ██║  ███╗██║   ██║██║██║  ██║█████╗  
  ╚════██║   ██║   ██║   ██║██║  ██║██╔══╝  ██║╚██╗██║   ██║       ██║   ██║██║   ██║██║██║  ██║██╔══╝  
  ███████║   ██║   ╚██████╔╝██████╔╝███████╗██║ ╚████║   ██║       ╚██████╔╝╚██████╔╝██║██████╔╝███████╗
  ╚══════╝   ╚═╝    ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝        ╚═════╝  ╚═════╝ ╚═╝╚═════╝ ╚══════╝
```

Welcome to the **ICE Institute Footprinting & Reconnaissance Laboratory**! This hands-on lab teaches you the methodologies, tools, and analytical principles professional security analysts use during the initial discovery phase of an authorized penetration testing engagement.

---

## 1. Quick Start

### Step 1: Launch the Lab
Open your Kali Linux terminal, navigate to the lab directory, and execute:

```bash
./run_lab.sh
```

### Step 2: Select Your Assigned Target
The lab presents an interactive numbered menu containing authorized target domains:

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

Enter the number corresponding to your assigned target domain.

> [!IMPORTANT]
> **Single Target Isolation:** The lab runs strictly against one selected target at a time. It will never multi-scan or probe other targets automatically.

---

## 2. Activity Menu Walkthrough

Once a target is selected, the **Activity Menu** unlocks:

| Menu Option | Module Name | Primary Tools & Methods | Evidence File |
| :---: | :--- | :--- | :--- |
| **1** | **DNS Reconnaissance** | `dig`, DNS resolvers | `dns_recon_raw.txt` |
| **2** | **WHOIS / RDAP Information** | `whois`, RDAP REST | `whois_rdap_raw.txt` |
| **3** | **HTTP Headers & Redirects** | `curl -sI -L`, HTTP engine | `http_headers_raw.txt` |
| **4** | **robots.txt & Sitemap** | HTTP GET, XML parser | `robots_sitemap_raw.txt` |
| **5** | **TLS Certificate Analysis** | `openssl s_client`, SSL socket | `tls_certificate_raw.txt` |
| **6** | **Certificate Transparency** | `crt.sh` public REST API | `crt_sh_raw.json` |
| **7** | **Technology Identification** | Header/Cookie/HTML signatures | `technology_fingerprints_raw.txt` |
| **8** | **Passive Subdomain Discovery** | Multi-source OSINT (Unrestricted) | `passive_subdomains_raw.txt` |
| **9** | **Run Baseline Reconnaissance** | Runs all 8 modules + full report | `footprinting-report-*.md` |
| **10** | **View Saved Evidence & Reports** | File browser & run manifest | Inspection table |
| **11** | **Change Target** | Clears active target & switches | Return to target menu |
| **0** | **Exit** | Closes the lab cleanly | — |

---

## 3. Interpreting Module Results

When you run an activity, the terminal displays four distinct analytical sections:

1. **Commands / Operations Executed:**
   The exact command-line calls or API methods used (e.g. `dig +noall +answer target.com A`).
2. **Verified Observations:**
   Factual data directly received over the network (e.g., DNS IP address, HTTP status code 200, Subject CN).
3. **Inferred Intelligence:**
   Analytical conclusions derived from the verified data (e.g., inferring a WordPress CMS because `/wp-content/` exists).
4. **Beginner-Friendly Explanation:**
   Educational narrative describing what the data means, why it matters, and how defenders secure it.

---

## 4. Evidence and Reports

Every time you execute an activity, raw tool output is automatically saved:
```
evidence/<domain>/<timestamp_slug>/
├── manifest.json
├── dns_recon_raw.txt
├── http_headers_raw.txt
├── whois_rdap_raw.txt
└── ...
```

When you select **Option 9 (Baseline Reconnaissance)**, the system compiles a complete Markdown report:
```
reports/footprinting-report-<domain>-<timestamp_slug>.md
```

You can inspect your past evidence runs at any time using **Option 10**.

---

## 5. Completing the Student Workbook

1. Open `student_challenges/WORKBOOK.md` in your preferred text editor or markdown viewer.
2. Complete Challenges 1 through 8 by running the corresponding lab modules.
3. Reference the exact filenames and paths from your `evidence/` directory.
4. Review your answers against `student_challenges/RUBRIC.md` before submitting to your instructor.
