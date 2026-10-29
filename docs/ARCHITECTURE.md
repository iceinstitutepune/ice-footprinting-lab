# ICE INSTITUTE FOOTPRINTING LAB — SYSTEM ARCHITECTURE

```
+─────────────────────────────────────────────────────────────────────────────+
|                         ICE FOOTPRINTING LAB (CLI)                          |
+─────────────────────────────────────────────────────────────────────────────+
                                       │
                         [ 1. Select Target Domain ]
                                       ▼
                       +───────────────────────────────+
                       |        ScopeManager           |
                       | - Validates Domain Syntax     |
                       | - Enforces Allowlist Match    |
                       | - Loads Target Scope JSON     |
                       +───────────────────────────────+
                                       │
                         [ 2. Select Recon Activity ]
                                       ▼
                       +───────────────────────────────+
                       |        LabApplication         |
                       | - Checks Permitted Activities |
                       | - Verifies Excluded Hosts     |
                       | - Initializes RunSession      |
                       +───────────────────────────────+
                                       │
                                       ▼
    +──────────────────────────────────────────────────────────────────────+
    |                         Recon Modules Engine                         |
    +──────────────────────────────────────────────────────────────────────+
    | 1. DnsReconModule        -> dig A, AAAA, MX, NS, TXT, SOA, CAA       |
    | 2. WhoisRdapModule       -> whois & RFC 7482 RDAP REST endpoints     |
    | 3. HttpHeadersModule     -> curl -sI -L & Defensive Headers Audit    |
    | 4. RobotsSitemapModule   -> robots.txt disallows & sitemap parsing   |
    | 5. TlsCertModule         -> openssl s_client & Python ssl socket     |
    | 6. CrtShModule           -> crt.sh Certificate Transparency logs    |
    | 7. TechDetectModule      -> Header, cookie, HTML signature engine    |
    | 8. SubdomainsModule      -> Passive multi-source OSINT & scope label |
    | 9. BaselineReconModule   -> Orchestrates 1-8 + Report Generator      |
    +──────────────────────────────────────────────────────────────────────+
                                       │
                                       ├──────────────────────────┐
                                       ▼                          ▼
                       +──────────────────────────────+ +───────────────────+
                       |       EvidenceManager        | |  ReportGenerator  |
                       | evidence/<target>/<ts>/      | | reports/          |
                       | ├── manifest.json            | | footprinting-     |
                       | └── *_raw.txt / *.json       | | report-<target>.md|
                       +──────────────────────────────+ +───────────────────+
```

---

## 1. Component Architecture

### `ice_recon.scope` (Scope Enforcement Subsystem)
- **Domain Syntax Validator:** Enforces RFC 1035/1123 domain syntax via regex `^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$`. Rejects all shell metacharacters, control bytes, and directory traversals.
- **Allowlist Gatekeeper:** Verifies target domain exists in `config/settings.json`.
- **Target Policy Enforcement:** Reads `config/targets/<domain>.json` to enforce `approved_hostnames`, `excluded_hosts`, and `permitted_activities`.

### `ice_recon.modules.base` (Process & Transport Security)
- **Safe Process Execution (`run_command_safe`):** Invokes system binaries using argument arrays (`shell=False`). Shell metacharacters are treated as literal characters and cannot be evaluated.
- **Strict Timeouts:** Every external call enforces a strict configurable timeout (default 10–12 seconds).
- **Buffer Protection:** Process output is truncated at `max_bytes` (default 1 MB) to avoid memory starvation.
- **Safe HTTP Client (`safe_http_get`):** Python standard library implementation with custom User-Agent, SSL verification, and redirect inspection.

### `ice_recon.evidence` (Evidence Lifecycle)
- Organizes raw tool output per target and timestamp: `evidence/<domain>/<timestamp_slug>/`.
- Maintains an immutable `manifest.json` recording every generated file, command invoked, timestamp, and byte size.

### `ice_recon.reporter` (Markdown Generation Subsystem)
- Transforms `ReconResult` dataclasses into formatted, professional Markdown reports under `reports/`.
- Includes executive summary, scope compliance verification, technical module findings, beginner-friendly explanations, limitations, defensive recommendations, and evidence manifests.

---

## 2. Threat Model & Security Guarantees

| Security Concern | Mitigation in ICE Footprinting Lab |
| :--- | :--- |
| **Command Injection (RCE)** | Target domain syntax is sanitized via strict whitelist regex. All subprocess calls use explicit argument lists with `shell=False`. |
| **Directory Traversal** | Artifact filenames are stripped with `Path(filename).name` before writing to `evidence/`. |
| **Scope Creep / Unauthorized Probing** | Target selection is locked to a 5-domain allowlist. Target switching requires explicit user choice. |
| **Denial of Service / Flooding** | Rate limit delays (1.0s default) and timeouts (12s default) are enforced between network operations. |
| **Credential / Secret Leakage** | Reports and manifests deliberately omit API keys, student credentials, and private identity data. |
| **Fabricated Scan Outputs** | The lab queries authentic network resolvers and servers. If an endpoint or tool is unavailable, it reports the real error rather than inventing mock data. |
