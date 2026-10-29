# ICE INSTITUTE — TARGET SCOPE SPECIFICATION & ROE DEFINITIONS

```
  ███████╗ ██████╗ ██████╗ ██████╗ ███████╗
  ██╔════╝██╔════╝██╔═══██╗██╔══██╗██╔════╝
  ███████╗██║     ██║   ██║██████╔╝█████╗  
  ╚════██║██║     ██║   ██║██╔═══╝ ██╔══╝  
  ███████║╚██████╗╚██████╔╝██║     ███████╗
  ╚══════╝ ╚═════╝ ╚═════╝ ╚═╝     ╚══════╝
```

---

## 1. Schema Definition for Target Scope JSON

Each authorized target domain has a dedicated scope definition file located at:  
`config/targets/<domain>.json`

### Field Definitions

| Field | Type | Description | Example |
| :--- | :---: | :--- | :--- |
| `domain` | `string` | The root FQDN of the target. | `"fortunityacademy.com"` |
| `target_name` | `string` | Descriptive organization name. | `"Fortunity Academy"` |
| `authorization_status` | `string` | Written legal permission status. | `"Authorized Educational Target"` |
| `scope_reference` | `string` | Unique engagement scope identifier. | `"ICE-SCOPE-2026-FA01"` |
| `testing_window` | `object` | Approved time window in UTC. | `{"start_time": "00:00:00Z", "end_time": "23:59:59Z", "timezone": "UTC"}` |
| `approved_hostnames` | `array` | Hostnames explicitly authorized for testing. | `["fortunityacademy.com", "www.fortunityacademy.com"]` |
| `excluded_hosts` | `array` | Hostnames strictly off-limits. | `["admin.fortunityacademy.com", "portal.fortunityacademy.com"]` |
| `permitted_activities` | `array` | Module keys authorized for execution. | `["dns_recon", "whois_rdap", "http_headers", "robots_sitemap", "tls_cert", "crt_sh", "tech_detect", "subdomain_passive", "baseline_recon"]` |
| `prohibited_activities` | `array` | Prohibited active attack types. | `["active_subdomain_bruteforce", "port_scanning", "vulnerability_exploitation", "credential_attacks", "dos_load_testing"]` |
| `request_limits` | `object` | Rate limiting parameters. | `{"max_requests_per_minute": 30, "request_delay_seconds": 1.0, "timeout_seconds": 12}` |
| `notes` | `string` | Scope and legal context notes. | `"Educational passive footprinting target."` |

---

## 2. Permitted vs. Prohibited Activities

### Permitted (Passive & Low-Impact Reconnaissance)
- Public DNS queries (`A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `CAA`)
- Public WHOIS and RDAP registrar queries
- Public HTTP/HTTPS GET requests to discover response headers and redirect hops
- Retrieval of publicly accessible `robots.txt` and `sitemap.xml`
- Inspection of publicly served X.509 TLS/SSL certificates
- Querying public third-party Certificate Transparency ledgers (`crt.sh`)
- Passive analysis of HTML headers, meta tags, and script filenames

### Prohibited (Active Attacks & Intrusion)
- Port scanning (e.g. `nmap -sS`, `masscan`)
- High-volume active DNS dictionary brute-forcing
- Web directory brute-forcing (e.g. `gobuster`, `ffuf`, `dirsearch`)
- Web application vulnerability exploitation (SQLi, XSS payloads, command injection)
- Credential stuffing, brute-forcing, or default password logins
- Denial of Service (DoS) testing, stress testing, or traffic flooding
