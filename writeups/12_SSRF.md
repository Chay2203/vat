# Server-Side Request Forgery (SSRF) — Technical Writeups

> Topic requirement: at least 5 labs solved, at least 2 technical writeups. The two writeups below cover a basic localhost SSRF and a blacklist-filter bypass.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Basic SSRF against the local server

**Vulnerability Name:** Server-Side Request Forgery (loopback)
**Lab:** Basic SSRF against the local server
**Lab URL:** https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-localhost

### Description
The stock checker fetches a URL supplied in the `stockApi` parameter server-side. By pointing it at `http://localhost/`, the attacker reaches the internal admin interface that is only accessible from the server itself.

### Steps to Exploit
1. Capture `POST /product/stock` and note the `stockApi` parameter contains a full URL.
2. Replace it with a URL targeting the local admin interface.
3. Invoke the admin delete function for carlos via the SSRF.

### Proof of Concept
**Request body:**
```
stockApi=http://localhost/admin/delete?username=carlos
```
The server issues the request to its own loopback admin panel, deleting carlos and solving the lab.

### Screenshot
![Basic SSRF against the local server — lab solved](../screenshots/ssrf.png)

### Impact
- Access to internal-only functionality and trust-based controls, enabling privileged actions and internal reconnaissance.

### Recommended Remediation
- Allow-list permitted hosts/URLs for server-side fetches and block loopback/internal ranges.
- Require authentication on internal services rather than trusting the source IP.

### CVSS
**CVSS v3.1: 8.6 (High)** — `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`
Unauthenticated SSRF reaching internal admin functionality with a scope change.

---

## Writeup 2 — SSRF with blacklist-based input filter

**Vulnerability Name:** Server-Side Request Forgery (blacklist bypass)
**Lab:** SSRF with blacklist-based input filter
**Lab URL:** https://portswigger.net/web-security/ssrf/lab-ssrf-with-blacklist-filter

### Description
The same `stockApi` SSRF is "protected" by a blacklist that blocks obvious internal targets such as `127.0.0.1` and `localhost`, and blocks the string `admin`. Blacklists are brittle: alternative IP representations and URL-encoding defeat them, allowing the request to still reach the internal admin panel.

### Steps to Exploit
1. Confirm `stockApi=http://127.0.0.1/` and `localhost` are blocked, and that `/admin` is filtered.
2. Bypass the host filter with an alternative loopback representation (`127.1`).
3. Bypass the `admin` keyword filter by URL-encoding a character (double-encoding if needed), e.g. `%61dmin`.
4. Send the crafted URL to reach the admin delete function.

### Proof of Concept
**Request body:**
```
stockApi=http://127.1/%61dmin/delete?username=carlos
```
`127.1` is an accepted short form of `127.0.0.1` (bypassing the host blacklist) and `%61dmin` decodes to `admin` (bypassing the keyword blacklist), so the loopback admin endpoint is reached and carlos is deleted — solving the lab.

### Impact
- Demonstrates that blacklist filtering is insufficient: internal admin functionality is still reachable, enabling privileged actions on the host.

### Recommended Remediation
- Replace blacklists with a strict allow-list of permitted hosts/URLs.
- Normalise and re-validate the destination after parsing; block all internal/loopback ranges and require authentication on internal services.

### CVSS
**CVSS v3.1: 8.6 (High)** — `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`
Unauthenticated SSRF reaching internal admin functionality despite filtering, with a scope change.
