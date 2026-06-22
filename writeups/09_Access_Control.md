# Access Control — Technical Writeups

> Topic requirement: at least 10 labs solved, at least 2 technical writeups. The two writeups below cover an unprotected admin function and an insecure direct object reference.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Unprotected admin functionality

**Vulnerability Name:** Broken Access Control (unauthenticated admin panel)
**Lab:** Unprotected admin functionality
**Lab URL:** https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality

### Description
The administrative interface enforces no access control: any unauthenticated user who knows (or discovers) the admin URL can use it. The path is disclosed in `/robots.txt`.

### Steps to Exploit
1. Request `/robots.txt` and read the `Disallow` entry revealing the admin path (e.g. `/administrator-panel`).
2. Navigate directly to that admin path — no authentication is required.
3. Use the exposed admin function to delete user carlos.

### Proof of Concept
**Requests:**
```
GET /robots.txt                                   → Disallow: /administrator-panel
GET /administrator-panel
GET /administrator-panel/delete?username=carlos
```
The admin panel is reachable with no authentication, and deleting carlos solves the lab.

### Screenshot
![Unprotected admin functionality — lab solved](../screenshots/access-control.png)

### Impact
- Anyone can perform privileged administrative actions, fully compromising application integrity.

### Recommended Remediation
- Enforce server-side authentication and authorization on every admin endpoint (deny by default).
- Do not rely on secret URLs; never list sensitive paths in `robots.txt`.

### CVSS
**CVSS v3.1: 9.1 (Critical)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H`
Unauthenticated access to administrative functionality with high integrity and availability impact.

---

## Writeup 2 — Insecure direct object references

**Vulnerability Name:** Insecure Direct Object Reference (IDOR)
**Lab:** Insecure direct object references
**Lab URL:** https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references

### Description
The "View transcript" feature serves chat logs by a predictable filename in the URL (e.g. `/download-transcript/2.txt`) without checking that the file belongs to the requesting user. By changing the object reference, an attacker can read another user's transcript, which contains carlos's password.

### Steps to Exploit
1. Open Live chat, send a message, then use "View transcript" and note the URL `/download-transcript/<n>.txt`.
2. Change the filename to a different number to access another user's transcript.
3. Read carlos's password from the disclosed transcript and log in as carlos.

### Proof of Concept
**Request:**
```
GET /download-transcript/1.txt
```
The transcript belonging to another user (carlos) is returned, disclosing his password. Logging in as carlos solves the lab.

### Impact
- Horizontal privilege escalation: any user's files/data can be read by enumerating object references, leading to credential disclosure and account takeover.

### Recommended Remediation
- Enforce per-object authorization on every access (verify the resource belongs to the current user).
- Use unpredictable, non-sequential identifiers and deny by default.

### CVSS
**CVSS v3.1: 6.5 (Medium)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
Authenticated attacker reads other users' sensitive data via a direct object reference; high confidentiality impact.
