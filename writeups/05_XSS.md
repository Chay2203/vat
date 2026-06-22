# Cross-Site Scripting (XSS) — Technical Writeups

> Topic requirement: at least 24 labs solved, at least 2 technical writeups. The two writeups below cover a reflected HTML-context injection and a stored DOM-based injection.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Reflected XSS into HTML context with nothing encoded

**Vulnerability Name:** Reflected Cross-Site Scripting (HTML context)
**Lab:** Reflected XSS into HTML context with nothing encoded
**Lab URL:** https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded

### Description
The search feature reflects the `search` parameter into the HTML response without any output encoding. Because the value lands in an HTML context unescaped, an attacker can inject a `<script>` element that executes arbitrary JavaScript in the victim's browser.

### Steps to Exploit
1. Submit a search term and observe it reflected verbatim in the page HTML.
2. Replace the term with a script payload.
3. The browser parses and executes the injected script (the lab requires `alert()` to fire).

### Proof of Concept
**Payload:**
```html
<script>alert(1)</script>
```
**Final URL:**
```
/?search=<script>alert(1)</script>
```
The payload is reflected unencoded inside the HTML body and executes, popping `alert(1)` and solving the lab.

### Screenshot
![Reflected XSS into HTML context with nothing encoded — lab solved](../screenshots/xss.png)

### Impact
- Execution of attacker JavaScript in victims' sessions: session/cookie theft, account takeover, keylogging, and phishing. Reflected XSS is delivered via a crafted link.

### Recommended Remediation
- Context-aware output encoding (HTML-encode reflected values).
- A strict Content-Security-Policy and framework auto-escaping.
- Validate/allow-list input where feasible.

### CVSS
**CVSS v3.1: 6.1 (Medium)** — `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
Network attack requiring victim interaction (clicking a crafted link); scope change with limited confidentiality and integrity impact.

---

## Writeup 2 — Stored DOM XSS

**Vulnerability Name:** Stored DOM-based Cross-Site Scripting
**Lab:** Stored DOM XSS
**Lab URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-stored

### Description
The blog-comment functionality stores user input and later renders it client-side by writing it into the DOM via an unsafe sink (e.g. `innerHTML`) without sanitisation. Because the stored value is interpreted as HTML when other users view the comment, a payload that survives storage executes in every viewer's browser.

### Steps to Exploit
1. Post a comment and observe how it is later rendered into the page DOM.
2. Craft a payload that breaks out of the sanitised tag handling and supplies an event handler that fires without inline `<script>`.
3. Submit the comment; when the comment is rendered, the JavaScript executes.

### Proof of Concept
**Payload (in the comment field):**
```html
<><img src=1 onerror=alert(1)>
```
The leading `<>` defeats the client-side tag handling, the `<img>` is written into the DOM, its `src` fails to load, and the `onerror` handler runs `alert(1)` — executing for anyone who views the comment.

### Impact
- **Persistent** script execution against every user who views the affected page — mass session hijacking, credential theft, and worm-like propagation without any per-victim interaction beyond viewing the content.

### Recommended Remediation
- Use safe DOM APIs (`textContent`) instead of HTML sinks like `innerHTML`.
- Sanitise stored content server-side and on render, and apply a strict CSP.

### CVSS
**CVSS v3.1: 6.5 (Medium)** — `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`
Authenticated attacker stores a payload affecting other users; scope change with limited confidentiality and integrity impact.
