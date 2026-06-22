# Cross-Site Request Forgery (CSRF) — Technical Writeups

> Topic requirement: at least 8 labs solved, at least 2 technical writeups. The two writeups below cover an undefended request and a SameSite restriction bypass.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — CSRF vulnerability with no defenses

**Vulnerability Name:** Cross-Site Request Forgery (no anti-CSRF token)
**Lab:** CSRF vulnerability with no defenses
**Lab URL:** https://portswigger.net/web-security/csrf/lab-no-defenses

### Description
The change-email function relies solely on the session cookie and implements no anti-CSRF token. Because the request is state-changing and cookie-authenticated, an attacker page can submit it cross-site using the victim's ambient session.

### Steps to Exploit
1. Capture `POST /my-account/change-email`; note there is no CSRF token.
2. Build an HTML page hosting an auto-submitting form that targets the change-email endpoint with an attacker-chosen email.
3. Host it on the exploit server and deliver it to the victim; their browser submits it with their cookies.

### Proof of Concept
**Exploit HTML (hosted on the exploit server):**
```html
<form action="https://LAB/my-account/change-email" method="POST">
  <input type="hidden" name="email" value="pwned-csrf@attacker.net">
</form>
<script>document.forms[0].submit();</script>
```
When the logged-in victim loads the page the form auto-submits and their email is changed, solving the lab.

### Screenshot
![CSRF vulnerability with no defenses — lab solved](../screenshots/csrf.png)

### Impact
- Attacker performs state-changing actions as the victim (here, hijacking the account via email change → password reset). Scales to any sensitive action lacking CSRF protection.

### Recommended Remediation
- Implement unpredictable, per-session anti-CSRF tokens validated server-side.
- Set `SameSite=Lax/Strict` on session cookies and require re-authentication for sensitive changes.

### CVSS
**CVSS v3.1: 8.1 (High)** — `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`
Network attack requiring victim interaction; high confidentiality and integrity impact through account takeover.

---

## Writeup 2 — SameSite Lax bypass via method override

**Vulnerability Name:** CSRF — SameSite=Lax bypass (HTTP method override)
**Lab:** SameSite Lax bypass via method override
**Lab URL:** https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override

### Description
The session cookie is effectively `SameSite=Lax`, which blocks cookies on cross-site **POST** requests but still sends them on top-level **GET** navigations. The application accepts an HTTP method override parameter (`_method`), so a cross-site top-level GET navigation can be promoted to a POST while still carrying the victim's cookie — defeating the Lax protection.

### Steps to Exploit
1. Identify that the change-email action is `POST` and that the cookie is `SameSite=Lax` (or default-Lax, no explicit attribute).
2. Confirm the framework honours a `_method=POST` override on GET requests.
3. Trigger a top-level GET navigation (so the Lax cookie is sent) to the change-email URL with `_method=POST` and the attacker's email.

### Proof of Concept
**Exploit (top-level navigation from the exploit server):**
```html
<script>
  location = "https://LAB/my-account/change-email?email=pwned@attacker.net&_method=POST";
</script>
```
The browser performs a top-level GET (Lax cookie included); the server interprets `_method=POST` and processes it as the state-changing POST, changing the victim's email.

### Impact
- Account takeover via CSRF even when SameSite=Lax is relied upon as the primary defence, because the method-override turns a permitted GET into a sensitive POST.

### Recommended Remediation
- Use per-request anti-CSRF tokens rather than relying on SameSite alone.
- Disable HTTP method-override on state-changing endpoints and reject GET for actions that mutate state.
- Set `SameSite=Strict` for the most sensitive cookies.

### CVSS
**CVSS v3.1: 8.0 (High)** — `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`
Network attack requiring a victim to visit a malicious page; high confidentiality and integrity impact through account takeover.
