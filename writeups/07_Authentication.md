# Authentication — Technical Writeups

> Topic requirement: at least 8 labs solved, at least 2 technical writeups. The two writeups below cover username enumeration and a two-factor authentication bypass.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Username enumeration via different responses

**Vulnerability Name:** Username Enumeration (response-based oracle)
**Lab:** Username enumeration via different responses
**Lab URL:** https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses

### Description
The login response differs depending on whether the submitted username exists — a distinct error message for an invalid username versus an invalid password. This oracle lets an attacker enumerate valid usernames, then brute-force the password of a confirmed account.

### Steps to Exploit
1. Submit logins for a list of candidate usernames with a fixed password and compare responses.
2. Identify the one username whose error message differs ("Incorrect password" vs "Invalid username").
3. Brute-force that username's password from a wordlist, then log in and load `/my-account`.

### Proof of Concept
**Phase 1 — username enumeration:**
```
POST /login   (iterate username, fixed password)
→ a valid username returns "Incorrect password"
  while invalid usernames return "Invalid username"
```
**Phase 2 — password brute-force on the valid username:**
```
POST /login   (fixed valid username, iterate password)
→ 302 redirect to /my-account on success
```
The differing responses confirm the account; the password is then recovered and the lab is solved.

### Impact
- Username enumeration combined with weak rate-limiting yields credential compromise and account takeover.

### Recommended Remediation
- Return identical, generic responses and timing for all failed logins.
- Enforce rate-limiting, account lockout/CAPTCHA, and require MFA.

### CVSS
**CVSS v3.1: 7.5 (High)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
Unauthenticated enumeration enabling credential discovery; high confidentiality impact.

---

## Writeup 2 — 2FA simple bypass

**Vulnerability Name:** Broken Two-Factor Authentication (step not enforced)
**Lab:** 2FA simple bypass
**Lab URL:** https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-simple-bypass

### Description
After the first authentication step the application issues a session and prompts for a 2FA code, but does not enforce that the second factor was actually completed before granting access to protected pages. The 2FA step can simply be skipped by navigating directly to the account page.

### Steps to Exploit
1. Log in with the victim credentials `carlos:montoya` (first factor).
2. Instead of submitting the 2FA code on `/login2`, request `/my-account` directly.
3. The application serves the account page, having never verified the second factor.

### Proof of Concept
**Request sequence:**
```
POST /login        username=carlos&password=montoya
GET  /my-account   ← skips /login2 entirely
```
The account page loads without a valid MFA code, completing the takeover and solving the lab.

### Screenshot
![2FA simple bypass — lab solved](../screenshots/auth.png)

### Impact
- Complete bypass of two-factor authentication, defeating the control and enabling account takeover whenever the first factor is known/compromised.

### Recommended Remediation
- Enforce 2FA server-side: mark the session "pending" until the second factor is verified and deny all protected resources until verification completes.

### CVSS
**CVSS v3.1: 8.1 (High)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`
With first-factor credentials, the second factor is trivially bypassed for full account takeover.
