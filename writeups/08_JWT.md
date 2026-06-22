# JWT Attacks — Technical Writeups

> Topic requirement: at least 6 labs solved, at least 2 technical writeups. The two writeups below cover an unverified-signature bypass and a weak signing-key forgery.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — JWT authentication bypass via unverified signature

**Vulnerability Name:** JWT Signature Not Verified
**Lab:** JWT authentication bypass via unverified signature
**Lab URL:** https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-unverified-signature

### Description
The application uses a JWT session token but never verifies its signature. An attacker can modify the token's payload (e.g. the `sub` claim) to impersonate another user, and the tampered token is accepted as valid.

### Steps to Exploit
1. Log in as `wiener` and capture the `session` JWT.
2. Base64url-decode the payload and change `"sub":"wiener"` to `"sub":"administrator"`.
3. Re-encode and send the modified token to `/admin`; delete user carlos via the admin panel.

### Proof of Concept
**Forged token (signature left unchanged / irrelevant):**
```
session = <header>.<payload sub="administrator">.<original-signature>
```
**Requests:**
```
GET /admin                         Cookie: session=<forged>
GET /admin/delete?username=carlos
```
The server reads `sub=administrator` without verifying the signature, granting admin access and solving the lab.

### Screenshot
![JWT authentication bypass via unverified signature — lab solved](../screenshots/jwt.png)

### Impact
- Trivial privilege escalation to any user/role and full administrative compromise.

### Recommended Remediation
- Always verify the JWT signature with the correct key before trusting any claim.
- Reject tokens that fail verification and use a vetted JWT library with a pinned algorithm.

### CVSS
**CVSS v3.1: 9.8 (Critical)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
Unauthenticated privilege escalation to administrator with full impact.

---

## Writeup 2 — JWT authentication bypass via weak signing key

**Vulnerability Name:** Weak HMAC Signing Key (offline brute-force → forgery)
**Lab:** JWT authentication bypass via weak signing key
**Lab URL:** https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-weak-signing-key

### Description
The JWT is signed with HS256 using a weak, guessable secret. An attacker can brute-force the secret offline against a wordlist, then forge a validly-signed token with elevated privileges.

### Steps to Exploit
1. Capture the `session` JWT and brute-force the HMAC secret offline against a wordlist (each candidate verified by recomputing HS256).
2. Once the secret is recovered, set `sub` to `administrator` and re-sign the token with HS256 using the cracked secret.
3. Send the forged token to `/admin` and delete carlos.

### Proof of Concept
**Crack and forge:**
```
Cracked secret: "secret1"   (example, from wordlist)
Forged: HS256( header, { ...payload, "sub": "administrator" }, "secret1" )
```
**Request:**
```
GET /admin/delete?username=carlos    Cookie: session=<forged, validly signed>
```
Because the token is now correctly signed with the recovered key, it passes verification and grants admin access.

### Impact
- A weak secret lets the attacker mint arbitrary valid tokens, achieving full authentication bypass and admin compromise.

### Recommended Remediation
- Use a long, high-entropy random signing key (or asymmetric keys), rotate keys, and store them securely.
- Never use guessable secrets for HMAC.

### CVSS
**CVSS v3.1: 9.8 (Critical)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
Unauthenticated token forgery yielding administrator access with full impact.
