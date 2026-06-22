# API Testing — Technical Writeups

> Topic requirement: at least 3 labs solved, at least 2 technical writeups. The two writeups below cover documentation-driven endpoint abuse and server-side parameter pollution.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Exploiting an API endpoint using documentation

**Vulnerability Name:** Broken Function-Level Authorization (exposed API docs)
**Lab:** Exploiting an API endpoint using documentation
**Lab URL:** https://portswigger.net/web-security/api-testing/lab-exploiting-api-endpoint-using-documentation

### Description
The application exposes API documentation that reveals a `DELETE` method on the user resource. The endpoint lacks proper authorization, so a low-privileged user can invoke the documented method to delete another account.

### Steps to Exploit
1. Locate the exposed API documentation and identify `DELETE /api/user/{username}`.
2. Authenticate as `wiener:peter`.
3. Issue the documented DELETE request against carlos.

### Proof of Concept
**Request:**
```
DELETE /api/user/carlos
Cookie: session=<wiener>
```
The documented endpoint deletes user carlos with no privilege check, solving the lab.

### Screenshot
![Exploiting an API endpoint using documentation — lab](../screenshots/api.png)

### Impact
- Unauthorized modification/deletion of other users' data through an under-protected API method — broken function-level authorization.

### Recommended Remediation
- Enforce object- and function-level authorization on every API method.
- Restrict documentation exposure in production and apply least privilege per role.

### CVSS
**CVSS v3.1: 8.1 (High)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`
Authenticated low-privilege user deletes other accounts; high integrity and availability impact.

---

## Writeup 2 — Exploiting server-side parameter pollution in a query string

**Vulnerability Name:** Server-Side Parameter Pollution (SSPP)
**Lab:** Exploiting server-side parameter pollution in a query string
**Lab URL:** https://portswigger.net/web-security/api-testing/server-side-parameter-pollution/lab-exploiting-server-side-parameter-pollution-in-query-string

### Description
The "Forgot password" feature forwards the submitted `username` into an internal API request built as a query string, e.g. `GET /api/internal/v1/users/reset-token?username=...`. Because the value is concatenated into that internal query without encoding, an attacker can inject additional query parameters (`&`), comment out the remainder (`#`), and pollute the server-side request — leaking the administrator's password-reset token and taking over the account.

### Steps to Exploit
1. Submit the forgot-password form and observe the `username` field is forwarded to an internal API.
2. Inject an extra parameter and truncate the rest of the internal query to manipulate which field the internal API returns. URL-encode `&` as `%26`, `=` as `%3D`, and `#` as `%23`.
3. Pollute the request to return the `reset_token` for `administrator`.
4. Use the leaked token to set a new administrator password, log in, and delete carlos.

### Proof of Concept
**Payload (in the `username` field, URL-encoded):**
```
administrator%26field%3Dreset_token%23
```
**Decoded internal effect:**
```
username=administrator&field=reset_token#...
```
**Follow-up requests:**
```
GET  /forgot-password?reset_token=<leaked-token>
POST /forgot-password?reset_token=<leaked-token>
     new-password-1=hacked123&new-password-2=hacked123
POST /login        username=administrator&password=hacked123
GET  /admin/delete?username=carlos
```
The injected `&field=reset_token` plus the `#` truncation make the internal API disclose the administrator reset token; resetting the password and logging in as administrator allows deleting carlos, which solves the lab.

### Screenshot
![Exploiting server-side parameter pollution in a query string — lab solved](../screenshots/api-sspp.png)

### Impact
- Account takeover of a privileged user by manipulating an internal server-side request — leads to full administrative compromise.

### Recommended Remediation
- Build internal API requests with a safe HTTP/query builder that URL-encodes every user-supplied value.
- Validate/allow-list forwarded fields and never reflect internal error/field data to the client.

### CVSS
**CVSS v3.1: 8.1 (High)** — `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`
Unauthenticated attacker pollutes an internal request to seize an admin account; high confidentiality and integrity impact (higher attack complexity due to crafting the injection).
