# OS Command Injection — Technical Writeups

> Topic requirement: at least 3 labs solved, at least 2 technical writeups. The two writeups below cover the direct (output-reflected) and blind (time-based) command injection classes I solved.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — OS command injection, simple case

**Vulnerability Name:** OS Command Injection (in-band, output reflected)
**Lab:** OS command injection, simple case
**Lab URL:** https://portswigger.net/web-security/os-command-injection/lab-simple

### Description
The product stock checker passes the `storeId` parameter into a shell command on the server. Because the value is used unsanitised, shell metacharacters let an attacker append arbitrary OS commands, and the raw command output is reflected in the response.

```
stock_report <productId> <storeId>
```

### Steps to Exploit
1. Use the "Check stock" feature and capture `POST /product/stock` with `productId` and `storeId`.
2. Append a shell separator and a command to `storeId`.
3. Send the request — the output of the injected command (e.g. the current user) is reflected back in the stock response.

### Proof of Concept
**Payload (in the `storeId` parameter):**
```
1|whoami
```
**Request body:**
```
productId=1&storeId=1|whoami
```
The `|` pipes the original command into `whoami`; the response contains the OS user the web app runs as (e.g. `peter-XXXXX`), proving arbitrary command execution.

### Screenshot
![OS command injection, simple case — lab solved](../screenshots/cmdi.png)

### Impact
- **Arbitrary command execution** on the application server — full host compromise, data theft, lateral movement, and pivoting into the internal network.

### Recommended Remediation
- Avoid invoking OS commands with user input.
- If unavoidable, use APIs that pass arguments as an array (no shell), strictly allow-list permitted values, and run with least privilege.

### CVSS
**CVSS v3.1: 9.8 (Critical)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
Unauthenticated remote code execution with full confidentiality, integrity and availability impact.

---

## Writeup 2 — Blind OS command injection with time delays

**Vulnerability Name:** Blind OS Command Injection (time-based)
**Lab:** Blind OS command injection with time delays
**Lab URL:** https://portswigger.net/web-security/os-command-injection/lab-blind-time-delays

### Description
The feedback function executes a shell command using submitted fields but returns no command output. Execution can still be proven (and exploited blindly) by injecting a command that causes a measurable time delay, confirming execution via response timing.

### Steps to Exploit
1. Submit the feedback form and capture `POST /feedback/submit`.
2. Inject a payload into the `email` field that runs `ping` for a fixed count, delaying the response.
3. Observe that the response is delayed by ~10 seconds, confirming blind command execution.

### Proof of Concept
**Payload (in the `email` field):**
```
||ping+-c+10+127.0.0.1||
```
**Request body:**
```
csrf=<token>&name=x&email=||ping+-c+10+127.0.0.1||&subject=x&message=x
```
The `||` runs `ping -c 10 127.0.0.1` if the preceding command fails; the 10 ICMP echoes introduce a ~10s delay, proving execution even though no output is returned.

### Impact
- **Blind remote command execution.** Although output is not directly returned, attackers can chain commands to exfiltrate data out-of-band or redirect output to a readable file, leading to full server compromise.

### Recommended Remediation
- Do not build shell commands from user input.
- Use parameterised process-execution APIs, allow-list inputs, and add strong WAF/egress filtering.

### CVSS
**CVSS v3.1: 9.1 (Critical)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`
Unauthenticated blind command execution; high confidentiality and integrity impact with limited direct availability impact.
