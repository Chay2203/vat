# Server-Side Template Injection (SSTI) — Technical Writeups

> Topic requirement: at least 5 labs solved, at least 2 technical writeups. The two writeups below cover a basic engine-known injection and a documentation-driven exploit.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Basic server-side template injection

**Vulnerability Name:** Server-Side Template Injection (ERB / Ruby → RCE)
**Lab:** Basic server-side template injection
**Lab URL:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-basic

### Description
User input is embedded directly into a server-side template (ERB / Ruby) that is then rendered. Because the input is treated as template **code** rather than data, template directives can be injected that execute arbitrary Ruby — and therefore OS commands.

### Steps to Exploit
1. Identify the reflected `message` parameter rendered via the ERB engine.
2. Confirm template evaluation with a simple expression such as `<%= 7*7 %>` returning `49`.
3. Escalate to command execution using the Ruby `system` call to delete the target file.

### Proof of Concept
**Payload (decoded):**
```erb
<%= system("rm /home/carlos/morale.txt") %>
```
**Final URL (encoded):**
```
/?message=<%25%3d+system("rm+/home/carlos/morale.txt")+%25>
```
The ERB engine evaluates `system(...)`, executing the OS command and deleting `morale.txt`, which solves the lab.

### Screenshot
![Basic server-side template injection — lab solved](../screenshots/ssti.png)

### Impact
- **Remote code execution** on the server through the templating engine, leading to full host compromise.

### Recommended Remediation
- Never concatenate user input into templates.
- Use a logic-less or sandboxed template engine and pass user data only as bound variables/context, never as template source.

### CVSS
**CVSS v3.1: 9.8 (Critical)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
Unauthenticated remote code execution with full confidentiality, integrity and availability impact.

---

## Writeup 2 — Server-side template injection using documentation

**Vulnerability Name:** Server-Side Template Injection (FreeMarker → RCE)
**Lab:** Server-side template injection using documentation
**Lab URL:** https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-using-documentation

### Description
The product description is rendered through a templating engine (FreeMarker). The engine is not known in advance, so the official template documentation is used to discover a built-in capable of executing system commands. FreeMarker exposes `freemarker.template.utility.Execute`, which runs arbitrary OS commands.

### Steps to Exploit
1. Edit a product template and inject a probe (e.g. `${7*7}`) to confirm server-side evaluation (`49`).
2. Review the FreeMarker documentation to find the `Execute` utility.
3. Instantiate `Execute` and run a command to delete the target file.

### Proof of Concept
**Payload (in the template editor):**
```
<#assign ex = "freemarker.template.utility.Execute"?new()>${ ex("rm /home/carlos/morale.txt") }
```
The `Execute` utility runs the OS command server-side, deleting `morale.txt` and solving the lab.

### Impact
- **Remote code execution** via an attacker-controlled template, leading to full server compromise.

### Recommended Remediation
- Do not allow users to edit or supply raw templates.
- Sandbox the template engine, disable dangerous built-ins/utilities, and treat user input strictly as data.

### CVSS
**CVSS v3.1: 9.8 (Critical)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`
Authenticated user achieves remote code execution with full confidentiality, integrity and availability impact.
