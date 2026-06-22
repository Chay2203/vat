# Business Logic Vulnerabilities — Technical Writeups

> Topic requirement: at least 9 labs solved, at least 2 technical writeups. The two writeups below cover excessive trust in client-side controls and a low-level numeric overflow flaw.

![PortSwigger — all required labs solved](../screenshots/all-labs-solved.png)

---

## Writeup 1 — Excessive trust in client-side controls

**Vulnerability Name:** Business Logic Flaw (client-controlled price)
**Lab:** Excessive trust in client-side controls
**Lab URL:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-excessive-trust-in-client-side-controls

### Description
The application trusts a `price` value submitted by the client when adding items to the cart, rather than looking it up server-side. By tampering with the price, an attacker can buy an expensive item for a trivial amount.

### Steps to Exploit
1. Add the target jacket to the cart and capture `POST /cart`.
2. Modify the submitted `price` parameter to a tiny value (in cents).
3. Check out; the order is accepted at the attacker-controlled price.

### Proof of Concept
**Request body:**
```
productId=<jacket>&redir=PRODUCT&quantity=1&price=133
```
The server stores the client-supplied price ($1.33) and the purchase completes, solving the lab.

### Screenshot
![Excessive trust in client-side controls — lab solved](../screenshots/logic.png)

### Impact
- Direct financial loss — high-value goods purchased far below cost. Indicates server-side validation is missing across the purchase flow.

### Recommended Remediation
- Never trust client-supplied prices; always resolve prices/totals from authoritative server-side data.
- Validate the full transaction server-side before fulfilment.

### CVSS
**CVSS v3.1: 7.5 (High)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`
Authenticated user manipulates pricing logic for financial gain; high integrity impact.

---

## Writeup 2 — Low-level logic flaw

**Vulnerability Name:** Business Logic Flaw (integer/price overflow)
**Lab:** Low-level logic flaw
**Lab URL:** https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-low-level

### Description
The store does not properly handle very large quantities. The order total is held in a signed 32-bit integer, so by adding enough items the total overflows past the maximum value and wraps around to a negative/small number. The attacker then tops the basket back up to a positive total that is within their available store credit, buying a restricted item effectively for free.

### Steps to Exploit
1. Identify the maximum quantity the app accepts per add-to-cart request and automate repeated additions.
2. Add the cheap product in bulk until the cart total overflows the 32-bit integer and becomes negative.
3. Add a smaller number of items to bring the (wrapped) total to a small positive value that fits within the store credit.
4. Add the target jacket and check out within budget.

### Proof of Concept
**Strategy:**
```
Add 64247 × cheap jacket   → total overflows the signed 32-bit limit (wraps negative)
Add 368  × cheap item      → nudges the wrapped total back to ~ $0.76
Add 1    × leather jacket   → final total stays within store credit
Checkout                    → order accepted
```
The overflow lets the final, displayed total (76c) sit inside the available credit, so the expensive jacket is purchased and the lab is solved.

### Impact
- Goods obtained for a fraction of their value by abusing numeric overflow in price calculation — financial loss and broken transactional integrity.

### Recommended Remediation
- Use a numeric type/precision that cannot overflow for monetary totals, and reject negative or implausibly large totals/quantities.
- Enforce server-side sanity checks on cart totals before accepting payment.

### CVSS
**CVSS v3.1: 6.5 (Medium)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`
Authenticated abuse of a numeric overflow in business logic for financial gain; high integrity impact.
