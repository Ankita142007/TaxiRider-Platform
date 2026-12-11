# Agomoni (TaxiRider-Platform)

A bilingual (English / বাংলা) taxi-booking front end built with plain HTML, CSS and JavaScript. This project was upgraded with Information Security controls as part of a B.Tech CSE (Information Security) course project.

> **Scope note:** this is a front-end demo. All data lives in the browser (`localStorage` / `sessionStorage`), so every control below is **client-side**. In production the same checks must be enforced on a server.

---

## Project structure

| File | Purpose |
|---|---|
| `security.js` | Shared security module (hashing, route guard, inactivity timer, masking, XSS sanitizer, password policy) |
| `index.html` | Home / quick booking entry |
| `Signup.html` | Registration with password policy, strength meter, security question |
| `Login.html` | Login with brute-force lockout, forgot-password flow, 30-day expiry |
| `dashboard.html` | Protected user dashboard with masked PII |
| `book.html` | Protected ride booking (masked driver / payment, sanitized notes) |
| `fare.html` | Protected fare calculator (masked driver / payment, sanitized note) |
| `history.html` | Protected ride history (masked receipt details) |
| `suggestion.html` | Ride suggestion + XSS-safe feedback |
| `support.html` | Support form with sanitized input and safe display |
| `HowItWorks.html` | Public information page |

Add `<script src="security.js"></script>` to the `<head>` of every page.

---

## Security Audit & Vulnerability Fixes

| # | Original vulnerability | CWE | Risk in the original code | Fix applied | Where it was fixed |
|---|---|---|---|---|---|
| 1 | **Plaintext passwords** — the original `Signup.html` only compared the two password fields and showed an alert; `Login.html` had no password field at all. Any real implementation would have handled raw passwords. | [CWE-256](https://cwe.mitre.org/data/definitions/256.html) Plaintext Storage of a Password, [CWE-759](https://cwe.mitre.org/data/definitions/759.html) One-Way Hash Without a Salt | Anyone with access to storage reads every password | Passwords are never stored. A random 16-byte salt is generated per user and the password is hashed with SHA-256 (`crypto.subtle.digest`). The security answer is hashed the same way. | `security.js` → `sha256()`, `hashPassword()`, `randomHex()`<br>`Signup.html` → `signup()`<br>`Login.html` → `login()` |
| 2 | **Weak passwords allowed** — no length or complexity rules, no common-password check, no rotation. | [CWE-521](https://cwe.mitre.org/data/definitions/521.html) Weak Password Requirements, [CWE-262](https://cwe.mitre.org/data/definitions/262.html) Not Using Password Aging, [CWE-263](https://cwe.mitre.org/data/definitions/263.html) Password Aging with Long Expiration | Easily guessed passwords, credentials valid forever | Requires 8+ chars, uppercase, lowercase, number, special character, and rejects common passwords (`12345678`, `password`, `qwerty`, …). Live Weak / Medium / Strong meter. Passwords expire after 30 days (forced reset); the current password and the last 3 cannot be reused. | `security.js` → `checkPassword()`, `isPasswordReused()`, `isPasswordExpired()`, `setPassword()`<br>`Signup.html` → strength meter + `signup()`<br>`Login.html` → `validateNewPassword()`, `submitExpired()` |
| 3 | **Broken access control** — `dashboard`, `history`, `book`, `fare` were reachable by anyone who typed the URL. | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) Missing Authentication for Critical Function, [CWE-284](https://cwe.mitre.org/data/definitions/284.html) Improper Access Control | Unauthenticated users can view and create ride data | Route guard redirects users without a valid session to `Login.html`. Guarded pages are listed in `Security.CFG.protectedPages`: `dashboard`, `history`, `book`, `fare`, `suggestion`. | `security.js` → `guard()`, `isAuthenticated()`, `CFG.protectedPages`<br>Applied in `dashboard.html`, `book.html`, `fare.html`, `history.html`, `suggestion.html` |
| 4 | **No session timeout** — a session (or an unattended screen) stayed usable forever. | [CWE-613](https://cwe.mitre.org/data/definitions/613.html) Insufficient Session Expiration | Shoulder-surfing / shared-computer account takeover | Inactivity tracker: warning modal after 90 s, automatic logout after 2 min to `Login.html?reason=timeout`. Sessions use `sessionStorage` so they end when the tab closes. Explicit Logout button on the dashboard. | `security.js` → `startInactivity()`, `showWarning()`, `logout()`, `startSession()`<br>`dashboard.html` (logout button), `book.html`, `fare.html`, `history.html`<br>`Login.html` (timeout banner) |
| 5 | **Unmasked PII** — names, emails, phone numbers, and (in a real flow) payment details would be shown in full. | [CWE-359](https://cwe.mitre.org/data/definitions/359.html) Exposure of Private Personal Information, [CWE-200](https://cwe.mitre.org/data/definitions/200.html) Exposure of Sensitive Information, [CWE-312](https://cwe.mitre.org/data/definitions/312.html) Cleartext Storage of Sensitive Information | Over-the-shoulder exposure; leaked card/UPI data | Masking helpers: phone `+91 98XXXXXX10`, email `an****@gmail.com`, card `XXXX-XXXX-XXXX-5678`. Show/Hide eye toggles re-mask automatically after 15 s. Full card / UPI numbers are **never stored**; only the masked form is saved with a ride. | `security.js` → `maskPhone()`, `maskEmail()`, `maskCard()`<br>`dashboard.html` (account info), `book.html` + `fare.html` (driver phone, payment), `history.html` (receipt, driver phone, payment, notes), `suggestion.html` / `support.html` (masked emails in lists) |
| 6 | **Brute-force login / weak recovery** — no limit on attempts; no secure reset path. | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) Excessive Authentication Attempts, [CWE-640](https://cwe.mitre.org/data/definitions/640.html) Weak Password Recovery, [CWE-203](https://cwe.mitre.org/data/definitions/203.html) Observable Discrepancy, [CWE-338](https://cwe.mitre.org/data/definitions/338.html) Weak PRNG | Unlimited password guessing; account enumeration; guessable OTP | 60 s lockout after 3 wrong attempts (persisted, survives refresh). A single generic "Invalid credentials" message for unknown user / wrong password. "Forgot Password?" = security question → 6-digit OTP (generated with `crypto.getRandomValues`, expires in 2 min, 3 tries) → new password that cannot reuse an old one. | `Login.html` → `registerFail()`, `tickLock()`, `openForgot()`, `fpStep1–3()`, `sendOtp()`<br>`security.js` → `generateOTP()` |
| 7 | **Cross-Site Scripting (XSS)** — user text went straight into `innerHTML` (ride list on the dashboard, ride cards in history). | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) Improper Neutralization of Input During Web Page Generation | Stored XSS: a pickup like `<img src=x onerror=…>` runs script | **Output encoding** with `Security.sanitizeHTML()` everywhere user data enters `innerHTML`; `textContent` for plain fields. **Input cleaning** (tag stripping for addresses/notes, control-char removal, length caps, whitelist for vehicle type, numeric coercion for fares). Free-text feedback / support messages keep `<script>` as visible plain text. | `security.js` → `sanitizeHTML()`, `stripTags()`<br>`dashboard.html` (recent rides), `history.html` (ride cards), `book.html` (pickup/drop/notes), `fare.html` (note), `suggestion.html` (feedback), `support.html` (messages) |

### Additional hardening done along the way

| Issue | Fix | File |
|---|---|---|
| Broken links (`HomePage.html`, lowercase `signup.html` / `login.html`) | Pointed to `index.html`, `Signup.html`, `Login.html` | `dashboard.html`, `Login.html`, `Signup.html` |
| No input validation on distance (NaN fell through to "Car") | Range check 0.1–1000 km | `suggestion.html`, `fare.html` |
| Payment details accepted as free text | UPI regex + card Luhn check before use | `book.html`, `fare.html` |
| Raw values used in `alert()` / error output | Messages shown with `textContent` in `.sec-msg` boxes | `Signup.html`, `Login.html`, `book.html`, `fare.html`, `suggestion.html`, `support.html` |

---

## Security module API (`security.js`)

```js
Security.hashPassword(password, salt)   // salted SHA-256 → hex
Security.checkPassword(pw)              // { checks, passed, valid, label }
Security.guard()                        // redirect to Login.html if not authenticated
Security.startInactivity()              // warn @90 s, logout @120 s
Security.logout(reason)                 // clears session, goes to Login.html
Security.maskPhone(p)  Security.maskEmail(e)  Security.maskCard(c)
Security.sanitizeHTML(s)  Security.stripTags(s)
```

---

## How to run

`crypto.subtle` (used for hashing) only works in a **secure context**, so don't open the files with `file://`.

```bash
# any static server works, for example:
npx serve .
# or VS Code → "Live Server"  (http://127.0.0.1:5500)
```

---

## Test checklist

| Control | How to test |
|---|---|
| Password policy | Sign up with `password`, `Abc12345` (no special char), `Abcd123!` → only the last is accepted |
| Hashed storage | DevTools → Application → Local Storage → `users`: there is `passHash` + `salt`, no plaintext |
| Route guard | Open `dashboard.html` in a fresh tab without logging in → redirected to `Login.html` |
| Inactivity | Log in and stay idle: warning at 90 s, redirect to `Login.html?reason=timeout` at 2 min |
| Brute force | Enter a wrong password 3 times → button disabled for 60 s (refresh does not reset it) |
| Forgot password | Use the modal: answer the question, enter the on-screen demo OTP within 2 min, try the old password (rejected) |
| 30-day expiry | Click **Simulate 31-Day Expiry**, then log in → forced password reset |
| Masking | Dashboard / history: values are masked; eye icon reveals, auto re-masks after 15 s |
| Card validation | Use test card `4111 1111 1111 1111` (passes Luhn) in `book.html` |
| XSS | Put `<img src=x onerror=alert(1)>` in pickup, notes, feedback and support message → shown as plain text, no alert |

---

## Known limitations (be honest in your report)

- **Client-side only:** a user with DevTools can edit `localStorage` or bypass the guard. Real authentication, sessions and authorization must live on a server (HTTP-only cookies, server-side checks).
- **SHA-256 is fast.** Production systems should use a slow password hash (Argon2id, bcrypt, scrypt) or PBKDF2 with a high iteration count.
- **OTP is shown on screen** for demo purposes; a real system sends it by SMS / email and verifies it server-side.
- **Security-question answers are weak secrets**; they are used here to demonstrate the recovery flow.
- **Demo data:** driver details and the dashboard card number are hard-coded samples.
- The brute-force lockout is stored in the browser and can be cleared by the user; server-side rate limiting is required in production.
