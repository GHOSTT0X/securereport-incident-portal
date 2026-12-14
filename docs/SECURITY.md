# Security controls: where each one is implemented

## Application controls

| # | Control | File / function |
|---|---|---|
| 1 | Password hashing: Argon2id (bcrypt fallback), `password_verify`, rehash on login | `src/security.php` `hash_password()`; `src/auth.php` `attempt_login()` |
| 2 | Password policy: min 10 / max 128 chars | `src/security.php` `password_policy_error()`; used in `register.php`, `change_password.php`, `scripts/create_superadmin.php` |
| 3 | Access codes: CSPRNG (`random_int`), 12 chars, stored only as an Argon2id hash, shown once | `src/security.php` `random_access_code()`; `public/report.php` |
| 4 | SQL injection: PDO prepared statements only, `ATTR_EMULATE_PREPARES=false`, dynamic WHERE built from fixed fragments + placeholders | `src/db.php` `db()`; `public/dashboard.php`, `public/audit.php` |
| 5 | Input whitelists (type, severity, status, role, dates, IDs) | `src/validation.php`; `dashboard.php`, `report_view.php`, `admin_users.php` |
| 6 | XSS: `e()` = `htmlspecialchars(ENT_QUOTES)` on every output; JS uses `textContent` | `src/security.php` `e()`; all pages; `public/assets/app.js` |
| 7 | CSRF: random 256-bit token per session, `hash_equals`, checked **centrally for every POST** (public forms too); logout is POST-only | `src/security.php` `csrf_token()/csrf_field()/csrf_valid()`; `src/bootstrap.php` |
| 8 | Session cookie: HttpOnly, SameSite=Strict, **Secure when served over HTTPS** (`is_https()`), strict mode, cookies only | `src/security.php` `start_secure_session()`, `is_https()` |
| 9 | Session fixation: `session_regenerate_id(true)` on login, role change and password change | `src/auth.php` `attempt_login()`, `require_login()`; `change_password.php` |
| 10 | 15-minute idle timeout | `src/auth.php` `require_login()` (`IDLE_TIMEOUT_SECONDS`) |
| 11 | Full logout: clear `$_SESSION`, expire cookie, `session_destroy()` | `src/auth.php` `destroy_session()`; `public/logout.php` |
| 12 | Status, role and `session_version` re-read from DB on **every** request: disabled user kicked out at once, role change applies without re-login. A password change does `session_version + 1`, so **every other session of that user** (e.g. a stolen cookie) is logged out on its next request; the session that made the change keeps working | `src/auth.php` `require_login()`; `public/change_password.php`; `sql/schema.sql` `users.session_version` |
| 13 | Server-side RBAC (not just hidden buttons) | `src/auth.php` `require_login()`, `require_role()`; top of every staff page |
| 14 | Lockout: 5 failures → locked 15 min, generic error, audited. Wrong **"current password" on the change-password page counts too**, so a hijacked session can't be used to guess the password; the 5th failure there locks the account and logs the session out | `src/auth.php` `record_failed_password()`, `attempt_login()`; `public/change_password.php` |
| 15 | Username enumeration: same message + dummy `password_verify` for unknown users; same for status lookup | `src/auth.php`; `src/security.php` `DUMMY_HASH`; `public/status.php` |
| 16 | Uploads: ≤3 files, ≤5 MB, extension whitelist, real type via `finfo`, random stored name, stored outside `public/`, mode 0600 | `src/upload.php` `validate_uploads()`, `store_upload()` |
| 17 | Download only through authenticated script; `Content-Disposition: attachment`, `application/octet-stream`; stored-name regex blocks path traversal | `public/download.php`; `src/upload.php` `is_stored_name()` |
| 18 | Rate limit per IP (HTTP 429), all limits in one table `RATE_LIMITS`: reports 5 / 10 min, status lookups 10 / 10 min, **logins 10 / 10 min** (every login POST counts, checked before any hashing; stops password spraying across many accounts and makes deliberately locking out the Super Admin much harder), **registrations 3 / hour** (only attempts that pass validation and reach the Argon2 hash count; stops pending-account spam and hashing DoS). Blocked logins are audited as `login_rate_limited` | `src/security.php` `RATE_LIMITS`, `rate_limit_exceeded()`, `rate_limit_record()`, `rate_limit_allow()`; `report.php`, `status.php`, `login.php`, `register.php` |
| 19 | Client IP = `REMOTE_ADDR` only (X-Forwarded-For ignored, can't be spoofed to bypass limits) | `src/security.php` `client_ip()` |
| 20 | Rate-limit cleanup (rows > 1 day) on Super Admin dashboard load, via `sr_admin` | `public/dashboard.php` |
| 21 | Security headers: CSP `default-src 'self'` (no inline JS), X-Frame-Options DENY, nosniff, Referrer-Policy no-referrer, Cache-Control no-store, X-Powered-By removed, **HSTS** (`Strict-Transport-Security`) when on HTTPS | `src/security.php` `send_security_headers()` |
| 22 | No errors shown; logged to `storage/logs/php_errors.log`; generic exception page | `src/bootstrap.php`; `start.sh` |
| 23 | Secrets: DB credentials **and the encryption key** in git-ignored `config/config.local.php` (Linux: mode 600, owned by app user; Windows: `icacls`, only the current user); sample committed | `sql/setup.sh`; `.gitignore`; `config/config.sample.php` |
| 24 | Audit log: login, failed login, lockout, logout, status/severity change, assignment, deletion, approval/reject/disable/enable, role change, session revoked, downloads | `src/audit.php` `audit()`; callers in `auth.php`, `report_view.php`, `report_delete.php`, `admin_users.php` |
| 25 | Deletion: Super Admin only + typed confirmation; audit row written **before** delete; evidence files unlinked from disk | `public/report_delete.php` |
| 26 | Super Admin safety: cannot disable/demote self or the last active Super Admin | `public/admin_users.php` |
| 27 | New accounts are `analyst` + `pending`; only CLI (root) creates Super Admins | `public/register.php`; `scripts/create_superadmin.php` |
| 28 | No open redirect: `redirect()` only receives fixed paths | `src/security.php` `redirect()` |
| 29 | One clock: PHP runs in `Asia/Amman`, and every PDO connection runs `SET time_zone = ?` with PHP's current offset (e.g. `+03:00`), so audit/lockout/rate-limit times from MariaDB and PHP agree. An offset is used because this MariaDB has no time-zone tables (`'Asia/Amman'` → ERROR 1298) | `src/security.php` `APP_TIMEZONE`; `src/bootstrap.php`; `src/db.php` `db()`; `scripts/create_superadmin.php` |
| 30 | **Encryption at rest** for contact name/email/phone: libsodium `sodium_crypto_secretbox` (XSalsa20-Poly1305, authenticated), fresh random 24-byte nonce per value, stored as `base64(nonce ‖ ciphertext ‖ MAC)`. Decrypted **only** in `report_view.php`. A modified ciphertext fails the MAC and shows `[unreadable…]` instead of wrong data. Key handling: see below | `src/crypto.php` `encrypt_field()`, `decrypt_field()`; `public/report.php`; `public/report_view.php`; `sql/schema.sql` (wider columns) |
| 31 | **HTTPS option**: Apache + mod_ssl, self-signed RSA-3072 certificate, TLS 1.2/1.3 only, `DocumentRoot` = `public/` only, no directory listings, code deployed read-only for `www-data`, `config.local.php` 640 `root:www-data`. `php -S` stays the quick HTTP option | `scripts/setup_https.sh`; `docs/HTTPS.md` |
| 32 | **Windows setup** keeps the same controls without sudo. The MariaDB root password is read with `Read-Host -AsSecureString`; `setup.ps1` passes it to `mariadb.exe` through a temporary option file (only the current user can read it via `icacls`, deleted in `finally`), and `create_superadmin.ps1` passes it to PHP on STDIN. It is never on a command line, where other processes could see it. The generated DB passwords go to `mariadb.exe` on STDIN and are never written to disk except in `config.local.php`, which is restricted with `icacls` and written without a BOM. DB accounts are `@'127.0.0.1'`, so only local TCP clients can use them | `scripts/setup.ps1` `Read-SecretText`, `Invoke-MariaDb`, `Protect-File`; `scripts/create_superadmin.ps1`; `scripts/create_superadmin.php` (`IS_WINDOWS`); `sql/roles.sql` `__DB_HOST__` |

## Database least privilege (`sql/roles.sql`)

The app chooses the MariaDB account by context (`src/db.php`):
public pages → `sr_public`, login/register/change-password → `sr_auth`,
logged-in pages → `sr_analyst` or `sr_admin` according to the role **re-read from the DB on every request**.
Each account has no direct privileges (`REVOKE ALL`) and gets everything from its role via `SET DEFAULT ROLE`.

### role_public (`sr_public`)
| Grant | Why |
|---|---|
| `INSERT (tracking_id, access_code_hash, incident_type, title, description, incident_at, affected_system, severity, contact_*)` on reports | Exactly the reporter's fields. **`status`, `assigned_to`, `created_at`, `updated_at` are not insertable**, so they always get the DB defaults (`New`, `NOW()`). A tampered form can't file a "Closed" or pre-assigned report. |
| `SELECT (tracking_id, access_code_hash, incident_type, status, updated_at)` on reports | The status lookup needs exactly these columns. It cannot read descriptions or contact data of anyone's report. |
| **No UPDATE** on reports | With `UPDATE(tracking_id)` the public account could rewrite the tracking ID of *any* report. Instead the tracking number comes from `NEXT VALUE FOR report_seq` **before** a single INSERT. |
| `SELECT, INSERT` on sequence `report_seq` | What MariaDB requires for `SELECT NEXT VALUE FOR` (verified: INSERT alone fails with ERROR 1142). SELECT only reveals the current counter, which is not secret since tracking numbers are sequential; the access code protects each report. Residual risk: with stolen `sr_public` credentials someone could `SETVAL` the sequence, which only causes duplicate-key failures (DoS), not data exposure. |
| `INSERT` on evidence | Store file metadata for a new report. |
| `SELECT, INSERT` on rate_limits | Count recent attempts + record one. |

### role_auth (`sr_auth`)
| Grant | Why |
|---|---|
| `SELECT (id, username, password_hash, role, status, failed_attempts, locked_until, session_version)` on users | Login needs the hash, status (pending?), lock state, and the session version to store in the new session. Not `created_at`/`last_login`. |
| `INSERT (username, password_hash)` on users | Registration. **`role` and `status` cannot be inserted**, so they fall back to `analyst`/`pending`. Even a bug or injection in `register.php` cannot create an active Super Admin. |
| `UPDATE (failed_attempts, locked_until, last_login, password_hash, session_version)` on users | Lockout counters, last login, change password (+ `session_version` bump that ends other sessions). **Not `role`/`status`**, so no self-approval or self-promotion. |
| `INSERT` on audit_log | Log login, failure, lockout, registration, password change. |
| `SELECT, INSERT` on rate_limits | Per-IP limits on login (10 / 10 min) and registration (3 / hour). No DELETE: only `sr_admin` can clean the table. |
| *Nothing on reports* | Auth pages never touch reports. |

### role_analyst (`sr_analyst`)
| Grant | Why |
|---|---|
| `SELECT (all columns except access_code_hash)` on reports | Analysts need report content but never the reporter's secret hash (it could be brute-forced offline). |
| `UPDATE (status, severity, assigned_to, updated_at)` on reports | Only the workflow fields. The reporter's original title/description/contact data can't be altered (evidence integrity). |
| `SELECT` on evidence | List + download files. |
| `SELECT, INSERT` on report_notes | Read/add internal notes. No UPDATE/DELETE, so notes are append-only. |
| `SELECT (id, username, role, status, session_version)` on users | Assignee dropdown, note authors, and the per-request session re-check (`status`, `role`, `session_version`). **Never `password_hash`**, and no UPDATE on users. |
| `INSERT` on audit_log | Log their actions. No SELECT: analysts can't read the audit trail. |
| **No DELETE anywhere** | Even with SQL injection an analyst session can't delete data. |

### role_admin (`sr_admin`)
| Grant | Why |
|---|---|
| `role_analyst` | Everything an analyst can do. |
| `DELETE` on reports | FR-26. Evidence/notes go via `ON DELETE CASCADE`. |
| `SELECT (id, username, role, status, failed_attempts, locked_until, session_version, created_at, last_login)` on users | User management screen + session re-check. **No `password_hash`**: even the admin connection can't dump hashes. |
| `UPDATE (role, status)` on users | Approve/reject/disable/enable/change role. No password or username changes, no INSERT (Super Admins are created only via the root CLI). |
| `SELECT` on audit_log | FR-28. No UPDATE/DELETE: the audit trail can't be tampered with from the app. |
| `SELECT, DELETE` on rate_limits | Daily cleanup of old rows. |

## Encryption key handling (contact details)

| Question | Answer |
|---|---|
| Where is the key? | `config/config.local.php` → `'crypto_key'` (32 random bytes, base64). Never in the database, never in git (`.gitignore`), file mode 600. |
| Who creates it? | `sql/setup.sh`, with `sodium_crypto_secretbox_keygen()`, **only if the config has no key yet**. Re-running setup (even with `--reset`) keeps the existing key, because a new key would make existing data unreadable. |
| What does it protect against? | Anyone who gets the **database without the config file**: a DB dump or backup, a stolen disk image of the DB server, or SQL injection that reads rows. They see only base64 ciphertext. |
| What does it NOT protect against? | An attacker who can read `config.local.php` (code execution on the web server) gets the key too. Staff who can open a report see the details by design. |
| Why a nonce per value? | Reusing a nonce with the same key breaks XSalsa20's secrecy. Random 24-byte nonces make collisions practically impossible, and identical emails don't produce identical ciphertexts, so reports can't be linked to the same reporter by comparing columns. |
| **What if the key is lost?** | Contact details of every existing report become **permanently unreadable**; the page shows `[unreadable: wrong key or tampered data]`. Everything else (description, evidence, status, access codes) still works, since only the three contact columns are encrypted. A new key from `setup.sh` applies to new reports only. **Back up `config.local.php` (or just the key) offline**, separately from DB backups. |
| What if the key leaks? | Generate a new key and re-encrypt: decrypt every contact column with the old key, encrypt with the new one, in one maintenance script. *Not implemented in this project (documented limitation).* |
| Limitation | secretbox has no "associated data", so a DB admin could swap two ciphertexts between rows/columns undetected. The app accounts can't do that: no web DB account has UPDATE on contact columns. |

### Known limitations (honest notes for the demo)
* All four DB passwords are in one config file. An attacker with code execution on the server gets all of them. DB roles limit the damage of **SQL injection and logic bugs**, not of a full server compromise.
* Rate limiting is per IP; many IPs (botnet) can still spread attempts. Lockout is per account, which lets an attacker lock a known username for 15 min (accepted trade-off, logged); the login limit means one IP can lock at most 2 accounts per 10 min.
* Users behind one shared IP (campus NAT) share the login/report/lookup quotas. The same goes for a **VS Code port-forwarding link** (Windows demo): every visitor arrives as 127.0.0.1, so they all share one quota and one audit IP. This is the price of not trusting `X-Forwarded-For`.
* Windows: MariaDB's *Enable networking* listens on port 3306 on all interfaces. The `sr_*` accounts are `@'127.0.0.1'` and remote root access is off by default, but a firewall rule blocking 3306 from the network is still recommended.
* `php -S` serves plain HTTP on 127.0.0.1 (no Secure cookie, no HSTS). `scripts/setup_https.sh` adds HTTPS, but with a **self-signed** certificate (browser warning, HSTS only 1 day). Production needs a trusted certificate, a 1-year HSTS and a port 80 → 443 redirect.
