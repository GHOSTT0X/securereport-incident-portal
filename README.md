# SecureReport: Cyber Incident Reporting Portal

University cybersecurity course project. PHP 8 (no framework), MariaDB, plain HTML/CSS/JS.
No CDNs, so it works fully offline.

* **Reporters** (public, no account): submit incidents, check status with tracking ID + access code.
* **Security Analysts**: dashboard, search/filter, change status/severity/assignee, internal notes.
* **Super Admin**: everything above + approve/reject/disable staff, change roles, delete reports, audit log.

## Setup on Kali Linux (from zero)

```bash
# 1. Packages (already present on a default Kali; install if missing)
sudo apt update
sudo apt install -y php php-cli php-mysql mariadb-server curl   # php-mbstring optional (fallback included)

# 2. Start MariaDB (and optionally start it at boot)
sudo systemctl start mariadb
sudo systemctl enable mariadb      # optional

# 3. Go to the project
cd "cyber incident report portal"

# 4. Create database, tables, sequence, roles, DB accounts and config/config.local.php
sudo bash sql/setup.sh             # add --reset to wipe the DB and uploads and start fresh

# 5. Create the first Super Admin (prompts for username + password, min 10 chars)
sudo php scripts/create_superadmin.php

# 6. Run the app
./start.sh                         # = php -S 127.0.0.1:8000 -t public, with 5 MB upload limit
# open http://127.0.0.1:8000
```

`php -S 127.0.0.1:8000 -t public` also works, but PHP's default `upload_max_filesize` is 2 MB.
`start.sh` raises it to the app's 5 MB limit and forces `display_errors=0`.

### What `sql/setup.sh` does
1. Runs `sql/schema.sql` (database `securereport`, 6 tables + the `report_seq` sequence).
2. Generates 4 random passwords and runs `sql/roles.sql`, which creates the roles `role_public`,
   `role_auth`, `role_analyst`, `role_admin` and the accounts `sr_public`, `sr_auth`, `sr_analyst`,
   `sr_admin` (each with `SET DEFAULT ROLE`).
3. Writes `config/config.local.php` (git-ignored), then **chowns it to your user with mode 600**,
   and chowns `storage/` to you. Without that, `php -S` (running as you, not root) could not read the
   config or write uploads.

Re-running `setup.sh` keeps the data but recreates the DB accounts with new passwords and a new config.
It also generates the **encryption key for contact details** on the first run and keeps it on every re-run.
**Back up `config/config.local.php`**: if the key is lost, contact details of existing reports can never
be decrypted (see docs/SECURITY.md, "Encryption key handling").

### Why `create_superadmin.php` needs sudo
On purpose, **no web DB account can create an active Super Admin**. `sr_auth` may only INSERT
`(username, password_hash)` (role/status default to `analyst`/`pending`), and `sr_admin` can't insert
users at all. The script therefore connects as **MariaDB root through the unix socket**, which is only
possible for the OS root user, hence `sudo`. There are no default or hardcoded passwords.

## Using the app
| Who | Where |
|---|---|
| Reporter | `/report.php` → note the tracking ID + access code (shown once) → `/status.php` |
| New staff | `/register.php` → wait for approval |
| Super Admin | `/admin_users.php` (approve, roles), `/audit.php` |
| Staff | `/dashboard.php` → open a report → status/severity/assign/notes, evidence download |

## Tests
```bash
./start.sh &                                   # server must be running
ADMIN_USER=<superadmin> ADMIN_PASS='<password>' bash tests/run_tests.sh
```
The suite covers CSRF, validation, uploads, status lookup, registration/approval, lockout, RBAC,
SQL injection, session regeneration/revocation, deletion, and DB-level privileges via the `mariadb` CLI.
All requests come from 127.0.0.1, so each test section first clears the `rate_limits` table through
the `sr_admin` account, then each rate limit is tested on its own. The suite can be re-run any time.
Don't run it against a server with real users: it clears their rate-limit counters too.

## Optional: HTTPS (Apache + mod_ssl)
```bash
sudo bash scripts/setup_https.sh      # https://localhost, self-signed certificate
```
Over HTTPS the session cookie gets the `Secure` flag and the app sends HSTS. See [docs/HTTPS.md](docs/HTTPS.md).
`./start.sh` (plain HTTP) stays the quick option.

## Privilege demo (course requirement)
```bash
sudo bash sql/privilege_demo.sh
```
See [docs/privilege-demo.md](docs/privilege-demo.md).

## Maintenance notes
* Old `rate_limits` rows (> 1 day) are deleted whenever a **Super Admin** opens the dashboard,
  using the `sr_admin` connection. No MariaDB EVENT is used, so **`event_scheduler` does not need
  to be enabled**.
* PHP errors go to `storage/logs/php_errors.log`. Users only ever see a generic message.

## Layout
```
public/    web root (only folder served): pages + assets
src/       app logic (outside web root): security, auth, db, audit, validation, upload...
config/    config.sample.php (committed), config.local.php (generated, git-ignored)
storage/   uploads/ (evidence, outside web root), logs/
sql/       schema.sql, roles.sql, setup.sh, demo_excessive_privileges.sql, privilege_demo.sh
scripts/   create_superadmin.php, setup_https.sh
docs/      SECURITY.md, HTTPS.md, privilege-demo.md
tests/     run_tests.sh
```
