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

## Run on Windows (10/11, native, no WSL)

Everything runs in **PowerShell**, e.g. VS Code's terminal (*Terminal → New Terminal*; PowerShell is the default).
The Linux setup above is unchanged; these are the Windows equivalents.

**1. Install PHP and MariaDB**
```powershell
winget install -e --id PHP.PHP.8.4
winget install -e --id MariaDB.Server --interactive
```
`--interactive` shows the MariaDB installer instead of a silent install, so you can **set the root password**.
Use a strong one and remember it: `setup.ps1` and `create_superadmin.ps1` ask for it.
Keep *Enable networking* (TCP port 3306) and *Install as service* on.
Leave *Enable access from remote machines for 'root'* **unchecked**.
Then close and reopen VS Code / the terminal so the new PATH is picked up.

**If the MariaDB service doesn't exist after `winget install MariaDB.Server`**

Sometimes the installer copies the files but never creates the database and the Windows service.
In that case `Get-Service MariaDB` says *Cannot find any service*, and `setup.ps1` can't log in as root.
This fix worked. Run it in a terminal **opened as Administrator**:
```powershell
# MariaDB install folder, e.g. C:\Program Files\MariaDB 11.8 (newest one if there are several)
$mdb = (Get-ChildItem 'C:\Program Files' -Directory -Filter 'MariaDB*' |
        Sort-Object Name -Descending | Select-Object -First 1).FullName

# 1. Check the data folder is EMPTY. If it lists files, stop: that's an existing database.
Get-ChildItem "$mdb\data"
#    Delete the empty data folder (mariadb-install-db refuses to use an existing one)
Remove-Item -Recurse -Force "$mdb\data"

# 2. Create the system tables, the root password and the Windows service "MariaDB" on port 3306
& "$mdb\bin\mariadb-install-db.exe" --datadir="$mdb\data" --service=MariaDB --port=3306 --password=YOUR_ROOT_PASSWORD

# 3. Start it (it's set to start automatically from now on)
Start-Service MariaDB
Get-Service MariaDB          # Status should be "Running"
```
`--password=` puts the root password on the command line, so it's saved in PowerShell's history file.
Afterwards, delete that line from the file shown by `(Get-PSReadLineOption).HistorySavePath`.
Then continue with step 2.

**2. Get the project and open it in VS Code**
```powershell
git clone https://github.com/GHOSTT0X/securereport-incident-portal.git   # private repo: sign in when asked
cd securereport-incident-portal
code .
```

**3. Set up PHP, the database and the config**
```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1          # add -Reset to wipe DB + uploads
```
`-ExecutionPolicy Bypass` applies only to that one command: Windows blocks unsigned scripts by default,
and this doesn't change any system setting. `scripts\setup.ps1`:
* finds `php.exe` and `mariadb.exe`. It looks on PATH, and for MariaDB also in `C:\Program Files\MariaDB <version>\bin`,
  which the installer doesn't add to PATH.
* creates `php.ini` from `php.ini-development` if it's missing (an existing one is backed up first). It sets `extension_dir`,
  enables `pdo_mysql`, `sodium`, `fileinfo`, `mbstring` and `openssl`, and sets the upload limits (5 MB per file, 16 MB per request).
* asks for the MariaDB root password (hidden), then runs `sql\schema.sql` and `sql\roles.sql` as root over TCP
  (127.0.0.1:3306). The DB accounts are created as `'sr_…'@'127.0.0.1'`.
* generates the 4 DB passwords and, on the first run only, the encryption key, and writes
  `config\config.local.php` (`socket` empty, `host` 127.0.0.1). Its NTFS permissions are limited to your user with `icacls`.

**4. Create the first Super Admin**
```powershell
powershell -ExecutionPolicy Bypass -File scripts\create_superadmin.ps1
```
It asks for the username, the password (twice) and the MariaDB root password. The passwords are typed hidden
and passed to PHP on STDIN, never on the command line.

**5. Start the server** and open http://127.0.0.1:8000
```powershell
.\start.bat                      # or: powershell -ExecutionPolicy Bypass -File start.ps1
```
This runs the same `php -S` command and `-d` flags as `start.sh`. Stop it with Ctrl+C.

**6. Share a link with VS Code's Ports panel** (needs VS Code signed in with GitHub or Microsoft)
1. Open the **Ports** panel (next to *Terminal*, or *View → Open View… → Ports*).
2. **Forward a Port** → enter `8000`.
3. Right-click the port → **Port Visibility → Public**.
4. Copy the forwarded address (`https://…-8000….devtunnels.ms`) and share it. Visitors see a dev-tunnels notice page first.

Before you share it, know this:
* **Public means anyone with the link** reaches your app. Use test data only, and use *Stop Forwarding Port* when the demo is over.
* Through the tunnel **every visitor reaches PHP as 127.0.0.1**. The app deliberately trusts only `REMOTE_ADDR`, never
  `X-Forwarded-For` (that header could be faked to get around the limits). So all visitors share one rate-limit quota:
  10 logins in 10 minutes from anyone blocks logins for everyone until the window passes. The audit log also shows 127.0.0.1 for everyone.
* The link is HTTPS, but `php -S` only sees plain HTTP behind the tunnel, so the cookie gets no `Secure` flag and no HSTS is sent.

**What differs from Linux, and what is Linux-only**

| | Linux | Windows |
|---|---|---|
| DB connection | unix socket, accounts `@'localhost'` | TCP 127.0.0.1:3306, accounts `@'127.0.0.1'` |
| Root access for setup / Super Admin | `sudo` + unix_socket (no root password) | MariaDB root password, hidden prompt |
| `config.local.php` protection | `chmod 600` | `icacls` (only your user) |
| Start | `./start.sh` | `start.bat` / `start.ps1` |
| `tests/run_tests.sh`, `sql/privilege_demo.sh`, `scripts/setup_https.sh` | yes | **no** (bash / Apache). The privilege demo can be typed by hand (docs/privilege-demo.md) with `mariadb.exe -h 127.0.0.1` and `@'127.0.0.1'` |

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
scripts/   create_superadmin.php, setup_https.sh (Linux); setup.ps1, create_superadmin.ps1 (Windows)
docs/      SECURITY.md, HTTPS.md, privilege-demo.md
tests/     run_tests.sh (Linux)
start.sh   dev server (Linux); start.ps1 / start.bat (Windows)
```
