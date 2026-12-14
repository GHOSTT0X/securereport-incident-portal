# Optional: HTTPS with Apache + mod_ssl (self-signed certificate)

`./start.sh` (PHP built-in server, plain HTTP on 127.0.0.1:8000) is the quick option for development.
This optional setup serves the same app over **HTTPS at https://localhost** so you can show:

* the session cookie gets the **`Secure`** flag (never sent over plain HTTP),
* the app sends **HSTS** (`Strict-Transport-Security`),
* only TLS 1.2 / 1.3 are accepted.

Nothing in the PHP code changes between the two modes: `is_https()` in `src/security.php` sees
`HTTPS=on` (set by mod_ssl) and turns on the Secure flag and HSTS automatically.

## Setup
```bash
sudo bash sql/setup.sh                 # if not done yet (DB + config)
sudo bash scripts/setup_https.sh       # Apache vhost on :443 + certificate
# open https://localhost/  -> accept the self-signed certificate warning once
```
Re-run `sudo bash scripts/setup_https.sh` after every code change. It copies the code again, and keeps
the certificate and the uploaded files.

## What the script does
| Step | Detail | Why |
|---|---|---|
| Packages | installs `apache2 libapache2-mod-php openssl rsync` only if missing (all present on Kali) | |
| Deploy copy | `rsync` to `/var/www/securereport` (without `.git/`, `tests/`, `storage/`) | Apache runs as `www-data`, which can't enter `/home/<you>` (mode 700) |
| Permissions | code `root:root` 755/644 (read-only for Apache); `config.local.php` `root:www-data` **640**; `storage/` `www-data` **700** | A compromised PHP process can't modify the code; secrets readable only by the web server group |
| Certificate | `openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes`, SAN `localhost` + `127.0.0.1`, key mode 600, in `/etc/ssl/securereport/` | Self-signed: encrypts traffic but is not trusted by browsers (warning) |
| Virtual host | `/etc/apache2/sites-available/securereport-ssl.conf`: `DocumentRoot …/public`, `SSLProtocol -all +TLSv1.2 +TLSv1.3`, `Options -Indexes -FollowSymLinks`, `AllowOverride None`, same PHP limits as `start.sh`, `X-Powered-By` removed | Only `public/` is reachable; no directory listings; no old TLS |
| Enable | `a2enmod ssl headers`, `a2ensite securereport-ssl`, `apache2ctl configtest`, restart | The default site on port 80 is left untouched |

## Notes
* **Same database, separate uploads.** Both modes use the same MariaDB and config, but evidence files
  uploaded through Apache live in `/var/www/securereport/storage/uploads`, and those uploaded through
  `php -S` live in the project folder. Use one mode at a time for a demo.
* **HSTS max-age is 1 day** for the demo (a self-signed cert on localhost). Production: a real certificate
  (e.g. Let's Encrypt), `max-age=31536000; includeSubDomains`, and redirect port 80 to 443.
* Browsers ignore HSTS from a certificate they don't trust until you accept it. That's expected with
  self-signed certificates.
* Test it: `HTTPS_BASE=https://localhost ADMIN_USER=… ADMIN_PASS=… bash tests/run_tests.sh`
  adds an HTTPS section (Secure cookie, HSTS, TLS 1.1 refused, login over HTTPS).

## Remove
```bash
sudo bash scripts/setup_https.sh --remove   # disables the site, deletes /var/www/securereport and the cert
```
