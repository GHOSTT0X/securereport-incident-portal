#!/usr/bin/env bash
# SecureReport end-to-end security tests with curl + mariadb CLI.
# Needs: server running (./start.sh) and an existing Super Admin.
#   ADMIN_USER=admin ADMIN_PASS='...' bash tests/run_tests.sh
# All requests come from 127.0.0.1, so every section starts by clearing the
# rate_limits table (through sr_admin, the only account with DELETE on it);
# each limit is then tested on its own. Re-runnable at any time.
set -uo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE="${BASE:-http://127.0.0.1:8000}"
: "${ADMIN_USER:?set ADMIN_USER}" "${ADMIN_PASS:?set ADMIN_PASS}"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
SUF=$RANDOM$RANDOM
PASS=0; FAIL=0

ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }   # expect "<desc>" "<test expr>"
section() { clear_limits; echo; echo "== $1"; }

jar()  { echo "$TMP/$1.jar"; }
# get <jar> <path>: body to stdout
get()  { curl -s -b "$(jar "$1")" -c "$(jar "$1")" "$BASE/$2"; }
# status <jar> <path>: "<http_code> <redirect_url>"
status() { curl -s -o "$TMP/body" -b "$(jar "$1")" -c "$(jar "$1")" -w '%{http_code} %{redirect_url}' "$BASE/$2"; }
# post <jar> <path> [curl args]: "<http_code> <redirect_url>", body in $TMP/body
post() { local j=$1 p=$2; shift 2
         curl -s -o "$TMP/body" -b "$(jar "$j")" -c "$(jar "$j")" -w '%{http_code} %{redirect_url}' "$BASE/$p" "$@"; }
token() { get "$1" "$2" | grep -oP 'name="csrf_token" value="\K[^"]+' | head -1; }
sid()   { awk '$6=="SRSESSID"{print $7}' "$(jar "$1")" 2>/dev/null; }
body()  { cat "$TMP/body"; }
login() { local t; t=$(token "$1" login.php)
          post "$1" login.php --data-urlencode "csrf_token=$t" --data-urlencode "username=$2" --data-urlencode "password=$3"; }
register() { local t; t=$(token "$1" register.php)
          post "$1" register.php --data-urlencode "csrf_token=$t" --data-urlencode "username=$2" \
               --data-urlencode "password=$3" --data-urlencode "confirm=$3"; }
user_id() { get admin admin_users.php | tr -d '\n' \
            | grep -oP "<td>$1( <span[^<]*</span>)?</td>.*?name=\"user_id\" value=\"\K\d+" | head -1; }
admin_act() { local t; t=$(token admin admin_users.php)
          post admin admin_users.php --data-urlencode "csrf_token=$t" --data-urlencode "user_id=$1" \
               --data-urlencode "action=$2" ${3:+--data-urlencode "role=$3"} >/dev/null; }
report_form() {  # report_form <jar> <token> [extra curl args...]
  local j=$1 t=$2; shift 2
  post "$j" report.php --form-string "csrf_token=$t" --form-string "incident_type=phishing" \
    --form-string "title=Fake bank email" --form-string "description=I received an email asking for my bank password." \
    --form-string "incident_at=$(date +%Y-%m-%dT%H:%M)" --form-string "affected_system=student mail account" \
    --form-string "severity=Medium" --form-string "contact_email=" "$@"; }

CFG="$APP_DIR/config/config.local.php"
dbrun() {  # dbrun <account> <sql>: run SQL as one of the app's DB accounts (errors included)
  local cnf; cnf=$(mktemp); chmod 600 "$cnf"
  php -r '$c=require $argv[1]; $a=$c["accounts"][$argv[2]]; echo "[client]\nuser={$a["user"]}\npassword={$a["pass"]}\n";' "$CFG" "$1" > "$cnf"
  mariadb --defaults-extra-file="$cnf" securereport -N -e "$2" 2>&1; rm -f "$cnf"; }
clear_limits() { dbrun admin "DELETE FROM rate_limits" >/dev/null; }

# ---------------------------------------------------------------------------
section "Security headers and cookie flags"
H=$(curl -sI "$BASE/index.php")
expect "Content-Security-Policy default-src 'self'" "grep -qi \"content-security-policy: default-src 'self'\" <<<\"\$H\""
expect "X-Frame-Options: DENY"              "grep -qi 'x-frame-options: DENY' <<<\"\$H\""
expect "X-Content-Type-Options: nosniff"    "grep -qi 'x-content-type-options: nosniff' <<<\"\$H\""
expect "Referrer-Policy set"                "grep -qi 'referrer-policy:' <<<\"\$H\""
expect "Session cookie HttpOnly + SameSite=Strict" "grep -i 'set-cookie: SRSESSID' <<<\"\$H\" | grep -qi 'httponly' && grep -i 'set-cookie: SRSESSID' <<<\"\$H\" | grep -qi 'samesite=strict'"
expect "Plain HTTP: no Secure flag, no HSTS (they need HTTPS)" "! grep -i 'set-cookie: SRSESSID' <<<\"\$H\" | grep -qi '; secure' && ! grep -qi 'strict-transport-security' <<<\"\$H\""
expect "No X-Powered-By header (PHP version hidden)" "! grep -qi 'x-powered-by' <<<\"\$H\""
expect "No PHP error text in pages" "! grep -qi 'Fatal error\\|Warning:' <<<\"\$(get pub index.php)\""

section "Public report submission"
printf 'Dec 14 10:00 suspicious login from 203.0.113.7\n' > "$TMP/evidence.log"
R=$(report_form nocsrf "" -F "evidence[]=@$TMP/evidence.log")
expect "Report WITHOUT CSRF token -> 400 rejected" "[[ '$R' == 400* ]]"
R=$(report_form nocsrf "forged-token-123")
expect "Report with WRONG CSRF token -> 400 rejected" "[[ '$R' == 400* ]]"

T=$(token pub report.php)
CEMAIL="reporter.$SUF@example.com"; CNAME="Lina Haddad"; CPHONE="+962 79 555 0101"
R=$(report_form pub "$T" -F "evidence[]=@$TMP/evidence.log" --form-string "contact_email=$CEMAIL" \
      --form-string "contact_name=$CNAME" --form-string "contact_phone=$CPHONE")
TRACK=$(body | grep -oP 'Tracking ID: <strong class="mono">\K[^<]+')
CODE=$(body | grep -oP 'access code: <strong class="mono">\K[^<]+')
expect "Valid report -> 200 + tracking ID ($TRACK)" "[[ '$R' == 200* && '$TRACK' =~ ^INC-[0-9]{4}-[0-9]{6}$ ]]"
expect "Access code shown once ($CODE)" "[[ '$CODE' =~ ^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$ ]]"
expect "Safety tips for phishing shown" "body | grep -q 'Safety tips: Phishing'"
expect "Evidence file stored with random name outside public/" "ls '$APP_DIR/storage/uploads' | grep -qE '^[a-f0-9]{32}\.log$'"

T=$(token pub report.php)
post pub report.php --form-string "csrf_token=$T" --form-string "incident_type=hacking" --form-string "title=" \
  --form-string "description=short" --form-string "incident_at=yesterday" --form-string "affected_system=" \
  --form-string "severity=Extreme" --form-string "contact_email=not-an-email" >/dev/null
expect "Validation: one clear message per invalid field" \
  "body | grep -q 'Choose an incident type' && body | grep -q 'Title is required' && body | grep -q 'valid date' && body | grep -q 'Choose a severity' && body | grep -q 'valid email'"

printf '<?php system($_GET["c"]); ?>\n' > "$TMP/shell.php"
T=$(token pub report.php)
report_form pub "$T" -F "evidence[]=@$TMP/shell.php;type=image/png" >/dev/null
expect "Upload shell.php -> rejected (extension whitelist)" "body | grep -q 'only PNG, JPG, PDF, TXT and LOG'"
cp "$TMP/shell.php" "$TMP/shell.png"
T=$(token pub report.php)
report_form pub "$T" -F "evidence[]=@$TMP/shell.png;type=image/png" >/dev/null
expect "Upload PHP code renamed shell.png -> rejected (finfo real type)" "body | grep -q 'does not match its extension'"
expect "No .php file ever written to storage/uploads" "! ls '$APP_DIR/storage/uploads' | grep -qi php"

section "Status lookup"
T=$(token pub status.php)
post pub status.php --data-urlencode "csrf_token=$T" --data-urlencode "tracking_id=$TRACK" --data-urlencode "access_code=$CODE" >/dev/null
expect "Right tracking ID + code -> shows type and status New" "body | grep -q 'Phishing' && body | grep -q 'b-new'"
T=$(token pub status.php)
post pub status.php --data-urlencode "csrf_token=$T" --data-urlencode "tracking_id=$TRACK" --data-urlencode "access_code=AAAA-BBBB-CCCC" >/dev/null
expect "Wrong code -> generic 'no report matches', no data" "body | grep -q 'No report matches' && ! body | grep -q 'b-new'"
T=$(token pub status.php)
post pub status.php --data-urlencode "csrf_token=$T" --data-urlencode "tracking_id=$TRACK' OR '1'='1" --data-urlencode "access_code=$CODE" >/dev/null
expect "SQLi in tracking ID -> rejected by format check" "body | grep -q 'Enter a tracking ID like'"

section "Access control without login"
expect "dashboard.php -> redirect to login"  "[[ \"\$(status anon dashboard.php)\" == *'302'*login.php ]]"
expect "admin_users.php -> redirect to login" "[[ \"\$(status anon admin_users.php)\" == *'302'*login.php ]]"
expect "download.php -> redirect to login"   "[[ \"\$(status anon 'download.php?id=1')\" == *'302'*login.php ]]"
for f in ../storage/logs/php_errors.log ../config/config.local.php ../src/security.php; do
  # php -S answers unknown paths with public/index.php: check the CONTENT is not the file
  expect "$f not served over HTTP" "! curl -s --path-as-is '$BASE/$f' | grep -qE 'Uncaught|accounts|DUMMY_HASH'"
done
R=$(post anon login.php --data-urlencode "username=$ADMIN_USER" --data-urlencode "password=$ADMIN_PASS")
expect "Login POST without CSRF token -> 400" "[[ '$R' == 400* ]]"

section "Registration -> pending -> approval -> login"
U1="analyst_$SUF"; P1="Analyst-Pass-$SUF"
register r1 "u_$SUF" "short" >/dev/null
expect "Password shorter than 10 chars rejected" "body | grep -q 'at least 10 characters'"
register r1 "$U1" "$P1" >/dev/null
expect "Register $U1 -> 'waiting for approval'" "body | grep -q 'must approve it'"
register r1 "$U1" "$P1" >/dev/null
expect "Duplicate username rejected" "body | grep -q 'not available'"
login u1 "$U1" "$P1" >/dev/null
expect "Pending account cannot log in" "body | grep -q 'waiting for Super Admin approval'"

get admin login.php >/dev/null; SID_BEFORE=$(sid admin)
R=$(login admin "$ADMIN_USER" "$ADMIN_PASS"); SID_AFTER=$(sid admin)
expect "Super Admin login -> 302 dashboard" "[[ '$R' == 302*dashboard.php ]]"
expect "Session ID changes after login (regenerate)" "[[ -n '$SID_BEFORE' && -n '$SID_AFTER' && '$SID_BEFORE' != '$SID_AFTER' ]]"

UID1=$(user_id "$U1"); admin_act "$UID1" approve
get u1 login.php >/dev/null; S1=$(sid u1)
R=$(login u1 "$U1" "$P1")
expect "After approval, $U1 logs in -> 302 dashboard" "[[ '$R' == 302*dashboard.php ]]"
expect "Analyst session ID changed after login" "[[ '$S1' != \"\$(sid u1)\" ]]"

section "Role-based access (analyst)"
DASH=$(get u1 dashboard.php)
RID=$(grep -oP "report_view.php\?id=\K\d+(?=\">$TRACK)" <<<"$DASH")
expect "Analyst sees the report on the dashboard" "[[ -n '$RID' ]]"
expect "Analyst GET admin_users.php -> 403" "[[ \"\$(status u1 admin_users.php)\" == 403* ]]"
expect "Analyst GET audit.php -> 403"       "[[ \"\$(status u1 audit.php)\" == 403* ]]"
T=$(token u1 dashboard.php)
R=$(post u1 report_delete.php --data-urlencode "csrf_token=$T" --data-urlencode "id=$RID" --data-urlencode "confirm_tracking=$TRACK")
expect "Analyst POST report_delete.php -> 403 refused" "[[ '$R' == 403* ]]"
expect "Report still exists after analyst delete attempt" "get u1 'report_view.php?id=$RID' | grep -q '$TRACK'"

T=$(token u1 "report_view.php?id=$RID")
post u1 "report_view.php?id=$RID" --data-urlencode "csrf_token=$T" --data-urlencode "action=update" \
  --data-urlencode "status=Under Review" --data-urlencode "severity=High" --data-urlencode "assigned_to=$UID1" >/dev/null
post u1 "report_view.php?id=$RID" --data-urlencode "csrf_token=$T" --data-urlencode "action=note" \
  --data-urlencode "note=INTERNAL-NOTE-$SUF <script>alert(1)</script>" >/dev/null
V=$(get u1 "report_view.php?id=$RID")
SUBMITTED=$(grep -oP '<th>Submitted</th><td>\K[^<]+' <<<"$V")
DRIFT=$(( $(date +%s) - $(TZ=Asia/Amman date -d "$SUBMITTED" +%s) ))
expect "Time zone: DB timestamp is Asia/Amman time ($SUBMITTED, drift ${DRIFT}s)" "(( DRIFT >= -5 && DRIFT < 600 ))"
expect "Contact details decrypted on the report page" "grep -q '$CEMAIL' <<<\"\$V\" && grep -q '$CNAME' <<<\"\$V\" && grep -qF '$CPHONE' <<<\"\$V\""
RAW=$(dbrun analyst "SELECT contact_email FROM reports WHERE tracking_id='$TRACK'")
expect "Contact email in the DB is ciphertext, not plain text" "[[ -n '$RAW' && '$RAW' != *'@'* && '$RAW' != *'$SUF'* ]]"
expect "Ciphertext = base64(24B nonce + data + 16B MAC)" "[[ \$(base64 -d <<<'$RAW' | wc -c) -eq \$(( 24 + \${#CEMAIL} + 16 )) ]]"
RAWN=$(dbrun analyst "SELECT contact_name FROM reports WHERE tracking_id='$TRACK'")
expect "Contact name in the DB is ciphertext" "[[ -n '$RAWN' && '$RAWN' != *'Lina'* ]]"
TAMPER=$(php -r 'define("APP_ROOT", $argv[1]); require APP_ROOT."/src/db.php"; require APP_ROOT."/src/crypto.php";
  $c = $argv[2]; $c[30] = $c[30] === "A" ? "B" : "A"; echo decrypt_field($c);' "$APP_DIR" "$RAW" 2>/dev/null)
expect "Tampered ciphertext detected by the MAC (not decrypted)" "[[ '$TAMPER' == '[unreadable'* ]]"
expect "Analyst changes status/severity/assignee" "grep -q 'b-underreview' <<<\"\$V\" && grep -q 'b-high' <<<\"\$V\""
expect "Note stored and HTML-escaped (XSS neutralised)" "grep -q 'INTERNAL-NOTE-$SUF &lt;script&gt;' <<<\"\$V\""
T=$(token pub status.php)
post pub status.php --data-urlencode "csrf_token=$T" --data-urlencode "tracking_id=$TRACK" --data-urlencode "access_code=$CODE" >/dev/null
expect "Reporter sees new status, NOT the internal note" "body | grep -q 'b-underreview' && ! body | grep -q 'INTERNAL-NOTE'"
EVID=$(grep -oP 'download.php\?id=\K\d+' <<<"$V" | head -1)
H=$(curl -s -D - -o /dev/null -b "$(jar u1)" "$BASE/download.php?id=$EVID")
expect "Evidence download: Content-Disposition attachment" "grep -qi 'content-disposition: attachment' <<<\"\$H\""

section "SQL injection attempts"
login sqli "' OR '1'='1' -- " "x" >/dev/null
expect "SQLi in login username -> generic error, no login" "body | grep -q 'Invalid username or password'"
login sqli "$ADMIN_USER' -- " "x" >/dev/null
expect "SQLi comment trick on admin user -> no login" "body | grep -q 'Invalid username or password'"
S=$(get u1 "dashboard.php?q=%27%20OR%201%3D1%20--%20")
expect "SQLi in search -> 0 results, no error" "grep -q '0 report(s) found' <<<\"\$S\""
S=$(get u1 "dashboard.php?status=%27%20OR%201%3D1%20--%20")
expect "SQLi in status filter -> ignored by whitelist" "grep -q 'report(s) found' <<<\"\$S\" && ! grep -q 'Something went wrong' <<<\"\$S\""

section "Account lockout (5 failures -> 15 min lock)"
U2="locktest_$SUF"; P2="Lock-Test-Pass-$SUF"
register r2 "$U2" "$P2" >/dev/null; admin_act "$(user_id "$U2")" approve
for i in 1 2 3 4 5 6; do login u2 "$U2" "wrong-password-$i" >/dev/null; done
expect "6th wrong password -> generic message" "body | grep -q 'Invalid username or password'"
R=$(login u2 "$U2" "$P2")
expect "Correct password while locked -> refused (generic)" "[[ '$R' != 302* ]] && body | grep -q 'Invalid username or password'"
login nouser "no_such_user_$SUF" "whatever-123" >/dev/null
expect "Unknown user -> same generic message" "body | grep -q 'Invalid username or password'"
A=$(get admin "audit.php?action=lockout")
expect "Lockout recorded in audit_log" "grep -q '$U2' <<<\"\$A\""
A=$(get admin "audit.php?action=login_failed")
expect "Failed logins recorded in audit_log" "grep -q '$U2' <<<\"\$A\""

section "Session revocation and live role changes"
admin_act "$UID1" disable
R=$(status u1 dashboard.php)
expect "Disabled user's EXISTING session kicked out on next request" "[[ '$R' == 302*login.php?revoked=1 ]]"
U3="roletest_$SUF"; P3="Role-Test-Pass-$SUF"
register r3 "$U3" "$P3" >/dev/null; UID3=$(user_id "$U3"); admin_act "$UID3" approve
login u3 "$U3" "$P3" >/dev/null
expect "$U3 (analyst) -> admin_users.php 403" "[[ \"\$(status u3 admin_users.php)\" == 403* ]]"
admin_act "$UID3" role superadmin
expect "Promoted to superadmin -> access WITHOUT re-login" "[[ \"\$(status u3 admin_users.php)\" == 200* ]]"
admin_act "$UID3" role analyst
expect "Demoted again -> 403 immediately" "[[ \"\$(status u3 admin_users.php)\" == 403* ]]"

section "Super Admin safety rules"
ADMIN_ID=$(user_id "$ADMIN_USER")
admin_act "$ADMIN_ID" disable; get admin admin_users.php > "$TMP/body"
expect "Super Admin cannot disable self" "body | grep -q 'cannot disable or demote your own'"
admin_act "$ADMIN_ID" role analyst; get admin admin_users.php > "$TMP/body"
expect "Super Admin cannot demote self" "body | grep -q 'cannot disable or demote your own'"

section "Change password and logout"
login u3other "$U3" "$P3" >/dev/null                 # a SECOND session of the same user
expect "Second session of $U3 works before the change" "[[ \"\$(status u3other dashboard.php)\" == 200* ]]"
T=$(token u3 change_password.php); NEWP3="New-Role-Pass-$SUF"
R=$(post u3 change_password.php --data-urlencode "csrf_token=$T" --data-urlencode "current=$P3" --data-urlencode "new=$NEWP3" --data-urlencode "confirm=$NEWP3")
expect "Change own password -> success" "[[ '$R' == 302*dashboard.php ]]"
expect "Session that changed the password stays logged in" "[[ \"\$(status u3 dashboard.php)\" == 200* ]]"
expect "OTHER session of the same user is logged out (session_version)" "[[ \"\$(status u3other dashboard.php)\" == 302*login.php?revoked=1 ]]"
expect "session_revoked 'password changed' in audit_log" "get admin 'audit.php?action=session_revoked' | grep -q 'password changed'"
OLD_SID=$(sid u3)
T=$(token u3 dashboard.php)
R=$(post u3 logout.php --data-urlencode "csrf_token=$T")
expect "Logout -> redirect to login" "[[ '$R' == 302*login.php?bye=1 ]]"
R=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -b "SRSESSID=$OLD_SID" "$BASE/dashboard.php")
expect "Old session ID is dead after logout" "[[ '$R' == 302*login.php ]]"
login u3b "$U3" "$P3" >/dev/null
expect "Old password no longer works" "body | grep -q 'Invalid username or password'"
expect "New password works" "[[ \"\$(login u3c '$U3' '$NEWP3')\" == 302* ]]"

U4="pwguess_$SUF"; P4="Pw-Guess-Pass-$SUF"
register r4 "$U4" "$P4" >/dev/null; admin_act "$(user_id "$U4")" approve
login u4 "$U4" "$P4" >/dev/null
for i in 1 2 3 4; do
  T=$(token u4 change_password.php)
  post u4 change_password.php --data-urlencode "csrf_token=$T" --data-urlencode "current=guess-$i-xxxxx" \
       --data-urlencode "new=Another-Pass-123" --data-urlencode "confirm=Another-Pass-123" >/dev/null
done
expect "4 wrong 'current password' -> error, still logged in" "body | grep -q 'Current password is wrong' && [[ \"\$(status u4 dashboard.php)\" == 200* ]]"
T=$(token u4 change_password.php)
R=$(post u4 change_password.php --data-urlencode "csrf_token=$T" --data-urlencode "current=guess-5-xxxxx" \
     --data-urlencode "new=Another-Pass-123" --data-urlencode "confirm=Another-Pass-123")
expect "5th wrong 'current password' -> locked and logged out" "[[ '$R' == 302*login.php?locked=1 && \"\$(status u4 dashboard.php)\" == 302*login.php ]]"
login u4b "$U4" "$P4" >/dev/null
expect "Correct login password refused while locked" "body | grep -q 'Invalid username or password'"
expect "Lockout after password_change_failed in audit_log" "get admin 'audit.php?action=lockout' | grep -q 'after password_change_failed'"

section "Super Admin deletes report"
FILES_BEFORE=$(ls "$APP_DIR/storage/uploads" | grep -c '^[a-f0-9]')
T=$(token admin "report_delete.php?id=$RID")
post admin report_delete.php --data-urlencode "csrf_token=$T" --data-urlencode "id=$RID" --data-urlencode "confirm_tracking=WRONG" >/dev/null
expect "Wrong confirmation -> nothing deleted" "body | grep -q 'does not match'"
R=$(post admin report_delete.php --data-urlencode "csrf_token=$T" --data-urlencode "id=$RID" --data-urlencode "confirm_tracking=$TRACK")
expect "Correct confirmation -> deleted (report page now 404)" "[[ '$R' == 302*dashboard.php && \"\$(status admin 'report_view.php?id=$RID')\" == 404* ]]"
FILES_AFTER=$(ls "$APP_DIR/storage/uploads" | grep -c '^[a-f0-9]')
expect "Evidence file removed from disk ($FILES_BEFORE -> $FILES_AFTER)" "[[ $FILES_AFTER -lt $FILES_BEFORE ]]"
A=$(get admin "audit.php?action=report_delete")
expect "Deletion recorded in audit_log" "grep -q '$TRACK' <<<\"\$A\""
for a in login logout status_change severity_change account_approve account_disable role_change session_revoked; do
  expect "audit_log contains '$a'" "get admin 'audit.php?action=$a' | grep -q '<td class=\"mono\">$a</td>'"
done

section "Database-level least privilege (mariadb CLI)"
denied() { grep -qE 'ERROR (1142|1143|1044|1370)' <<<"$1"; }
O=$(dbrun analyst "DELETE FROM reports");                           expect "sr_analyst: DELETE FROM reports -> denied"      "denied \"\$O\""
O=$(dbrun analyst "SELECT username, password_hash FROM users");     expect "sr_analyst: SELECT password_hash -> denied"    "denied \"\$O\""
O=$(dbrun analyst "SELECT access_code_hash FROM reports");          expect "sr_analyst: SELECT access_code_hash -> denied" "denied \"\$O\""
O=$(dbrun analyst "UPDATE reports SET title='x'");                  expect "sr_analyst: UPDATE reports.title -> denied"    "denied \"\$O\""
O=$(dbrun analyst "DROP TABLE audit_log");                          expect "sr_analyst: DROP TABLE -> denied"              "denied \"\$O\""
O=$(dbrun analyst "SELECT COUNT(*) FROM reports");                  expect "sr_analyst: allowed SELECT works"              "! denied \"\$O\""
O=$(dbrun public  "UPDATE reports SET tracking_id='INC-0000-000000'"); expect "sr_public: UPDATE tracking_id -> denied"      "denied \"\$O\""
O=$(dbrun public  "SELECT description, contact_email FROM reports"); expect "sr_public: SELECT description/contact -> denied" "denied \"\$O\""
O=$(dbrun public  "INSERT INTO reports (tracking_id, access_code_hash, incident_type, title, description, incident_at, affected_system, severity, status) VALUES ('X','x','other','t','d',NOW(),'a','Low','Closed')")
expect "sr_public: INSERT with status column -> denied" "denied \"\$O\""
O=$(dbrun public  "SELECT * FROM users");                           expect "sr_public: SELECT users -> denied"             "denied \"\$O\""
O=$(dbrun auth    "INSERT INTO users (username, password_hash, role, status) VALUES ('evil','x','superadmin','active')")
expect "sr_auth: INSERT role/status (active superadmin) -> denied" "denied \"\$O\""
O=$(dbrun auth    "UPDATE users SET role='superadmin'");             expect "sr_auth: UPDATE role -> denied"                "denied \"\$O\""
O=$(dbrun auth    "SELECT COUNT(*) FROM rate_limits");             expect "sr_auth: SELECT rate_limits (login limit) works" "! denied \"\$O\""
O=$(dbrun auth    "DELETE FROM rate_limits");                       expect "sr_auth: DELETE rate_limits -> denied"         "denied \"\$O\""
O=$(dbrun auth    "SELECT * FROM reports");                         expect "sr_auth: SELECT reports -> denied"             "denied \"\$O\""
O=$(dbrun admin   "SELECT password_hash FROM users");               expect "sr_admin: SELECT password_hash -> denied"      "denied \"\$O\""
O=$(dbrun admin   "UPDATE users SET password_hash='x'");            expect "sr_admin: UPDATE password_hash -> denied"      "denied \"\$O\""
O=$(dbrun analyst "UPDATE users SET session_version = 99");      expect "sr_analyst: UPDATE session_version -> denied"  "denied \"\$O\""
O=$(dbrun admin   "UPDATE users SET session_version = 99");      expect "sr_admin: UPDATE session_version -> denied"    "denied \"\$O\""
O=$(dbrun admin   "DROP TABLE reports");                            expect "sr_admin: DROP TABLE -> denied"                "denied \"\$O\""

section "Rate limit on login (10 per 10 min per IP, on top of account lockout)"
CODE429=""
for i in $(seq 1 12); do
  R=$(login spray "spray_user_$i" "Spray-Pass-123")       # password spraying: 1 password, many users
  [[ "$R" == 429* ]] && { CODE429=$i; break; }
done
expect "Login attempt #11 blocked with HTTP 429 (got #$CODE429)" "[[ '$CODE429' == 11 ]]"
expect "429 message shown" "body | grep -q 'Too many login attempts'"
R=$(login admin2 "$ADMIN_USER" "$ADMIN_PASS")
expect "Even CORRECT credentials refused while IP is limited" "[[ '$R' == 429* ]]"
T=$(token spray login.php)
R=$(post spray login.php -H 'X-Forwarded-For: 10.1.2.3' --data-urlencode "csrf_token=$T" --data-urlencode "username=x" --data-urlencode "password=y")
expect "Spoofed X-Forwarded-For does NOT bypass the login limit" "[[ '$R' == 429* ]]"
expect "login_rate_limited recorded in audit_log" "get admin 'audit.php?action=login_rate_limited' | grep -q 'spray_user'"

section "Rate limit on registration (3 per hour per IP)"
for i in 1 2 3; do register rr "rl_${SUF}_$i" "Reg-Limit-Pass-$i" >/dev/null; done
expect "3 registrations accepted" "body | grep -q 'must approve it'"
R=$(register rr "rl_${SUF}_4" "Reg-Limit-Pass-4")
expect "4th registration blocked with HTTP 429" "[[ '$R' == 429* ]] && body | grep -q 'Too many registrations'"
expect "Blocked account was NOT created" "! get admin admin_users.php | grep -q 'rl_${SUF}_4'"
register rr "x" "short" >/dev/null
expect "Invalid form while limited -> still 429 (no hashing work done)" "body | grep -q 'Too many registrations'"

section "Rate limit on status lookup (10 per 10 min per IP)"
CODE429=""
for i in $(seq 1 12); do
  T=$(token rl status.php)
  R=$(post rl status.php --data-urlencode "csrf_token=$T" --data-urlencode "tracking_id=INC-2026-999999" --data-urlencode "access_code=AAAA-BBBB-CCCC")
  [[ "$R" == 429* ]] && { CODE429=$i; break; }
done
expect "Lookup blocked with HTTP 429 (after attempt $CODE429)" "[[ -n '$CODE429' ]]"
T=$(token rl status.php)
R=$(post rl status.php --data-urlencode "csrf_token=$T" -H 'X-Forwarded-For: 10.9.8.7' --data-urlencode "tracking_id=INC-2026-999999" --data-urlencode "access_code=AAAA-BBBB-CCCC")
expect "Spoofed X-Forwarded-For does NOT bypass the limit" "[[ '$R' == 429* ]]"

if [[ -n "${HTTPS_BASE:-}" ]]; then
section "HTTPS (Apache + mod_ssl) at $HTTPS_BASE"
HS=$(curl -skI "$HTTPS_BASE/index.php")
expect "HTTPS: session cookie has Secure flag" "grep -i 'set-cookie: SRSESSID' <<<\"\$HS\" | grep -qi '; secure'"
expect "HTTPS: cookie still HttpOnly + SameSite=Strict" "grep -i 'set-cookie: SRSESSID' <<<\"\$HS\" | grep -qi 'httponly' && grep -i 'set-cookie: SRSESSID' <<<\"\$HS\" | grep -qi 'samesite=strict'"
expect "HTTPS: HSTS header sent" "grep -qi 'strict-transport-security: max-age=' <<<\"\$HS\""
expect "HTTPS: CSP + X-Frame-Options still present" "grep -qi 'content-security-policy' <<<\"\$HS\" && grep -qi 'x-frame-options: DENY' <<<\"\$HS\""
expect "HTTPS: no X-Powered-By" "! grep -qi 'x-powered-by' <<<\"\$HS\""
expect "HTTPS: TLS 1.1 refused" "! curl -sk --tls-max 1.1 -o /dev/null '$HTTPS_BASE/'"
expect "HTTPS: TLS 1.3 works" "curl -sk --tlsv1.3 -o /dev/null '$HTTPS_BASE/'"
for f in ../config/config.local.php ../src/security.php ../storage/logs/php_errors.log; do
  expect "HTTPS: $f not served" "! curl -sk --path-as-is '$HTTPS_BASE/$f' | grep -qE 'crypto_key|accounts|DUMMY_HASH|Uncaught'"
done
J="$TMP/https.jar"
T=$(curl -sk -b "$J" -c "$J" "$HTTPS_BASE/login.php" | grep -oP 'name="csrf_token" value="\K[^"]+' | head -1)
R=$(curl -sk -o /dev/null -b "$J" -c "$J" -w '%{http_code} %{redirect_url}' "$HTTPS_BASE/login.php" \
     --data-urlencode "csrf_token=$T" --data-urlencode "username=$ADMIN_USER" --data-urlencode "password=$ADMIN_PASS")
expect "HTTPS: Super Admin login works" "[[ '$R' == 302*dashboard.php ]]"
expect "HTTPS: dashboard reachable with the Secure cookie" "[[ \$(curl -sk -o /dev/null -b '$J' -w '%{http_code}' '$HTTPS_BASE/dashboard.php') == 200 ]]"
fi

echo; echo "======================================"
echo "  RESULT: $PASS passed, $FAIL failed"
echo "======================================"
[[ $FAIL -eq 0 ]]
