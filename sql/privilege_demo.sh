#!/usr/bin/env bash
# Runs sql/demo_excessive_privileges.sql step by step, each step as the right account.
# Usage: sudo bash sql/privilege_demo.sh        (add --no-pause to run without pauses)
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo: sudo bash sql/privilege_demo.sh" >&2; exit 1; }

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SQL="$APP_DIR/sql/demo_excessive_privileges.sql"
PAUSE=1; [[ "${1:-}" == "--no-pause" ]] && PAUSE=0

DEMO_PW=$(php -r 'echo bin2hex(random_bytes(16));')
ANALYST_PW=$(php -r '$c = require $argv[1]; echo $c["accounts"]["analyst"]["pass"];' "$APP_DIR/config/config.local.php")

# Password goes in a private temp option file, not on the command line (not visible in ps).
run_as() {  # run_as <user> <password>  (SQL on stdin)
  local cnf; cnf=$(mktemp); chmod 600 "$cnf"
  printf '[client]\nuser=%s\npassword=%s\n' "$1" "$2" > "$cnf"
  mariadb --defaults-extra-file="$cnf" --force --table -v; rm -f "$cnf"
}

for step in 1 2 3 4 5 6; do
  header=$(grep "^-- @@STEP $step |" "$SQL")
  account=$(echo "$header" | awk -F'|' '{gsub(/ /,"",$2); print $2}')
  # Extract the SQL between this marker and the next one.
  body=$(awk -v s="$step" '/^-- @@STEP/{on = ($3 == s)} on && !/^-- @@STEP/' "$SQL" | sed "s/__DEMO_PW__/$DEMO_PW/")
  echo; echo "=================================================================="
  echo "${header#-- @@}"
  echo "=================================================================="
  case "$account" in
    root)        echo "$body" | mariadb --force --table -v ;;
    sr_overpriv) echo "$body" | run_as sr_overpriv "$DEMO_PW" ;;
    sr_analyst)  echo "$body" | run_as sr_analyst "$ANALYST_PW" ;;
  esac
  [[ $PAUSE -eq 1 && $step -lt 6 ]] && read -rp $'\n[Enter] for next step... '
done
echo; echo "Demo finished; sr_overpriv and demo_decoy removed."
