# Demo: excessive database privileges vs. least privilege

**Goal:** show that an app account with `ALL PRIVILEGES` turns any SQL injection or leaked config
into a full compromise, and that the project's role-based accounts stop the same attack.
Then fix the bad account with `REVOKE`.

Run everything with one command (it pauses between steps; `--no-pause` to run straight through):

```bash
sudo bash sql/privilege_demo.sh
```

The SQL is in `sql/demo_excessive_privileges.sql`, split into `@@STEP` blocks. The script runs
each block as the account named in its header. The demo account's password is random for each run.

| Step | Runs as | What happens | Expected result |
|---|---|---|---|
| 1 | root | `CREATE USER sr_overpriv` + `GRANT ALL PRIVILEGES ON securereport.*`; creates a decoy table | `SHOW GRANTS` shows `ALL PRIVILEGES` |
| 2 | sr_overpriv (attacker) | `SELECT username, password_hash FROM users`; read `access_code_hash`; `DROP TABLE demo_decoy` | **All succeed**: hashes dumped (offline cracking), table destroyed. With `DROP TABLE users` the portal would be gone. |
| 3 | sr_analyst | the same statements + `DELETE FROM reports` | **All denied**: `ERROR 1143 SELECT command denied ... column 'password_hash'`, `ERROR 1142 DELETE/DROP command denied` |
| 4 | root | `REVOKE ALL PRIVILEGES, GRANT OPTION FROM sr_overpriv`; `GRANT role_analyst`; `SET DEFAULT ROLE` | `SHOW GRANTS` now only lists `role_analyst` |
| 5 | sr_overpriv | repeat the attack | **Denied** (same errors as step 3) |
| 6 | root | `DROP USER sr_overpriv`, drop decoy | clean |

## Doing it by hand (if you want to type it live)
```bash
sudo mariadb                                    # root
  CREATE USER 'sr_overpriv'@'localhost' IDENTIFIED BY '<pick-a-password>';
  GRANT ALL PRIVILEGES ON securereport.* TO 'sr_overpriv'@'localhost';
mariadb -u sr_overpriv -p securereport          # attacker
  SELECT username, password_hash FROM users;    -- works
# analyst password: grep analyst config/config.local.php
mariadb -u sr_analyst -p securereport
  SELECT username, password_hash FROM users;    -- ERROR 1143
  DELETE FROM reports;                          -- ERROR 1142
sudo mariadb
  REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sr_overpriv'@'localhost';
  DROP USER 'sr_overpriv'@'localhost';
```

## Talking points
* **Defence in depth:** PHP already uses prepared statements. DB roles are the second wall: they still hold
  if a future bug slips through.
* **Column-level grants:** analysts can read reports but not `access_code_hash`; nobody in the web app
  can read `users.password_hash` except `sr_auth`, which only login uses.
* **Context switching:** `src/db.php` picks `sr_public` / `sr_auth` / `sr_analyst` / `sr_admin`, so the
  role a user has in the app equals the privileges the DB gives that request.
