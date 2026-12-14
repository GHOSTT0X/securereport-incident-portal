-- ======================================================================
-- DEMO: why least privilege matters (course security demo).
-- Run it step by step with:   sudo bash sql/privilege_demo.sh
-- Each "@@STEP" block runs as the account named in its header.
-- __DEMO_PW__ is replaced by a random password at run time.
-- ======================================================================

-- @@STEP 1 | root | BAD: create an over-privileged app account (ALL PRIVILEGES)
CREATE USER IF NOT EXISTS 'sr_overpriv'@'localhost' IDENTIFIED BY '__DEMO_PW__';
GRANT ALL PRIVILEGES ON securereport.* TO 'sr_overpriv'@'localhost';
-- A decoy table, so the DROP demo doesn't destroy real data.
CREATE TABLE IF NOT EXISTS securereport.demo_decoy (id INT PRIMARY KEY, info VARCHAR(60));
INSERT IGNORE INTO securereport.demo_decoy VALUES (1, 'pretend this is the users table');
SHOW GRANTS FOR 'sr_overpriv'@'localhost';

-- @@STEP 2 | sr_overpriv | ATTACK: an attacker with the over-privileged credentials (e.g. via SQLi or a leaked config)
SELECT username, password_hash FROM securereport.users;
SELECT tracking_id, access_code_hash FROM securereport.reports LIMIT 3;
DROP TABLE securereport.demo_decoy;

-- @@STEP 3 | sr_analyst | SAME ATTACK with the least-privilege analyst account: every statement is DENIED
SELECT username, password_hash FROM securereport.users;
SELECT tracking_id, access_code_hash FROM securereport.reports LIMIT 3;
DELETE FROM securereport.reports;
DROP TABLE securereport.demo_decoy;

-- @@STEP 4 | root | FIX: REVOKE everything, give the account only the analyst role
CREATE TABLE IF NOT EXISTS securereport.demo_decoy (id INT PRIMARY KEY, info VARCHAR(60));
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sr_overpriv'@'localhost';
GRANT role_analyst TO 'sr_overpriv'@'localhost';
SET DEFAULT ROLE role_analyst FOR 'sr_overpriv'@'localhost';
SHOW GRANTS FOR 'sr_overpriv'@'localhost';

-- @@STEP 5 | sr_overpriv | RE-TEST after the fix: the same attack now fails
SELECT username, password_hash FROM securereport.users;
DROP TABLE securereport.demo_decoy;

-- @@STEP 6 | root | CLEANUP
DROP USER IF EXISTS 'sr_overpriv'@'localhost';
DROP TABLE IF EXISTS securereport.demo_decoy;
