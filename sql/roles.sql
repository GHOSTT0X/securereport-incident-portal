-- SecureReport: database-level least privilege with MariaDB ROLES.
-- Run as root by sql/setup.sh (Linux) or scripts/setup.ps1 (Windows).
-- Placeholders filled in by those scripts:
--   __PW_*__     freshly generated random passwords (never stored in this file)
--   __DB_HOST__  the host the app connects from: 'localhost' on Linux (unix
--                socket), '127.0.0.1' on Windows (TCP; 'localhost' would only
--                match a TCP client if reverse DNS resolves 127.0.0.1).
--
-- Principle: every DB account gets ONLY the tables/columns its pages need.
-- Even if the PHP code has a bug (or SQL injection), the database refuses
-- anything outside the role. See docs/SECURITY.md for the per-column reasoning.

USE securereport;

-- ---------- Clean slate (makes the script re-runnable) ----------
DROP USER IF EXISTS 'sr_public'@'__DB_HOST__', 'sr_auth'@'__DB_HOST__',
                    'sr_analyst'@'__DB_HOST__', 'sr_admin'@'__DB_HOST__';
DROP ROLE IF EXISTS role_admin, role_analyst, role_auth, role_public;

CREATE ROLE role_public;
CREATE ROLE role_auth;
CREATE ROLE role_analyst;
CREATE ROLE role_admin;

-- ---------- role_public: anonymous reporters ----------
-- INSERT only on the columns a reporter fills in. status, assigned_to,
-- created_at, updated_at are NOT insertable -> always take the DB defaults
-- (status = 'New'). A tampered form cannot create a "Closed" report.
GRANT INSERT (tracking_id, access_code_hash, incident_type, title, description,
              incident_at, affected_system, severity,
              contact_name, contact_email, contact_phone)
      ON securereport.reports TO role_public;
-- Status lookup needs only these columns (no description, no contact data).
GRANT SELECT (tracking_id, access_code_hash, incident_type, status, updated_at)
      ON securereport.reports TO role_public;
-- NO UPDATE on reports: tracking IDs come from the sequence, before the INSERT.
-- `SELECT NEXT VALUE FOR report_seq` needs SELECT + INSERT on the sequence
-- object (tested: INSERT alone -> ERROR 1142). SELECT only reveals the
-- counter's current value; tracking numbers are sequential anyway.
GRANT SELECT, INSERT ON securereport.report_seq TO role_public;
GRANT INSERT ON securereport.evidence TO role_public;
-- Rate limiter: count recent attempts + record a new one.
GRANT SELECT, INSERT ON securereport.rate_limits TO role_public;

-- ---------- role_auth: login, registration, change password ----------
GRANT SELECT (id, username, password_hash, role, status, failed_attempts, locked_until,
              session_version)
      ON securereport.users TO role_auth;
-- Registration may only set username + password_hash. role/status fall back
-- to the defaults ('analyst', 'pending'): a bug in register.php still can't
-- create an active superadmin.
GRANT INSERT (username, password_hash) ON securereport.users TO role_auth;
-- Lockout counters, last login, password changes (+ session_version, bumped
-- on password change to end the user's other sessions). NOT role/status.
GRANT UPDATE (failed_attempts, locked_until, last_login, password_hash, session_version)
      ON securereport.users TO role_auth;
GRANT INSERT ON securereport.audit_log TO role_auth;
-- Per-IP rate limits on login (10 / 10 min) and registration (3 / hour).
GRANT SELECT, INSERT ON securereport.rate_limits TO role_auth;

-- ---------- role_analyst: logged-in Security Analyst ----------
-- Every report column EXCEPT access_code_hash (staff never need it).
GRANT SELECT (id, tracking_id, incident_type, title, description, incident_at,
              affected_system, severity, status, contact_name, contact_email,
              contact_phone, assigned_to, created_at, updated_at)
      ON securereport.reports TO role_analyst;
-- Only the workflow fields can change. Title/description/contact stay as reported.
GRANT UPDATE (status, severity, assigned_to, updated_at)
      ON securereport.reports TO role_analyst;
GRANT SELECT ON securereport.evidence TO role_analyst;
GRANT SELECT, INSERT ON securereport.report_notes TO role_analyst;
-- Users: enough for the assignee dropdown and the per-request session
-- re-check (status, role, session_version). Never password_hash.
GRANT SELECT (id, username, role, status, session_version) ON securereport.users TO role_analyst;
GRANT INSERT ON securereport.audit_log TO role_analyst;
-- Note: no DELETE anywhere for analysts.

-- ---------- role_admin: Super Admin ----------
GRANT role_analyst TO role_admin;               -- inherits everything above
GRANT DELETE ON securereport.reports TO role_admin;
-- User management: read everything except password_hash; change role/status only.
GRANT SELECT (id, username, role, status, failed_attempts, locked_until, session_version,
              created_at, last_login)
      ON securereport.users TO role_admin;
GRANT UPDATE (role, status) ON securereport.users TO role_admin;
GRANT SELECT ON securereport.audit_log TO role_admin;
-- Housekeeping: delete rate_limits rows older than 1 day (done on dashboard load).
GRANT SELECT, DELETE ON securereport.rate_limits TO role_admin;

-- ---------- One MariaDB account per role ----------
CREATE USER 'sr_public'@'__DB_HOST__'  IDENTIFIED BY '__PW_PUBLIC__';
CREATE USER 'sr_auth'@'__DB_HOST__'    IDENTIFIED BY '__PW_AUTH__';
CREATE USER 'sr_analyst'@'__DB_HOST__' IDENTIFIED BY '__PW_ANALYST__';
CREATE USER 'sr_admin'@'__DB_HOST__'   IDENTIFIED BY '__PW_ADMIN__';

-- Belt and braces: make sure no account holds direct privileges;
-- everything must come from its role.
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sr_public'@'__DB_HOST__';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sr_auth'@'__DB_HOST__';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sr_analyst'@'__DB_HOST__';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sr_admin'@'__DB_HOST__';

GRANT role_public  TO 'sr_public'@'__DB_HOST__';
GRANT role_auth    TO 'sr_auth'@'__DB_HOST__';
GRANT role_analyst TO 'sr_analyst'@'__DB_HOST__';
GRANT role_admin   TO 'sr_admin'@'__DB_HOST__';

-- Activate the role automatically at login (no SET ROLE needed in PHP).
SET DEFAULT ROLE role_public  FOR 'sr_public'@'__DB_HOST__';
SET DEFAULT ROLE role_auth    FOR 'sr_auth'@'__DB_HOST__';
SET DEFAULT ROLE role_analyst FOR 'sr_analyst'@'__DB_HOST__';
SET DEFAULT ROLE role_admin   FOR 'sr_admin'@'__DB_HOST__';
