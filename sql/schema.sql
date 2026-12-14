-- SecureReport database schema (MariaDB 10.6+ / 11.x)
-- Safe to re-run: every object uses IF NOT EXISTS.

CREATE DATABASE IF NOT EXISTS securereport
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE securereport;

-- Tracking numbers come from a SEQUENCE: the app reads NEXT VALUE before
-- the INSERT, so the public account never needs UPDATE on reports.
CREATE SEQUENCE IF NOT EXISTS report_seq START WITH 1 INCREMENT BY 1 MINVALUE 1 NOCACHE;

-- Staff accounts. New rows default to role=analyst, status=pending.
CREATE TABLE IF NOT EXISTS users (
  id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username        VARCHAR(32)  NOT NULL UNIQUE,
  password_hash   VARCHAR(255) NOT NULL,                 -- Argon2id hash, never plain text
  role            ENUM('analyst','superadmin') NOT NULL DEFAULT 'analyst',
  status          ENUM('pending','active','rejected','disabled') NOT NULL DEFAULT 'pending',
  failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,   -- for account lockout
  locked_until    DATETIME NULL,
  session_version INT UNSIGNED NOT NULL DEFAULT 1,       -- +1 on password change: ends other sessions
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login      DATETIME NULL
) ENGINE=InnoDB;

-- Incident reports submitted by the public.
CREATE TABLE IF NOT EXISTS reports (
  id               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  tracking_id      VARCHAR(20)  NOT NULL UNIQUE,         -- INC-2026-000123
  access_code_hash VARCHAR(255) NOT NULL,                -- hashed private access code
  incident_type    ENUM('phishing','malware','ransomware','account_compromise','data_leak',
                        'online_fraud','dos','cyberbullying','other') NOT NULL,
  title            VARCHAR(150) NOT NULL,
  description      TEXT NOT NULL,
  incident_at      DATETIME NOT NULL,
  affected_system  VARCHAR(200) NOT NULL,
  severity         ENUM('Low','Medium','High','Critical') NOT NULL,
  status           ENUM('New','Under Review','In Progress','Resolved','Closed','Rejected')
                   NOT NULL DEFAULT 'New',
  -- Contact fields: optional (NULL = anonymous) and ENCRYPTED (src/crypto.php).
  -- Stored as base64(24-byte nonce + ciphertext + 16-byte MAC), so the columns
  -- are wider than the input: 100 chars UTF-8 (<=400 bytes) -> 588 base64 chars,
  -- email <=254 bytes -> 392, phone <=20 -> 80.
  contact_name     VARCHAR(600) NULL,
  contact_email    VARCHAR(400) NULL,
  contact_phone    VARCHAR(100) NULL,
  assigned_to      INT UNSIGNED NULL,
  created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_reports_assignee FOREIGN KEY (assigned_to) REFERENCES users(id) ON DELETE SET NULL,
  INDEX idx_status (status),
  INDEX idx_type (incident_type),
  INDEX idx_severity (severity),
  INDEX idx_created (created_at)
) ENGINE=InnoDB;

-- Evidence files: only metadata here, the file itself is in storage/uploads.
CREATE TABLE IF NOT EXISTS evidence (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  report_id     INT UNSIGNED NOT NULL,
  original_name VARCHAR(120) NOT NULL,
  stored_name   VARCHAR(64)  NOT NULL UNIQUE,            -- random name, e.g. 3f9a...c1.pdf
  mime          VARCHAR(100) NOT NULL,
  size          INT UNSIGNED NOT NULL,
  uploaded_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_evidence_report FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Internal analyst notes. Never shown to reporters.
CREATE TABLE IF NOT EXISTS report_notes (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  report_id  INT UNSIGNED NOT NULL,
  user_id    INT UNSIGNED NULL,
  note       TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_notes_report FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE,
  CONSTRAINT fk_notes_user   FOREIGN KEY (user_id)   REFERENCES users(id)   ON DELETE SET NULL
) ENGINE=InnoDB;

-- Audit trail. No foreign key on purpose: entries must survive user/report deletion.
CREATE TABLE IF NOT EXISTS audit_log (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NULL,
  username   VARCHAR(32)  NULL,
  action     VARCHAR(40)  NOT NULL,
  target     VARCHAR(120) NULL,
  ip         VARCHAR(45)  NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_action (action),
  INDEX idx_created (created_at)
) ENGINE=InnoDB;

-- Per-IP rate limiting for public forms (one row per attempt).
CREATE TABLE IF NOT EXISTS rate_limits (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  ip         VARCHAR(45) NOT NULL,
  action     VARCHAR(20) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_ip_action_time (ip, action, created_at)
) ENGINE=InnoDB;

-- ---------- Upgrades for databases created by an older version ----------
-- (no-ops on a fresh install; lets setup.sh run without --reset)
ALTER TABLE users ADD COLUMN IF NOT EXISTS
  session_version INT UNSIGNED NOT NULL DEFAULT 1 AFTER locked_until;
ALTER TABLE reports
  MODIFY contact_name  VARCHAR(600) NULL,
  MODIFY contact_email VARCHAR(400) NULL,
  MODIFY contact_phone VARCHAR(100) NULL;
