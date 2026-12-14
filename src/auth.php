<?php
// Authentication, lockout, session lifecycle and role checks (server side).
declare(strict_types=1);

const MAX_FAILED_LOGINS = 5;
const LOCKOUT_MINUTES   = 15;
const GENERIC_LOGIN_ERROR = 'Invalid username or password.';

/**
 * Try to log in. Returns null on success, or an error message.
 * Uses the sr_auth DB account.
 */
function attempt_login(string $username, string $password): ?string
{
    $db = db_auth();
    $st = $db->prepare('SELECT id, username, password_hash, role, status, failed_attempts, session_version,
                               (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked
                        FROM users WHERE username = ?');
    $st->execute([$username]);
    $user = $st->fetch();

    if (!$user) {
        // Unknown user: still spend the same time hashing (no timing leak).
        password_verify($password, DUMMY_HASH);
        audit($db, 'login_failed', 'unknown user', null, $username);
        return GENERIC_LOGIN_ERROR;   // same message as a wrong password
    }

    $passwordOk = password_verify($password, $user['password_hash']);
    $uid = (int)$user['id'];

    if ($user['is_locked']) {
        // Locked: refuse even a correct password, with the generic message.
        audit($db, 'login_locked', 'user #' . $uid, $uid, $user['username']);
        return GENERIC_LOGIN_ERROR;
    }

    if (!$passwordOk) {
        record_failed_password($db, $uid, $user['username'], (int)$user['failed_attempts'], 'login_failed');
        return GENERIC_LOGIN_ERROR;
    }

    // Correct password but account not usable (FR-14). Shown only after a
    // correct password, so it reveals nothing to someone guessing.
    if ($user['status'] !== 'active') {
        audit($db, 'login_denied_' . $user['status'], 'user #' . $uid, $uid, $user['username']);
        return $user['status'] === 'pending'
            ? 'Your account is waiting for Super Admin approval.'
            : 'This account is not active. Contact the Super Admin.';
    }

    // Success: reset counters, upgrade hash if the algorithm/cost changed.
    $db->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login = NOW() WHERE id = ?')
       ->execute([$uid]);
    if (password_needs_rehash($user['password_hash'], defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT)) {
        $db->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([hash_password($password), $uid]);
    }

    // New session ID after login: defeats session fixation.
    session_regenerate_id(true);
    $_SESSION = [
        'user_id'       => $uid,
        'username'      => $user['username'],
        'role'          => $user['role'],
        'session_version' => (int)$user['session_version'], // compared on every request
        'last_activity' => time(),
        'csrf_token'    => bin2hex(random_bytes(32)), // fresh CSRF token too
    ];
    audit($db, 'login', 'user #' . $uid);
    return null;
}

/**
 * Count one wrong password for an account (wrong login password OR wrong
 * "current password" on the change-password page). The 5th failure locks
 * the account for 15 minutes and resets the counter.
 * Returns true if the account is now locked. $db must be sr_auth.
 */
function record_failed_password(PDO $db, int $uid, string $username, int $failedSoFar, string $failAction): bool
{
    $failed = $failedSoFar + 1;
    if ($failed >= MAX_FAILED_LOGINS) {
        $db->prepare('UPDATE users SET failed_attempts = 0,
                      locked_until = NOW() + INTERVAL ? MINUTE WHERE id = ?')
           ->execute([LOCKOUT_MINUTES, $uid]);
        audit($db, 'lockout', 'user #' . $uid . ' (after ' . $failAction . ')', $uid, $username);
        return true;
    }
    $db->prepare('UPDATE users SET failed_attempts = ? WHERE id = ?')->execute([$failed, $uid]);
    audit($db, $failAction, 'user #' . $uid, $uid, $username);
    return false;
}

/** Completely end the session: data, cookie, server-side file. */
function destroy_session(): void
{
    $_SESSION = [];
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 3600, 'path' => $p['path'], 'secure' => $p['secure'],
        'httponly' => true, 'samesite' => 'Strict',
    ]);
    session_destroy();
}

/**
 * Gate for every staff page (FR-15/16). Checks, in order:
 *  1. logged in?               -> otherwise redirect to login
 *  2. idle more than 15 min?   -> destroy session
 *  3. re-read status, role and session_version from the DB on EVERY request:
 *     a disabled user is kicked out immediately, a role change applies at once,
 *     and after a password change every OTHER session of that user is ended
 *     (their stored session_version no longer matches).
 * Returns the fresh user row.
 */
function require_login(): array
{
    if (empty($_SESSION['user_id'])) {
        redirect('login.php');
    }
    if (time() - (int)($_SESSION['last_activity'] ?? 0) > IDLE_TIMEOUT_SECONDS) {
        audit(db_staff(), 'session_timeout', 'user #' . $_SESSION['user_id']);
        destroy_session();
        redirect('login.php?timeout=1');
    }

    $st = db_staff()->prepare('SELECT id, username, role, status, session_version FROM users WHERE id = ?');
    $st->execute([(int)$_SESSION['user_id']]);
    $user = $st->fetch();

    $reason = null;
    if (!$user || $user['status'] !== 'active') {
        $reason = 'account not active';
    } elseif ((int)$user['session_version'] !== (int)($_SESSION['session_version'] ?? -1)) {
        $reason = 'password changed';
    }
    if ($reason !== null) {
        audit(db_staff(), 'session_revoked', 'user #' . $_SESSION['user_id'] . ': ' . $reason);
        destroy_session();
        redirect('login.php?revoked=1');
    }
    if ($user['role'] !== $_SESSION['role']) {
        // Role changed by the Super Admin: switch DB account from now on.
        $_SESSION['role'] = $user['role'];
        session_regenerate_id(true);
    }
    $_SESSION['last_activity'] = time();
    return $user;
}

/** Server-side role check: hidden buttons are not security, this is. */
function require_role(string $role): array
{
    $user = require_login();
    if ($user['role'] !== $role) {
        audit(db_staff(), 'access_denied', $_SERVER['SCRIPT_NAME'] ?? '');
        http_response_code(403);
        page_header('Access denied');
        echo '<div class="alert error">You do not have permission to access this page.</div>';
        page_footer();
        exit;
    }
    return $user;
}

function is_logged_in(): bool
{
    return !empty($_SESSION['user_id']);
}
