<?php
// Security helpers: output escaping, headers, sessions, CSRF, client IP,
// password policy, rate limiting. Pure functions: safe to include from CLI.
declare(strict_types=1);

// One time zone for the whole app. PHP uses it directly; every DB connection
// is told the same UTC offset (src/db.php), so NOW()/CURRENT_TIMESTAMP in
// MariaDB and date() in PHP always agree.
const APP_TIMEZONE = 'Asia/Amman';

const IDLE_TIMEOUT_SECONDS = 900;      // 15-minute idle session timeout
const MIN_PASSWORD_LENGTH  = 10;
const MAX_PASSWORD_LENGTH  = 128;      // avoid hashing huge inputs (DoS)

// Dummy Argon2id hash. Login runs password_verify() against it when the
// username does not exist, so the response time is the same for "unknown
// user" and "wrong password" (prevents username enumeration by timing).
const DUMMY_HASH = '$argon2id$v=19$m=65536,t=4,p=1$Z212QjhEYlE2em13YXZxNg$9LwmR3/2f9Fcl9y0ED2f30cI8K+CmRrGNn250DZ+NC4';

// Fallbacks if the php-mbstring extension is not installed (it isn't on a
// default Kali). Count/cut UTF-8 characters correctly, not bytes.
if (!function_exists('mb_strlen')) {
    function mb_strlen(string $s): int
    {
        return (int)preg_match_all('/./su', $s);
    }
}
if (!function_exists('mb_substr')) {
    function mb_substr(string $s, int $start, ?int $length = null): string
    {
        preg_match_all('/./su', $s, $m);
        return implode('', array_slice($m[0], $start, $length));
    }
}

/** Output escaping: use for EVERY piece of user data printed in HTML (prevents XSS). */
function e(mixed $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Hash with Argon2id when available, bcrypt otherwise. */
function hash_password(string $password): string
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($password, $algo);
}

/** Password policy. Returns an error message or null if OK. */
function password_policy_error(string $password): ?string
{
    $len = mb_strlen($password);
    if ($len < MIN_PASSWORD_LENGTH) {
        return 'Password must be at least ' . MIN_PASSWORD_LENGTH . ' characters.';
    }
    if ($len > MAX_PASSWORD_LENGTH) {
        return 'Password must be at most ' . MAX_PASSWORD_LENGTH . ' characters.';
    }
    return null;
}

/** True when the request came over HTTPS (Apache + mod_ssl sets HTTPS=on). */
function is_https(): bool
{
    return !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
}

/** Security headers sent on every response. */
function send_security_headers(): void
{
    // CSP: only load scripts/styles/images from our own origin. No inline JS.
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; "
         . "img-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
    header('X-Frame-Options: DENY');                 // clickjacking
    header('X-Content-Type-Options: nosniff');       // no MIME sniffing
    header('Referrer-Policy: no-referrer');          // don't leak URLs (tracking IDs) to other sites
    header('Cache-Control: no-store');               // don't cache pages with personal data
    header_remove('X-Powered-By');                   // don't advertise the PHP version
    if (is_https()) {
        // HSTS: browser uses HTTPS only for this host from now on (blocks SSL
        // stripping). 1 day for the self-signed demo; production: 1 year.
        header('Strict-Transport-Security: max-age=86400');
    }
}

/** Start the session with hardened cookie settings. */
function start_secure_session(): void
{
    ini_set('session.use_strict_mode', '1');   // reject session IDs we didn't create (fixation)
    ini_set('session.use_only_cookies', '1');  // never accept the ID from the URL
    ini_set('session.gc_maxlifetime', (string)(IDLE_TIMEOUT_SECONDS * 2));
    session_name('SRSESSID');
    session_set_cookie_params([
        'lifetime' => 0,          // browser-session cookie
        'path'     => '/',
        'secure'   => is_https(), // Secure flag when served over HTTPS (never sent over plain HTTP)
        'httponly' => true,       // JavaScript can't read the cookie (limits XSS damage)
        'samesite' => 'Strict',   // not sent on cross-site requests (CSRF defence in depth)
    ]);
    session_start();
}

/** Per-session CSRF token (random, 256 bits). */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/** Hidden input to put in every POST form. */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

/** True if the POSTed token matches the session token (constant-time compare). */
function csrf_valid(): bool
{
    $sent = $_POST['csrf_token'] ?? '';
    return is_string($sent) && !empty($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $sent);
}

/**
 * Client IP for rate limiting and audit. ONLY REMOTE_ADDR: headers like
 * X-Forwarded-For are set by the client and could be faked to bypass limits.
 */
function client_ip(): string
{
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? 'unknown'), 0, 45);
}

// Per-IP rate limits: [max attempts, window in seconds]
const RATE_LIMITS = [
    'report'   => [5, 600],    // public report submissions: 5 per 10 min
    'lookup'   => [10, 600],   // status lookups: 10 per 10 min (slows code guessing)
    'login'    => [10, 600],   // login attempts: 10 per 10 min, ON TOP of the per-account
                               // lockout -> stops password spraying (1 password x many users)
                               // and makes locking out the Super Admin on purpose much harder
    'register' => [3, 3600],   // registrations: 3 per hour (Argon2 hashing is expensive,
                               // and pending-account spam is a DoS on the admin)
];

/**
 * Simple per-IP rate limit stored in the rate_limits table.
 * True if this IP already made the maximum number of $action attempts in the window.
 */
function rate_limit_exceeded(PDO $db, string $action): bool
{
    [$max, $window] = RATE_LIMITS[$action];
    $st = $db->prepare('SELECT COUNT(*) FROM rate_limits
                        WHERE ip = ? AND action = ? AND created_at > (NOW() - INTERVAL ? SECOND)');
    $st->execute([client_ip(), $action, $window]);
    return (int)$st->fetchColumn() >= $max;
}

/** Record one attempt for this IP. */
function rate_limit_record(PDO $db, string $action): void
{
    $db->prepare('INSERT INTO rate_limits (ip, action) VALUES (?, ?)')->execute([client_ip(), $action]);
}

/** Check + record in one step: false if over the limit, else counts this attempt. */
function rate_limit_allow(PDO $db, string $action): bool
{
    if (rate_limit_exceeded($db, $action)) {
        return false;
    }
    rate_limit_record($db, $action);
    return true;
}

/** Random private access code like K7QM-2XPA-9RTD (~59 bits, no look-alike chars). */
function random_access_code(): string
{
    $alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
    $code = '';
    for ($i = 0; $i < 12; $i++) {
        $code .= $alphabet[random_int(0, strlen($alphabet) - 1)]; // CSPRNG
    }
    return implode('-', str_split($code, 4));
}

/** Normalise user-typed access code: uppercase, strip dashes/spaces. */
function normalize_access_code(string $code): string
{
    return preg_replace('/[^A-Z0-9]/', '', strtoupper($code));
}

/** Redirect to a fixed, app-relative path (never to user input: no open redirect). */
function redirect(string $path): never
{
    header('Location: ' . $path);
    exit;
}
