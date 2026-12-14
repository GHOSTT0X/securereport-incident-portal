<?php
// Create the FIRST Super Admin (and any later one) from the command line.
//
//   sudo php scripts/create_superadmin.php
//
// Why sudo: the web DB accounts deliberately CANNOT create an active
// superadmin (sr_auth may only insert username + password_hash; role and
// status default to analyst/pending). So this script connects as MariaDB
// root through the unix socket, which only the OS root user can do.
// No default passwords: you type the password, it is hashed with Argon2id.
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit("CLI only.\n");
}
define('APP_ROOT', dirname(__DIR__));
require APP_ROOT . '/src/security.php';
date_default_timezone_set(APP_TIMEZONE);

if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    fwrite(STDERR, "Run with sudo: sudo php scripts/create_superadmin.php\n");
    exit(1);
}

/** Read a line; hide typing when reading a password on a terminal. */
function prompt(string $label, bool $hidden = false): string
{
    echo $label;
    $tty = stream_isatty(STDIN);
    if ($hidden && $tty) {
        shell_exec('stty -echo');
    }
    $line = fgets(STDIN);
    if ($hidden && $tty) {
        shell_exec('stty echo');
        echo "\n";
    }
    return $line === false ? '' : rtrim($line, "\r\n");
}

$username = trim(prompt('Super Admin username: '));
if (!preg_match('/^[A-Za-z0-9_.-]{3,32}$/', $username)) {
    fwrite(STDERR, "Invalid username (3-32 chars: letters, digits, . _ -)\n");
    exit(1);
}
$password = prompt('Password (min ' . MIN_PASSWORD_LENGTH . ' chars): ', true);
if ($err = password_policy_error($password)) {
    fwrite(STDERR, $err . "\n");
    exit(1);
}
if (!hash_equals($password, prompt('Repeat password: ', true))) {
    fwrite(STDERR, "Passwords do not match.\n");
    exit(1);
}

$socket = '/run/mysqld/mysqld.sock';
if (is_file(APP_ROOT . '/config/config.local.php')) {
    $cfg = require APP_ROOT . '/config/config.local.php';
    $socket = $cfg['db']['socket'] ?: $socket;
}

try {
    // root via unix_socket authentication: no root password exists or is needed.
    $db = new PDO("mysql:unix_socket=$socket;dbname=securereport;charset=utf8mb4", 'root', '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    $db->prepare('SET time_zone = ?')->execute([date('P')]);   // same clock as the web app
    $db->prepare("INSERT INTO users (username, password_hash, role, status) VALUES (?, ?, 'superadmin', 'active')")
       ->execute([$username, hash_password($password)]);
    $id = (int)$db->lastInsertId();
    $db->prepare("INSERT INTO audit_log (user_id, username, action, target, ip) VALUES (?, ?, 'superadmin_created', ?, 'cli')")
       ->execute([$id, $username, "user #$id"]);
    echo "Super Admin '$username' created (id $id). You can now log in.\n";
} catch (PDOException $ex) {
    fwrite(STDERR, $ex->getCode() === '23000'
        ? "That username already exists.\n"
        : "Database error: " . $ex->getMessage() . "\n");
    exit(1);
}
