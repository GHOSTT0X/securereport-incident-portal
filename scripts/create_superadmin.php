<?php
// Create the FIRST Super Admin (and any later one) from the command line.
//
//   Linux:    sudo php scripts/create_superadmin.php
//   Windows:  powershell -ExecutionPolicy Bypass -File scripts\create_superadmin.ps1
//
// Why root: the web DB accounts deliberately CANNOT create an active
// superadmin (sr_auth may only insert username + password_hash; role and
// status default to analyst/pending). So this script connects as MariaDB root:
//   - Linux: through the unix socket, which only the OS root user can do (sudo)
//   - Windows: over TCP (127.0.0.1) with the MariaDB root password
// No default passwords: you type the password, it is hashed with Argon2id.
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit("CLI only.\n");
}
define('APP_ROOT', dirname(__DIR__));
require APP_ROOT . '/src/security.php';
date_default_timezone_set(APP_TIMEZONE);

const IS_WINDOWS = PHP_OS_FAMILY === 'Windows';

if (!IS_WINDOWS && function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    fwrite(STDERR, "Run with sudo: sudo php scripts/create_superadmin.php\n");
    exit(1);
}

/** Read a line; hide typing when reading a password on a terminal. */
function prompt(string $label, bool $hidden = false): string
{
    echo $label;
    $tty = stream_isatty(STDIN);
    if ($hidden && $tty && IS_WINDOWS) {
        // Windows has no stty. Let PowerShell read the password with
        // Read-Host -AsSecureString (typing shows as *) and hand it back to
        // us through a pipe, never as a command-line argument.
        // (scripts/create_superadmin.ps1 is the recommended way on Windows: it
        // asks for everything itself and passes it on STDIN, so this branch is
        // only used when someone runs the .php file directly in a console.)
        $line = shell_exec('powershell -NoProfile -Command "$s = Read-Host -AsSecureString; '
            . '$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); '
            . '[Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($b)); '
            . '[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)"');
        echo "\n";
        return is_string($line) ? rtrim($line, "\r\n") : '';
    }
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

$cfg = is_file(APP_ROOT . '/config/config.local.php') ? require APP_ROOT . '/config/config.local.php' : [];
if (IS_WINDOWS) {
    // Windows: no unix socket and no "OS root = DB root" shortcut, so MariaDB
    // root logs in over TCP with its password (set during the MariaDB install).
    $host = $cfg['db']['host'] ?? '127.0.0.1';
    $port = (int)($cfg['db']['port'] ?? 3306);
    $dsn = "mysql:host=$host;port=$port;dbname=securereport;charset=utf8mb4";
    $rootPassword = prompt('MariaDB root password: ', true);
} else {
    // Linux: root via unix_socket authentication: no root password exists or is needed.
    $socket = ($cfg['db']['socket'] ?? '') ?: '/run/mysqld/mysqld.sock';
    $dsn = "mysql:unix_socket=$socket;dbname=securereport;charset=utf8mb4";
    $rootPassword = '';
}

try {
    $db = new PDO($dsn, 'root', $rootPassword, [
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
