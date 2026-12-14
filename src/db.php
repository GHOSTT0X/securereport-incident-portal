<?php
// Database connections. The app uses a DIFFERENT MariaDB account depending on
// context, so each page only has the DB privileges it needs (least privilege):
//   public pages        -> sr_public  (role_public)
//   login/register/pwd  -> sr_auth    (role_auth)
//   logged-in analyst   -> sr_analyst (role_analyst)
//   logged-in superadmin-> sr_admin   (role_admin)
declare(strict_types=1);

function app_config(): array
{
    static $config = null;
    if ($config === null) {
        $config = require APP_ROOT . '/config/config.local.php';
    }
    return $config;
}

/** Open (once per request) a PDO connection for one of the 4 accounts. */
function db(string $account): PDO
{
    static $pool = [];
    if (!isset($pool[$account])) {
        $cfg = app_config();
        $acc = $cfg['accounts'][$account] ?? throw new RuntimeException("Unknown DB account $account");
        // Linux: unix socket (config 'socket'). Windows: socket '' -> TCP host + port.
        $port = (int)($cfg['db']['port'] ?? 3306);
        $dsn = !empty($cfg['db']['socket'])
            ? "mysql:unix_socket={$cfg['db']['socket']};dbname={$cfg['db']['name']};charset=utf8mb4"
            : "mysql:host={$cfg['db']['host']};port=$port;dbname={$cfg['db']['name']};charset=utf8mb4";
        $pool[$account] = new PDO($dsn, $acc['user'], $acc['pass'], [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION, // errors -> exceptions (logged, not shown)
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,  // REAL server-side prepared statements
        ]);
        // Same clock as PHP: pass PHP's current UTC offset for APP_TIMEZONE
        // (e.g. +03:00). An offset works even though this MariaDB has no
        // time-zone tables loaded (a named zone like 'Asia/Amman' would fail).
        $pool[$account]->prepare('SET time_zone = ?')->execute([date('P')]);
    }
    return $pool[$account];
}

function db_public(): PDO { return db('public'); }
function db_auth(): PDO   { return db('auth'); }

/** Connection matching the logged-in user's role (call after require_login()). */
function db_staff(): PDO
{
    $role = $_SESSION['role'] ?? null;
    if ($role === 'superadmin') return db('admin');
    if ($role === 'analyst')    return db('analyst');
    throw new RuntimeException('db_staff() called without a logged-in user');
}
