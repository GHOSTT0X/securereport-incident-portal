<?php
// Included first by every page in public/. Sets up error handling, security
// headers, the session, and the global CSRF check.
declare(strict_types=1);

define('APP_ROOT', dirname(__DIR__));

// ---- Errors: never shown to users, logged to storage/logs/php_errors.log ----
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', APP_ROOT . '/storage/logs/php_errors.log');
error_reporting(E_ALL);

require APP_ROOT . '/src/security.php';
date_default_timezone_set(APP_TIMEZONE);
require APP_ROOT . '/src/db.php';
require APP_ROOT . '/src/crypto.php';
require APP_ROOT . '/src/audit.php';
require APP_ROOT . '/src/auth.php';
require APP_ROOT . '/src/validation.php';
require APP_ROOT . '/src/upload.php';
require APP_ROOT . '/src/tips.php';
require APP_ROOT . '/src/layout.php';

send_security_headers();

// Any uncaught exception (DB down, bug...) -> generic page, details only in the log.
set_exception_handler(function (Throwable $ex): void {
    error_log('Uncaught ' . get_class($ex) . ': ' . $ex->getMessage() . ' in '
        . $ex->getFile() . ':' . $ex->getLine());
    if (!headers_sent()) {
        http_response_code(500);
    }
    echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Error</title>'
       . '<link rel="stylesheet" href="assets/style.css"></head><body><main>'
       . '<div class="alert error">Something went wrong. Please try again later.</div>'
       . '<p><a href="index.php">Home</a></p></main></body></html>';
});

if (!is_file(APP_ROOT . '/config/config.local.php')) {
    throw new RuntimeException('config/config.local.php missing: run sudo bash sql/setup.sh');
}

start_secure_session();

// ---- CSRF: checked centrally for EVERY POST request, public forms included ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !csrf_valid()) {
    http_response_code(400);
    // Note: an upload larger than post_max_size also empties $_POST and lands here.
    page_header('Request rejected');
    echo '<div class="alert error">Request rejected: the security token is missing or invalid '
       . '(or the upload was too large). Please reload the form and try again.</div>';
    page_footer();
    exit;
}
