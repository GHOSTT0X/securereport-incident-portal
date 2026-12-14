<?php
// FR-12: staff login. DB account: sr_auth.
require __DIR__ . '/../src/bootstrap.php';

if (is_logged_in()) {
    redirect('dashboard.php');
}

$error = null;
$username = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = input_str($_POST, 'username');
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
    // Per-IP limit checked BEFORE any password hashing (cheap to refuse).
    // Every login POST counts, successful or not.
    if (!rate_limit_allow(db_auth(), 'login')) {
        http_response_code(429);
        audit(db_auth(), 'login_rate_limited', 'ip ' . client_ip(), null, mb_substr($username, 0, 32));
        $error = 'Too many login attempts from your network. Please wait a few minutes and try again.';
    } elseif ($username === '' || $password === '' || strlen($password) > MAX_PASSWORD_LENGTH) {
        $error = GENERIC_LOGIN_ERROR;
    } else {
        $error = attempt_login(mb_substr($username, 0, 64), $password);
        if ($error === null) {
            redirect('dashboard.php');
        }
    }
}

page_header('Staff login');
?>
<h1>Staff login</h1>
<?php if (isset($_GET['timeout'])): ?><div class="alert info">Your session expired after 15 minutes of inactivity.</div><?php endif; ?>
<?php if (isset($_GET['revoked'])): ?><div class="alert error">Your session was ended (account no longer active, or the password was changed). Please log in again.</div><?php endif; ?>
<?php if (isset($_GET['locked'])): ?><div class="alert error">Too many wrong passwords: the account is locked for 15 minutes and you were logged out.</div><?php endif; ?>
<?php if (isset($_GET['bye'])): ?><div class="alert success">You have been logged out.</div><?php endif; ?>
<?php if ($error): ?><div class="alert error"><?= e($error) ?></div><?php endif; ?>
<form method="post" action="login.php" class="narrow">
  <?= csrf_field() ?>
  <label>Username<input type="text" name="username" required autocomplete="username" value="<?= e($username) ?>"></label>
  <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
  <button type="submit">Log in</button>
</form>
<p>New staff member? <a href="register.php">Request an account</a></p>
<?php page_footer();
