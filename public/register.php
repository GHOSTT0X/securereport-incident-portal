<?php
// FR-13/FR-14: staff registration. Accounts start as analyst + pending.
// DB account: sr_auth, which may only INSERT (username, password_hash):
// role/status always get the DB defaults, whatever this script sends.
require __DIR__ . '/../src/bootstrap.php';

if (is_logged_in()) {
    redirect('dashboard.php');
}

$errors = [];
$username = '';
$done = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = input_str($_POST, 'username');
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
    $confirm  = is_string($_POST['confirm'] ?? null) ? $_POST['confirm'] : '';

    if (!preg_match(USERNAME_REGEX, $username)) {
        $errors['username'] = 'Username: 3 to 32 characters, letters, digits, . _ - only.';
    }
    if ($msg = password_policy_error($password)) {
        $errors['password'] = $msg;
    } elseif (!hash_equals($password, $confirm)) {
        $errors['confirm'] = 'Passwords do not match.';
    }

    $db = db_auth();
    if (rate_limit_exceeded($db, 'register')) {
        // 3 per IP per hour. Checked first so a blocked IP costs us no hashing.
        http_response_code(429);
        $errors = ['_form' => 'Too many registrations from your network. Please try again later.'];
    } elseif (!$errors) {
        // Count only attempts that reach the expensive Argon2 hash (typos in
        // the form don't use up the quota).
        rate_limit_record($db, 'register');
        try {
            $db->prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)')
               ->execute([$username, hash_password($password)]);
            audit($db, 'register', 'user #' . $db->lastInsertId(), (int)$db->lastInsertId(), $username);
            $done = true;
        } catch (PDOException $ex) {
            if ($ex->getCode() !== '23000') {   // 23000 = duplicate username (UNIQUE)
                throw $ex;
            }
            $errors['username'] = 'This username is not available.';
        }
    }
}

page_header('Register');
?>
<h1>Request a staff account</h1>
<?php if ($done): ?>
  <div class="alert success">Account created. A Super Admin must approve it before you can log in.</div>
  <p><a href="login.php">Go to login</a></p>
<?php else: ?>
<?php if (isset($errors['_form'])): ?><div class="alert error"><?= e($errors['_form']) ?></div><?php endif; ?>
<form method="post" action="register.php" class="narrow" novalidate>
  <?= csrf_field() ?>
  <label>Username<input type="text" name="username" required maxlength="32" autocomplete="username" value="<?= e($username) ?>"></label>
  <?= field_error($errors, 'username') ?>
  <label>Password (min <?= MIN_PASSWORD_LENGTH ?> characters)<input type="password" name="password" required minlength="<?= MIN_PASSWORD_LENGTH ?>" autocomplete="new-password"></label>
  <?= field_error($errors, 'password') ?>
  <label>Confirm password<input type="password" name="confirm" required autocomplete="new-password"></label>
  <?= field_error($errors, 'confirm') ?>
  <button type="submit">Register</button>
</form>
<?php endif;
page_footer();
