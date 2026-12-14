<?php
// FR-18: staff change their own password.
// Uses sr_auth: only that account can read/write password_hash
// (sr_analyst / sr_admin cannot even SELECT it).
// - wrong "current password" counts toward the 5-failure lockout, so a
//   stolen/unattended session can't be used to guess the password
// - success bumps users.session_version: every OTHER session of this user
//   is logged out on its next request (require_login()).
require __DIR__ . '/../src/bootstrap.php';
$user = require_login();

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $current = is_string($_POST['current'] ?? null) ? $_POST['current'] : '';
    $new     = is_string($_POST['new'] ?? null) ? $_POST['new'] : '';
    $confirm = is_string($_POST['confirm'] ?? null) ? $_POST['confirm'] : '';

    $db = db_auth();
    $st = $db->prepare('SELECT password_hash, failed_attempts,
                               (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked
                        FROM users WHERE id = ?');
    $st->execute([(int)$user['id']]);
    $row = $st->fetch();
    $hash = (string)$row['password_hash'];

    if ($row['is_locked']) {
        // Locked by failed logins elsewhere: no password checks until it expires.
        $errors['current'] = 'This account is temporarily locked. Try again later.';
    } elseif (!password_verify($current, $hash)) {
        if (record_failed_password($db, (int)$user['id'], $user['username'], (int)$row['failed_attempts'], 'password_change_failed')) {
            destroy_session();                 // 5th wrong password: locked AND logged out
            redirect('login.php?locked=1');
        }
        $errors['current'] = 'Current password is wrong.';
    } elseif ($msg = password_policy_error($new)) {
        $errors['new'] = $msg;
    } elseif (!hash_equals($new, $confirm)) {
        $errors['confirm'] = 'Passwords do not match.';
    } elseif (password_verify($new, $hash)) {
        $errors['new'] = 'New password must be different from the current one.';
    } else {
        // session_version + 1 invalidates all other sessions of this user.
        $db->prepare('UPDATE users SET password_hash = ?, session_version = session_version + 1,
                      failed_attempts = 0 WHERE id = ?')
           ->execute([hash_password($new), (int)$user['id']]);
        $st = $db->prepare('SELECT session_version FROM users WHERE id = ?');
        $st->execute([(int)$user['id']]);
        $_SESSION['session_version'] = (int)$st->fetchColumn();   // keep THIS session valid
        session_regenerate_id(true);
        audit($db, 'password_change', 'user #' . $user['id']);
        flash('success', 'Password changed.');
        redirect('dashboard.php');
    }
}

page_header('Change password');
?>
<h1>Change password</h1>
<form method="post" action="change_password.php" class="narrow">
  <?= csrf_field() ?>
  <label>Current password<input type="password" name="current" required autocomplete="current-password"></label>
  <?= field_error($errors, 'current') ?>
  <label>New password (min <?= MIN_PASSWORD_LENGTH ?> characters)<input type="password" name="new" required minlength="<?= MIN_PASSWORD_LENGTH ?>" autocomplete="new-password"></label>
  <?= field_error($errors, 'new') ?>
  <label>Confirm new password<input type="password" name="confirm" required autocomplete="new-password"></label>
  <?= field_error($errors, 'confirm') ?>
  <button type="submit">Change password</button>
</form>
<?php page_footer();
