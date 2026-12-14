<?php
// FR-18: staff change their own password.
// Uses sr_auth: only that account can read/write password_hash
// (sr_analyst / sr_admin cannot even SELECT it).
require __DIR__ . '/../src/bootstrap.php';
$user = require_login();

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $current = is_string($_POST['current'] ?? null) ? $_POST['current'] : '';
    $new     = is_string($_POST['new'] ?? null) ? $_POST['new'] : '';
    $confirm = is_string($_POST['confirm'] ?? null) ? $_POST['confirm'] : '';

    $db = db_auth();
    $st = $db->prepare('SELECT password_hash FROM users WHERE id = ?');
    $st->execute([(int)$user['id']]);
    $hash = (string)$st->fetchColumn();

    if (!password_verify($current, $hash)) {
        $errors['current'] = 'Current password is wrong.';
    } elseif ($msg = password_policy_error($new)) {
        $errors['new'] = $msg;
    } elseif (!hash_equals($new, $confirm)) {
        $errors['confirm'] = 'Passwords do not match.';
    } elseif (password_verify($new, $hash)) {
        $errors['new'] = 'New password must be different from the current one.';
    } else {
        $db->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([hash_password($new), (int)$user['id']]);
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
