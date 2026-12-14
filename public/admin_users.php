<?php
// FR-19: Super Admin manages staff accounts. DB account: sr_admin, which can
// UPDATE only (role, status) on users and can't read password_hash.
require __DIR__ . '/../src/bootstrap.php';
$me = require_role('superadmin');
$db = db_staff();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = input_str($_POST, 'action');
    $uid = (int)input_str($_POST, 'user_id');

    $st = $db->prepare('SELECT id, username, role, status FROM users WHERE id = ?');
    $st->execute([$uid]);
    $target = $st->fetch();

    // Allowed transitions: action => [required current status(es), new status]
    $transitions = [
        'approve' => [['pending'], 'active'],
        'reject'  => [['pending'], 'rejected'],
        'disable' => [['active'], 'disabled'],
        'enable'  => [['disabled', 'rejected'], 'active'],
    ];

    if (!$target) {
        flash('error', 'User not found.');
    } else {
        $newRole = $target['role'];
        $newStatus = $target['status'];
        $error = null;

        if (isset($transitions[$action])) {
            [$from, $to] = $transitions[$action];
            if (!in_array($target['status'], $from, true)) {
                $error = 'That action is not possible for this account status.';
            }
            $newStatus = $to;
        } elseif ($action === 'role') {
            $newRole = input_str($_POST, 'role');
            if (!in_array($newRole, ['analyst', 'superadmin'], true)) {
                $error = 'Invalid role.';
            }
        } else {
            $error = 'Unknown action.';
        }

        // Safety rules: an active superadmin losing admin power (disabled or demoted)
        $losesAdmin = $target['role'] === 'superadmin' && $target['status'] === 'active'
                   && ($newRole !== 'superadmin' || $newStatus !== 'active');
        if (!$error && $losesAdmin) {
            if ((int)$target['id'] === (int)$me['id']) {
                $error = 'You cannot disable or demote your own account.';
            } else {
                $n = (int)$db->query("SELECT COUNT(*) FROM users WHERE role = 'superadmin' AND status = 'active'")->fetchColumn();
                if ($n <= 1) {
                    $error = 'You cannot disable or demote the last active Super Admin.';
                }
            }
        }

        if ($error) {
            flash('error', $error);
        } elseif ($newRole === $target['role'] && $newStatus === $target['status']) {
            flash('info', 'Nothing changed.');
        } else {
            $db->prepare('UPDATE users SET role = ?, status = ? WHERE id = ?')->execute([$newRole, $newStatus, $uid]);
            $what = $action === 'role' ? "role_change" : "account_$action";
            $detail = $action === 'role' ? "{$target['role']} -> $newRole" : "{$target['status']} -> $newStatus";
            audit($db, $what, "{$target['username']} (#$uid): $detail");
            flash('success', "Account {$target['username']} updated.");
        }
    }
    redirect('admin_users.php');
}

$users = $db->query("SELECT id, username, role, status, failed_attempts, locked_until, created_at, last_login
                     FROM users ORDER BY status = 'pending' DESC, created_at DESC")->fetchAll();

/** Small POST form with one action button (CSRF token included). */
function action_button(int $uid, string $action, string $label, string $class = ''): string
{
    return '<form method="post" action="admin_users.php" class="inline" data-confirm="' . e($label) . ' this account?">'
         . csrf_field()
         . '<input type="hidden" name="user_id" value="' . $uid . '">'
         . '<input type="hidden" name="action" value="' . e($action) . '">'
         . '<button class="small ' . e($class) . '">' . e($label) . '</button></form>';
}

page_header('Staff accounts');
?>
<h1>Staff accounts</h1>
<table class="list">
  <thead><tr><th>Username</th><th>Role</th><th>Status</th><th>Created</th><th>Last login</th><th>Locked until</th><th>Actions</th></tr></thead>
  <tbody>
  <?php foreach ($users as $u): $uid = (int)$u['id']; ?>
    <tr>
      <td><?= e($u['username']) ?><?= $uid === (int)$me['id'] ? ' <span class="muted">(you)</span>' : '' ?></td>
      <td>
        <form method="post" action="admin_users.php" class="inline">
          <?= csrf_field() ?>
          <input type="hidden" name="user_id" value="<?= $uid ?>">
          <input type="hidden" name="action" value="role">
          <select name="role"><?= options(['analyst' => 'analyst', 'superadmin' => 'superadmin'], $u['role'], true) ?></select>
          <button class="small">Set</button>
        </form>
      </td>
      <td><?= badge($u['status']) ?></td>
      <td><?= e($u['created_at']) ?></td>
      <td><?= e($u['last_login'] ?? '-') ?></td>
      <td><?= e($u['locked_until'] ?? '-') ?></td>
      <td>
        <?php if ($u['status'] === 'pending'): ?>
          <?= action_button($uid, 'approve', 'Approve') ?><?= action_button($uid, 'reject', 'Reject', 'danger') ?>
        <?php elseif ($u['status'] === 'active'): ?>
          <?= action_button($uid, 'disable', 'Disable', 'danger') ?>
        <?php else: ?>
          <?= action_button($uid, 'enable', 'Enable') ?>
        <?php endif; ?>
      </td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
<?php page_footer();
