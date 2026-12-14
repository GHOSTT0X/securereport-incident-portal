<?php
// FR-28: Super Admin views and filters the audit log.
// Only sr_admin has SELECT on audit_log in MariaDB.
require __DIR__ . '/../src/bootstrap.php';
require_role('superadmin');
$db = db_staff();

const AUDIT_PER_PAGE = 50;

$actions = $db->query('SELECT DISTINCT action FROM audit_log ORDER BY action')->fetchAll(PDO::FETCH_COLUMN);
$f = [
    'action'    => in_array(input_str($_GET, 'action'), $actions, true) ? input_str($_GET, 'action') : '',
    'user'      => mb_substr(input_str($_GET, 'user'), 0, 32),
    'date_from' => valid_date(input_str($_GET, 'date_from')) ?? '',
    'date_to'   => valid_date(input_str($_GET, 'date_to')) ?? '',
];

$where = [];
$params = [];
if ($f['action'] !== '')    { $where[] = 'action = ?';        $params[] = $f['action']; }
if ($f['user'] !== '')      { $where[] = 'username LIKE ?';   $params[] = '%' . addcslashes($f['user'], '%_\\') . '%'; }
if ($f['date_from'] !== '') { $where[] = 'created_at >= ?';   $params[] = $f['date_from'] . ' 00:00:00'; }
if ($f['date_to'] !== '')   { $where[] = 'created_at < (? + INTERVAL 1 DAY)'; $params[] = $f['date_to']; }
$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$st = $db->prepare("SELECT COUNT(*) FROM audit_log $whereSql");
$st->execute($params);
$total = (int)$st->fetchColumn();
$pages = max(1, (int)ceil($total / AUDIT_PER_PAGE));
$page = min($pages, max(1, (int)($_GET['page'] ?? 1)));

$st = $db->prepare("SELECT created_at, username, action, target, ip FROM audit_log $whereSql
                    ORDER BY id DESC LIMIT ? OFFSET ?");
$i = 1;
foreach ($params as $p) {
    $st->bindValue($i++, $p);
}
$st->bindValue($i++, AUDIT_PER_PAGE, PDO::PARAM_INT);
$st->bindValue($i, ($page - 1) * AUDIT_PER_PAGE, PDO::PARAM_INT);
$st->execute();
$rows = $st->fetchAll();

$link = fn(int $p) => 'audit.php?' . http_build_query(array_filter($f + ['page' => $p], fn($v) => $v !== ''));

page_header('Audit log');
?>
<h1>Audit log</h1>
<form method="get" action="audit.php" class="filters">
  <select name="action"><option value="">Any action</option><?= options(array_combine($actions, $actions) ?: [], $f['action'], true) ?></select>
  <input type="search" name="user" placeholder="Username" value="<?= e($f['user']) ?>">
  <label>From <input type="date" name="date_from" value="<?= e($f['date_from']) ?>"></label>
  <label>To <input type="date" name="date_to" value="<?= e($f['date_to']) ?>"></label>
  <button type="submit">Filter</button>
  <a href="audit.php">Reset</a>
</form>
<p><?= $total ?> entr<?= $total === 1 ? 'y' : 'ies' ?>.</p>
<table class="list">
  <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>IP</th></tr></thead>
  <tbody>
  <?php foreach ($rows as $r): ?>
    <tr><td><?= e($r['created_at']) ?></td><td><?= e($r['username'] ?? '-') ?></td>
        <td class="mono"><?= e($r['action']) ?></td><td><?= e($r['target'] ?? '') ?></td><td class="mono"><?= e($r['ip']) ?></td></tr>
  <?php endforeach; ?>
  </tbody>
</table>
<nav class="pager">
  <?php if ($page > 1): ?><a href="<?= e($link($page - 1)) ?>">&laquo; Previous</a><?php endif; ?>
  <span>Page <?= $page ?> of <?= $pages ?></span>
  <?php if ($page < $pages): ?><a href="<?= e($link($page + 1)) ?>">Next &raquo;</a><?php endif; ?>
</nav>
<?php page_footer();
