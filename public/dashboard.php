<?php
// FR-20, FR-21, FR-25: report list with search/filter/pagination + summary counts.
require __DIR__ . '/../src/bootstrap.php';
$user = require_login();
$db = db_staff();   // sr_analyst or sr_admin, matching the session role

const PER_PAGE = 20;

// Housekeeping (Super Admin only): remove rate-limit rows older than 1 day.
// Runs through sr_admin, the only account with DELETE on rate_limits.
if ($user['role'] === 'superadmin') {
    $db->prepare('DELETE FROM rate_limits WHERE created_at < NOW() - INTERVAL 1 DAY')->execute();
}

// ---- Filters: every value is checked against a whitelist or format ----
$f = [
    'q'         => mb_substr(input_str($_GET, 'q'), 0, 100),
    'status'    => in_array(input_str($_GET, 'status'), STATUSES, true) ? input_str($_GET, 'status') : '',
    'type'      => array_key_exists(input_str($_GET, 'type'), INCIDENT_TYPES) ? input_str($_GET, 'type') : '',
    'severity'  => in_array(input_str($_GET, 'severity'), SEVERITIES, true) ? input_str($_GET, 'severity') : '',
    'date_from' => valid_date(input_str($_GET, 'date_from')) ?? '',
    'date_to'   => valid_date(input_str($_GET, 'date_to')) ?? '',
];

// WHERE clause built only from FIXED SQL fragments; user values go in $params
// as placeholders. No user input is ever concatenated into the SQL text.
$where = [];
$params = [];
if ($f['q'] !== '') {
    $like = '%' . addcslashes($f['q'], '%_\\') . '%';   // treat % and _ literally
    $where[] = '(r.tracking_id LIKE ? OR r.title LIKE ?)';
    $params[] = $like;
    $params[] = $like;
}
if ($f['status'] !== '')    { $where[] = 'r.status = ?';         $params[] = $f['status']; }
if ($f['type'] !== '')      { $where[] = 'r.incident_type = ?';  $params[] = $f['type']; }
if ($f['severity'] !== '')  { $where[] = 'r.severity = ?';       $params[] = $f['severity']; }
if ($f['date_from'] !== '') { $where[] = 'r.created_at >= ?';    $params[] = $f['date_from'] . ' 00:00:00'; }
if ($f['date_to'] !== '')   { $where[] = 'r.created_at < (? + INTERVAL 1 DAY)'; $params[] = $f['date_to']; }
$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$st = $db->prepare("SELECT COUNT(*) FROM reports r $whereSql");
$st->execute($params);
$total = (int)$st->fetchColumn();
$pages = max(1, (int)ceil($total / PER_PAGE));
$page = min($pages, max(1, (int)($_GET['page'] ?? 1)));

$st = $db->prepare("SELECT r.id, r.tracking_id, r.incident_type, r.title, r.severity, r.status, r.created_at,
                           u.username AS assignee
                    FROM reports r LEFT JOIN users u ON u.id = r.assigned_to
                    $whereSql ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?");
$i = 1;
foreach ($params as $p) {
    $st->bindValue($i++, $p);
}
$st->bindValue($i++, PER_PAGE, PDO::PARAM_INT);
$st->bindValue($i, ($page - 1) * PER_PAGE, PDO::PARAM_INT);
$st->execute();
$reports = $st->fetchAll();

// Summary counts (FR-25)
$byStatus = $db->query('SELECT status, COUNT(*) AS n FROM reports GROUP BY status')->fetchAll(PDO::FETCH_KEY_PAIR);
$byType   = $db->query('SELECT incident_type, COUNT(*) AS n FROM reports GROUP BY incident_type')->fetchAll(PDO::FETCH_KEY_PAIR);

function page_link(array $f, int $page): string
{
    return 'dashboard.php?' . http_build_query(array_filter($f + ['page' => $page], fn($v) => $v !== ''));
}

page_header('Dashboard');
?>
<h1>Dashboard</h1>
<section class="stats">
  <div><h3>By status</h3><ul class="counts">
    <?php foreach (STATUSES as $s): ?><li><?= badge($s) ?> <strong><?= (int)($byStatus[$s] ?? 0) ?></strong></li><?php endforeach; ?>
  </ul></div>
  <div><h3>By type</h3><ul class="counts">
    <?php foreach (INCIDENT_TYPES as $k => $label): ?><li><?= e($label) ?> <strong><?= (int)($byType[$k] ?? 0) ?></strong></li><?php endforeach; ?>
  </ul></div>
</section>

<form method="get" action="dashboard.php" class="filters">
  <input type="search" name="q" placeholder="Tracking ID or title" value="<?= e($f['q']) ?>">
  <select name="status"><option value="">Any status</option><?= options(STATUSES, $f['status']) ?></select>
  <select name="type"><option value="">Any type</option><?= options(INCIDENT_TYPES, $f['type'], true) ?></select>
  <select name="severity"><option value="">Any severity</option><?= options(SEVERITIES, $f['severity']) ?></select>
  <label>From <input type="date" name="date_from" value="<?= e($f['date_from']) ?>"></label>
  <label>To <input type="date" name="date_to" value="<?= e($f['date_to']) ?>"></label>
  <button type="submit">Filter</button>
  <a href="dashboard.php">Reset</a>
</form>

<p><?= $total ?> report(s) found.</p>
<?php if (!$reports): ?>
  <p class="muted">No reports found.</p>
<?php else: ?>
<table class="list">
  <thead><tr><th>Tracking ID</th><th>Title</th><th>Type</th><th>Severity</th><th>Status</th><th>Assigned</th><th>Submitted</th></tr></thead>
  <tbody>
  <?php foreach ($reports as $r): ?>
    <tr>
      <td class="mono"><a href="report_view.php?id=<?= (int)$r['id'] ?>"><?= e($r['tracking_id']) ?></a></td>
      <td><?= e($r['title']) ?></td>
      <td><?= e(type_label($r['incident_type'])) ?></td>
      <td><?= badge($r['severity']) ?></td>
      <td><?= badge($r['status']) ?></td>
      <td><?= e($r['assignee'] ?? '-') ?></td>
      <td><?= e($r['created_at']) ?></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
<nav class="pager">
  <?php if ($page > 1): ?><a href="<?= e(page_link($f, $page - 1)) ?>">&laquo; Previous</a><?php endif; ?>
  <span>Page <?= $page ?> of <?= $pages ?></span>
  <?php if ($page < $pages): ?><a href="<?= e(page_link($f, $page + 1)) ?>">Next &raquo;</a><?php endif; ?>
</nav>
<?php endif;
page_footer();
