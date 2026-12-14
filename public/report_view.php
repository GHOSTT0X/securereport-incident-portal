<?php
// FR-22, FR-23, FR-24: report details, workflow changes, internal notes.
require __DIR__ . '/../src/bootstrap.php';
$user = require_login();
$db = db_staff();

$id = filter_var($_GET['id'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if (!$id) {
    redirect('dashboard.php');
}

function load_report(PDO $db, int $id): ?array
{
    // access_code_hash is not selected (and sr_analyst can't select it anyway).
    $st = $db->prepare('SELECT r.id, r.tracking_id, r.incident_type, r.title, r.description, r.incident_at,
                               r.affected_system, r.severity, r.status, r.contact_name, r.contact_email,
                               r.contact_phone, r.assigned_to, r.created_at, r.updated_at, u.username AS assignee
                        FROM reports r LEFT JOIN users u ON u.id = r.assigned_to WHERE r.id = ?');
    $st->execute([$id]);
    return $st->fetch() ?: null;
}

$report = load_report($db, $id);
if (!$report) {
    http_response_code(404);
    page_header('Not found');
    echo '<div class="alert error">Report not found.</div>';
    page_footer();
    exit;
}

// Contact details are encrypted in the DB. This page is the ONLY place they
// are decrypted, for display to staff (never in lists, search or exports).
foreach (['contact_name', 'contact_email', 'contact_phone'] as $col) {
    $report[$col] = decrypt_field($report[$col]);
}

// Active staff for the "assign to" dropdown.
$staff = $db->query("SELECT id, username FROM users WHERE status = 'active' ORDER BY username")->fetchAll(PDO::FETCH_KEY_PAIR);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = input_str($_POST, 'action');
    $target = $report['tracking_id'];

    if ($action === 'update') {
        $status   = input_str($_POST, 'status');
        $severity = input_str($_POST, 'severity');
        $assignRaw = input_str($_POST, 'assigned_to');
        $assignee = $assignRaw === '' ? null : (int)$assignRaw;

        // Whitelist every value before it reaches the DB.
        if (!in_array($status, STATUSES, true) || !in_array($severity, SEVERITIES, true)
            || ($assignee !== null && !isset($staff[$assignee]))) {
            flash('error', 'Invalid value.');
        } else {
            // sr_analyst may UPDATE only status, severity, assigned_to, updated_at.
            $db->prepare('UPDATE reports SET status = ?, severity = ?, assigned_to = ?, updated_at = NOW() WHERE id = ?')
               ->execute([$status, $severity, $assignee, $id]);
            if ($status !== $report['status']) {
                audit($db, 'status_change', "$target: {$report['status']} -> $status");
            }
            if ($severity !== $report['severity']) {
                audit($db, 'severity_change', "$target: {$report['severity']} -> $severity");
            }
            if ($assignee !== ($report['assigned_to'] === null ? null : (int)$report['assigned_to'])) {
                audit($db, 'assign', "$target -> " . ($assignee ? $staff[$assignee] : 'nobody'));
            }
            flash('success', 'Report updated.');
        }
    } elseif ($action === 'note') {
        $note = input_str($_POST, 'note');
        if ($note === '' || mb_strlen($note) > 5000) {
            flash('error', 'Note must be 1 to 5000 characters.');
        } else {
            $db->prepare('INSERT INTO report_notes (report_id, user_id, note) VALUES (?, ?, ?)')
               ->execute([$id, (int)$user['id'], $note]);
            audit($db, 'note_added', $target);
            flash('success', 'Note added.');
        }
    }
    redirect('report_view.php?id=' . $id);   // Post/Redirect/Get
}

$st = $db->prepare('SELECT id, original_name, mime, size, uploaded_at FROM evidence WHERE report_id = ? ORDER BY id');
$st->execute([$id]);
$evidence = $st->fetchAll();

$st = $db->prepare('SELECT n.note, n.created_at, u.username FROM report_notes n
                    LEFT JOIN users u ON u.id = n.user_id WHERE n.report_id = ? ORDER BY n.created_at, n.id');
$st->execute([$id]);
$notes = $st->fetchAll();

page_header($report['tracking_id']);
?>
<p><a href="dashboard.php">&laquo; Back to dashboard</a></p>
<h1 class="mono"><?= e($report['tracking_id']) ?></h1>
<h2><?= e($report['title']) ?></h2>

<div class="two-col">
<div>
  <table class="kv">
    <tr><th>Type</th><td><?= e(type_label($report['incident_type'])) ?></td></tr>
    <tr><th>Severity</th><td><?= badge($report['severity']) ?></td></tr>
    <tr><th>Status</th><td><?= badge($report['status']) ?></td></tr>
    <tr><th>Assigned to</th><td><?= e($report['assignee'] ?? '-') ?></td></tr>
    <tr><th>Incident time</th><td><?= e($report['incident_at']) ?></td></tr>
    <tr><th>Affected system</th><td><?= e($report['affected_system']) ?></td></tr>
    <tr><th>Submitted</th><td><?= e($report['created_at']) ?></td></tr>
    <tr><th>Last update</th><td><?= e($report['updated_at']) ?></td></tr>
    <tr><th>Contact</th><td>
      <?php if ($report['contact_name'] || $report['contact_email'] || $report['contact_phone']): ?>
        <?= e($report['contact_name'] ?? '') ?><br><?= e($report['contact_email'] ?? '') ?><br><?= e($report['contact_phone'] ?? '') ?>
      <?php else: ?><span class="muted">Anonymous</span><?php endif; ?>
    </td></tr>
  </table>
  <h3>Description</h3>
  <div class="prewrap"><?= e($report['description']) ?></div>

  <h3>Evidence</h3>
  <?php if (!$evidence): ?><p class="muted">No files.</p><?php else: ?>
  <ul>
    <?php foreach ($evidence as $ev): ?>
      <li><a href="download.php?id=<?= (int)$ev['id'] ?>"><?= e($ev['original_name']) ?></a>
          <span class="muted">(<?= e($ev['mime']) ?>, <?= number_format($ev['size'] / 1024, 1) ?> KB)</span></li>
    <?php endforeach; ?>
  </ul>
  <?php endif; ?>
</div>

<div>
  <h3>Update workflow</h3>
  <form method="post" action="report_view.php?id=<?= (int)$id ?>">
    <?= csrf_field() ?>
    <input type="hidden" name="action" value="update">
    <label>Status<select name="status"><?= options(STATUSES, $report['status']) ?></select></label>
    <label>Severity<select name="severity"><?= options(SEVERITIES, $report['severity']) ?></select></label>
    <label>Assign to<select name="assigned_to"><option value="">Nobody</option>
      <?= options($staff, (string)($report['assigned_to'] ?? ''), true) ?></select></label>
    <button type="submit">Save</button>
  </form>

  <h3>Internal notes <span class="muted">(never visible to the reporter)</span></h3>
  <?php foreach ($notes as $n): ?>
    <div class="note"><div class="muted"><?= e($n['username'] ?? 'deleted user') ?> · <?= e($n['created_at']) ?></div>
      <div class="prewrap"><?= e($n['note']) ?></div></div>
  <?php endforeach; ?>
  <form method="post" action="report_view.php?id=<?= (int)$id ?>">
    <?= csrf_field() ?>
    <input type="hidden" name="action" value="note">
    <label>Add note<textarea name="note" rows="3" maxlength="5000" required></textarea></label>
    <button type="submit">Add note</button>
  </form>

  <?php if ($user['role'] === 'superadmin'): /* UI only; report_delete.php re-checks */ ?>
    <h3>Danger zone</h3>
    <a class="button danger" href="report_delete.php?id=<?= (int)$id ?>">Delete report…</a>
  <?php endif; ?>
</div>
</div>
<?php page_footer();
