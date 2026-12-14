<?php
// FR-26: delete a report. Super Admin only, with a confirmation step
// (the admin must type the tracking ID).
// Two layers: require_role() here, and only sr_admin has DELETE in MariaDB.
require __DIR__ . '/../src/bootstrap.php';
require_role('superadmin');
$db = db_staff();   // sr_admin

$rawId = $_SERVER['REQUEST_METHOD'] === 'POST' ? ($_POST['id'] ?? '') : ($_GET['id'] ?? '');
$id = filter_var($rawId, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
$st = $db->prepare('SELECT id, tracking_id, title FROM reports WHERE id = ?');
$st->execute([$id ?: 0]);
$report = $st->fetch();
if (!$report) {
    flash('error', 'Report not found.');
    redirect('dashboard.php');
}

$error = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (input_str($_POST, 'confirm_tracking') !== $report['tracking_id']) {
        $error = 'The tracking ID you typed does not match. Nothing was deleted.';
    } else {
        // Collect evidence file names first: the DB cascade removes the rows,
        // but NOT the files on disk.
        $st = $db->prepare('SELECT stored_name FROM evidence WHERE report_id = ?');
        $st->execute([$report['id']]);
        $files = $st->fetchAll(PDO::FETCH_COLUMN);

        // Audit entry BEFORE the delete: the action is recorded even if
        // something fails halfway.
        audit($db, 'report_delete', $report['tracking_id'] . ' (' . count($files) . ' files)');

        $db->prepare('DELETE FROM reports WHERE id = ?')->execute([$report['id']]); // cascades evidence + notes

        foreach ($files as $f) {
            if (is_stored_name($f) && is_file(upload_dir() . '/' . $f)) {
                unlink(upload_dir() . '/' . $f);
            }
        }
        flash('success', 'Report ' . $report['tracking_id'] . ' deleted.');
        redirect('dashboard.php');
    }
}

page_header('Delete report');
?>
<h1>Delete report</h1>
<?php if ($error): ?><div class="alert error"><?= e($error) ?></div><?php endif; ?>
<div class="alert error">You are about to permanently delete <strong class="mono"><?= e($report['tracking_id']) ?></strong>
  (<?= e($report['title']) ?>), its notes and its evidence files. This cannot be undone.</div>
<form method="post" action="report_delete.php" class="narrow">
  <?= csrf_field() ?>
  <input type="hidden" name="id" value="<?= (int)$report['id'] ?>">
  <label>Type the tracking ID to confirm<input type="text" name="confirm_tracking" required autocomplete="off"></label>
  <button type="submit" class="danger">Delete permanently</button>
  <a href="report_view.php?id=<?= (int)$report['id'] ?>">Cancel</a>
</form>
<?php page_footer();
