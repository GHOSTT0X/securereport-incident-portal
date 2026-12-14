<?php
// Evidence download (FR-22). Files live in storage/uploads (outside public/),
// so this script is the ONLY way to get them, and it requires a staff login.
require __DIR__ . '/../src/bootstrap.php';
require_login();
$db = db_staff();

$id = filter_var($_GET['id'] ?? '', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
$st = $db->prepare('SELECT e.id, e.original_name, e.stored_name, e.size, r.tracking_id
                    FROM evidence e JOIN reports r ON r.id = e.report_id WHERE e.id = ?');
$st->execute([$id ?: 0]);
$ev = $st->fetch();

// Only names we generated are accepted -> no path traversal (../../etc/passwd).
$path = $ev && is_stored_name($ev['stored_name']) ? upload_dir() . '/' . $ev['stored_name'] : null;
if (!$path || !is_file($path)) {
    http_response_code(404);
    page_header('Not found');
    echo '<div class="alert error">File not found.</div>';
    page_footer();
    exit;
}

audit($db, 'evidence_download', $ev['tracking_id'] . ' file #' . $ev['id']);

// attachment + octet-stream: the browser downloads, never renders/executes the file.
$asciiName = preg_replace('/[^A-Za-z0-9._-]/', '_', $ev['original_name']);
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="' . $asciiName . '"');
header('Content-Length: ' . filesize($path));
readfile($path);
