<?php
// FR-10: status lookup with tracking ID + private access code. DB account: sr_public.
require __DIR__ . '/../src/bootstrap.php';

const LOOKUP_RATE_MAX    = 10;    // lookups per IP...
const LOOKUP_RATE_WINDOW = 600;   // ...per 10 minutes (slows down code guessing)

$tracking = '';
$error = null;
$found = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $db = db_public();
    $tracking = strtoupper(input_str($_POST, 'tracking_id'));
    $code = normalize_access_code(input_str($_POST, 'access_code'));

    if (!rate_limit_allow($db, 'lookup', LOOKUP_RATE_MAX, LOOKUP_RATE_WINDOW)) {
        http_response_code(429);
        $error = 'Too many lookups from your network. Please wait a few minutes.';
    } elseif (!preg_match(TRACKING_ID_REGEX, $tracking) || strlen($code) !== 12) {
        $error = 'Enter a tracking ID like INC-2026-000123 and the 12-character access code.';
    } else {
        // sr_public can only SELECT these 5 columns of reports.
        $st = $db->prepare('SELECT tracking_id, access_code_hash, incident_type, status, updated_at
                            FROM reports WHERE tracking_id = ?');
        $st->execute([$tracking]);
        $row = $st->fetch();
        // Verify against a dummy hash when the ID doesn't exist: same timing,
        // same message -> an attacker can't tell which part was wrong.
        $ok = password_verify($code, $row['access_code_hash'] ?? DUMMY_HASH);
        if ($row && $ok) {
            $found = $row;
        } else {
            $error = 'No report matches this tracking ID and access code.';
        }
    }
}

page_header('Check report status');
?>
<h1>Check report status</h1>
<?php if ($error): ?><div class="alert error"><?= e($error) ?></div><?php endif; ?>
<?php if ($found): ?>
  <table class="kv">
    <tr><th>Tracking ID</th><td class="mono"><?= e($found['tracking_id']) ?></td></tr>
    <tr><th>Incident type</th><td><?= e(type_label($found['incident_type'])) ?></td></tr>
    <tr><th>Status</th><td><?= badge($found['status']) ?></td></tr>
    <tr><th>Last update</th><td><?= e($found['updated_at']) ?></td></tr>
  </table>
<?php endif; ?>
<form method="post" action="status.php" class="narrow">
  <?= csrf_field() ?>
  <label>Tracking ID<input type="text" name="tracking_id" required placeholder="INC-2026-000123" value="<?= e($tracking) ?>"></label>
  <label>Access code<input type="password" name="access_code" required autocomplete="off" placeholder="XXXX-XXXX-XXXX"></label>
  <button type="submit">Check status</button>
</form>
<?php page_footer();
