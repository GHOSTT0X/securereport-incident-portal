<?php
// HTML layout helpers. Everything dynamic goes through e().
declare(strict_types=1);

function page_header(string $title): void
{
    $loggedIn = is_logged_in();
    $role = $_SESSION['role'] ?? '';
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title) ?> · SecureReport</title>
<link rel="stylesheet" href="assets/style.css">
<script src="assets/app.js" defer></script>
</head>
<body>
<header class="topbar">
  <a class="brand" href="index.php">🛡 SecureReport</a>
  <nav>
  <?php if ($loggedIn): ?>
    <a href="dashboard.php">Dashboard</a>
    <?php if ($role === 'superadmin'): /* only a UI hint: pages re-check on the server */ ?>
      <a href="admin_users.php">Users</a>
      <a href="audit.php">Audit log</a>
    <?php endif; ?>
    <a href="change_password.php">Password</a>
    <span class="who"><?= e($_SESSION['username'] ?? '') ?> (<?= e($role) ?>)</span>
    <form method="post" action="logout.php" class="inline"><?= csrf_field() ?><button class="linkbtn">Logout</button></form>
  <?php else: ?>
    <a href="report.php">Report incident</a>
    <a href="status.php">Check status</a>
    <a href="login.php">Staff login</a>
  <?php endif; ?>
  </nav>
</header>
<main>
<?php
    foreach (take_flashes() as [$type, $msg]) {
        echo '<div class="alert ' . e($type) . '">' . e($msg) . '</div>';
    }
}

function page_footer(): void
{
    echo "</main>\n<footer>SecureReport · Cyber Incident Reporting Portal</footer>\n</body>\n</html>\n";
}

/** One-time messages stored in the session (shown after a redirect). */
function flash(string $type, string $msg): void
{
    $_SESSION['flash'][] = [$type, $msg];
}

function take_flashes(): array
{
    $f = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    return $f;
}

/** Inline error under a form field. */
function field_error(array $errors, string $field): string
{
    return isset($errors[$field]) ? '<div class="field-error">' . e($errors[$field]) . '</div>' : '';
}

/** <option> list with the current value selected. */
function options(array $values, string $selected, bool $assoc = false): string
{
    $html = '';
    foreach ($values as $k => $label) {
        $value = $assoc ? $k : $label;
        $sel = ((string)$value === $selected) ? ' selected' : '';
        $html .= '<option value="' . e($value) . '"' . $sel . '>' . e($label) . '</option>';
    }
    return $html;
}

function type_label(string $type): string
{
    return INCIDENT_TYPES[$type] ?? $type;
}

/** CSS class from a fixed value (severity/status) – whitelisted, no user text. */
function badge(string $value): string
{
    $cls = strtolower(preg_replace('/[^a-z]/i', '', $value));
    return '<span class="badge b-' . e($cls) . '">' . e($value) . '</span>';
}
