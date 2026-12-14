<?php
// FR-17: logout. POST only (with CSRF token), so another site can't log you out.
require __DIR__ . '/../src/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect(is_logged_in() ? 'dashboard.php' : 'login.php');
}
if (is_logged_in()) {
    audit(db_staff(), 'logout', 'user #' . $_SESSION['user_id']);
}
destroy_session();   // clear data + delete cookie + destroy server-side session
redirect('login.php?bye=1');
