<?php
// Audit trail (FR-27): who did what, to which target, from which IP, when.
declare(strict_types=1);

/**
 * Write one audit_log row. User defaults to the logged-in session user.
 * $db must be a connection whose role has INSERT on audit_log
 * (sr_auth, sr_analyst or sr_admin).
 */
function audit(PDO $db, string $action, ?string $target = null, ?int $userId = null, ?string $username = null): void
{
    $userId   ??= isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null;
    $username ??= $_SESSION['username'] ?? null;
    $st = $db->prepare('INSERT INTO audit_log (user_id, username, action, target, ip) VALUES (?, ?, ?, ?, ?)');
    $st->execute([$userId, $username !== null ? mb_substr($username, 0, 32) : null,
                  $action, $target !== null ? mb_substr($target, 0, 120) : null, client_ip()]);
}
