<?php
// Allowed values (whitelists) and report form validation (FR-02..05, FR-07).
declare(strict_types=1);

const INCIDENT_TYPES = [
    'phishing'           => 'Phishing',
    'malware'            => 'Malware',
    'ransomware'         => 'Ransomware',
    'account_compromise' => 'Account compromise',
    'data_leak'          => 'Data leak',
    'online_fraud'       => 'Online fraud',
    'dos'                => 'Denial of service',
    'cyberbullying'      => 'Cyberbullying',
    'other'              => 'Other',
];
const SEVERITIES = ['Low', 'Medium', 'High', 'Critical'];
const STATUSES   = ['New', 'Under Review', 'In Progress', 'Resolved', 'Closed', 'Rejected'];

const TRACKING_ID_REGEX = '/^INC-\d{4}-\d{6,}$/';
const USERNAME_REGEX    = '/^[A-Za-z0-9_.-]{3,32}$/';

/** Read a trimmed string from an array (never trust types in $_POST/$_GET). */
function input_str(array $src, string $key): string
{
    $v = $src[$key] ?? '';
    return is_string($v) ? trim($v) : '';
}

/** Validate a Y-m-d date string; returns it or null. */
function valid_date(string $s): ?string
{
    $d = DateTime::createFromFormat('!Y-m-d', $s);
    return ($d && $d->format('Y-m-d') === $s) ? $s : null;
}

/**
 * Validate the public report form. Returns [cleanData, errors] where
 * errors is field => message (shown next to each field).
 */
function validate_report(array $post): array
{
    $d = [];
    $err = [];

    $d['incident_type'] = input_str($post, 'incident_type');
    if (!array_key_exists($d['incident_type'], INCIDENT_TYPES)) {
        $err['incident_type'] = 'Choose an incident type from the list.';
    }

    $d['title'] = input_str($post, 'title');
    if ($d['title'] === '') {
        $err['title'] = 'Title is required.';
    } elseif (mb_strlen($d['title']) > 150) {
        $err['title'] = 'Title must be at most 150 characters.';
    }

    $d['description'] = input_str($post, 'description');
    if (mb_strlen($d['description']) < 10) {
        $err['description'] = 'Describe what happened (at least 10 characters).';
    } elseif (mb_strlen($d['description']) > 5000) {
        $err['description'] = 'Description must be at most 5000 characters.';
    }

    $d['incident_at'] = input_str($post, 'incident_at');
    $dt = DateTime::createFromFormat('!Y-m-d\TH:i', $d['incident_at']);
    if (!$dt || $dt->format('Y-m-d\TH:i') !== $d['incident_at']) {
        $err['incident_at'] = 'Enter a valid date and time.';
    } elseif ($dt > new DateTime('+1 day') || $dt < new DateTime('2000-01-01')) {
        $err['incident_at'] = 'Date must be between 2000 and today.';
    } else {
        $d['incident_at_db'] = $dt->format('Y-m-d H:i:00');
    }

    $d['affected_system'] = input_str($post, 'affected_system');
    if ($d['affected_system'] === '') {
        $err['affected_system'] = 'Affected system or account is required.';
    } elseif (mb_strlen($d['affected_system']) > 200) {
        $err['affected_system'] = 'At most 200 characters.';
    }

    $d['severity'] = input_str($post, 'severity');
    if (!in_array($d['severity'], SEVERITIES, true)) {
        $err['severity'] = 'Choose a severity.';
    }

    // Optional contact details (empty = anonymous report).
    $d['contact_name'] = input_str($post, 'contact_name');
    if (mb_strlen($d['contact_name']) > 100) {
        $err['contact_name'] = 'Name must be at most 100 characters.';
    }
    $d['contact_email'] = input_str($post, 'contact_email');
    if ($d['contact_email'] !== '' && (!filter_var($d['contact_email'], FILTER_VALIDATE_EMAIL) || strlen($d['contact_email']) > 254)) {
        $err['contact_email'] = 'Enter a valid email address or leave it empty.';
    }
    $d['contact_phone'] = input_str($post, 'contact_phone');
    if ($d['contact_phone'] !== '' && !preg_match('/^\+?[0-9 ()-]{6,20}$/', $d['contact_phone'])) {
        $err['contact_phone'] = 'Phone may contain digits, spaces, + ( ) - (6 to 20 characters).';
    }

    return [$d, $err];
}

/** Empty string -> NULL for optional DB columns. */
function nullable(string $s): ?string
{
    return $s === '' ? null : $s;
}
