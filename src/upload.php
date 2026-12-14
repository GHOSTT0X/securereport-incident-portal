<?php
// Evidence upload validation and storage (FR-06).
declare(strict_types=1);

const MAX_FILES     = 3;
const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 MB
// Whitelist: extension => MIME types that finfo must detect in the CONTENT.
const ALLOWED_UPLOADS = [
    'png'  => ['image/png'],
    'jpg'  => ['image/jpeg'],
    'jpeg' => ['image/jpeg'],
    'pdf'  => ['application/pdf'],
    'txt'  => ['text/plain'],
    'log'  => ['text/plain'],
];

function upload_dir(): string
{
    // OUTSIDE public/: files can never be requested (or executed) by URL.
    return APP_ROOT . '/storage/uploads';
}

/**
 * Validate $_FILES['evidence'] (multiple). Returns [validFiles, errors].
 * Nothing is saved here: saving happens only once the whole form is valid.
 */
function validate_uploads(?array $files): array
{
    if (!$files || !isset($files['name']) || !is_array($files['name'])) {
        return [[], []];
    }
    $valid = [];
    $errors = [];
    $count = 0;
    $finfo = new finfo(FILEINFO_MIME_TYPE);

    foreach ($files['name'] as $i => $name) {
        $error = $files['error'][$i] ?? UPLOAD_ERR_NO_FILE;
        if ($error === UPLOAD_ERR_NO_FILE) {
            continue;                       // empty file input
        }
        $count++;
        $label = mb_substr((string)$name, 0, 60);   // escaped later when printed
        if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
            $errors[] = "$label: file is larger than 5 MB.";
            continue;
        }
        if ($error !== UPLOAD_ERR_OK || !is_uploaded_file($files['tmp_name'][$i])) {
            $errors[] = "$label: upload failed.";
            continue;
        }
        $size = (int)$files['size'][$i];
        if ($size === 0 || $size > MAX_FILE_SIZE) {
            $errors[] = "$label: file must be between 1 byte and 5 MB.";
            continue;
        }
        // 1) Extension whitelist (blocks .php, .phtml, .html, .svg, ...)
        $ext = strtolower(pathinfo((string)$name, PATHINFO_EXTENSION));
        if (!isset(ALLOWED_UPLOADS[$ext])) {
            $errors[] = "$label: only PNG, JPG, PDF, TXT and LOG files are allowed.";
            continue;
        }
        // 2) Real content type with finfo (magic bytes), never the browser's claim.
        $mime = $finfo->file($files['tmp_name'][$i]);
        if (!in_array($mime, ALLOWED_UPLOADS[$ext], true)) {
            $errors[] = "$label: file content does not match its extension.";
            continue;
        }
        $valid[] = [
            'tmp'      => $files['tmp_name'][$i],
            'original' => safe_original_name((string)$name),
            'ext'      => $ext === 'jpeg' ? 'jpg' : $ext,
            'mime'     => $mime,
            'size'     => $size,
        ];
    }
    if ($count > MAX_FILES) {
        $errors[] = 'You can upload at most ' . MAX_FILES . ' files.';
    }
    return [$valid, $errors];
}

/** Keep the original name only for display, stripped of odd characters. */
function safe_original_name(string $name): string
{
    $name = preg_replace('/[^A-Za-z0-9._ -]/', '_', basename($name));
    return mb_substr($name, 0, 100);
}

/** Move one validated upload to storage with a RANDOM name. Returns that name. */
function store_upload(array $file): string
{
    // Random name: the user can't choose the path, overwrite files, or guess names.
    $stored = bin2hex(random_bytes(16)) . '.' . $file['ext'];
    $dest = upload_dir() . '/' . $stored;
    if (!move_uploaded_file($file['tmp'], $dest)) {
        throw new RuntimeException('Could not store uploaded file');
    }
    chmod($dest, 0600);
    return $stored;
}

/** Strict pattern for names we generated (used before touching the disk). */
function is_stored_name(string $s): bool
{
    return (bool)preg_match('/^[a-f0-9]{32}\.(png|jpg|pdf|txt|log)$/', $s);
}
