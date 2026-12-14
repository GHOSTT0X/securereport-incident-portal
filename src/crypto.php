<?php
// Encryption at rest for the reporter's contact details (name, email, phone).
//
// libsodium secretbox = XSalsa20 stream cipher + Poly1305 MAC (authenticated
// encryption: a modified ciphertext is detected, not silently decrypted).
// Each value gets its OWN random 24-byte nonce, so the same email encrypted
// twice gives two different ciphertexts (no "same reporter" correlation).
// Stored format in the DB column: base64( nonce || ciphertext+MAC ).
//
// The 32-byte key lives in config/config.local.php ('crypto_key'), generated
// by sql/setup.sh, never in the database and never committed to git. Someone
// holding only a DB dump, a backup, or SQL-injection read access sees ciphertext.
declare(strict_types=1);

const UNREADABLE_FIELD = '[unreadable: wrong key or tampered data]';

/** The 32-byte key from config (base64). Fails loudly if missing or malformed. */
function crypto_key(): string
{
    static $key = null;
    if ($key === null) {
        $key = base64_decode((string)(app_config()['crypto_key'] ?? ''), true);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('crypto_key missing or invalid in config/config.local.php');
        }
    }
    return $key;
}

/** Encrypt one optional value. Empty/NULL stays NULL (anonymous report). */
function encrypt_field(?string $plain): ?string
{
    if ($plain === null || $plain === '') {
        return null;
    }
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);       // fresh nonce per value
    return base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, crypto_key()));
}

/** Decrypt one stored value. Returns UNREADABLE_FIELD if the key is wrong or data was altered. */
function decrypt_field(?string $stored): ?string
{
    if ($stored === null) {
        return null;
    }
    $raw = base64_decode($stored, true);
    $min = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES;
    if ($raw !== false && strlen($raw) >= $min) {
        $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plain = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, crypto_key());
        if ($plain !== false) {
            return $plain;
        }
    }
    error_log('decrypt_field: MAC check failed (wrong key or modified ciphertext)');
    return UNREADABLE_FIELD;
}
