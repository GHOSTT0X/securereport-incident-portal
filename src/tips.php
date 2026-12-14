<?php
// Basic safety tips shown after submission (FR-11).
declare(strict_types=1);

function safety_tips(string $type): array
{
    $tips = [
        'phishing' => [
            'Do not click links or open attachments in the suspicious message.',
            'If you entered a password, change it now and enable two-factor authentication.',
            'Report the message as phishing in your email client, then delete it.',
        ],
        'malware' => [
            'Disconnect the device from the network (Wi-Fi and cable).',
            'Run a full scan with up-to-date antivirus software.',
            'Change passwords from a different, clean device.',
        ],
        'ransomware' => [
            'Isolate the affected device immediately; do not turn it off before IT checks it.',
            'Do not pay the ransom and do not contact the attackers.',
            'Check whether offline backups are intact and keep them disconnected.',
        ],
        'account_compromise' => [
            'Change the password and sign out of all other sessions.',
            'Enable two-factor authentication.',
            'Check recovery email/phone and forwarding rules for changes.',
        ],
        'data_leak' => [
            'Note what data was exposed and where you saw it.',
            'Change passwords that may be part of the leak.',
            'Watch for phishing that uses the leaked information.',
        ],
        'online_fraud' => [
            'Contact your bank or card provider immediately.',
            'Keep receipts, messages and transaction IDs as evidence.',
            'Do not send further payments to the same party.',
        ],
        'dos' => [
            'Record when the service became unavailable and any error messages.',
            'Contact your hosting or network provider.',
            'Do not repeatedly restart services; keep logs for analysis.',
        ],
        'cyberbullying' => [
            'Do not respond to the harasser.',
            'Take screenshots with dates as evidence.',
            'Block the person and report them to the platform. If you feel unsafe, contact the police.',
        ],
    ];
    return $tips[$type] ?? [
        'Keep any evidence (screenshots, logs, emails).',
        'Change passwords that might be affected.',
        'Keep your software and antivirus up to date.',
    ];
}
