<?php
// Sample configuration. sql/setup.sh generates config/config.local.php
// automatically with random passwords; copy this file by hand only if you
// create the MariaDB accounts yourself. config.local.php is git-ignored.
return [
    'db' => [
        'host'   => 'localhost',
        'socket' => '/run/mysqld/mysqld.sock', // Linux. Windows: '' -> TCP host + port below
        'port'   => 3306,
        'name'   => 'securereport',
    ],
    // One MariaDB account per context (see sql/roles.sql)
    'accounts' => [
        'public'  => ['user' => 'sr_public',  'pass' => 'CHANGE_ME'],
        'auth'    => ['user' => 'sr_auth',    'pass' => 'CHANGE_ME'],
        'analyst' => ['user' => 'sr_analyst', 'pass' => 'CHANGE_ME'],
        'admin'   => ['user' => 'sr_admin',   'pass' => 'CHANGE_ME'],
    ],
    // Encryption key for contact details (32 bytes, base64). Generate with:
    //   php -r 'echo base64_encode(sodium_crypto_secretbox_keygen()), "\n";'
    'crypto_key' => 'CHANGE_ME',
];
