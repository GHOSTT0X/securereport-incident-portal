<#
SecureReport setup for Windows 10/11 (Windows PowerShell 5.1 or newer).
The Windows equivalent of sql/setup.sh. Run it from VS Code's terminal:

    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1          # keeps existing data
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -Reset   # DROPS the database and uploads first

What it does:
  1. finds php.exe and mariadb.exe (or mysql.exe)
  2. creates php.ini from php.ini-development if missing, sets extension_dir, enables
     pdo_mysql, sodium, fileinfo, mbstring, openssl and the app's upload limits
  3. asks for the MariaDB root password (hidden) and runs sql/schema.sql and
     sql/roles.sql as root over TCP (127.0.0.1:3306)
  4. generates the 4 DB account passwords and, once, the 32-byte encryption key
  5. writes config/config.local.php (socket '', host 127.0.0.1) and restricts its
     NTFS permissions to the current user (icacls)
No administrator rights are needed unless PHP lives in a protected folder.
#>
[CmdletBinding()]
param(
    [switch]$Reset,
    [string]$DbHost = '127.0.0.1',
    [int]$DbPort = 3306
)
$ErrorActionPreference = 'Stop'
$AppDir = Split-Path -Parent $PSScriptRoot
# PHP and MariaDB must never see a UTF-8 BOM: in config.local.php it would be
# output before "<?php" and break every header() call.
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Step([string]$Message) { Write-Host "[*] $Message" -ForegroundColor Cyan }
function Stop-Setup([string]$Message) { Write-Host "[!] $Message" -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------- finding programs
function Find-PhpExe {
    $cmd = Get-Command php.exe -ErrorAction SilentlyContinue
    if (-not $cmd) { return $null }
    $path = $cmd.Source
    # winget installs PHP as a "portable" package and puts a SYMLINK to php.exe in
    # %LOCALAPPDATA%\Microsoft\WinGet\Links. php.ini belongs next to the REAL exe.
    $item = Get-Item -LiteralPath $path
    if ($item.LinkType -and $item.Target) {
        $target = @($item.Target)[0]
        if (-not [IO.Path]::IsPathRooted($target)) { $target = Join-Path (Split-Path -Parent $path) $target }
        $path = $target
    }
    return $path
}

function Find-MariaDbClient {
    foreach ($name in @('mariadb.exe', 'mysql.exe')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    # The MariaDB MSI installs to "C:\Program Files\MariaDB <version>\bin" and does
    # not add it to PATH. Take the newest version found.
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
    $dirs = Get-ChildItem -LiteralPath $roots -Directory -Filter 'MariaDB*' -ErrorAction SilentlyContinue |
        Sort-Object -Descending -Property @{ Expression = {
            $v = $_.Name -replace '[^0-9.]', ''
            try { [version]($v + '.0.0') } catch { [version]'0.0' } } }
    foreach ($dir in $dirs) {
        foreach ($name in @('mariadb.exe', 'mysql.exe')) {
            $exe = Join-Path $dir.FullName "bin\$name"
            if (Test-Path -LiteralPath $exe) { return $exe }
        }
    }
    return $null
}

# ---------------------------------------------------------------- php.ini editing
# Lines are matched with [^\r\n]* (not .*) so Windows CRLF line endings survive.

# Set "key = value": replace the active line if there is one, otherwise append.
function Set-IniValue([string]$Text, [string]$Key, [string]$Value) {
    $pattern = '(?m)^[ \t]*' + [regex]::Escape($Key) + '[ \t]*=[^\r\n]*'
    $line = "$Key = $Value"
    if ([regex]::IsMatch($Text, $pattern)) {
        return [regex]::Replace($Text, $pattern, [Text.RegularExpressions.MatchEvaluator] { param($m) $line })
    }
    return $Text.TrimEnd() + "`r`n; added by SecureReport scripts\setup.ps1`r`n$line`r`n"
}

# Enable "extension=name": keep an active line, else uncomment ";extension=name", else append.
function Enable-PhpExtension([string]$Text, [string]$Name) {
    # (?=\r?$): line end WITHOUT consuming the \r of CRLF ($ alone stops at \n only)
    $ext = '"?(php_)?' + [regex]::Escape($Name) + '(\.dll)?"?[ \t]*(?=\r?$)'
    if ([regex]::IsMatch($Text, '(?m)^[ \t]*extension[ \t]*=[ \t]*' + $ext)) { return $Text }
    $commented = [regex]('(?m)^[ \t]*;[ \t]*extension[ \t]*=[ \t]*' + $ext)
    if ($commented.IsMatch($Text)) {
        return $commented.Replace($Text, "extension=$Name", 1)
    }
    return $Text.TrimEnd() + "`r`nextension=$Name`r`n"
}

function Read-SecretText([string]$Prompt) {
    # Read-Host -AsSecureString: typing is shown as *, never echoed.
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

# Run SQL with the mariadb client. The SQL goes in on STDIN (UTF-8, no BOM), so the
# generated DB passwords in roles.sql are never written to disk or put on a command line.
function Invoke-MariaDb([string]$Sql) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:MariaDbExe
    $psi.Arguments = "--defaults-extra-file=`"$script:OptionFile`" --batch"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $bytes = $Utf8NoBom.GetBytes($Sql)
    try {
        $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $proc.StandardInput.Close()
    } catch [System.IO.IOException] {
        # The client already quit (wrong password, server down) and closed its
        # input. Not fatal here: its non-zero exit code below reports the failure.
    }
    $proc.WaitForExit()
    return $proc.ExitCode
}

# Give only the current Windows user access to a file (removes inherited permissions).
function Protect-File([string]$Path) {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name   # DOMAIN\user
    & icacls $Path /inheritance:r /grant:r "${me}:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "icacls could not restrict $Path" }
}

function New-HexPassword { return (& $script:PhpExe -r 'echo bin2hex(random_bytes(24));') }

# ================================================================== main
Write-Host 'SecureReport setup (Windows)' -ForegroundColor Green

# 1. Programs ------------------------------------------------------------
$script:PhpExe = Find-PhpExe                                     # real php.exe (symlink resolved)
$phpOnPath = (Get-Command php.exe -ErrorAction SilentlyContinue).Source  # what start.bat runs
if (-not $script:PhpExe) { Stop-Setup 'php.exe not found. Install it: winget install -e --id PHP.PHP.8.4  (then open a NEW terminal)' }
$script:MariaDbExe = Find-MariaDbClient
if (-not $script:MariaDbExe) { Stop-Setup 'mariadb.exe not found. Install it: winget install -e --id MariaDB.Server --interactive' }
Write-Step "PHP:     $script:PhpExe"
Write-Step "MariaDB: $script:MariaDbExe"

# 2. php.ini -------------------------------------------------------------
$phpDir = Split-Path -Parent $script:PhpExe
$ini = Join-Path $phpDir 'php.ini'
if (-not (Test-Path -LiteralPath $ini)) {
    $template = Join-Path $phpDir 'php.ini-development'
    if (-not (Test-Path -LiteralPath $template)) { Stop-Setup "No php.ini or php.ini-development in $phpDir" }
    Copy-Item -LiteralPath $template -Destination $ini
    Write-Step 'Created php.ini from php.ini-development'
} elseif (-not (Test-Path -LiteralPath "$ini.securereport-backup")) {
    Copy-Item -LiteralPath $ini -Destination "$ini.securereport-backup"
    Write-Step "Backed up the existing php.ini to php.ini.securereport-backup"
}
$text = [IO.File]::ReadAllText($ini)
# Absolute path: a relative "ext" would be resolved from the CURRENT directory.
$text = Set-IniValue $text 'extension_dir' ('"' + (Join-Path $phpDir 'ext') + '"')
foreach ($ext in @('pdo_mysql', 'sodium', 'fileinfo', 'mbstring', 'openssl')) {
    $text = Enable-PhpExtension $text $ext
}
# Same upload limits as start.sh / start.ps1 (app: 3 files x 5 MB)
$text = Set-IniValue $text 'upload_max_filesize' '5M'
$text = Set-IniValue $text 'post_max_size' '16M'
$text = Set-IniValue $text 'max_file_uploads' '5'
try { [IO.File]::WriteAllText($ini, $text, $Utf8NoBom) }
catch { Stop-Setup "Cannot write $ini (run the terminal as Administrator if PHP is under Program Files)" }
Write-Step 'php.ini: extension_dir, pdo_mysql, sodium, fileinfo, mbstring, openssl, upload limits'

# PHP started through the winget symlink (that is what "php" on PATH is, and what
# start.bat runs) may look for php.ini next to the LINK. PHPRC tells PHP exactly
# which folder holds php.ini. Check through the PATH command, not the real exe.
$iniInfo = (& $phpOnPath --ini | Out-String)
if ($iniInfo.ToLower() -notlike ('*' + $ini.ToLower() + '*')) {
    [Environment]::SetEnvironmentVariable('PHPRC', $phpDir, 'User')
    $env:PHPRC = $phpDir
    Write-Step "Set PHPRC=$phpDir for your user (open a NEW terminal for other windows)"
}
$modules = & $phpOnPath -m
$missing = @('pdo_mysql', 'sodium', 'fileinfo', 'mbstring', 'openssl') | Where-Object { $modules -notcontains $_ }
if ($missing) { Stop-Setup ("PHP extensions still missing: " + ($missing -join ', ') + ". Check $ini") }

# 3. MariaDB root login --------------------------------------------------
# The root password goes into a temporary option file that only this user can
# read, NOT onto the command line (other processes can see command lines).
$rootPassword = Read-SecretText 'MariaDB root password (set during the MariaDB install)'
$script:OptionFile = Join-Path $env:TEMP ('securereport-' + [guid]::NewGuid().ToString('N') + '.cnf')
try {
    $escaped = $rootPassword.Replace('\', '\\').Replace('"', '\"')
    $rootPassword = $null
    [IO.File]::WriteAllText($script:OptionFile, '', $Utf8NoBom)
    Protect-File $script:OptionFile
    [IO.File]::WriteAllText($script:OptionFile,
        "[client]`r`nuser=root`r`npassword=`"$escaped`"`r`nhost=$DbHost`r`nport=$DbPort`r`nprotocol=TCP`r`n", $Utf8NoBom)
    $escaped = $null

    if ((Invoke-MariaDb 'SELECT 1;') -ne 0) {
        Stop-Setup "Cannot log in to MariaDB as root at ${DbHost}:$DbPort. Wrong password, or the service is not running (Get-Service MariaDB*)."
    }

    if ($Reset) {
        Write-Step '-Reset: dropping database securereport and uploaded files'
        if ((Invoke-MariaDb 'DROP DATABASE IF EXISTS securereport;') -ne 0) { Stop-Setup 'DROP DATABASE failed' }
        Get-ChildItem -LiteralPath (Join-Path $AppDir 'storage\uploads') -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne '.gitkeep' } | Remove-Item -Force
    }

    Write-Step 'Creating schema'
    if ((Invoke-MariaDb ([IO.File]::ReadAllText((Join-Path $AppDir 'sql\schema.sql')))) -ne 0) { Stop-Setup 'schema.sql failed' }

    # 4. Secrets ---------------------------------------------------------
    $pw = @{ public = New-HexPassword; auth = New-HexPassword; analyst = New-HexPassword; admin = New-HexPassword }
    foreach ($k in $pw.Keys) { if ($pw[$k] -notmatch '^[0-9a-f]{48}$') { Stop-Setup 'Password generation with PHP failed' } }

    Write-Step "Creating roles and accounts (sr_public, sr_auth, sr_analyst, sr_admin) @'$DbHost'"
    $roles = [IO.File]::ReadAllText((Join-Path $AppDir 'sql\roles.sql'))
    $roles = $roles.Replace('__DB_HOST__', $DbHost).Replace('__PW_PUBLIC__', $pw.public).Replace('__PW_AUTH__', $pw.auth).Replace('__PW_ANALYST__', $pw.analyst).Replace('__PW_ADMIN__', $pw.admin)
    if ((Invoke-MariaDb $roles) -ne 0) { Stop-Setup 'roles.sql failed' }
    $roles = $null
}
finally {
    Remove-Item -LiteralPath $script:OptionFile -Force -ErrorAction SilentlyContinue
}

# Encryption key for contact details: generated ONCE, then reused on every
# re-run (a new key would make existing encrypted data unreadable).
$configPath = Join-Path $AppDir 'config\config.local.php'
$cryptoKey = ''
if (Test-Path -LiteralPath $configPath) {
    $cryptoKey = (& $script:PhpExe -r '$c = require $argv[1]; echo $c[''crypto_key''] ?? '''';' $configPath)
}
if (-not $cryptoKey) {
    $cryptoKey = (& $script:PhpExe -r 'echo base64_encode(sodium_crypto_secretbox_keygen());')
    Write-Step 'Generated NEW encryption key for contact details - back up config\config.local.php!'
} else {
    Write-Step 'Keeping the existing encryption key'
}
if ($cryptoKey -notmatch '^[A-Za-z0-9+/]{43}=$') { Stop-Setup 'Encryption key generation failed (is the sodium extension loaded?)' }

# 5. config.local.php ----------------------------------------------------
Write-Step 'Writing config\config.local.php'
$stamp = Get-Date -Format s
$config = @"
<?php
// Generated by scripts/setup.ps1 on $stamp. Git-ignored. Do not commit.
return [
    'db' => [
        'host'   => '$DbHost',
        'port'   => $DbPort,
        'socket' => '',          // Windows: no unix socket -> TCP host + port
        'name'   => 'securereport',
    ],
    'accounts' => [
        'public'  => ['user' => 'sr_public',  'pass' => '$($pw.public)'],
        'auth'    => ['user' => 'sr_auth',    'pass' => '$($pw.auth)'],
        'analyst' => ['user' => 'sr_analyst', 'pass' => '$($pw.analyst)'],
        'admin'   => ['user' => 'sr_admin',   'pass' => '$($pw.admin)'],
    ],
    // 32-byte libsodium key (base64) for contact details. LOSING IT = contact
    // details of existing reports can never be decrypted. Back it up offline.
    'crypto_key' => '$cryptoKey',
];
"@
[IO.File]::WriteAllText($configPath, $config, $Utf8NoBom)
Protect-File $configPath
Write-Step 'config.local.php: access restricted to the current user (icacls)'

foreach ($dir in @('storage\uploads', 'storage\logs')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $AppDir $dir) | Out-Null
}

Write-Host '[+] Done. Next:' -ForegroundColor Green
Write-Host '    powershell -ExecutionPolicy Bypass -File scripts\create_superadmin.ps1'
Write-Host '    .\start.bat     (or: powershell -ExecutionPolicy Bypass -File start.ps1)'
