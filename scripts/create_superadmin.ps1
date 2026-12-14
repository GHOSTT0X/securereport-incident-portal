<#
Create a Super Admin on Windows (Windows PowerShell 5.1 or newer):

    powershell -ExecutionPolicy Bypass -File scripts\create_superadmin.ps1

Windows has no hidden-input mode for PHP's STDIN, so this wrapper asks for
everything with Read-Host (passwords with -AsSecureString: typing shows as *)
and hands the values to scripts/create_superadmin.php on STDIN, one per line.
Passwords are NEVER passed as command-line arguments: those are visible to
other processes (Task Manager, Get-CimInstance Win32_Process).
#>
$ErrorActionPreference = 'Stop'
$AppDir = Split-Path -Parent $PSScriptRoot

$php = Get-Command php.exe -ErrorAction SilentlyContinue
if (-not $php) { Write-Host 'php.exe not found on PATH. Run scripts\setup.ps1 first (see README).' -ForegroundColor Red; exit 1 }

function Read-SecretText([string]$Prompt) {
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

$username = Read-Host -Prompt 'Super Admin username'
$password = Read-SecretText 'Password (min 10 chars)'
$repeat   = Read-SecretText 'Repeat password'
$rootPw   = Read-SecretText 'MariaDB root password'

# Same order as the PHP script reads them: username, password, repeat, root password.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $php.Source
$psi.Arguments = '"' + (Join-Path $AppDir 'scripts\create_superadmin.php') + '"'
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$proc = [System.Diagnostics.Process]::Start($psi)
# UTF-8 without BOM, so passwords with non-ASCII characters arrive intact.
$bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes("$username`n$password`n$repeat`n$rootPw`n")
try {
    $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $proc.StandardInput.Close()
} catch [System.IO.IOException] {
    # PHP already exited (e.g. invalid username) before reading everything:
    # its own error message and exit code tell the user what went wrong.
}
$password = $null; $repeat = $null; $rootPw = $null
$proc.WaitForExit()
Write-Host ''
exit $proc.ExitCode
