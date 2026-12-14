# Start the SecureReport demo server on Windows: the same php -S command and -d
# flags as start.sh. The -d flags raise PHP's default upload limit (2 MB) to the
# app's 5 MB per file / 3 files, and make sure errors are never displayed.
#   powershell -ExecutionPolicy Bypass -File start.ps1      (or run start.bat)
Set-Location -LiteralPath $PSScriptRoot
$php = Get-Command php.exe -ErrorAction SilentlyContinue
if (-not $php) { Write-Host 'php.exe not found on PATH. See README, "Run on Windows".' -ForegroundColor Red; exit 1 }
Write-Host 'SecureReport: http://127.0.0.1:8000   (Ctrl+C to stop)' -ForegroundColor Green
& $php.Source -d upload_max_filesize=5M -d post_max_size=16M -d max_file_uploads=5 `
    -d expose_php=0 -d display_errors=0 -d log_errors=1 -d error_log=storage/logs/php_errors.log `
    -S 127.0.0.1:8000 -t public
exit $LASTEXITCODE
