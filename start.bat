@echo off
rem Start the SecureReport demo server on Windows: the same php -S command and
rem -d flags as start.sh (5 MB uploads, errors never displayed).
rem Double-click it, or run .\start.bat in the VS Code terminal.
cd /d "%~dp0"
where php >nul 2>nul || (echo php.exe not found on PATH. See README, section Run on Windows. & exit /b 1)
echo SecureReport: http://127.0.0.1:8000   (Ctrl+C to stop)
php -d upload_max_filesize=5M -d post_max_size=16M -d max_file_uploads=5 -d expose_php=0 -d display_errors=0 -d log_errors=1 -d error_log=storage/logs/php_errors.log -S 127.0.0.1:8000 -t public
