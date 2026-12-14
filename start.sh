#!/usr/bin/env bash
# Start the demo server. The -d flags raise PHP's default upload limit (2 MB)
# to match the app's 5 MB per file / 3 files, and make sure errors are never displayed.
cd "$(dirname "$0")"
exec php -d upload_max_filesize=5M -d post_max_size=16M -d max_file_uploads=5 \
         -d expose_php=0 -d display_errors=0 -d log_errors=1 -d error_log=storage/logs/php_errors.log \
         -S 127.0.0.1:8000 -t public
