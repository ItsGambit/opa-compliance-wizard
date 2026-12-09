<?php
// Feedback endpoint (GET: issues the signed time token the form sends back).
// The code and its settings live outside the web root; this file only finds them. deploy.sh writes app-dir.php (a path, no secret).
// If the code or the settings file is absent, or the switch in it is off, the answer is 503 and the request body is never read.
declare(strict_types=1);

header_remove('X-Powered-By');
$pointer = __DIR__ . '/app-dir.php';
$appDir = is_file($pointer) ? require $pointer : null;
$entry = is_string($appDir) && $appDir !== '' ? $appDir . '/app/src/bootstrap.php' : '';
if ($entry === '' || !is_file($entry)) {
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo '{"ok":false,"error":"unavailable"}';
    return;
}
require $entry;
\OcwSite\Feedback\Front::run('token', $appDir, dirname(__DIR__));
