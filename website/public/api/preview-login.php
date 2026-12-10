<?php
// Preview login (POST: the password from the "coming soon" page). On the right password it sets the preview cookie and sends the
// visitor to "/"; otherwise it sends them back to "/" with a fixed error word. The code and the settings live outside the web root.
// website/deploy.sh writes app-dir.php (a path, no secret). When the code or the settings are missing the answer is a redirect with an error.
declare(strict_types=1);

header_remove('X-Powered-By');
$pointer = __DIR__ . '/app-dir.php';
$appDir = is_file($pointer) ? require $pointer : null;
$entry = is_string($appDir) && $appDir !== '' ? $appDir . '/app/src/Preview.php' : '';
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if ($entry === '' || !is_file($entry)) {
    http_response_code(303);
    header('Location: /#preview-error');
    return;
}
require $appDir . '/app/src/RateLimit.php';
require $entry;

$headers = [];
foreach ($_SERVER as $k => $v) {
    if (is_string($v) && str_starts_with($k, 'HTTP_')) {
        $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
    }
}
if (isset($_SERVER['CONTENT_TYPE']) && is_string($_SERVER['CONTENT_TYPE'])) {
    $headers['content-type'] = $_SERVER['CONTENT_TYPE'];
}
try {
    $res = \OcwSite\Feedback\Preview::handle([
        'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? ''),
        'headers' => $headers,
        'remote_addr' => (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
        'body' => static function (int $max): string {
            $in = fopen('php://input', 'rb');
            $data = $in === false ? '' : (string) stream_get_contents($in, $max);
            if ($in !== false) {
                fclose($in);
            }
            return $data;
        },
    ], $appDir, time());
} catch (\Throwable $e) {
    error_log('ocw-preview: error ' . preg_replace('/[^A-Za-z0-9_\\\\]/', '', $e::class));
    $res = ['status' => 303, 'location' => '/#preview-error', 'cookie' => null, 'headers' => []];
}
http_response_code($res['status']);
foreach ($res['headers'] as $name => $value) {
    header($name . ': ' . $value);
}
if ($res['cookie'] !== null) {
    $c = $res['cookie'];
    setcookie($c['name'], $c['value'], ['expires' => $c['expires'], 'path' => $c['path'], 'secure' => $c['secure'], 'httponly' => $c['httponly'], 'samesite' => $c['samesite']]);
}
if ($res['location'] !== null) {
    header('Location: ' . $res['location']);
}
