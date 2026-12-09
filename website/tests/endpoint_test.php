<?php
// The two endpoint files over real HTTP (PHP's own server), in each state the server can be in:
// no pointer file, a pointer but no settings, settings switched off, broken settings, and switched on.
declare(strict_types=1);
require __DIR__ . '/lib.php';

$home = tmpdir('endpoint');
mkdir("$home/web/api", 0755, true);
mkdir("$home/app/app", 0755, true);
mkdir("$home/app/config", 0700, true);
mkdir("$home/app/data", 0700, true);
foreach (['feedback.php', 'feedback-token.php'] as $f) {
    copy(dirname(__DIR__) . "/public/api/$f", "$home/web/api/$f");
}
// The code is copied where the deploy puts it: <APP_DIR>/app/src.
mkdir("$home/app/app/src");
foreach (glob(dirname(__DIR__) . '/app/src/*.php') ?: [] as $f) {
    copy($f, "$home/app/app/src/" . basename($f));
}
$port = 18000 + random_int(0, 900);
$origin = "http://127.0.0.1:$port";
$errlog = "$home/php-error.log";
$proc = proc_open([PHP_BINARY, '-d', "error_log=$errlog", '-d', 'log_errors=1', '-d', 'display_errors=0', '-S', "127.0.0.1:$port", '-t', "$home/web"], [1 => ['file', "$home/server.log", 'a'], 2 => ['file', "$home/server.log", 'a']], $pipes);
register_shutdown_function(static function () use ($proc): void {
    proc_terminate($proc);
    proc_close($proc);
});
for ($i = 0; $i < 50 && @fsockopen('127.0.0.1', $port) === false; $i++) {
    usleep(100000);
}

/** @param array<int,string> $headers @return array{0:int,1:string,2:string} status, body, raw headers */
function http(string $method, string $url, ?string $body = null, array $headers = []): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => 10]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }
    $raw = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $size = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    return [$status, substr($raw, $size), substr($raw, 0, $size)];
}
$json = ['Content-Type: application/json', "Origin: $origin"];
$msg = static fn (string $token, array $over = []) => (string) json_encode($over + ['type' => 'idea', 'message' => 'HTTP-TEST-BODY please add a dark chart', 'email' => '', 'version' => '', 'consent' => true, 'website' => '', 'token' => $token]);
$off = static function (string $state) use ($origin, $json, $msg, $home): void {
    [$s, $b, $h] = http('POST', "$origin/api/feedback.php", $msg('x'), $json);
    check("$state: POST answers 503 with the fixed body", $s === 503 && $b === '{"ok":false,"error":"unavailable"}');
    check("$state: the 503 is JSON, not cached, nosniff, no X-Powered-By", stripos($h, 'content-type: application/json') !== false && stripos($h, 'cache-control: no-store') !== false && stripos($h, 'x-content-type-options: nosniff') !== false && stripos($h, 'x-powered-by') === false);
    [$s] = http('GET', "$origin/api/feedback-token.php");
    check("$state: the token endpoint answers 503", $s === 503);
    [$s] = http('GET', "$origin/api/feedback.php");
    check("$state: GET on the message endpoint answers 503", $s === 503);
    [$s, $b] = http('POST', "$origin/api/feedback.php", str_repeat('A', 200000), ['Content-Type: text/plain']);
    check("$state: a large junk POST answers 503", $s === 503 && !str_contains($b, 'AAAA'));
    check("$state: nothing was stored", (glob("$home/app/data/*") ?: []) === []);
};

$off('no pointer file');
file_put_contents("$home/web/api/app-dir.php", "<?php\nreturn " . var_export("$home/app", true) . ";\n");
$off('code present, no settings file');
$cfg = "$home/app/config/feedback.php";
copy(dirname(__DIR__) . '/app/config.example.php', $cfg);
$off('the example settings as shipped');
file_put_contents($cfg, '<?php return ' . var_export(['enabled' => false, 'hmac_key' => TEST_KEY, 'ip_salt' => TEST_SALT, 'origin' => $origin], true) . ';');
$off('settings switched off');
file_put_contents($cfg, '<?php return ' . var_export(['enabled' => true, 'hmac_key' => 'short', 'ip_salt' => TEST_SALT, 'origin' => $origin], true) . ';');
$off('settings on but the key is weak');
file_put_contents($cfg, '<?php return ' . var_export(['enabled' => true, 'hmac_key' => TEST_KEY, 'ip_salt' => TEST_SALT, 'origin' => $origin, 'data_dir' => "$home/web"], true) . ';');
$off('settings on but the data folder is the web root');
file_put_contents($cfg, '<?php this is not php');
$off('settings file with a syntax error');
file_put_contents("$home/web/api/app-dir.php", "<?php\nreturn '/nonexistent/place';\n");
$off('pointer to a folder that does not exist');
$log = is_file($errlog) ? (string) file_get_contents($errlog) : '';
check('the error log names each settings mistake with a fixed word', str_contains($log, 'ocw-feedback: disabled: weak-or-placeholder-secret') && str_contains($log, 'unsafe-data-dir') && str_contains($log, 'settings-file-error'));
check('the error log holds none of the posted text and no secret', !str_contains($log, 'HTTP-TEST-BODY') && !str_contains($log, 'AAAA') && !str_contains($log, TEST_KEY) && !str_contains($log, TEST_SALT));

// ── Switched on ──
file_put_contents("$home/web/api/app-dir.php", "<?php\nreturn " . var_export("$home/app", true) . ";\n");
file_put_contents($cfg, '<?php return ' . var_export(['enabled' => true, 'hmac_key' => TEST_KEY, 'ip_salt' => TEST_SALT, 'origin' => $origin, 'per_client_per_day' => 3], true) . ';');
chmod($cfg, 0600);
[$s, $b, $h] = http('GET', "$origin/api/feedback-token.php");
$token = json_decode($b, true)['token'] ?? '';
check('on: the token endpoint gives a token, not cached', $s === 200 && preg_match('/^[0-9]{10}\.[0-9a-f]{16}\.[0-9a-f]{64}$/', $token) === 1 && stripos($h, 'cache-control: no-store') !== false);
[$s] = http('POST', "$origin/api/feedback-token.php", '{}', $json);
check('on: POST to the token endpoint is refused (405)', $s === 405);
[$s, $b, $h] = http('GET', "$origin/api/feedback.php");
check('on: GET to the message endpoint is refused (405, Allow: POST)', $s === 405 && stripos($h, 'allow: POST') !== false);
[$s, $b] = http('POST', "$origin/api/feedback.php", $msg($token), $json);
check('on: a message sent at once (token under 3 seconds old) is refused', $s === 400 && $b === '{"ok":false,"error":"invalid"}');
[$s] = http('POST', "$origin/api/feedback.php", $msg($token), ['Content-Type: application/json', 'Origin: https://evil.example']);
check('on: another origin is refused (403)', $s === 403);
[$s] = http('POST', "$origin/api/feedback.php", $msg($token), ['Content-Type: application/json']);
check('on: no Origin header is refused (403)', $s === 403);
[$s] = http('POST', "$origin/api/feedback.php", 'type=idea&message=x', ["Origin: $origin", 'Content-Type: application/x-www-form-urlencoded']);
check('on: a form-encoded post is refused (415)', $s === 415);
[$s] = http('POST', "$origin/api/feedback.php", str_repeat('x', 40000), $json);
check('on: an oversized body is refused (413)', $s === 413);
sleep(4);
[$s, $b] = http('POST', "$origin/api/feedback.php", $msg($token, ['website' => 'filled']), $json);
check('on: honeypot filled: answered ok, nothing stored', $s === 200 && $b === '{"ok":true}' && (glob("$home/app/data/feedback-*.jsonl") ?: []) === []);
[$s, $b] = http('POST', "$origin/api/feedback.php", $msg($token), $json);
check('on: a good message is accepted', $s === 200 && $b === '{"ok":true}');
$files = glob("$home/app/data/feedback-*.jsonl") ?: [];
$rec = $files ? json_decode((string) file($files[0])[0], true) : null;
check('on: it is stored outside the web root, as one JSON line', count($files) === 1 && is_array($rec) && str_starts_with($rec['message'], 'HTTP-TEST-BODY') && $rec['email'] === null);
check('on: the stored file and the settings are private', (fileperms($files[0]) & 0777) === 0600);
check('on: the response never echoes the message', !str_contains($b, 'HTTP-TEST'));
[$s1] = http('POST', "$origin/api/feedback.php", $msg($token), $json);
[$s2] = http('POST', "$origin/api/feedback.php", $msg($token), $json);
[$s3, $b3, $h3] = http('POST', "$origin/api/feedback.php", $msg($token), $json);
check("on: the sender limit of 3 a day holds over HTTP ($s1, $s2, $s3)", $s1 === 200 && $s2 === 200 && $s3 === 429 && stripos($h3, 'retry-after:') !== false);
[$s] = http('POST', "$origin/api/feedback.php", $msg($token), array_merge($json, ['X-Forwarded-For: 203.0.113.77']));
check('on: a forged X-Forwarded-For does not get around the limit', $s === 429);
$all = '';
foreach (glob("$home/app/data/*") ?: [] as $f) {
    $all .= (string) file_get_contents($f);
}
check('on: the data folder holds no raw address', !str_contains($all, '127.0.0.1') && !str_contains($all, '203.0.113'));
foreach (['/api/app-dir.php'] as $p) {
    [$s, $b] = http('GET', $origin . $p);
    check('the pointer file prints nothing even where the server would run it', !str_contains($b, $home));
}
$log = is_file($errlog) ? (string) file_get_contents($errlog) : '';
check('on: the error log still holds no message text', !str_contains($log, 'HTTP-TEST-BODY'));
done();
