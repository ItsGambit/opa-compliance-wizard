<?php
// The preview login (app/src/Preview.php): password, origin check, rate limit, cookie, bad settings. No web server needed.
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\Preview;

const SITE = 'https://www.example.com';
$app = tmpdir('preview');
mkdir("$app/config", 0700);
mkdir("$app/data/preview-rate", 0700, true);
$pw = 'a long and unusual preview password';
$hash = password_hash($pw, PASSWORD_DEFAULT);
$token = bin2hex(random_bytes(32));
file_put_contents("$app/config/preview.php", '<?php return ' . var_export(['hash' => $hash, 'salt' => TEST_SALT, 'origin' => SITE], true) . ';');
file_put_contents("$app/config/preview-token", $token . "\n");
$now = 1800000000;

/** @param array<string,string> $h */
function req(string $body, array $h = [], string $method = 'POST', string $ip = '192.0.2.50'): array
{
    return [
        'method' => $method,
        'headers' => $h + ['sec-fetch-site' => 'same-origin', 'origin' => 'null', 'content-type' => 'application/x-www-form-urlencoded'],
        'remote_addr' => $ip,
        'body' => static fn (int $max): string => substr($body, 0, $max),
    ];
}
$form = static fn (string $p): string => http_build_query(['password' => $p]);

$r = Preview::handle(req($form($pw)), $app, $now);
check('the right password: 303 to /', $r['status'] === 303 && $r['location'] === '/');
check('it carries the cookie with the token from the server file', ($r['cookie']['name'] ?? '') === 'ocw_preview' && ($r['cookie']['value'] ?? '') === $token);
check('the cookie is Secure, HttpOnly, SameSite=Lax, Path=/, 30 days', ($r['cookie']['secure'] ?? false) === true && ($r['cookie']['httponly'] ?? false) === true && ($r['cookie']['samesite'] ?? '') === 'Lax' && ($r['cookie']['path'] ?? '') === '/' && ($r['cookie']['expires'] ?? 0) === $now + 30 * 86400);
check('the token is 64 hex characters and not the hash or the password', preg_match('/^[0-9a-f]{64}$/', $token) === 1 && $token !== $hash);

$r = Preview::handle(req($form('wrong'), [], 'POST', '192.0.2.51'), $app, $now);
check('a wrong password: 303 to /#preview-denied, no cookie', $r['status'] === 303 && $r['location'] === '/#preview-denied' && $r['cookie'] === null);
$r = Preview::handle(req('other=1', [], 'POST', '192.0.2.52'), $app, $now);
check('no password field: the same answer as a wrong one', $r['location'] === '/#preview-denied' && $r['cookie'] === null);
$r = Preview::handle(req($form(''), [], 'POST', '192.0.2.53'), $app, $now);
check('an empty password: the same answer', $r['location'] === '/#preview-denied' && $r['cookie'] === null);
$r = Preview::handle(req($form(str_repeat('x', 300)), [], 'POST', '192.0.2.54'), $app, $now);
check('a 300-character password: the same answer', $r['location'] === '/#preview-denied' && $r['cookie'] === null);
$r = Preview::handle(req('password[]=' . urlencode($pw), [], 'POST', '192.0.2.55'), $app, $now);
check('an array instead of a string: refused as a wrong password, not an error', $r['location'] === '/#preview-denied' && $r['cookie'] === null);
$r = Preview::handle(req($form($pw . "\0")), $app, $now);
check('the right password plus a NUL byte is wrong', $r['location'] === '/#preview-denied' && $r['cookie'] === null);

foreach (['GET', 'PUT', 'HEAD', 'DELETE'] as $m) {
    $r = Preview::handle(req($form($pw), [], $m), $app, $now);
    check("method $m: 405 with Allow: POST, no cookie", $r['status'] === 405 && ($r['headers']['Allow'] ?? '') === 'POST' && $r['cookie'] === null);
}
$r = Preview::handle(req($form($pw), ['sec-fetch-site' => 'cross-site']), $app, $now);
check('Sec-Fetch-Site cross-site: 403', $r['status'] === 403 && $r['cookie'] === null);
$r = Preview::handle(req($form($pw), ['sec-fetch-site' => 'same-site']), $app, $now);
check('Sec-Fetch-Site same-site (another host of the same domain): 403', $r['status'] === 403);
$r = Preview::handle(req($form($pw), ['sec-fetch-site' => 'none']), $app, $now);
check('Sec-Fetch-Site none (not a form on the page): 403', $r['status'] === 403);
$r = Preview::handle(req($form($pw), ['sec-fetch-site' => 'same-origin', 'origin' => 'https://evil.example']), $app, $now);
check('same-origin claimed but an Origin of another site: 403', $r['status'] === 403);
$r = Preview::handle(req($form($pw), ['sec-fetch-site' => 'same-origin', 'origin' => SITE]), $app, $now);
check('Origin equal to the site: accepted', $r['status'] === 303 && $r['cookie'] !== null);
$noSfs = ['content-type' => 'application/x-www-form-urlencoded', 'origin' => SITE];
$r = Preview::handle(['method' => 'POST', 'headers' => $noSfs, 'remote_addr' => '192.0.2.60', 'body' => static fn (int $m): string => $form($pw)], $app, $now);
check('an older browser (no Sec-Fetch-Site) with the right Origin: accepted', $r['status'] === 303 && $r['cookie'] !== null);
$r = Preview::handle(['method' => 'POST', 'headers' => ['content-type' => 'application/x-www-form-urlencoded', 'origin' => 'null'], 'remote_addr' => '192.0.2.61', 'body' => static fn (int $m): string => $form($pw)], $app, $now);
check('no Sec-Fetch-Site and Origin: null: 403', $r['status'] === 403);
$r = Preview::handle(['method' => 'POST', 'headers' => ['content-type' => 'application/x-www-form-urlencoded'], 'remote_addr' => '192.0.2.62', 'body' => static fn (int $m): string => $form($pw)], $app, $now);
check('no Sec-Fetch-Site and no Origin: 403', $r['status'] === 403);
$r = Preview::handle(req($form($pw), ['content-type' => 'application/json']), $app, $now);
check('a JSON body: 415', $r['status'] === 415 && $r['cookie'] === null);
$r = Preview::handle(req($form($pw), ['content-type' => 'Application/X-WWW-Form-Urlencoded; charset=UTF-8'], 'POST', '192.0.2.63'), $app, $now);
check('the form type with a charset and capitals is fine', $r['status'] === 303 && $r['cookie'] !== null);

// Rate limit: ten tries a day from one sender, wrong or right.
$ip = '198.51.100.9';
$last = null;
for ($i = 1; $i <= 10; $i++) {
    $last = Preview::handle(req($form("guess $i"), [], 'POST', $ip), $app, $now);
}
check('ten wrong tries are each answered "denied"', $last['location'] === '/#preview-denied');
$r = Preview::handle(req($form($pw), [], 'POST', $ip), $app, $now);
check('the eleventh try is refused as "wait", even with the right password', $r['location'] === '/#preview-wait' && $r['cookie'] === null && ($r['headers']['Retry-After'] ?? '') !== '');
$r = Preview::handle(req($form($pw), [], 'POST', '198.51.100.10'), $app, $now);
check('another sender is not affected', $r['cookie'] !== null);
$r = Preview::handle(req($form($pw), [], 'POST', $ip), $app, $now + 86400);
check('the next day the sender may try again', $r['cookie'] !== null);
check('the count files hold no address and no password', (static function () use ($app, $pw): bool {
    foreach (glob("$app/data/preview-rate/*") ?: [] as $f) {
        $t = (string) file_get_contents($f);
        if (str_contains($t, '198.51.100') || str_contains($t, $pw)) {
            return false;
        }
    }
    return true;
})());

// Settings that are not usable: no cookie is ever issued.
$good = file_get_contents("$app/config/preview.php");
foreach ([
    'hash is not a hash' => ['hash' => 'plain-text-password', 'salt' => TEST_SALT, 'origin' => SITE],
    'salt too short' => ['hash' => $hash, 'salt' => 'short', 'origin' => SITE],
    'origin not https' => ['hash' => $hash, 'salt' => TEST_SALT, 'origin' => 'http://www.example.com'],
    'a key missing' => ['hash' => $hash, 'origin' => SITE],
] as $why => $cfg) {
    file_put_contents("$app/config/preview.php", '<?php return ' . var_export($cfg, true) . ';');
    $r = Preview::handle(req($form($pw), [], 'POST', '203.0.113.1'), $app, $now);
    check("settings: $why: no cookie, /#preview-error", $r['cookie'] === null && $r['location'] === '/#preview-error');
}
file_put_contents("$app/config/preview.php", $good);
foreach (['short', str_repeat('G', 64), strtoupper($token), "$token\nextra"] as $bad) {
    file_put_contents("$app/config/preview-token", $bad);
    $r = Preview::handle(req($form($pw), [], 'POST', '203.0.113.2'), $app, $now);
    check('a token file that is not 64 lower-case hex characters: no cookie', $r['cookie'] === null && $r['location'] === '/#preview-error');
}
unlink("$app/config/preview-token");
$r = Preview::handle(req($form($pw), [], 'POST', '203.0.113.3'), $app, $now);
check('no token file: no cookie', $r['cookie'] === null && $r['location'] === '/#preview-error');
unlink("$app/config/preview.php");
$r = Preview::handle(req($form($pw), [], 'POST', '203.0.113.4'), $app, $now);
check('no settings file: no cookie', $r['cookie'] === null && $r['location'] === '/#preview-error');

// The endpoint file over real HTTP (PHP's own server): a missing pointer or code is a redirect, never a cookie, never an error page.
$home = tmpdir('preview-http');
mkdir("$home/web/api", 0755, true);
copy(dirname(__DIR__) . '/public/api/preview-login.php', "$home/web/api/preview-login.php");
$port = 19000 + random_int(0, 900);
$proc = proc_open([PHP_BINARY, '-d', 'display_errors=0', '-S', "127.0.0.1:$port", '-t', "$home/web"], [1 => ['file', "$home/s.log", 'a'], 2 => ['file', "$home/s.log", 'a']], $pipes);
register_shutdown_function(static function () use ($proc): void {
    proc_terminate($proc);
    proc_close($proc);
});
for ($i = 0; $i < 50 && @fsockopen('127.0.0.1', $port) === false; $i++) {
    usleep(100000);
}
function post(string $url, string $body): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_HTTPHEADER => ['Sec-Fetch-Site: same-origin', 'Origin: null'], CURLOPT_TIMEOUT => 10]);
    $raw = (string) curl_exec($ch);
    $s = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return [$s, $raw];
}
[$s, $h] = post("http://127.0.0.1:$port/api/preview-login.php", 'password=x');
check('no pointer file: 303 to /#preview-error, no cookie, not cached', $s === 303 && stripos($h, 'location: /#preview-error') !== false && stripos($h, 'set-cookie') === false && stripos($h, 'cache-control: no-store') !== false);
file_put_contents("$home/web/api/app-dir.php", "<?php\nreturn " . var_export("$home/none", true) . ";\n");
[$s, $h] = post("http://127.0.0.1:$port/api/preview-login.php", 'password=x');
check('a pointer to nowhere: the same', $s === 303 && stripos($h, 'location: /#preview-error') !== false && stripos($h, 'set-cookie') === false);
done();
