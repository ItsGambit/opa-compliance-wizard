<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\Config;
use OcwSite\Feedback\Deliverer;
use OcwSite\Feedback\Handler;
use OcwSite\Feedback\Token;

$home = tmpdir('handler');
mkdir("$home/web", 0755);
mkdir("$home/app/data", 0700, true);
$web = "$home/web";
$app = "$home/app";
$data = "$app/data";
$now = 1800000000;
$log = [];
$logger = static function (string $w) use (&$log): void {
    $log[] = $w;
};
$bodyRead = 0;

/** @param array<string,mixed>|string $body @param array<string,string> $headers @return array<string,mixed> */
function req(array|string $body, array $headers = [], string $method = 'POST', string $ip = '192.0.2.50'): array
{
    $raw = is_string($body) ? $body : (string) json_encode($body);
    return [
        'method' => $method,
        'headers' => $headers + ['origin' => TEST_ORIGIN, 'content-type' => 'application/json', 'content-length' => (string) strlen($raw), 'sec-fetch-site' => 'same-origin'],
        'remote_addr' => $ip,
        'body' => static function (int $max) use ($raw): string {
            $GLOBALS['bodyRead']++;
            return substr($raw, 0, $max);
        },
    ];
}
function stored(string $data): array
{
    $out = [];
    foreach (glob("$data/feedback-*.jsonl") ?: [] as $f) {
        foreach (file($f, FILE_IGNORE_NEW_LINES) ?: [] as $l) {
            $out[] = json_decode($l, true);
        }
    }
    return $out;
}
$good = static fn (int $issued) => ['type' => 'bug', 'message' => 'It broke when I clicked Export.', 'email' => 'user@example.com', 'version' => '5.60.0', 'consent' => true, 'website' => '', 'token' => Token::issue(TEST_KEY, $issued)];

// ── Disabled: 503, and the body is never read ──
$off = new Handler(null, $logger);
$r = $off->submit(req($good($now - 10)), $now);
check('disabled: POST answers 503', $r->status === 503 && $r->body === ['ok' => false, 'error' => 'unavailable']);
check('disabled: the body was not read', $GLOBALS['bodyRead'] === 0);
check('disabled: GET to the message endpoint also answers 503', $off->submit(req('', [], 'GET'), $now)->status === 503);
check('disabled: the token endpoint answers 503 and issues nothing', ($t = $off->token(req('', [], 'GET'), $now))->status === 503 && !isset($t->body['token']));
check('disabled: nothing was stored', stored($data) === []);
check('disabled: a huge declared body is not read either', $off->submit(req(str_repeat('x', 100000)), $now)->status === 503 && $GLOBALS['bodyRead'] === 0);

// ── Enabled ──
$config = Config::fromArray(settings(['per_client_per_day' => 4, 'all_clients_per_day' => 50]), $app, $web);
$h = new Handler($config, $logger);

$t = $h->token(req('', [], 'GET'), $now);
check('token endpoint: 200 with a token', $t->status === 200 && $t->body['ok'] === true && Token::check($t->body['token'], TEST_KEY, $now + 5) === Token::OK);
check('token endpoint: POST is refused (405)', $h->token(req('{}'), $now)->status === 405);

foreach (['GET', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH'] as $m) {
    $r = $h->submit(req($good($now - 10), [], $m), $now);
    check("message endpoint: $m is refused (405, Allow: POST)", $r->status === 405 && ($r->headers['Allow'] ?? '') === 'POST');
}
$n0 = $GLOBALS['bodyRead'];
foreach (['https://evil.example', 'http://www.example.com', 'https://www.example.com.evil.example', 'null', '', TEST_ORIGIN . '/'] as $i => $o) {
    check("another origin #$i is refused (403)", $h->submit(req($good($now - 10), ['origin' => $o]), $now)->status === 403);
}
$noOrigin = req($good($now - 10));
unset($noOrigin['headers']['origin']);
check('a missing Origin header is refused (403)', $h->submit($noOrigin, $now)->status === 403);
check('Sec-Fetch-Site cross-site is refused (403)', $h->submit(req($good($now - 10), ['sec-fetch-site' => 'cross-site']), $now)->status === 403);
check('Sec-Fetch-Site same-site (another subdomain) is refused (403)', $h->submit(req($good($now - 10), ['sec-fetch-site' => 'same-site']), $now)->status === 403);
check('refused origins never had their body read', $GLOBALS['bodyRead'] === $n0);
foreach (['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', '', 'application/json; charset=latin1'] as $i => $ct) {
    check("content type #$i is refused (415)", $h->submit(req($good($now - 10), ['content-type' => $ct]), $now)->status === 415);
}
check('application/json; charset=utf-8 is accepted', $h->submit(req($good($now - 10), ['content-type' => 'application/json; charset=utf-8']), $now)->status === 200);
check('no Content-Length is refused (411)', $h->submit(req($good($now - 10), ['content-length' => '']), $now)->status === 411);
$n0 = $GLOBALS['bodyRead'];
check('a declared size over the cap is refused (413) unread', $h->submit(req('{}', ['content-length' => '40000']), $now)->status === 413 && $GLOBALS['bodyRead'] === $n0);
$huge = json_encode(['type' => 'bug', 'message' => str_repeat('x', 40000), 'consent' => true, 'token' => Token::issue(TEST_KEY, $now - 10)]);
check('a body over the cap with a false small Content-Length is refused (413)', $h->submit(req((string) $huge, ['content-length' => '100']), $now)->status === 413);
foreach (['', 'not json', '[1,2]', '"text"', '5', 'null', '{"a":{"b":{"c":{"d":{"e":1}}}}}', '{"type":"bug"'] as $i => $raw) {
    check("bad JSON #$i is refused (400 invalid)", ($r = $h->submit(req($raw), $now))->status === 400 && $r->body['error'] === 'invalid');
}

$before = count(stored($data));
$r = $h->submit(req(['website' => 'https://spam.example'] + $good($now - 10)), $now);
check('honeypot filled: answered as if sent, nothing stored', $r->status === 200 && $r->body === ['ok' => true] && count(stored($data)) === $before);

check('no token: 400 invalid', ($r = $h->submit(req(array_diff_key($good($now), ['token' => 1])), $now))->status === 400 && $r->body['error'] === 'invalid');
check('token 1 second old: 400 invalid', $h->submit(req($good($now - 1)), $now)->status === 400);
check('token 2 hours old: 400 expired', ($r = $h->submit(req($good($now - 7200)), $now))->body['error'] === 'expired' && $r->status === 400);
check('token signed with another key: 400 invalid', $h->submit(req(['token' => Token::issue(TEST_SALT, $now - 10)] + $good($now)), $now)->status === 400);
check('none of those were stored', count(stored($data)) === $before);

// A different sender for the field checks, so the first sender's allowance is not used up.
$ip2 = '192.0.2.60';
check('bad field: 400 invalid', ($r = $h->submit(req(['type' => 'spam'] + $good($now - 10), [], 'POST', $ip2), $now))->status === 400 && $r->body['error'] === 'invalid');
$secret = 'my token is 00' . str_repeat('Ab1_', 10);
$r = $h->submit(req(['message' => $secret] + $good($now - 10), [], 'POST', $ip2), $now);
check('token-like message: 400 secret, not stored', $r->status === 400 && $r->body['error'] === 'secret' && count(stored($data)) === $before);

$marker = 'UNIQUE-MARKER-7f3a <img src=x onerror=alert(1)>';
$r = $h->submit(req(['message' => $marker] + $good($now - 10), [], 'POST', '192.0.2.70'), $now);
$all = stored($data);
$last = end($all);
check('a good message: 200 ok', $r->status === 200 && $r->body === ['ok' => true]);
check('it is stored with its fields', is_array($last) && $last['message'] === $marker && $last['email'] === 'user@example.com' && $last['type'] === 'bug');
check('the stored record has no address, token or honeypot', is_array($last) && array_keys($last) === ['id', 'received', 'type', 'message', 'email', 'version']);
check('the response does not echo the message', !str_contains((string) json_encode($r->body), 'UNIQUE'));
$everything = implode("\n", array_map(static fn ($f) => (string) file_get_contents($f), glob("$data/*") ?: []));
check('no raw address anywhere in the data folder', !str_contains($everything, '192.0.2.'));

// Every response body is made of fixed words only.
$fixed = true;
foreach ([$h->submit(req(['message' => $marker, 'type' => $marker] + $good($now - 10), [], 'POST', $ip2), $now), $h->submit(req($marker), $now), $h->submit(req(['email' => $marker] + $good($now - 10), [], 'POST', $ip2), $now)] as $r) {
    $fixed = $fixed && !str_contains((string) json_encode($r->body), 'UNIQUE') && array_keys($r->body) === ['ok', 'error'] && preg_match('/^[a-z_]+$/', $r->body['error']) === 1;
}
check('error bodies hold fixed words only, never input', $fixed);

// Rate limit: 4 per sender per day in these settings.
$ip3 = '192.0.2.80';
$codes = [];
for ($i = 0; $i < 6; $i++) {
    $codes[] = $h->submit(req($good($now - 10), [], 'POST', $ip3), $now + $i)->status;
}
check('sender limit: four stored, then 429 (' . implode(',', $codes) . ')', $codes === [200, 200, 200, 200, 429, 429]);
$r = $h->submit(req($good($now - 10), [], 'POST', $ip3), $now + 10);
check('429 carries Retry-After and a fixed word', $r->status === 429 && isset($r->headers['Retry-After']) && $r->body['error'] === 'rate_limited');
// Proxy header: ignored unless the settings name one.
check('a forged forwarding header does not reset the limit', $h->submit(req($good($now - 10), ['x-forwarded-for' => '203.0.113.9', 'x-real-ip' => '203.0.113.9', 'cf-connecting-ip' => '203.0.113.9'], 'POST', $ip3), $now + 20)->status === 429);
check('a request with no usable address is refused, not stored', $h->submit(req($good($now - 10), [], 'POST', ''), $now + 21)->status === 429);
$day2 = $now + 86400;
check('the next day the sender can write again', $h->submit(req($good($day2 - 10), [], 'POST', $ip3), $day2)->status === 200);
$day3 = $now + 2 * 86400;
$hp = new Handler(Config::fromArray(settings(['client_ip_header' => 'X-Client', 'per_client_per_day' => 1]), $app, $web), $logger);
check('with a named proxy header, that address is the sender', $hp->submit(req($good($day3 - 10), ['x-client' => '203.0.113.9, 192.0.2.1'], 'POST', '198.51.100.1'), $day3)->status === 200
    && $hp->submit(req($good($day3 - 10), ['x-client' => '203.0.113.9'], 'POST', '198.51.100.2'), $day3)->status === 429);
check('with a named proxy header that is missing, the request is refused', $hp->submit(req($good($day3 - 10), [], 'POST', '198.51.100.3'), $day3)->status === 429);

// The log holds fixed words, never message text.
check('the log never holds message text, an address or an email', !preg_grep('/UNIQUE|It broke|example\.com|192\.0\.2|203\.0\.113/', $log) && $log !== []);
check('log lines are short fixed words', array_filter($log, static fn ($l) => preg_match('/^[a-z-]+( [A-Za-z0-9_\\\\]+)?$/', $l) !== 1) === []);

// Deliverer: called after storing; a failure does not lose the message or leak its text.
final class Collect implements Deliverer
{
    /** @var array<int,array<string,mixed>> */
    public array $got = [];
    public function deliver(array $record): void
    {
        $this->got[] = $record;
    }
}
final class Explode implements Deliverer
{
    public function deliver(array $record): void
    {
        throw new RuntimeException('could not send: ' . $record['message']);
    }
}
$day4 = $now + 3 * 86400;
$collect = new Collect();
$hd = new Handler(Config::fromArray(settings(['deliverer' => $collect]), $app, $web), $logger);
$count = count(stored($data));
$r = $hd->submit(req($good($day4 - 10), [], 'POST', '192.0.2.90'), $day4);
check('deliverer receives the stored record', $r->status === 200 && count($collect->got) === 1 && $collect->got[0]['message'] === 'It broke when I clicked Export.' && count(stored($data)) === $count + 1);
$hd->submit(req(['website' => 'x'] + $good($day4 - 10), [], 'POST', '192.0.2.90'), $day4);
$hd->submit(req(['type' => 'nope'] + $good($day4 - 10), [], 'POST', '192.0.2.90'), $day4);
check('deliverer is not called for a dropped or refused message', count($collect->got) === 1);
$log = [];
$he = new Handler(Config::fromArray(settings(['deliverer' => new Explode()]), $app, $web), $logger);
$r = $he->submit(req(['message' => 'SECRET-BODY-TEXT'] + $good($day4 - 10), [], 'POST', '192.0.2.91'), $day4);
$all = stored($data);
check('a failing deliverer: still 200, message still stored', $r->status === 200 && end($all)['message'] === 'SECRET-BODY-TEXT');
check('a failing deliverer: the log names the error class only', $log === ['deliver-failed RuntimeException']);

// Store full.
$small = new Handler(Config::fromArray(settings(['max_total_bytes' => 64 * 1024]), $app, $web), $logger);
file_put_contents("$data/feedback-" . gmdate('Y-m', $day4) . '.jsonl', json_encode(['id' => 'x', 'received' => gmdate('Y-m-d\TH:i:s\Z', $day4), 'type' => 'bug', 'message' => str_repeat('x', 64 * 1024), 'email' => null, 'version' => null]) . "\n", FILE_APPEND);
$r = $small->submit(req($good($day4 - 10), [], 'POST', '192.0.2.92'), $day4);
check('store at its size cap: 503, fixed word', $r->status === 503 && $r->body['error'] === 'unavailable');
done();
