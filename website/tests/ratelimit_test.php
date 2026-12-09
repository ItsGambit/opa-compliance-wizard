<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\RateLimit;

$dir = tmpdir('rate');
$now = 1800000000;                    // some second of a UTC day
$day = gmdate('Y-m-d', $now);
$ipA = '192.0.2.10';
$ipB = '192.0.2.11';

$rl = new RateLimit($dir, TEST_SALT, 3, 5);
check('first three from one sender are allowed', $rl->allow($ipA, $now) && $rl->allow($ipA, $now + 1) && $rl->allow($ipA, $now + 2));
check('the fourth from that sender is refused', !$rl->allow($ipA, $now + 3));
check('another sender is still allowed', $rl->allow($ipB, $now + 4));
check('and again (5 in all)', $rl->allow($ipB, $now + 5));
check('the sixth from anyone is refused (limit for everyone together)', !$rl->allow('192.0.2.12', $now + 6));
check('a refused attempt is not counted', (json_decode((string) file_get_contents("$dir/rate-$day.json"), true)['all'] ?? null) === 5);

$raw = (string) file_get_contents("$dir/rate-$day.json");
check('the count file does not hold a raw address', !str_contains($raw, '192.0.2') && !str_contains($raw, $ipA));
check('the count file is private (mode 600)', (fileperms("$dir/rate-$day.json") & 0777) === 0600);
$state = json_decode($raw, true);
check('keys are 32 hex characters', array_filter(array_keys($state['by']), static fn ($k) => preg_match('/^[0-9a-f]{32}$/', (string) $k) !== 1) === []);

$k1 = RateLimit::clientKey($ipA, TEST_SALT, '2026-01-01');
check('the key is stable within a day', $k1 === RateLimit::clientKey($ipA, TEST_SALT, '2026-01-01'));
check('the key changes the next day', $k1 !== RateLimit::clientKey($ipA, TEST_SALT, '2026-01-02'));
check('the key changes with the salt', $k1 !== RateLimit::clientKey($ipA, TEST_KEY, '2026-01-01'));
check('the key differs per address', $k1 !== RateLimit::clientKey($ipB, TEST_SALT, '2026-01-01'));
check('the key is not a plain hash of the address', $k1 !== substr(hash('sha256', $ipA), 0, 32) && $k1 !== substr(hash('sha256', (string) inet_pton($ipA)), 0, 32));
check('IPv6 addresses in one /64 share a key', RateLimit::clientKey('2001:db8:1:2::1', TEST_SALT, '2026-01-01') === RateLimit::clientKey('2001:db8:1:2:ffff::9', TEST_SALT, '2026-01-01'));
check('IPv6 addresses in different /64s do not', RateLimit::clientKey('2001:db8:1:2::1', TEST_SALT, '2026-01-01') !== RateLimit::clientKey('2001:db8:1:3::1', TEST_SALT, '2026-01-01'));
check('not an address: no key', RateLimit::clientKey('not-an-ip', TEST_SALT, '2026-01-01') === null);
check('not an address: refused', !$rl->allow('../../etc/passwd', $now));

$tomorrow = $now + 86400;
check('the next day the sender is allowed again', $rl->allow($ipA, $tomorrow));
check("yesterday's count file is deleted", !file_exists("$dir/rate-$day.json") && file_exists("$dir/rate-" . gmdate('Y-m-d', $tomorrow) . '.json'));
check('only count files are in the folder', array_values(array_diff(scandir($dir) ?: [], ['.', '..'])) === ['rate-' . gmdate('Y-m-d', $tomorrow) . '.json']);

file_put_contents("$dir/rate-" . gmdate('Y-m-d', $tomorrow) . '.json', '{broken');
check('a damaged count file is replaced, not trusted', $rl->allow($ipB, $tomorrow + 1) && is_array(json_decode((string) file_get_contents("$dir/rate-" . gmdate('Y-m-d', $tomorrow) . '.json'), true)));

// Many processes at once: the lock keeps the count exact.
$dir2 = tmpdir('rate-par');
$worker = sprintf('require %s; exit((new OcwSite\Feedback\RateLimit(%s, %s, 1000, 40))->allow("198.51.100." . $argv[1], %d) ? 0 : 3);', var_export(dirname(__DIR__) . '/app/src/bootstrap.php', true), var_export($dir2, true), var_export(TEST_SALT, true), $now);
$procs = [];
for ($i = 0; $i < 60; $i++) {
    $procs[] = proc_open([PHP_BINARY, '-r', $worker, '--', (string) ($i % 200)], [], $pipes);
}
$allowed = 0;
foreach ($procs as $p) {
    $allowed += proc_close($p) === 0 ? 1 : 0;
}
check("60 parallel senders, limit 40: exactly 40 allowed (got $allowed)", $allowed === 40);
check('and the file says 40', (json_decode((string) file_get_contents("$dir2/rate-$day.json"), true)['all'] ?? null) === 40);
done();
