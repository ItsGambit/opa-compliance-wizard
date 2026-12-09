<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\Config;
use OcwSite\Feedback\Handler;
use OcwSite\Feedback\Store;

$home = tmpdir('retention');
mkdir("$home/web", 0755);
mkdir("$home/app/data", 0700, true);
mkdir("$home/app/config", 0700, true);
$data = "$home/app/data";
$day = 86400;
$now = 1800000000;
$f = ['type' => 'bug', 'message' => 'm', 'email' => 'user@example.com', 'version' => null];
$count = static function () use ($data): array {
    $all = [];
    foreach (glob("$data/feedback-*.jsonl") ?: [] as $file) {
        foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $l) {
            $all[] = json_decode($l, true)['message'];
        }
    }
    sort($all);
    return $all;
};

$store = new Store($data, 10 * 1024 * 1024, 90);
foreach ([200 => 'very old', 120 => 'old', 91 => 'just over', 89 => 'just under', 30 => 'recent', 0 => 'today'] as $age => $label) {
    $store2 = new Store($data, 10 * 1024 * 1024, 100000);   // written with no effective retention, so the old ones exist at all
    $store2->append(['message' => $label] + $f, $now - $age * $day);
}
check('six messages of different ages are stored', count($count()) === 6);
check('prune deletes the three older than 90 days', $store->prune($now) === 3);
check('the three within 90 days remain', $count() === ['just under', 'recent', 'today']);
check('files that became empty are deleted', count(glob("$data/feedback-*.jsonl") ?: []) <= 3 && !file_exists("$data/feedback-" . gmdate('Y-m', $now - 200 * $day) . '.jsonl'));
check('a second prune deletes nothing', $store->prune($now) === 0);
check('no temporary file is left', (glob("$data/*.tmp") ?: []) === []);
foreach (glob("$data/feedback-*.jsonl") ?: [] as $file) {
    check('kept file is still private: ' . basename($file), (fileperms($file) & 0777) === 0600);
}
check('a write prunes first: 62 days on, only the new message and the one from day 0 remain', is_array($store->append(['message' => 'later'] + $f, $now + 62 * $day)) && $count() === ['later', 'today']);
check('exactly at the limit is kept, one second past is not', (static function () use ($data, $f, $day, $now): bool {
    $d = tmpdir('retention-edge');
    $s = new Store($d, 1024 * 1024, 100000);
    $s->append(['message' => 'edge'] + $f, $now);
    $strict = new Store($d, 1024 * 1024, 10);
    return $strict->prune($now + 10 * $day) === 0 && $strict->prune($now + 10 * $day + 1) === 1;
})());

// Lines that cannot be read do not outlive the period.
$d = tmpdir('retention-junk');
$old = gmdate('Y-m', $now - 400 * $day);
file_put_contents("$d/feedback-$old.jsonl", "not json\n{\"no\":\"time\"}\n");
file_put_contents("$d/notes.txt", 'keep me');
file_put_contents("$d/feedback-evil.jsonl", "x\n");
check('unreadable lines in an old month are deleted', (new Store($d, 1024 * 1024, 90))->prune($now) === 2 && !file_exists("$d/feedback-$old.jsonl"));
check('prune touches only its own monthly files', file_exists("$d/notes.txt") && file_exists("$d/feedback-evil.jsonl"));

// The size cap counts only what is retained: an old full store frees itself.
$d = tmpdir('retention-cap');
$s = new Store($d, 3000, 100000);
$s->append(['message' => str_repeat('x', 2500)] + $f, $now - 200 * $day);
check('a full store refuses a write', (new Store($d, 3000, 100000))->append(['message' => str_repeat('y', 1000)] + $f, $now) === null);
check('with retention, the old message goes and the write succeeds', is_array((new Store($d, 3000, 90))->append(['message' => str_repeat('y', 1000)] + $f, $now)));

// Opening the form prunes at most once a day.
$config = Config::fromArray(settings(['retention_days' => 30]), "$home/app", "$home/web");
check('retention_days is read from the settings', $config !== null && $config->retentionDays === 30);
check('retention_days defaults to 90 and is clamped', Config::fromArray(settings(), "$home/app", "$home/web")->retentionDays === 90 && Config::fromArray(settings(['retention_days' => 0]), "$home/app", "$home/web")->retentionDays === 1);
$h = new Handler($config, static function (string $w): void {
});
$req = ['method' => 'GET', 'headers' => [], 'remote_addr' => '192.0.2.1', 'body' => static fn (int $n): string => ''];
$t = $now + 62 * $day;
$h->token($req, $t);
check('opening the form deletes messages past the period (30 days here)', $count() === ['later']);
(new Store($data, 10 * 1024 * 1024, 100000))->append(['message' => 'planted old'] + $f, $t - 40 * $day);
$h->token($req, $t + 3600);
check('but not again within a day', in_array('planted old', $count(), true));
$h->token($req, $t + $day + 1);
check('a day later it runs again', !in_array('planted old', $count(), true));

// The command-line prune.
(new Store($data, 10 * 1024 * 1024, 100000))->append(['message' => 'cli old'] + $f, time() - 500 * $day);
file_put_contents("$home/app/config/feedback.php", '<?php return ' . var_export(['enabled' => false, 'hmac_key' => TEST_KEY, 'ip_salt' => TEST_SALT, 'origin' => TEST_ORIGIN], true) . ';');
$out = [];
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/app/bin/prune.php') . ' ' . escapeshellarg("$home/app") . ' ' . escapeshellarg("$home/web") . ' 2>&1', $out, $rc);
check('the prune command works while the form is off: ' . implode(' ', $out), $rc === 0 && preg_match('/^deleted [0-9]+ message\(s\) older than 90 days$/', $out[0] ?? '') === 1 && !in_array('cli old', $count(), true));
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/app/bin/prune.php') . ' 2>&1', $out2, $rc2);
check('the prune command without arguments explains itself', $rc2 === 2);
done();
