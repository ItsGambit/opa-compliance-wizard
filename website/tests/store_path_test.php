<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\Config;
use OcwSite\Feedback\Store;

// Layout like the server's: a home folder with the web root and the app folder side by side.
$home = tmpdir('paths');
mkdir("$home/web/api", 0755, true);
mkdir("$home/app/data", 0700, true);
mkdir("$home/app/config", 0700, true);
$web = "$home/web";
$app = "$home/app";

// ── Path safety: the data folder must be outside the web root ──
check('the default data folder (app/data) is accepted', Config::safeDataDir("$app/data", $web) === "$app/data");
check('a data folder inside the web root is refused', (mkdir("$web/data") && Config::safeDataDir("$web/data", $web) === null));
check('the web root itself is refused', Config::safeDataDir($web, $web) === null);
check('a folder that contains the web root is refused', Config::safeDataDir($home, $web) === null);
check('a path that climbs back into the web root is refused', Config::safeDataDir("$app/data/../../web/data", $web) === null);
symlink("$web/data", "$app/link-into-web");
check('a symlink that points into the web root is refused', Config::safeDataDir("$app/link-into-web", $web) === null);
check('a folder that does not exist is refused', Config::safeDataDir("$app/nope", $web) === null);
file_put_contents("$app/afile", 'x');
check('a file is refused', Config::safeDataDir("$app/afile", $web) === null);
mkdir("$home/webroot-sibling");
check('a sibling whose name merely starts like the web root is accepted', Config::safeDataDir("$home/webroot-sibling", "$home/web") === "$home/webroot-sibling");
foreach (['', "x\0y", null, 5, ['a']] as $i => $bad) {
    check("unusable data folder value #$i is refused", Config::safeDataDir($bad, $web) === null);
}
mkdir("$app/ro", 0500);
check('a folder that cannot be written is refused', Config::safeDataDir("$app/ro", $web) === null);

// ── Settings: off unless everything is sound ──
$why = null;
check('no settings file: disabled (absent)', Config::load($app, $web, $why) === null && $why === 'absent');
file_put_contents("$app/config/feedback.php", "<?php return ['enabled' => false];");
check('enabled false: disabled', Config::load($app, $web, $why) === null && $why === 'switched-off');
check("enabled 'true' as text: disabled (must be the boolean)", Config::fromArray(settings(['enabled' => 'true']), $app, $web, $why) === null);
check('enabled 1: disabled', Config::fromArray(settings(['enabled' => 1]), $app, $web, $why) === null);
file_put_contents("$app/config/feedback.php", '<?php return 5;');
check('settings file that returns no array: disabled', Config::load($app, $web, $why) === null && $why === 'not-an-array');
unlink("$app/config/feedback.php");
check('good settings: enabled', Config::fromArray(settings(), $app, $web, $why) instanceof Config);
$example = require dirname(__DIR__) . '/app/config.example.php';
check('the example file as shipped is disabled', Config::fromArray($example, $app, $web, $why) === null && $why === 'switched-off');
check('the example file with only the switch turned on is still disabled (placeholder secrets)', Config::fromArray(['enabled' => true] + $example, $app, $web, $why) === null && $why === 'weak-or-placeholder-secret');
foreach (['short' => 'abc', 'missing' => null, 'repeated' => str_repeat('a', 64), 'not text' => 12345678901234567] as $name => $k) {
    check("signing key $name: disabled", Config::fromArray(settings(['hmac_key' => $k]), $app, $web, $why) === null && $why === 'weak-or-placeholder-secret');
}
check('key and salt the same: disabled', Config::fromArray(settings(['ip_salt' => TEST_KEY]), $app, $web, $why) === null);
foreach (['http://www.example.com', 'https://www.example.com/', 'https://www.example.com/path', 'www.example.com', '*', 'https://*.example.com', 'null', '', null] as $i => $o) {
    check("bad origin #$i: disabled", Config::fromArray(settings(['origin' => $o]), $app, $web, $why) === null && $why === 'bad-origin');
}
check('data folder inside the web root: disabled', Config::fromArray(settings(['data_dir' => "$web/data"]), $app, $web, $why) === null && $why === 'unsafe-data-dir');
check('a deliverer that is not one: disabled', Config::fromArray(settings(['deliverer' => 'mail']), $app, $web, $why) === null && $why === 'bad-deliverer');
check('a strange client address header name: disabled', Config::fromArray(settings(['client_ip_header' => "X-A\r\nB"]), $app, $web, $why) === null);
$c = Config::fromArray(settings(['max_total_bytes' => 1, 'per_client_per_day' => 100000]), $app, $web);
check('limits are clamped to sane bounds', $c !== null && $c->maxTotalBytes === 64 * 1024 && $c->perClientPerDay === 100);

// ── Store ──
$data = "$app/data";
$store = new Store($data, 2000);
$now = 1800000000;
$fields = ['type' => 'idea', 'message' => "First line\nsecond \"line\" with <b>markup</b> and é", 'email' => null, 'version' => '5.60.0'];
$rec = $store->append($fields, $now);
$file = "$data/feedback-" . gmdate('Y-m', $now) . '.jsonl';
check('a record is stored', is_array($rec) && is_file($file));
check('the file is private (mode 600)', (fileperms($file) & 0777) === 0600);
$lines = file($file, FILE_IGNORE_NEW_LINES);
check('one record is one line', is_array($lines) && count($lines) === 1);
$back = json_decode($lines[0], true);
check('the line decodes to the same message', is_array($back) && $back['message'] === $fields['message'] && $back['type'] === 'idea' && $back['version'] === '5.60.0' && $back['email'] === null);
check('the record has an id and a UTC time, and nothing about the sender', is_array($back) && array_keys($back) === ['id', 'received', 'type', 'message', 'email', 'version'] && preg_match('/^[0-9a-f]{12}$/', $back['id']) === 1 && $back['received'] === gmdate('Y-m-d\TH:i:s\Z', $now));
$store->append($fields, $now + 1);
check('a second record is appended', count(file($file) ?: []) === 2);
check('a record in another month goes to another file', is_array($store->append($fields, $now + 40 * 86400)) && count(glob("$data/feedback-*.jsonl") ?: []) === 2);
$before = $store->totalBytes();
$big = ['type' => 'bug', 'message' => str_repeat('x', 1900), 'email' => null, 'version' => null];
check('a record that would pass the size cap is refused', $store->append($big, $now) === null && $store->totalBytes() === $before);
check('the cap counts all message files together', $before > 0 && $before <= 2000);
check('file names never come from the record', array_values(array_filter(scandir($data) ?: [], static fn ($f) => !preg_match('/^(\.|\.\.|\.store\.lock|feedback-[0-9]{4}-[0-9]{2}\.jsonl)$/', $f))) === []);
check('an unwritable folder: not stored, no error shown', (new Store("$app/ro", 2000))->append($fields, $now) === null);

// Parallel writers: every line stays whole.
$data2 = tmpdir('store-par');
$worker = sprintf('require %s; exit((new OcwSite\Feedback\Store(%s, 10000000))->append(["type" => "bug", "message" => str_repeat($argv[1], 3000), "email" => null, "version" => null], %d) ? 0 : 3);', var_export(dirname(__DIR__) . '/app/src/bootstrap.php', true), var_export($data2, true), $now);
$procs = [];
for ($i = 0; $i < 40; $i++) {
    $procs[] = proc_open([PHP_BINARY, '-r', $worker, '--', chr(97 + $i % 26)], [], $pipes);
}
$okc = 0;
foreach ($procs as $p) {
    $okc += proc_close($p) === 0 ? 1 : 0;
}
$lines = file("$data2/feedback-" . gmdate('Y-m', $now) . '.jsonl', FILE_IGNORE_NEW_LINES) ?: [];
$whole = 0;
foreach ($lines as $l) {
    $r = json_decode($l, true);
    $whole += is_array($r) && strlen($r['message']) === 3000 && count(array_unique(str_split($r['message']))) === 1 ? 1 : 0;
}
check("40 parallel writers: 40 stored, 40 whole lines (got $okc, $whole)", $okc === 40 && $whole === 40 && count($lines) === 40);
chmod("$app/ro", 0700);
done();
