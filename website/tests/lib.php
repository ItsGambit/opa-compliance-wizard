<?php
// A very small test harness: check() prints "ok <name>" or "FAIL <name>" and the script exits 1 if anything failed.
declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', 'stderr');
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    if ((error_reporting() & $no) === 0) {
        return false;   // silenced with @ in the code under test
    }
    throw new ErrorException($msg, 0, $no, $file, $line);
});
require dirname(__DIR__) . '/app/src/bootstrap.php';

$GLOBALS['__fail'] = 0;
$GLOBALS['__n'] = 0;

function check(string $name, bool $cond): void
{
    $GLOBALS['__n']++;
    if ($cond) {
        echo "ok   $name\n";
    } else {
        $GLOBALS['__fail']++;
        echo "FAIL $name\n";
    }
}

function done(): never
{
    echo $GLOBALS['__n'] . ' checks, ' . $GLOBALS['__fail'] . " failed\n";
    exit($GLOBALS['__fail'] === 0 ? 0 : 1);
}

/** A fresh private folder under the system temp folder; removed at exit. */
function tmpdir(string $tag): string
{
    $d = sys_get_temp_dir() . '/ocw-site-test-' . $tag . '-' . bin2hex(random_bytes(6));
    mkdir($d, 0700, true);
    register_shutdown_function(static function () use ($d): void {
        rrmdir($d);
    });
    return (string) realpath($d);
}

function rrmdir(string $d): void
{
    if (!is_dir($d)) {
        return;
    }
    foreach (scandir($d) ?: [] as $f) {
        if ($f === '.' || $f === '..') {
            continue;
        }
        $p = "$d/$f";
        is_dir($p) && !is_link($p) ? rrmdir($p) : @unlink($p);
    }
    @rmdir($d);
}

const TEST_KEY = '4f1c2d3e5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d';
const TEST_SALT = 'a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8';
const TEST_ORIGIN = 'https://www.example.com';

/** @param array<string,mixed> $over @return array<string,mixed> */
function settings(array $over = []): array
{
    return $over + ['enabled' => true, 'hmac_key' => TEST_KEY, 'ip_salt' => TEST_SALT, 'origin' => TEST_ORIGIN];
}
