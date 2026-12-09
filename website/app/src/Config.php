<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * The feedback settings, read from <app dir>/config/feedback.php (outside the web root, created by hand on the server).
 * The form is OFF unless that file exists, returns an array with 'enabled' => true, and every value in it is sound.
 * Anything wrong means "disabled": the endpoint answers 503. The reason goes to the error log as a fixed word, never a value.
 */
final class Config
{
    public const MIN_KEY_BYTES = 32;

    /** @param array<string,mixed> $v */
    private function __construct(
        public readonly string $hmacKey,
        public readonly string $ipSalt,
        public readonly string $origin,
        public readonly string $dataDir,
        public readonly int $maxTotalBytes,
        public readonly int $perClientPerDay,
        public readonly int $allClientsPerDay,
        public readonly int $retentionDays,
        public readonly ?string $clientIpHeader,
        public readonly ?Deliverer $deliverer,
    ) {
    }

    /** Returns null when the form is disabled or the settings are not usable. $why receives a fixed reason word for the log. */
    public static function load(string $appDir, string $docRoot, ?string &$why = null): ?self
    {
        $file = $appDir . '/config/feedback.php';
        if (!is_file($file)) {
            $why = 'absent';
            return null;
        }
        $v = require $file;
        return is_array($v) ? self::fromArray($v, $appDir, $docRoot, $why) : self::no($why, 'not-an-array');
    }

    /** @param array<string,mixed> $v */
    public static function fromArray(array $v, string $appDir, string $docRoot, ?string &$why = null): ?self
    {
        if (($v['enabled'] ?? false) !== true) {
            return self::no($why, 'switched-off');
        }
        $key = $v['hmac_key'] ?? null;
        $salt = $v['ip_salt'] ?? null;
        if (!self::secret($key) || !self::secret($salt) || hash_equals((string) $key, (string) $salt)) {
            return self::no($why, 'weak-or-placeholder-secret');
        }
        $origin = $v['origin'] ?? null;
        if (!is_string($origin) || preg_match('#^https://[a-z0-9.-]+(:[0-9]{1,5})?$#', $origin) !== 1) {
            // http is accepted only for a loopback address, which is what the tests and a local preview use.
            if (!is_string($origin) || preg_match('#^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?$#', $origin) !== 1) {
                return self::no($why, 'bad-origin');
            }
        }
        $dataDir = self::safeDataDir($v['data_dir'] ?? ($appDir . '/data'), $docRoot);
        if ($dataDir === null) {
            return self::no($why, 'unsafe-data-dir');
        }
        $header = $v['client_ip_header'] ?? null;
        if ($header !== null && (!is_string($header) || preg_match('/^[A-Za-z][A-Za-z0-9-]{1,40}$/', $header) !== 1)) {
            return self::no($why, 'bad-client-ip-header');
        }
        $deliverer = $v['deliverer'] ?? null;
        if ($deliverer !== null && !($deliverer instanceof Deliverer)) {
            return self::no($why, 'bad-deliverer');
        }
        return new self(
            (string) $key,
            (string) $salt,
            $origin,
            $dataDir,
            self::int($v['max_total_bytes'] ?? null, 20 * 1024 * 1024, 64 * 1024, 200 * 1024 * 1024),
            self::int($v['per_client_per_day'] ?? null, 5, 1, 100),
            self::int($v['all_clients_per_day'] ?? null, 300, 1, 10000),
            self::int($v['retention_days'] ?? null, 90, 1, 3650),
            $header,
            $deliverer,
        );
    }

    /**
     * The folder messages are written to. It must exist, be a real directory this process can write to,
     * and lie OUTSIDE the web root (and the web root must not lie inside it). Returns the resolved path, or null.
     */
    public static function safeDataDir(mixed $dir, string $docRoot): ?string
    {
        if (!is_string($dir) || $dir === '' || str_contains($dir, "\0")) {
            return null;
        }
        $real = realpath($dir);
        $root = realpath($docRoot);
        if ($real === false || $root === false || !is_dir($real) || !is_writable($real)) {
            return null;
        }
        $a = rtrim($real, '/') . '/';
        $b = rtrim($root, '/') . '/';
        if (str_starts_with($a, $b) || str_starts_with($b, $a)) {
            return null;
        }
        return $real;
    }

    private static function secret(mixed $s): bool
    {
        return is_string($s) && strlen($s) >= self::MIN_KEY_BYTES
            && stripos($s, 'change') === false && stripos($s, 'placeholder') === false && stripos($s, 'example') === false
            && count(array_unique(str_split($s))) >= 10;
    }

    private static function int(mixed $v, int $default, int $min, int $max): int
    {
        return is_int($v) ? max($min, min($max, $v)) : $default;
    }

    private static function no(?string &$why, string $reason): ?self
    {
        $why = $reason;
        return null;
    }
}
