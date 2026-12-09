<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * A signed time token: "<issued-at>.<nonce>.<hmac>". The form gets one when the page loads and sends it back with the message.
 * It proves the sender loaded the form between three seconds and one hour ago. It is not tied to a person and holds no data.
 */
final class Token
{
    public const MIN_AGE = 3;
    public const MAX_AGE = 3600;
    public const OK = 'ok';
    public const BAD = 'bad';          // not a token this server signed
    public const TOO_NEW = 'too-new';  // sent faster than a person can fill a form
    public const EXPIRED = 'expired';

    public static function issue(string $key, int $now): string
    {
        $head = $now . '.' . bin2hex(random_bytes(8));
        return $head . '.' . self::mac($head, $key);
    }

    public static function check(mixed $token, string $key, int $now): string
    {
        if (!is_string($token) || preg_match('/^([0-9]{10})\.([0-9a-f]{16})\.([0-9a-f]{64})$/D', $token, $m) !== 1) {
            return self::BAD;
        }
        if (!hash_equals(self::mac($m[1] . '.' . $m[2], $key), $m[3])) {
            return self::BAD;
        }
        $age = $now - (int) $m[1];
        if ($age < 0) {
            return self::BAD;
        }
        if ($age < self::MIN_AGE) {
            return self::TOO_NEW;
        }
        return $age > self::MAX_AGE ? self::EXPIRED : self::OK;
    }

    private static function mac(string $head, string $key): string
    {
        return hash_hmac('sha256', 'ocw-feedback-token-v1|' . $head, $key);
    }
}
