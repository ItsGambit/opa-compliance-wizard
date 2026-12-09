<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * Checks one decoded message. Returns the cleaned record fields, or a fixed error word. Input is never echoed back.
 */
final class Validator
{
    public const TYPES = ['bug', 'idea', 'question', 'praise'];
    public const MAX_MESSAGE = 4000;
    public const FIELDS = ['type', 'message', 'email', 'version', 'consent', 'website', 'token'];
    /** The same patterns the page warns about: an Okta API token, an SSWS or bearer header, a private key, a JSON web token. */
    private const SECRET = '/(\b00[A-Za-z0-9_-]{38,}\b|\bSSWS\s+\S+|\bBearer\s+[A-Za-z0-9._-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)/';

    /**
     * @param array<mixed> $in
     * @return array{type:string,message:string,email:?string,version:?string}|string  the fields, or 'invalid' / 'secret'
     */
    public static function clean(array $in): array|string
    {
        foreach (array_keys($in) as $k) {
            if (!is_string($k) || !in_array($k, self::FIELDS, true)) {
                return 'invalid';
            }
        }
        $type = $in['type'] ?? null;
        if (!is_string($type) || !in_array($type, self::TYPES, true)) {
            return 'invalid';
        }
        if (($in['consent'] ?? null) !== true) {
            return 'invalid';
        }
        $message = $in['message'] ?? null;
        if (!is_string($message) || !mb_check_encoding($message, 'UTF-8')) {
            return 'invalid';
        }
        // Line endings become \n; control characters other than newline and tab are dropped.
        $message = str_replace(["\r\n", "\r"], "\n", $message);
        $message = trim((string) preg_replace('/[^\P{Cc}\n\t]/u', '', $message));
        $len = mb_strlen($message, 'UTF-8');
        if ($len < 1 || $len > self::MAX_MESSAGE) {
            return 'invalid';
        }
        if (preg_match(self::SECRET, $message) === 1) {
            return 'secret';
        }
        $email = $in['email'] ?? '';
        if (!is_string($email)) {
            return 'invalid';
        }
        $email = trim($email);
        if ($email !== '' && (strlen($email) > 254 || preg_match('/[\x00-\x20\x7f]/', $email) === 1 || filter_var($email, FILTER_VALIDATE_EMAIL) === false)) {
            return 'invalid';
        }
        $version = $in['version'] ?? '';
        if (!is_string($version)) {
            return 'invalid';
        }
        $version = trim($version);
        if ($version !== '' && preg_match('/^[0-9A-Za-z][0-9A-Za-z.+-]{0,19}$/D', $version) !== 1) {
            return 'invalid';
        }
        return ['type' => $type, 'message' => $message, 'email' => $email === '' ? null : $email, 'version' => $version === '' ? null : $version];
    }
}
