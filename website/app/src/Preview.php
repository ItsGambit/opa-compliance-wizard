<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * The preview login: while the site shows its "coming soon" page, this checks the owner's password and hands out the preview cookie.
 *
 * Two files in <app dir>/config/, both written on the server by website/bin/set-preview-password and never uploaded:
 *   preview.php    returns ['hash' => password_hash() output, 'salt' => random secret for the rate limit, 'origin' => 'https://<site>']
 *   preview-token  64 hex characters, the value of the cookie. The deploy copies it into the server's .htaccess (which cannot verify
 *                  anything itself); a new password makes a new token, which signs everyone out.
 * Anything missing or malformed means "not set up": the answer is a redirect with a fixed error and the cookie is never issued.
 */
final class Preview
{
    public const COOKIE = 'ocw_preview';
    public const DAYS = 30;
    public const MAX_PASSWORD = 256;
    public const PER_CLIENT_PER_DAY = 10;
    public const ALL_CLIENTS_PER_DAY = 1000;

    /** @return array{hash:string,salt:string,origin:string}|null */
    public static function settings(string $appDir): ?array
    {
        $file = $appDir . '/config/preview.php';
        if (!is_file($file)) {
            return null;
        }
        $v = require $file;
        if (!is_array($v) || !is_string($v['hash'] ?? null) || !is_string($v['salt'] ?? null) || !is_string($v['origin'] ?? null)) {
            return null;
        }
        if (password_get_info($v['hash'])['algo'] === null || strlen($v['salt']) < 32) {
            return null;
        }
        if (preg_match('#^https://[a-z0-9.-]+(:[0-9]{1,5})?$#', $v['origin']) !== 1
            && preg_match('#^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?$#', $v['origin']) !== 1) {
            return null;
        }
        return ['hash' => $v['hash'], 'salt' => $v['salt'], 'origin' => $v['origin']];
    }

    public static function token(string $appDir): ?string
    {
        $raw = @file_get_contents($appDir . '/config/preview-token');
        $t = is_string($raw) ? trim($raw) : '';
        return preg_match('/^[0-9a-f]{64}$/', $t) === 1 ? $t : null;
    }

    /**
     * @param array{method:string,headers:array<string,string>,remote_addr:string,body:callable} $req header names lower-case
     * @return array{status:int,location:?string,cookie:?array<string,mixed>,headers:array<string,string>}
     */
    public static function handle(array $req, string $appDir, int $now): array
    {
        $out = static fn (int $status, ?string $location = null, ?array $cookie = null, array $headers = []): array
            => ['status' => $status, 'location' => $location, 'cookie' => $cookie, 'headers' => $headers];
        $settings = self::settings($appDir);
        $token = self::token($appDir);
        if ($req['method'] !== 'POST') {
            return $out(405, null, null, ['Allow' => 'POST']);
        }
        if ($settings === null || $token === null) {
            return $out(303, '/#preview-error');
        }
        if (!self::sameOrigin($req['headers'], $settings['origin'])) {
            return $out(403);
        }
        $type = strtolower(trim(explode(';', $req['headers']['content-type'] ?? '')[0]));
        if ($type !== 'application/x-www-form-urlencoded') {
            return $out(415);
        }
        $dir = $appDir . '/data/preview-rate';
        if (!is_dir($dir) || !is_writable($dir)) {
            return $out(303, '/#preview-error');
        }
        // Every attempt counts, right or wrong, before the password is looked at.
        $limit = new RateLimit($dir, $settings['salt'], self::PER_CLIENT_PER_DAY, self::ALL_CLIENTS_PER_DAY);
        if (!$limit->allow($req['remote_addr'], $now)) {
            return $out(303, '/#preview-wait', null, ['Retry-After' => '3600']);
        }
        $body = ($req['body'])(self::MAX_PASSWORD * 4 + 64);
        $form = [];
        parse_str($body, $form);
        $pw = $form['password'] ?? null;
        // A NUL byte is refused: bcrypt reads a password as a C string and would ignore everything after it.
        $given = is_string($pw) && $pw !== '' && strlen($pw) <= self::MAX_PASSWORD && !str_contains($pw, "\0");
        // password_verify against the stored hash takes the same time for a wrong guess; an unusable field is checked against it too.
        $good = password_verify($given ? $pw : "\0", $settings['hash']) && $given;
        if (!$good) {
            return $out(303, '/#preview-denied');
        }
        return $out(303, '/', [
            'name' => self::COOKIE,
            'value' => $token,
            'expires' => $now + self::DAYS * 86400,
            'path' => '/',
            'secure' => str_starts_with($settings['origin'], 'https://'),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    /**
     * The login form is posted from this site's own page. Browsers that send Sec-Fetch-Site must say "same-origin"; the Origin header,
     * when it names an address, must be this site's. (With "Referrer-Policy: no-referrer" a form post carries "Origin: null", which is
     * accepted only together with Sec-Fetch-Site: same-origin.) Without Sec-Fetch-Site the Origin must match exactly.
     *
     * @param array<string,string> $h
     */
    public static function sameOrigin(array $h, string $origin): bool
    {
        $site = $h['sec-fetch-site'] ?? null;
        $o = $h['origin'] ?? null;
        if ($site !== null) {
            return $site === 'same-origin' && ($o === null || $o === 'null' || $o === $origin);
        }
        return $o === $origin;
    }
}
