<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/** One answer: a status, a small JSON body made only of fixed words, and extra headers. */
final class Response
{
    /** @param array<string,mixed> $body @param array<string,string> $headers */
    public function __construct(public readonly int $status, public readonly array $body, public readonly array $headers = [])
    {
    }
}

/**
 * The feedback endpoint's logic, free of globals so the tests can drive it.
 * A request is an array: method, headers (lower-case names), remote_addr, and body (a callable that reads at most N bytes).
 * Order of checks for a message: switch, method, origin, content type, size, JSON, honeypot, token, rate limit, fields, store, deliver.
 * Errors are fixed words. Nothing a sender typed is echoed, and nothing a sender typed is written to the error log.
 */
final class Handler
{
    public const MAX_BODY = 32768;

    /** @var callable(string):void */
    private $log;

    /** @param ?callable(string):void $log receives fixed reason words only */
    public function __construct(private ?Config $config, ?callable $log = null)
    {
        $this->log = $log ?? static function (string $word): void {
            error_log('ocw-feedback: ' . $word);
        };
    }

    /** @param array{method:string,headers:array<string,string>,remote_addr:string,body:callable(int):string} $req */
    public function token(array $req, int $now): Response
    {
        if ($this->config === null) {
            return self::unavailable();
        }
        if ($req['method'] !== 'GET') {
            return new Response(405, ['ok' => false, 'error' => 'method'], ['Allow' => 'GET']);
        }
        // Opening the form is also when old messages are cleared (at most once a day), so retention does not depend on new mail arriving.
        (new Store($this->config->dataDir, $this->config->maxTotalBytes, $this->config->retentionDays))->pruneDaily($now);
        return new Response(200, ['ok' => true, 'token' => Token::issue($this->config->hmacKey, $now)]);
    }

    /** @param array{method:string,headers:array<string,string>,remote_addr:string,body:callable(int):string} $req */
    public function submit(array $req, int $now): Response
    {
        $c = $this->config;
        if ($c === null) {
            return self::unavailable();   // before anything else: the body is never read
        }
        if ($req['method'] !== 'POST') {
            return new Response(405, ['ok' => false, 'error' => 'method'], ['Allow' => 'POST']);
        }
        $h = $req['headers'];
        // Same origin only. A browser always sends Origin with a POST made by script; a missing or different one is refused.
        if (!hash_equals($c->origin, $h['origin'] ?? '') || !in_array($h['sec-fetch-site'] ?? 'same-origin', ['same-origin'], true)) {
            return new Response(403, ['ok' => false, 'error' => 'forbidden']);
        }
        if (preg_match('#^application/json\s*(;\s*charset=utf-8\s*)?$#i', $h['content-type'] ?? '') !== 1) {
            return new Response(415, ['ok' => false, 'error' => 'invalid']);
        }
        $declared = $h['content-length'] ?? '';
        if (preg_match('/^[0-9]{1,9}$/', $declared) !== 1) {
            return new Response(411, ['ok' => false, 'error' => 'invalid']);
        }
        if ((int) $declared > self::MAX_BODY) {
            return new Response(413, ['ok' => false, 'error' => 'too_large']);
        }
        $raw = ($req['body'])(self::MAX_BODY + 1);
        if (strlen($raw) > self::MAX_BODY) {
            return new Response(413, ['ok' => false, 'error' => 'too_large']);
        }
        try {
            $in = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return self::invalid();
        }
        if (!is_array($in) || array_is_list($in)) {
            return self::invalid();
        }
        // Honeypot: a field people never see. A sender that fills it is told "sent" and nothing is kept.
        if (($in['website'] ?? '') !== '') {
            ($this->log)('honeypot');
            return new Response(200, ['ok' => true]);
        }
        $state = Token::check($in['token'] ?? null, $c->hmacKey, $now);
        if ($state === Token::EXPIRED) {
            return new Response(400, ['ok' => false, 'error' => 'expired']);
        }
        if ($state !== Token::OK) {
            return self::invalid();
        }
        $ip = self::clientIp($req, $c);
        $limit = new RateLimit($c->dataDir, $c->ipSalt, $c->perClientPerDay, $c->allClientsPerDay);
        if ($ip === null || !$limit->allow($ip, $now)) {
            ($this->log)('rate-limited');
            return new Response(429, ['ok' => false, 'error' => 'rate_limited'], ['Retry-After' => '86400']);
        }
        $fields = Validator::clean($in);
        if (is_string($fields)) {
            return $fields === 'secret' ? new Response(400, ['ok' => false, 'error' => 'secret']) : self::invalid();
        }
        $record = (new Store($c->dataDir, $c->maxTotalBytes, $c->retentionDays))->append($fields, $now);
        if ($record === null) {
            ($this->log)('store-full-or-unwritable');
            return self::unavailable();
        }
        try {
            ($c->deliverer ?? new StoreOnly())->deliver($record);
        } catch (\Throwable $e) {
            ($this->log)('deliver-failed ' . preg_replace('/[^A-Za-z0-9_\\\\]/', '', $e::class));   // the class name only: a message could quote input
        }
        return new Response(200, ['ok' => true]);
    }

    /** @param array{headers:array<string,string>,remote_addr:string} $req */
    private static function clientIp(array $req, Config $c): ?string
    {
        $ip = $req['remote_addr'];
        if ($c->clientIpHeader !== null) {
            // Only when the settings name a header set by a proxy in front of the site; the first address in it is used.
            $ip = trim(explode(',', $req['headers'][strtolower($c->clientIpHeader)] ?? '')[0]);
        }
        return filter_var($ip, FILTER_VALIDATE_IP) === false ? null : $ip;
    }

    private static function unavailable(): Response
    {
        return new Response(503, ['ok' => false, 'error' => 'unavailable'], ['Retry-After' => '3600']);
    }

    private static function invalid(): Response
    {
        return new Response(400, ['ok' => false, 'error' => 'invalid']);
    }
}
