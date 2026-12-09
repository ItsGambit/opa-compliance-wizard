<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * Counts messages per sender per day without keeping the sender's address.
 * The key is an HMAC of the address under a salt that changes every UTC day, so a count cannot be linked to an address,
 * or to the same sender on another day. One small JSON file per day, written under a lock; yesterday's file is deleted.
 */
final class RateLimit
{
    public function __construct(private string $dir, private string $salt, private int $perClient, private int $allClients)
    {
    }

    /** The daily key for an address. IPv6 is cut to its /64 network, which is what one subscriber usually holds. */
    public static function clientKey(string $ip, string $salt, string $day): ?string
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return null;
        }
        if (strlen($packed) === 16) {
            $packed = substr($packed, 0, 8);
        }
        $daily = hash_hmac('sha256', 'ocw-feedback-rate-v1|' . $day, $salt, true);
        return substr(hash_hmac('sha256', $packed, $daily), 0, 32);
    }

    /** Counts one attempt. True when it is within both limits; false when this sender, or everyone together, has used today's allowance. */
    public function allow(string $ip, int $now): bool
    {
        $day = gmdate('Y-m-d', $now);
        $key = self::clientKey($ip, $this->salt, $day);
        if ($key === null) {
            return false;
        }
        $file = $this->dir . '/rate-' . $day . '.json';
        $fh = @fopen($file, 'c+');
        if ($fh === false) {
            return false;
        }
        @chmod($file, 0600);
        try {
            if (!flock($fh, LOCK_EX)) {
                return false;
            }
            $raw = stream_get_contents($fh);
            $state = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
            if (!is_array($state) || !is_int($state['all'] ?? null) || !is_array($state['by'] ?? null)) {
                $state = ['all' => 0, 'by' => []];
            }
            $mine = is_int($state['by'][$key] ?? null) ? $state['by'][$key] : 0;
            if ($state['all'] >= $this->allClients || $mine >= $this->perClient) {
                return false;
            }
            $state['all']++;
            $state['by'][$key] = $mine + 1;
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string) json_encode($state));
            fflush($fh);
            return true;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
            $this->forget($day);
        }
    }

    /** Deletes the count files of other days: nothing about a sender outlives the day. */
    private function forget(string $today): void
    {
        foreach (glob($this->dir . '/rate-*.json') ?: [] as $f) {
            if (basename($f) !== 'rate-' . $today . '.json') {
                @unlink($f);
            }
        }
    }
}
