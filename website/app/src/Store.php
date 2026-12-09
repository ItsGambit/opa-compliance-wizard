<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * Appends messages to JSON-lines files (one per month) in the data folder, which lies outside the web root.
 * File names are fixed by this code, never taken from a request. Writes happen under an exclusive lock,
 * and stop when all message files together would pass the size cap.
 * Retention: a message is deleted once it is older than the configured number of days. That happens before every write,
 * at most once a day when the form is merely opened (Handler::token), and whenever app/bin/prune.php is run by hand.
 */
final class Store
{
    public function __construct(private string $dir, private int $maxTotalBytes, private int $retentionDays = 90)
    {
    }

    /**
     * @param array{type:string,message:string,email:?string,version:?string} $fields
     * @return array<string,mixed>|null the stored record, or null when it could not be stored (full or not writable)
     */
    public function append(array $fields, int $now): ?array
    {
        $record = ['id' => bin2hex(random_bytes(6)), 'received' => gmdate('Y-m-d\TH:i:s\Z', $now)] + $fields;
        $line = json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (!is_string($line) || str_contains($line, "\n")) {
            return null;
        }
        $line .= "\n";
        $lock = @fopen($this->dir . '/.store.lock', 'c');
        if ($lock === false) {
            return null;
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                return null;
            }
            $this->pruneLocked($now);
            if ($this->totalBytes() + strlen($line) > $this->maxTotalBytes) {
                return null;
            }
            $file = $this->dir . '/feedback-' . gmdate('Y-m', $now) . '.jsonl';
            $new = !file_exists($file);
            $fh = @fopen($file, 'a');
            if ($fh === false) {
                return null;
            }
            if ($new) {
                @chmod($file, 0600);
            }
            $ok = fwrite($fh, $line) === strlen($line) && fflush($fh);
            fclose($fh);
            return $ok ? $record : null;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Deletes messages older than the retention period. Returns how many were deleted, or null if the store could not be locked. */
    public function prune(int $now): ?int
    {
        $lock = @fopen($this->dir . '/.store.lock', 'c');
        if ($lock === false) {
            return null;
        }
        try {
            return flock($lock, LOCK_EX) ? $this->pruneLocked($now) : null;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** prune(), but only if it has not run in the last day (a marker file's time says when). For calls that happen often. */
    public function pruneDaily(int $now): void
    {
        $mark = $this->dir . '/.pruned';
        $last = @filemtime($mark);
        if ($last !== false && $now - $last < 86400) {
            return;
        }
        if ($this->prune($now) !== null) {
            @touch($mark, $now);
        }
    }

    private function pruneLocked(int $now): int
    {
        $cutoff = gmdate('Y-m-d\TH:i:s\Z', $now - $this->retentionDays * 86400);   // same form as "received", so text order is time order
        $cutMonth = substr($cutoff, 0, 7);
        $gone = 0;
        foreach (glob($this->dir . '/feedback-*.jsonl') ?: [] as $file) {
            if (preg_match('/feedback-([0-9]{4}-[0-9]{2})\.jsonl$/D', $file, $m) !== 1 || $m[1] > $cutMonth) {
                continue;   // a month wholly inside the period: untouched
            }
            $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lines === false) {
                continue;
            }
            $keep = [];
            foreach ($lines as $line) {
                $r = json_decode($line, true);
                // A line that cannot be read, or has no time, is not kept past its month: nothing may outlive the period unseen.
                if (is_array($r) && is_string($r['received'] ?? null) && $r['received'] >= $cutoff) {
                    $keep[] = $line;
                }
            }
            $gone += count($lines) - count($keep);
            if ($keep === []) {
                @unlink($file);
            } elseif (count($keep) !== count($lines)) {
                $tmp = $file . '.tmp';
                if (@file_put_contents($tmp, implode("\n", $keep) . "\n") !== false) {
                    @chmod($tmp, 0600);
                    @rename($tmp, $file);
                }
            }
        }
        return $gone;
    }

    public function totalBytes(): int
    {
        $n = 0;
        clearstatcache();
        foreach (glob($this->dir . '/feedback-*.jsonl') ?: [] as $f) {
            $n += (int) @filesize($f);
        }
        return $n;
    }
}
