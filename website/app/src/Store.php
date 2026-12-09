<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/**
 * Appends messages to JSON-lines files (one per month) in the data folder, which lies outside the web root.
 * File names are fixed by this code, never taken from a request. Writes happen under an exclusive lock,
 * and stop when all message files together would pass the size cap.
 */
final class Store
{
    public function __construct(private string $dir, private int $maxTotalBytes)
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
