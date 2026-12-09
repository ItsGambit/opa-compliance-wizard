<?php
// Feedback settings. Copy to <APP_DIR>/config/feedback.php on the server (outside the web root), fill in, and set mode 600.
// While this file is absent, or 'enabled' is not true, or a value below is unusable, the form is OFF: the endpoints answer 503.
// Every value here is a placeholder. Never commit the real file, and never put a real secret or address in the repository.
//
// Make the two secrets on the server, one command each (they must differ):
//     php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'
declare(strict_types=1);

return [
    // The switch. Leave false until the storage, reply and retention decisions are made and the page says so
    // (website/site.json: feedback_live and feedback_retention).
    'enabled' => false,

    // Signs the form's time token. At least 32 characters.
    'hmac_key' => 'CHANGE-ME-64-hex-characters',

    // Salt for the daily rate-limit key. At least 32 characters. Network addresses are never stored, only a daily keyed hash.
    'ip_salt' => 'CHANGE-ME-64-different-hex-characters',

    // The site's own origin: scheme and host, no path. Messages posted from any other origin are refused.
    'origin' => 'https://www.example.com',

    // Where messages are written, as JSON lines. Default: <APP_DIR>/data. It must be outside the web root; the code refuses otherwise.
    // 'data_dir' => '/home/example/ocw-site/data',

    // How long a message is kept, in days (default 90). Older messages are deleted before every write, at most once a day when
    // the form is opened, and by `php app/bin/prune.php <APP_DIR>`. The sentence on the page (site.json: feedback_retention)
    // must say the same number.
    // 'retention_days' => 90,

    // Limits (these are the defaults).
    // 'max_total_bytes' => 20 * 1024 * 1024,   // all stored messages together; when reached the form answers "not available"
    // 'per_client_per_day' => 5,
    // 'all_clients_per_day' => 300,

    // Only if a proxy or CDN sits in front of the site and the server sees the proxy's address instead of the visitor's:
    // the request header in which that proxy passes the visitor's address. Leave unset otherwise: a visitor could forge it.
    // 'client_ip_header' => 'X-Example-Client-IP',

    // What happens after a message is stored. null = nothing more (messages stay in the data folder).
    // To pass messages on, set an object that implements \OcwSite\Feedback\Deliverer.
    'deliverer' => null,
];
