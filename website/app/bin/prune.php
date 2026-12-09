<?php
// Deletes stored feedback older than the retention period, now. Run by hand on the server when wanted (no scheduler is needed:
// the endpoint also does this before every write and at most once a day when the form is opened).
//   php <APP_DIR>/app/bin/prune.php <APP_DIR> <web-root>
// Prints one line: how many messages were deleted. Works whether the form is switched on or off, as long as the settings file is sound.
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require dirname(__DIR__) . '/src/bootstrap.php';

use OcwSite\Feedback\Config;
use OcwSite\Feedback\Store;

if ($argc !== 3) {
    fwrite(STDERR, "usage: php prune.php <APP_DIR> <web-root>\n");
    exit(2);
}
$file = $argv[1] . '/config/feedback.php';
$v = is_file($file) ? require $file : null;
if (!is_array($v)) {
    fwrite(STDERR, "no usable settings file in <APP_DIR>/config\n");
    exit(1);
}
$why = null;
$config = Config::fromArray(['enabled' => true] + $v, $argv[1], $argv[2], $why);   // retention applies even while the form is off
if ($config === null) {
    fwrite(STDERR, "settings not usable: $why\n");
    exit(1);
}
$gone = (new Store($config->dataDir, $config->maxTotalBytes, $config->retentionDays))->prune(time());
if ($gone === null) {
    fwrite(STDERR, "the store could not be locked\n");
    exit(1);
}
echo "deleted $gone message(s) older than {$config->retentionDays} days\n";
