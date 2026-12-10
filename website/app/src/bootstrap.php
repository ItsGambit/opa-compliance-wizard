<?php
// Loads the feedback code. Required by public_html/api/*.php and by the tests. No side effects.
declare(strict_types=1);

require_once __DIR__ . '/Config.php';
require_once __DIR__ . '/Token.php';
require_once __DIR__ . '/Validator.php';
require_once __DIR__ . '/RateLimit.php';
require_once __DIR__ . '/Store.php';
require_once __DIR__ . '/Deliverer.php';
require_once __DIR__ . '/Preview.php';
require_once __DIR__ . '/Handler.php';
require_once __DIR__ . '/Front.php';
