<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\Token;

$now = 1800000000;
$t = Token::issue(TEST_KEY, $now);
check('a token has the form time.nonce.mac', preg_match('/^[0-9]{10}\.[0-9a-f]{16}\.[0-9a-f]{64}$/', $t) === 1);
check('two tokens issued in the same second differ', $t !== Token::issue(TEST_KEY, $now));
check('0 seconds old: too new', Token::check($t, TEST_KEY, $now) === Token::TOO_NEW);
check('2 seconds old: too new', Token::check($t, TEST_KEY, $now + 2) === Token::TOO_NEW);
check('3 seconds old: ok', Token::check($t, TEST_KEY, $now + 3) === Token::OK);
check('30 minutes old: ok', Token::check($t, TEST_KEY, $now + 1800) === Token::OK);
check('exactly 1 hour old: ok', Token::check($t, TEST_KEY, $now + 3600) === Token::OK);
check('1 hour and 1 second old: expired', Token::check($t, TEST_KEY, $now + 3601) === Token::EXPIRED);
check('issued in the future: bad', Token::check($t, TEST_KEY, $now - 1) === Token::BAD);
check('another key: bad', Token::check($t, TEST_SALT, $now + 10) === Token::BAD);
[$time, $nonce, $mac] = explode('.', $t);
check('changed time: bad', Token::check(($time + 100) . ".$nonce.$mac", TEST_KEY, $now + 110) === Token::BAD);
check('changed nonce: bad', Token::check("$time." . strrev($nonce) . ".$mac", TEST_KEY, $now + 10) === Token::BAD || strrev($nonce) === $nonce);
check('changed mac: bad', Token::check("$time.$nonce." . str_repeat('0', 64), TEST_KEY, $now + 10) === Token::BAD);
check('upper-case mac: bad', Token::check("$time.$nonce." . strtoupper($mac), TEST_KEY, $now + 10) === Token::BAD || strtoupper($mac) === $mac);
foreach ([null, '', 'x', 12345, ['a'], "$t\n", " $t", "$time.$nonce", "$time.$nonce.$mac.extra", str_repeat('a', 5000)] as $i => $bad) {
    check("malformed token #$i: bad", Token::check($bad, TEST_KEY, $now + 10) === Token::BAD);
}
check('a forged token made without the key: bad', Token::check($time . '.' . $nonce . '.' . hash('sha256', "$time.$nonce"), TEST_KEY, $now + 10) === Token::BAD);
done();
