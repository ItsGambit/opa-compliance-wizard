<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

use OcwSite\Feedback\Validator;

$base = ['type' => 'bug', 'message' => 'The export button does nothing.', 'consent' => true];
$ok = Validator::clean($base);
check('a minimal message is accepted', is_array($ok) && $ok['type'] === 'bug' && $ok['email'] === null && $ok['version'] === null);
foreach (Validator::TYPES as $t) {
    check("type $t is accepted", is_array(Validator::clean(['type' => $t] + $base)));
}
foreach (['', 'Bug', 'spam', 'bug ', null, 1, ['bug']] as $i => $t) {
    check("bad type #$i is refused", Validator::clean(['type' => $t] + $base) === 'invalid');
}
check('missing type is refused', Validator::clean(['message' => 'x', 'consent' => true]) === 'invalid');
check('missing consent is refused', Validator::clean(['type' => 'bug', 'message' => 'x']) === 'invalid');
foreach ([false, 'true', 1, 'on', null] as $i => $c) {
    check("consent that is not true #$i is refused", Validator::clean(['consent' => $c] + $base) === 'invalid');
}
check('empty message is refused', Validator::clean(['message' => ''] + $base) === 'invalid');
check('whitespace-only message is refused', Validator::clean(['message' => " \n\t "] + $base) === 'invalid');
check('message of 1 character is accepted', is_array(Validator::clean(['message' => 'x'] + $base)));
check('message of 4000 characters is accepted', is_array(Validator::clean(['message' => str_repeat('a', 4000)] + $base)));
check('message of 4001 characters is refused', Validator::clean(['message' => str_repeat('a', 4001)] + $base) === 'invalid');
check('4000 multi-byte characters are accepted (length is counted in characters)', is_array(Validator::clean(['message' => str_repeat('é', 4000)] + $base)));
check('4001 multi-byte characters are refused', Validator::clean(['message' => str_repeat('é', 4001)] + $base) === 'invalid');
check('message that is not text is refused', Validator::clean(['message' => ['a']] + $base) === 'invalid');
check('message that is not UTF-8 is refused', Validator::clean(['message' => "bad \xff\xfe bytes"] + $base) === 'invalid');
$m = Validator::clean(['message' => "line one\r\nline two\x00\x07\x1b[31m end\ttab"] + $base);
check('control characters are dropped, newline and tab are kept', is_array($m) && $m['message'] === "line one\nline two[31m end\ttab");
$m = Validator::clean(['message' => "  padded  "] + $base);
check('message is trimmed', is_array($m) && $m['message'] === 'padded');
$m = Validator::clean(['message' => '<script>alert(1)</script> "quoted" & more'] + $base);
check('markup is kept as plain text (it is stored, never rendered by the endpoint)', is_array($m) && str_contains($m['message'], '<script>'));

foreach (['00' . str_repeat('aB3_', 10), 'Authorization: SSWS abcdef', 'Bearer ' . str_repeat('x', 24), '-----BEGIN RSA PRIVATE KEY-----', 'eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.sig'] as $i => $secret) {
    check("token-like text #$i is refused as a secret", Validator::clean(['message' => "here it is: $secret"] + $base) === 'secret');
}
check('ordinary text with digits is not taken for a secret', is_array(Validator::clean(['message' => 'Build 0042 failed after 00 retries; bearer of bad news.'] + $base)));

check('a plain email is accepted', (Validator::clean(['email' => 'user@example.com'] + $base)['email'] ?? null) === 'user@example.com');
check('an email is trimmed', (Validator::clean(['email' => '  user@example.com '] + $base)['email'] ?? null) === 'user@example.com');
check('an empty email becomes null', is_array($r = Validator::clean(['email' => ''] + $base)) && $r['email'] === null);
foreach (['user', 'user@', '@example.com', 'user@example', 'a b@example.com', "user@example.com\r\nBcc: other@example.com", "user@example.com\nX", 'user@example.com, other@example.com', '<user@example.com>', str_repeat('a', 250) . '@example.com', ['user@example.com'], 5] as $i => $e) {
    check("bad email #$i is refused", Validator::clean(['email' => $e] + $base) === 'invalid');
}
foreach (['5.60.0', '5.60.0-rc1', '5.60.0+build.2', 'v5'] as $v) {
    check("version $v is accepted", (Validator::clean(['version' => $v] + $base)['version'] ?? null) === $v);
}
foreach (['5.60.0 beta', '../etc', '5.60.0<script>', str_repeat('1', 21), "5.6\n0", '-5', ['5']] as $i => $v) {
    check("bad version #$i is refused", Validator::clean(['version' => $v] + $base) === 'invalid');
}
check('an unknown field is refused', Validator::clean(['admin' => true] + $base) === 'invalid');
check('a list instead of fields is refused', Validator::clean(['bug', 'x']) === 'invalid');
check('the honeypot and token names are known fields', is_array(Validator::clean(['website' => '', 'token' => 't'] + $base)));
$r = Validator::clean(['website' => '', 'token' => 't', 'email' => 'user@example.com', 'version' => '5.60.0'] + $base);
check('the cleaned record holds exactly type, message, email, version', is_array($r) && array_keys($r) === ['type', 'message', 'email', 'version']);
done();
