<?php
declare(strict_types=1);

namespace OcwSite\Feedback;

/** Glue between PHP's globals and Handler. Called by public_html/api/feedback.php and feedback-token.php. */
final class Front
{
    public static function run(string $action, string $appDir, string $docRoot): void
    {
        $why = null;
        $config = null;
        try {
            $config = Config::load($appDir, $docRoot, $why);
        } catch (\Throwable) {
            $why = 'settings-file-error';
        }
        if ($config === null && $why !== 'absent' && $why !== 'switched-off') {
            error_log('ocw-feedback: disabled: ' . $why);   // a settings mistake is worth a line; "off" is the normal state and is silent
        }
        $headers = [];
        foreach ($_SERVER as $k => $v) {
            if (is_string($v) && str_starts_with($k, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
            }
        }
        foreach (['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length'] as $k => $name) {
            if (isset($_SERVER[$k]) && is_string($_SERVER[$k])) {
                $headers[$name] = $_SERVER[$k];
            }
        }
        $req = [
            'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? ''),
            'headers' => $headers,
            'remote_addr' => (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
            'body' => static function (int $max): string {
                $in = fopen('php://input', 'rb');
                $data = $in === false ? '' : (string) stream_get_contents($in, $max);
                if ($in !== false) {
                    fclose($in);
                }
                return $data;
            },
        ];
        $handler = new Handler($config);
        try {
            $res = $action === 'token' ? $handler->token($req, time()) : $handler->submit($req, time());
        } catch (\Throwable $e) {
            error_log('ocw-feedback: error ' . preg_replace('/[^A-Za-z0-9_\\\\]/', '', $e::class));
            $res = new Response(500, ['ok' => false, 'error' => 'error']);
        }
        http_response_code($res->status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        foreach ($res->headers as $name => $value) {
            header($name . ': ' . $value);
        }
        echo json_encode($res->body);
    }
}
