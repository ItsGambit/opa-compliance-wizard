#!/usr/bin/env bash
# A local copy of the production setup, for checks in a real browser. Nothing here touches the server.
#   tests/serve.sh start <web-root> [app-dir]   Apache 2.4 with the site's real .htaccess on https://127.0.0.1:8443 (self-signed)
#                                               and http://127.0.0.1:8080 (to see the https redirect); PHP's own server runs the two endpoint files.
#   tests/serve.sh stop
# OCW_SERVE_GATE=keep leaves the preview gate in the .htaccess (default: removed, so the whole site is served).
# <web-root> is a COPY of dist/ (the script writes api/app-dir.php into it when an app-dir is given). macOS ships httpd; on Linux set HTTPD and MODS.
set -euo pipefail
RUN="${OCW_SERVE_DIR:-${TMPDIR:-/tmp}/ocw-site-serve}"
HTTPD="${HTTPD:-/usr/sbin/httpd}"
MODS="${MODS:-/usr/libexec/apache2}"
PHP="${PHP:-php}"
stop() {
  for f in "$RUN/httpd.pid" "$RUN/php.pid"; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
  done
  rm -rf "$RUN"
}
case "${1:-}" in
  stop) stop; echo "stopped"; exit 0 ;;
  start) ;;
  *) echo "usage: $0 start <web-root> [app-dir] | stop"; exit 1 ;;
esac
ROOT="$(cd "$2" && pwd)"; APP="${3:-}"
[ -f "$ROOT/.htaccess" ] || { echo "STOP: $ROOT has no .htaccess (give a copy of dist/)"; exit 1; }
stop; mkdir -p "$RUN"; chmod 700 "$RUN"
# dist/.htaccess is the TEMPLATE with the preview gate in it (closed to everyone). For the browser checks the gate is removed from the copy,
# as the deploy does with PREVIEW_GATE=off, unless OCW_SERVE_GATE=keep (tests/gate_test.sh renders its own .htaccess and keeps it).
if [ "${OCW_SERVE_GATE:-off}" = off ] && grep -q 'PREVIEW_TOKEN_NONE' "$ROOT/.htaccess"; then
  sed '/>>> PREVIEW GATE/,/<<< PREVIEW GATE/d' "$ROOT/.htaccess" > "$ROOT/.htaccess.tmp" && mv "$ROOT/.htaccess.tmp" "$ROOT/.htaccess"
fi
if [ -n "$APP" ]; then
  APP="$(cd "$APP" && pwd)"
  printf '<?php\nreturn %s;\n' "'$APP'" > "$ROOT/api/app-dir.php"
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=127.0.0.1" -keyout "$RUN/key.pem" -out "$RUN/cert.pem" >/dev/null 2>&1
cat > "$RUN/httpd.conf" <<CONF
ServerRoot "$RUN"
PidFile "$RUN/httpd.pid"
DefaultRuntimeDir "$RUN"
Mutex file:$RUN default
ServerName 127.0.0.1
StartServers 24
MinSpareServers 24
MaxSpareServers 48
KeepAliveTimeout 1
Listen 127.0.0.1:8443
Listen 127.0.0.1:8080
LoadModule mpm_prefork_module $MODS/mod_mpm_prefork.so
LoadModule unixd_module $MODS/mod_unixd.so
LoadModule authz_core_module $MODS/mod_authz_core.so
LoadModule mime_module $MODS/mod_mime.so
LoadModule dir_module $MODS/mod_dir.so
LoadModule headers_module $MODS/mod_headers.so
LoadModule rewrite_module $MODS/mod_rewrite.so
LoadModule ssl_module $MODS/mod_ssl.so
LoadModule proxy_module $MODS/mod_proxy.so
LoadModule proxy_http_module $MODS/mod_proxy_http.so
TypesConfig /etc/apache2/mime.types
ErrorLog "$RUN/error.log"
LogLevel warn
DocumentRoot "$ROOT"
<Directory "$ROOT">
  AllowOverride All
  Require all granted
  # The two endpoint files are handed to PHP from INSIDE the directory, the way the host runs PHP, so the site's .htaccess
  # (headers, refusals) applies to their answers too. Every other address, including api/app-dir.php, never reaches PHP.
  <FilesMatch "^(feedback|feedback-token|preview-login)\.php$">
    SetHandler "proxy:http://127.0.0.1:8081"
  </FilesMatch>
</Directory>
ProxyPreserveHost On
<VirtualHost 127.0.0.1:8443>
  SSLEngine on
  SSLCertificateFile "$RUN/cert.pem"
  SSLCertificateKeyFile "$RUN/key.pem"
</VirtualHost>
<VirtualHost 127.0.0.1:8080>
</VirtualHost>
CONF
"$HTTPD" -f "$RUN/httpd.conf" -t >/dev/null 2>"$RUN/configtest.log" || { cat "$RUN/configtest.log"; echo "STOP: httpd refused the configuration or the .htaccess"; exit 1; }
"$HTTPD" -f "$RUN/httpd.conf"
# Apache passes the file's full path as the address. This router runs that file only if it is one of the two endpoints in the web root.
cat > "$RUN/router.php" <<ROUTER
<?php
\$path = (string) parse_url(\$_SERVER['REQUEST_URI'], PHP_URL_PATH);
foreach (['feedback.php', 'feedback-token.php', 'preview-login.php'] as \$f) {
    if (\$path === '$ROOT/api/' . \$f) {
        require '$ROOT/api/' . \$f;
        return true;
    }
}
http_response_code(404);
return true;
ROUTER
( cd "$ROOT" && exec "$PHP" -S 127.0.0.1:8081 "$RUN/router.php" >"$RUN/php.log" 2>&1 ) &
echo $! > "$RUN/php.pid"
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -sk -o /dev/null https://127.0.0.1:8443/ && break; sleep 0.3; done
echo "serving $ROOT at https://127.0.0.1:8443 (logs in $RUN)"
