<?php
// Hostrix single sign-on for phpMyAdmin (managed file: changes are overwritten by upgrades).
// The panel asks the root agent for a one-time token; the user's browser POSTs it here exactly once.
declare(strict_types=1);

function fail(int $code, string $msg): never {
    http_response_code($code);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo $msg;
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    fail(405, 'POST only');
}
$token = $_POST['token'] ?? '';
if (!is_string($token) || !preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
    fail(400, 'invalid token');
}
$dir = '/var/lib/hostrix/pma/sso/';
$tmp = $dir . '.used-' . bin2hex(random_bytes(8));
// rename() is atomic: of two concurrent requests with the same token only one can succeed.
if (!@rename($dir . $token, $tmp)) {
    fail(403, 'token is invalid or has already been used');
}
$data = json_decode((string)@file_get_contents($tmp), true);
@unlink($tmp);
if (!is_array($data) || (int)($data['exp'] ?? 0) < time() || !is_string($data['user'] ?? null) || !is_string($data['pass'] ?? null)) {
    fail(403, 'token expired');
}

session_name('HostrixPMA');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
session_start();
$_SESSION['PMA_single_signon_user'] = $data['user'];
$_SESSION['PMA_single_signon_password'] = $data['pass'];
$_SESSION['PMA_single_signon_host'] = 'localhost';
session_write_close();
header('Cache-Control: no-store');
header('Location: /index.php', true, 303);
