<?php
// Setter (eller endrer) admin-passordet fra kommandolinjen.
// Kjør som samme bruker som PHP-FPM-poolen, slik at filene får riktig eier:
//   sudo -u linkportal php /var/www/linkportal/bin/set-password.php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';

function ask(string $prompt): string {
    fwrite(STDOUT, $prompt);
    $tty = stream_isatty(STDIN);
    if ($tty) shell_exec('stty -echo');
    $v = rtrim((string)fgets(STDIN), "\r\n");
    if ($tty) { shell_exec('stty echo'); fwrite(STDOUT, "\n"); }
    return $v;
}

$pw = ask('New admin password (at least 12 characters): ');
if (strlen($pw) < 12) { fwrite(STDERR, "Password too short.\n"); exit(1); }
if (ask('Repeat password: ') !== $pw) { fwrite(STDERR, "The passwords do not match.\n"); exit(1); }

save_settings(['admin_hash' => password_hash($pw, PASSWORD_DEFAULT)]);
write_json('login_attempts.json', []);
fwrite(STDOUT, 'Admin password set. Data: ' . data_dir() . "\n");
