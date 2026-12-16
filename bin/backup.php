<?php
// Link Portal – automatisk full backup (systemd: linkportal-backup.timer, én gang i døgnet)
//   php bin/backup.php          lag backup i backupmappa fra backup.json og rydd bort de eldste
//   php bin/backup.php --stdout skriv en ukryptert backup til stdout (for rsync/ssh-pipe)
// Passfrase for kryptering leses fra miljøvariabelen LINKPORTAL_BACKUP_PASS eller filen i LINKPORTAL_BACKUP_PASS_FILE.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../backup.php';

$pass = (string)(getenv('LINKPORTAL_BACKUP_PASS') ?: (fullbk_auto_pass() ?? ''));

if (in_array('--stdout', $argv, true)) {
    $f = fullbk_build(null);
    readfile($f);
    @unlink($f);
    exit(0);
}

$c = fullbk_conf();
if ($c['dir'] === '' || !is_dir($c['dir']) || !is_writable($c['dir'])) {
    fwrite(STDERR, "backup: the backup directory is not set up or not writable (" . ($c['dir'] ?: 'missing') . ") – run sudo ./install.sh\n");
    lplog('system', 'err', 'Automatic backup failed: the backup directory is not writable', ['dir' => $c['dir']]);
    exit(1);
}
try {
    $tmp = fullbk_build($pass !== '' ? $pass : null, $c['dir']);
    $final = $c['dir'] . '/' . basename($tmp);
    if ($tmp !== $final) rename($tmp, $final);
    chmod($final, 0600);
    // Behold de N nyeste
    $all = fullbk_list();
    foreach (array_slice($all, $c['keep']) as $old) @unlink($c['dir'] . '/' . $old['file']);
    $mb = round(filesize($final) / 1048576, 1);
    lplog('system', 'ok', 'Automatic backup: ' . basename($final) . " ($mb MB" . ($pass !== '' ? ', encrypted' : '') . ')', ['dir' => $c['dir']]);
    echo basename($final), " ($mb MB)\n";
} catch (Throwable $e) {
    lplog('system', 'err', 'Automatic backup failed: ' . $e->getMessage());
    fwrite(STDERR, 'backup: ' . $e->getMessage() . "\n");
    exit(1);
}
