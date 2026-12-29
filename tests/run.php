<?php
// Link Portal – automatiske tester uten avhengigheter: php tests/run.php
// Kjører mot en midlertidig datamappe med simulert utstyr. Rører aldri ekte data og bruker bare lokale forbindelser.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$dir = sys_get_temp_dir() . '/lp-test-' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
putenv("LINKPORTAL_DATA=$dir"); putenv('LINKPORTAL_FGT_MOCK=1'); putenv('LINKPORTAL_SNMP_MOCK=1');
register_shutdown_function(function () use ($dir) {
    if (!is_dir($dir)) return;
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
    @rmdir($dir);
});
// Advarsler skal feile testen – unntatt der koden bevisst demper dem med @
set_error_handler(function (int $no, string $msg, string $file, int $line) {
    if (!(error_reporting() & $no)) return false;
    throw new ErrorException($msg, 0, $no, $file, $line);
});
$root = dirname(__DIR__);
foreach (['lib', 'vuln', 'monitor', 'incidents', 'sec_core', 'fleet', 'status'] as $f) require_once "$root/$f.php";

$pass = 0; $fail = [];
function test(string $name, callable $fn): void {
    global $pass, $fail;
    try { $fn(); $pass++; echo "  ok    $name\n"; }
    catch (Throwable $e) { $fail[] = $name; echo "  FAIL  $name\n        {$e->getMessage()} (" . basename($e->getFile()) . ":{$e->getLine()})\n"; }
}
function eq($want, $got, string $what = ''): void {
    if ($want !== $got) throw new RuntimeException(($what !== '' ? "$what: " : '') . 'expected ' . json_encode($want, JSON_UNESCAPED_UNICODE) . ', got ' . json_encode($got, JSON_UNESCAPED_UNICODE));
}
function mode(string $f): string { clearstatcache(); return decoct(fileperms(data_file($f)) & 0777); }
/** Endre en JSON-fil utenfor de vanlige lagringsfunksjonene */
function patch(string $path, callable $fn): void { file_put_contents($path, json_encode($fn((array)json_decode((string)@file_get_contents($path), true)))); }
function cli(string $code): string {   // egen prosess: for funksjoner som husker svaret i samme prosess
    global $root;
    $pre = 'chdir(' . var_export($root, true) . '); foreach (["lib","vuln","monitor","incidents","sec_core","fleet"] as $f) require_once "$f.php"; ';
    $r = run_parallel(['x' => [PHP_BINARY, '-r', $pre . $code]], 1, 60)['x'];
    if ($r['code'] !== 0 || trim($r['err']) !== '' || str_contains($r['out'], 'Warning:')) throw new RuntimeException('subprocess: ' . trim($r['out'] . ' ' . $r['err']));
    return trim($r['out']);
}
/** Kjør alle sjekkene og gi status per id for typen */
function tick(string $type): array {
    return (array)json_decode(cli('mon_tick(true); $s = read_json("mon-state.json", []); $o = []; foreach (mon_all(false) as $id => $m) if ($m["type"] === "' . $type . '") $o[$m["kind"]][] = $s[$id]["st"] ?? "-"; echo json_encode($o);'), true);
}

echo "Storage\n";
test('invalid UTF-8 does not empty the file', function () {
    write_json('t.json', ['a' => "x\xE6y"]);
    eq("x\u{FFFD}y", read_json('t.json')['a']);
});
test('data that cannot be encoded leaves the old file untouched', function () {
    write_json('t.json', ['a' => 1]);
    try { write_json('t.json', ['a' => NAN]); throw new LogicException('no exception'); } catch (RuntimeException $e) { }
    eq(['a' => 1], read_json('t.json'));
});
test('a damaged file is kept aside and the last backup is restored', function () {
    write_json('u.json', ['v' => 1]); write_json('u.json', ['v' => 2], true);
    file_put_contents(data_file('u.json'), '{"v": 3, "cut');
    $d = update_json('u.json', function ($d) { $d['new'] = true; return $d; });
    eq(['v' => 1, 'new' => true], $d);
    eq(1, count(glob(data_file('u.json') . '.broken-*')));
});
test('files with secrets are 0600 after every kind of save', function () {
    $b = ['type' => 'synology', 'ver' => 'v2c', 'community' => 'x'];
    $a = snmph_save($b + ['name' => 'a', 'host' => '10.0.0.1']); eq('600', mode('snmphosts.json'), 'save');
    snmph_save_settings(['monitor' => 'all']); eq('600', mode('snmphosts.json'), 'settings');
    snmph_delete($a); eq('600', mode('snmphosts.json'), 'delete');
    foreach (SECRET_JSON as $f) { write_json("$f", []); eq('600', mode($f), $f); @unlink(data_file($f)); }
    write_json('t.json', []); eq('640', mode('t.json'), 'ordinary file');
});

echo "Monitoring: dependencies\n";
write_json('monitors.json', ['settings' => ['notify' => false, 'fails' => 1, 'links' => false]]);
write_json('fortigate.json', ['devices' => [['id' => 'aa11', 'name' => 'FW', 'site' => '', 'host' => '10.0.0.1', 'port' => 161, 'user' => 'u', 'auth_proto' => 'SHA', 'auth_pass' => 'x', 'priv_proto' => 'AES128', 'priv_pass' => 'x', 'ifs' => []]]]);
$fgCache = data_file('fgt-cache-aa11.json');
test('FortiSwitch/FortiAP are Unreachable when the FortiGate is down, and come back', function () use ($fgCache) {
    @mkdir(fgt_hist_dir('aa11'), 0750, true);
    $up = ['auth' => 2, 'up' => true, 'name' => 'SW', 'serial' => 'S1', 'ver' => 'S124FP-v7.4.4-build0838', 'ip' => '10.0.0.2', 'flag' => '', 'ports' => []];
    $ap = ['serial' => 'A1', 'name' => 'AP', 'state' => 'online', 'session' => true, 'ip' => '10.0.0.3', 'model' => 'FP231G', 'ver' => '', 'clients' => 1];
    file_put_contents(fgt_fabric_file('aa11'), json_encode(['ts' => time(), 'err' => '', 'sw' => [$up], 'ap' => [$ap], 'seen' => ['sw:S1' => 1, 'ap:A1' => 1]]));
    $view = fn(bool $ok) => file_put_contents($fgCache, json_encode(['view' => ['id' => 'aa11', 'name' => 'FW', 'ok' => $ok, 'ts' => time(), 'cpu' => 1, 'mem' => 1]]));
    $view(true);  eq(['gateway' => ['up'], 'switch' => ['up'], 'ap' => ['up']], tick('fortinet'));
    $view(false); eq(['gateway' => ['down'], 'switch' => ['unreach'], 'ap' => ['unreach']], tick('fortinet'));
    $view(true);  eq(['gateway' => ['up'], 'switch' => ['up'], 'ap' => ['up']], tick('fortinet'));
});
test('no alarm storm when the FortiGate check itself is turned off', function () use ($fgCache) {
    $gid = 'g' . substr(sha1('aa11:fgt'), 0, 12);
    mon_update(function ($c) use ($gid) { $c['fab_off'][$gid] = true; return $c; });
    file_put_contents($fgCache, json_encode(['view' => ['id' => 'aa11', 'ok' => false, 'ts' => time()]]));
    eq(['switch' => ['up'], 'ap' => ['up']], tick('fortinet'));
    mon_update(function ($c) { $c['fab_off'] = []; return $c; });
});
$pveSave = fn(string $n, string $ip) => snmph_save(['type' => 'proxmox', 'name' => $n, 'host' => $ip, 'ver' => 'v2c', 'community' => 'x', 'api_id' => 'a@pve!b', 'api_secret' => '12345678-1234-1234-1234-123456789abc']);
$stateOf = fn(string $id) => snmph_dir($id) . '/state.json';
snmph_save_settings(['monitor' => 'all']);
$p1 = $pveSave('pve1', '10.0.1.1');
test('Proxmox VMs stay in Monitoring as Unreachable when the host is down', function () use ($p1, $stateOf) {
    snmph_collect(snmph_hosts()[$p1]);
    eq(['gateway' => ['up'], 'vm' => ['up', 'up', 'up', 'up']], tick('snmphost'));
    // Samme vei som innsamlingen tar når SNMP ikke svarer
    putenv('LINKPORTAL_SNMP_MOCK=0'); putenv('LINKPORTAL_SNMP_MOCK');
    $h = snmph_hosts()[$p1]; $h['host'] = '127.0.0.1'; $h['port'] = 9;
    snmph_collect($h);
    putenv('LINKPORTAL_SNMP_MOCK=1');
    eq(false, snmph_state($p1)['ok'], 'host state');
    eq(false, isset(snmph_view(snmph_hosts()[$p1])['vms']), 'old VM figures are not shown as current');
    eq(['gateway' => ['down'], 'vm' => array_fill(0, 4, 'unreach')], tick('snmphost'));
});

echo "Synology and Proxmox readings\n";
test('a timed-out table does not clear a degraded RAID until 5 readings in a row', function () {
    $old = ['ok' => true, 'syno' => ['status' => true, 'power' => true, 'fan_sys' => true, 'fan_cpu' => true, 'temp' => 40, 'upgrade' => true, 'model' => 'DS1', 'serial' => 's', 'dsm' => '7',
            'raids' => [['name' => 'V1', 'st' => 11, 'free' => 1, 'total' => 2]], 'disks' => [['id' => 'D1', 'st' => 5]]]];
    $blank = $old; $blank['syno'] = ['raids' => [], 'disks' => [['id' => 'D1', 'st' => 0]], 'upgrade' => null, 'model' => ''] + $old['syno'];
    $s = $old;
    for ($i = 1; $i <= 4; $i++) { $s = snmph_hold($blank, $s); eq(3, count(snmph_problems($s)), "reading $i"); eq('DS1', $s['syno']['model']); }
    $s = snmph_hold($blank, $s); eq([], $s['syno']['raids'], 'accepted after 5');
    $ok = $old; $ok['syno']['raids'][0]['st'] = 1; $ok['syno']['disks'][0]['st'] = 1; $ok['syno']['upgrade'] = false;
    eq([], snmph_problems(snmph_hold($ok, $old)), 'a real recovery clears at once');
});
test('two nodes of one cluster are not counted twice', function () use ($p1, $pveSave, $stateOf) {
    $p2 = $pveSave('pve2', '10.0.1.2');
    $node = fn($n) => ['name' => $n, 'online' => true, 'cpu' => 1, 'mem' => 1, 'uptime' => 9, 'updates' => 3, 'zfs' => [], 'pve' => ''];
    $vm = fn($id, $n) => ['id' => $id, 'name' => "vm$id", 'type' => 'qemu', 'node' => $n, 'status' => 'running', 'cpu' => 1, 'mem' => 1, 'maxmem' => 1, 'uptime' => 9];
    $pve = fn($local, $vms) => ['ts' => time(), 'ok' => true, 'vm_seen' => ['1' => 1, '2' => 1, '3' => 1], 'pve_ts' => time(),
        'pve' => ['cluster' => 'c', 'local' => $local, 'version' => '9.1', 'nodes' => [$node('n1'), $node('n2'), $node('n3')], 'vms' => $vms]];
    $set = function ($vms) use ($p1, $p2, $pve, $stateOf) { file_put_contents($stateOf($p1), json_encode($pve('n1', $vms))); file_put_contents($stateOf($p2), json_encode($pve('n2', $vms))); };
    $ids = fn() => cli('$o=[]; foreach (mon_snmp_checks() as $id => $m) if ($m["kind"] === "vm") $o[] = $id; sort($o); echo json_encode($o);');
    $set([$vm(1, 'n1'), $vm(2, 'n2'), $vm(3, 'n3')]);
    $a = snmph_view(snmph_hosts()[$p1]); $b = snmph_view(snmph_hosts()[$p2]);
    eq(3, count($a['vms']) + count($b['vms'])); eq(3, count($a['nodes']) + count($b['nodes']));
    eq(9, $a['updates'] + $b['updates'], 'package updates');
    $before = $ids(); eq(3, count(json_decode($before)));
    $set([$vm(1, 'n2'), $vm(2, 'n2'), $vm(3, 'n3')]);
    eq($before, $ids(), 'a migrated VM keeps its check');
    snmph_delete($p2);
});

echo "Incidents and acknowledgements\n";
mon_update(function ($c) { $c['monitors'] = ['aaaa' => ['type' => 'ping', 'host' => '192.0.2.1', 'name' => 'Cabin', 'src' => 'own', 'port' => 0, 'path' => '/', 'expect' => 'any', 'interval' => 60, 'enabled' => true, 'client' => 'S'],
                                             'bbbb' => ['type' => 'ping', 'host' => '192.0.2.2', 'name' => 'Printer', 'src' => 'own', 'port' => 0, 'path' => '/', 'expect' => 'any', 'interval' => 60, 'enabled' => true, 'client' => 'S']]; return $c; });
$setSt = fn(string $id, string $st, int $since, $ntf = 'down') => patch(data_file('mon-state.json'), function ($s) use ($id, $st, $since, $ntf) { $s[$id] = ['st' => $st, 'since' => $since, 'ntf' => $ntf, 'fails' => 9, 'hist' => [], 'days' => [], 'v' => 2, 'last' => time()]; return $s; });
$ongoing = fn(int $span) => (array)json_decode(cli('$r = inc_build(time() - ' . $span . '); echo json_encode(array_values(array_map(fn($i) => ["m" => array_column($i["members"], "id"), "ack" => $i["ack"] !== null, "start" => $i["start"]], array_filter($r["incidents"], fn($i) => $i["ongoing"]))));'), true);
test('an outage older than the range is still ongoing, also when its event is pruned', function () use ($setSt, $ongoing) {
    patch(data_file('mon-state.json'), fn($s) => []);
    $t = time() - 40 * 86400; $setSt('aaaa', 'down', $t);
    foreach (INC_RANGES as $r => $s) eq([['m' => ['aaaa'], 'ack' => false, 'start' => $t]], $ongoing($s), "$r without event");
    ev_add('mon', [['t' => $t, 'id' => 'aaaa', 'name' => 'Cabin', 'target' => '192.0.2.1', 'st' => 'down', 'prev' => 'up', 'msg' => 'Down', 'maint' => false]]);
    foreach (INC_RANGES as $r => $s) eq([['m' => ['aaaa'], 'ack' => false, 'start' => $t]], $ongoing($s), "$r with event");
});
test('a new outage is not hidden in an acknowledged one', function () use ($setSt, $ongoing) {
    mon_ack_set(['aaaa'], 'closed for the winter', 0);
    patch(data_file('monitors.json'), function ($c) { $c['ack']['aaaa']['t'] = time() - 3600; return $c; });
    $setSt('bbbb', 'down', time() - 60);
    $r = $ongoing(86400); eq(2, count($r)); eq([false, true], array_column($r, 'ack'));
});
test('acknowledgements end on recovery, and notify again when the time runs out', function () use ($setSt) {
    mon_ack_set(['aaaa', 'bbbb'], '', time() + 30 * 86400);
    $setSt('aaaa', 'up', time());
    patch(data_file('monitors.json'), function ($c) { $c['ack']['bbbb']['until'] = time() - 5; return $c; });
    cli('mon_ack_reconcile();');
    eq([], mon_conf()['ack']);
    eq(null, read_json('mon-state.json')['bbbb']['ntf']);
});

echo "Fleet and Overview\n";
test('old FortiGate data is flagged', function () use ($fgCache) {
    foreach ([60 => 'ok', 3600 => 'wn'] as $age => $lvl) {
        file_put_contents($fgCache, json_encode(['view' => ['id' => 'aa11', 'name' => 'FW', 'ok' => true, 'ts' => time() - $age, 'cpu' => 1, 'mem' => 1]]));
        eq($lvl, array_values(array_filter(fleet_rows(), fn($r) => $r['kind'] === 'fortigate'))[0]['level'], "$age s old");
    }
});
test('dead and slow FortiGates do not hold up the Overview', function () {
    $devs = []; for ($i = 0; $i < 30; $i++) $devs[] = ['id' => "d$i", 'name' => "D$i", 'site' => '', 'host' => 'h'];
    for ($i = 0; $i < 10; $i++) file_put_contents(data_file("fgt-cache-d$i.json"), json_encode(['view' => ['id' => "d$i", 'ok' => false, 'ts' => time() - 5]]));
    $n = []; $t = microtime(true);
    $r = fgt_front_views($devs, function ($d) use (&$n) { $n[] = $d['id']; usleep(400000); return ['id' => $d['id'], 'ok' => true, 'ts' => time()]; });
    if (microtime(true) - $t > 4) throw new RuntimeException('too slow');
    eq(array_column($devs, 'id'), array_column($r, 'id'), 'all are shown, in order');
    eq([], array_values(array_intersect($n, ['d0', 'd1', 'd2', 'd3', 'd4', 'd5', 'd6', 'd7', 'd8', 'd9'])), 'recently dead ones are not asked');
});

echo "Watchdog\n";
test('notifies once when a job has stopped, and once when it runs again', function () {
    write_json('monitors.json', []);
    $job = fn(array $iss) => ['t' => time(), 'stale' => false, 'jobs' => [['id' => 'linkportal-snmp.service', 'name' => 'SNMP', 'issues' => $iss]]];
    $sent = []; $send = function ($l) use (&$sent) { $sent[] = $l; }; $t = time();
    $bad = $job([['fail', 'timer is inactive']]);
    status_watch($bad, $send, $t);            eq(0, count($sent), 'not at once');
    status_watch($bad, $send, $t + 301);      eq(1, count($sent));
    status_watch($bad, $send, $t + 900);      eq(1, count($sent), 'only once');
    status_watch($job([]), $send, $t + 960);  eq(2, count($sent), 'recovery');
    status_watch(['t' => $t - 999, 'stale' => true, 'jobs' => []], $send, $t); status_watch(['t' => $t - 999, 'stale' => true, 'jobs' => []], $send, $t + 301);
    eq(3, count($sent), 'the status collector itself');
});

echo "Push, attention list, certificates and off-site backup\n";
require_once "$root/push.php"; require_once "$root/attention.php";
test('push: quiet hours across midnight, urgent comes through, the rest waits', function () {
    $day = fn(string $t) => strtotime('2026-05-04 ' . $t);
    push_save(['enabled' => 1, 'type' => 'ntfy', 'server' => 'https://ntfy.sh', 'topic' => 'abc', 'quiet' => 1, 'from' => '22:00', 'to' => '07:00', 'urgent' => 1]);
    foreach (['21:59' => false, '22:00' => true, '03:00' => true, '06:59' => true, '07:00' => false] as $t => $q) eq($q, push_quiet(null, $day((string)$t)), (string)$t);
    $sent = []; $post = function ($c, $title, $msg, $prio) use (&$sent) { $sent[] = [$title, $msg, $prio]; };
    eq('queued', push_send('A', ['one', 'two'], 'normal', $post, $day('23:00')));
    eq('sent', push_send('B', ['down'], 'high', $post, $day('23:01'))); eq(1, count($sent));
    eq(0, push_flush($post, $day('23:30')), 'still quiet');
    try { push_flush(function () { throw new RuntimeException('no network'); }, $day('07:01')); } catch (RuntimeException $e) { }
    eq(2, push_flush($post, $day('07:02')), 'kept after a failure'); eq(0, push_flush($post, $day('07:03')), 'only once');
    eq(true, str_contains($sent[1][1], '23:00 two') && str_contains($sent[1][1], 'one'));
});
test('push: a stored token never follows to another server, and is never sent over http', function () {
    $b = ['enabled' => 1, 'type' => 'ntfy', 'topic' => 'abc', 'from' => '22:00', 'to' => '07:00'];
    push_save($b + ['server' => 'https://a.example', 'token' => 'tk_secret']); eq('600', mode('push.json'));
    push_save($b + ['server' => 'https://a.example']); eq('tk_secret', push_conf()['token']);
    try { push_save($b + ['server' => 'http://a.example', 'token' => 'tk_x1']); throw new LogicException('no exception'); } catch (RuntimeException $e) { }
    push_save($b + ['server' => 'https://b.example']); eq('', push_conf()['token']);
    push_save(['enabled' => 0] + $b);
    @unlink(data_file('push.json'));
});
test('attention: a monitored outage is listed once, and is silent when acknowledged', function () {
    global $fgCache;
    mon_update(function ($c) { $c['monitors'] = []; $c['ack'] = []; return $c; });
    foreach (['mon-state.json', 'watch-state.json'] as $f) @unlink(data_file($f));
    $view = fn(bool $ok) => file_put_contents($fgCache, json_encode(['view' => ['id' => 'aa11', 'name' => 'FW', 'ok' => $ok, 'ts' => time(), 'cpu' => 1, 'mem' => 1]]));
    $get = fn() => array_values(array_filter((array)json_decode(cli('require_once "attention.php"; @unlink(data_file("tmp/incidents-24h.json")); echo json_encode(attention_list());'), true),
        fn($x) => str_starts_with($x['t'], 'FW')));
    $view(true); tick('fortinet'); eq([], $get(), 'all fine');
    $view(false); tick('fortinet'); tick('fortinet');
    $a = $get(); eq(['FW is down'], array_column($a, 't')); eq('#monitor/incidents', $a[0]['href']);
    mon_ack_set(array_map('strval', array_keys((array)read_json('mon-state.json', []))), 'known', 0);
    eq([], $get(), 'acknowledged');
    mon_update(function ($c) { $c['ack'] = []; $c['settings']['fortinet'] = 'off'; return $c; });
    $n = count(json_decode(cli('echo json_encode(array_keys(array_filter(mon_all(false), fn($m) => $m["type"] === "fortinet")));'), true));
    if (!$n) eq(['Not answering SNMP'], array_column($get(), 's'), 'not monitored: comes from Fleet');
});
test('attention: stopped jobs and a failed off-site copy are listed', function () {
    write_json('watch-state.json', ['linkportal-backup' => ['t' => time(), 'sent' => true, 'txt' => 'Backup: Failed'], 'linkportal-sec' => ['t' => time(), 'sent' => false, 'txt' => 'x: y']]);
    write_json('offsite.json', ['enabled' => true, 'host' => 'nas', 'user' => 'u', 'dir' => 'd', 'phrase' => 'long enough phrase']); write_json('offsite-state.json', ['t' => time(), 'ok' => false, 'msg' => 'refused']);
    $t = array_column(attention_list(), 's', 't');
    eq('Background job: Failed', $t['Backup'] ?? null); eq('refused', $t['Off-site backup failed'] ?? null); eq(false, isset($t['x']));
    foreach (['watch-state.json', 'offsite.json', 'offsite-state.json'] as $f) @unlink(data_file($f));
});
test('certificate pinning: the API key is not sent to a device with another certificate', function () {
    global $root, $dir;
    $port = 0; $srv = null; $log = "$dir/tls.log";
    $start = function (string $name) use (&$srv, &$port, $dir, $log) {
        if ($srv) { proc_terminate($srv, 9); proc_close($srv); }
        if (!is_file("$dir/$name.pem")) {
            $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
            $c = openssl_csr_sign(openssl_csr_new(['commonName' => 'pve'], $k), null, $k, 5);
            openssl_x509_export($c, $x); openssl_pkey_export($k, $y); file_put_contents("$dir/$name.pem", $x . $y);
        }
        file_put_contents($log, '');
        $code = '$c = stream_context_create(["ssl" => ["local_cert" => $argv[1]]]); $s = stream_socket_server("ssl://127.0.0.1:$argv[2]", $n, $e, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $c); fwrite(STDOUT, stream_socket_get_name($s, false) . "\n");
            while (true) { $x = @stream_socket_accept($s, 30); if (!$x) continue; stream_set_timeout($x, 2); $r = (string)@fread($x, 8192); file_put_contents($argv[3], $r, FILE_APPEND); if ($r !== "") { $b = "{\"data\":{\"ok\":1}}"; @fwrite($x, "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($b) . "\r\nConnection: close\r\n\r\n$b"); } fclose($x); }';
        $srv = proc_open([PHP_BINARY, '-r', $code, '--', "$dir/$name.pem", (string)$port, $log], [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $p);
        $port = (int)substr((string)strrchr(trim((string)fgets($p[1])), ':'), 1);
    };
    try {
        $start('one');
        $h = ['id' => 'aa', 'name' => 'pve1', 'host' => '127.0.0.1', 'api_port' => $port, 'api_verify' => false, 'api_id' => 'u@pve!t', 'api_secret' => 'TOPSECRET'];
        eq(['ok' => 1], pve_get($h, '/version')); eq(true, str_contains(file_get_contents($log), 'TOPSECRET'), 'sent the first time');
        $start('two');
        try { pve_get($h, '/version'); throw new LogicException('no exception'); } catch (TlsPinChanged $e) { }
        eq(false, str_contains(file_get_contents($log), 'TOPSECRET'), 'secret sent to the wrong device');
        $new = tls_pins()['pve:aa']['new'];
        $start('one'); try { tls_pin_accept('pve:aa', $new); throw new LogicException('no exception'); } catch (RuntimeException $e) { }
        eq(['ok' => 1], pve_get($h, '/version')); eq([], tls_pins_changed(), 'the old one is back');
        $start('two'); try { pve_get($h, '/version'); } catch (TlsPinChanged $e) { }
        tls_pin_accept('pve:aa', $new); eq(['ok' => 1], pve_get($h, '/version'), 'approved');
    } finally { proc_terminate($srv, 9); proc_close($srv); @unlink(data_file('tls-pins.json')); }
});
test('off-site backup: decrypts and checks the copy, and rejects a wrong passphrase or a damaged file', function () {
    global $dir;
    foreach ([0, 1, 15, 16, 17, 1048575, 1048576, 1048577, 2097152] as $n) {
        file_put_contents("$dir/p", $p = $n ? random_bytes($n) : ''); @unlink("$dir/q"); @unlink("$dir/r");
        fullbk_encrypt("$dir/p", "$dir/q", 'pass phrase 123'); offsite_decrypt("$dir/q", "$dir/r", 'pass phrase 123');
        eq(true, file_get_contents("$dir/r") === $p, "$n bytes");
    }
    $f = fullbk_build('pass phrase 123'); offsite_decrypt($f, "$dir/ok.tar.gz", 'pass phrase 123');
    eq(true, offsite_check("$dir/ok.tar.gz", "$dir/x1") > 1);
    $bad = function (string $file, string $pass, string $n) use ($dir) {
        try { @unlink("$dir/b$n.tar.gz"); offsite_decrypt($file, "$dir/b$n.tar.gz", $pass); offsite_check("$dir/b$n.tar.gz", "$dir/y$n"); } catch (RuntimeException $e) { return; }
        throw new LogicException("accepted: $n");
    };
    $bad($f, 'another phrase', '1');
    $d = file_get_contents($f); file_put_contents("$dir/cut", substr($d, 0, 16 * intdiv(strlen($d), 32))); $bad("$dir/cut", 'pass phrase 123', '2');
});
test('off-site backup: only our own finished files are ever cleaned up', function () {
    foreach (['linkportal-backup-20260101-010101-abcdef.tar.gz.enc' => 1, 'linkportal-backup-20260101-010101-abcdef.tar.gz' => 0, 'x-linkportal-backup-20260101-010101-abcdef.tar.gz.enc' => 0, 'photo.jpg' => 0] as $f => $ok) eq($ok, preg_match(OFFSITE_RE, $f), $f);
    foreach (['/a/../b', '-x', "a\"b", "a\nb"] as $d) { try { offsite_save(['host' => 'nas', 'user' => 'u', 'dir' => $d]); throw new LogicException("accepted: $d"); } catch (RuntimeException $e) { } }
    try { offsite_save(['enabled' => 1, 'host' => 'nas', 'user' => 'u', 'dir' => 'd']); throw new LogicException('accepted without a passphrase'); } catch (RuntimeException $e) { }
    offsite_save(['host' => 'nas', 'user' => 'u', 'dir' => 'd', 'pass' => 'pw']); offsite_save(['host' => 'other', 'user' => 'u', 'dir' => 'd']);
    eq('', offsite_conf()['pass'], 'password follows to another server'); eq('600', mode('offsite.json'));
    @unlink(data_file('offsite.json'));
});

echo "Web services\n";
require_once "$root/webcheck.php"; require_once "$root/agents.php";
test('web services: certificate rules', function () {
    $now = 1800000000; $d = 86400;
    $c = fn(array $x = []) => $x + ['validFrom_time_t' => $now - 30 * $d, 'validTo_time_t' => $now + 60 * $d, 'subject' => ['CN' => 'a.example'], 'issuer' => ['CN' => 'CA'],
        'extensions' => ['subjectAltName' => 'DNS:a.example, DNS:*.b.example, IP Address:192.0.2.1'], 'signatureTypeSN' => 'RSA-SHA256', 'key_type' => OPENSSL_KEYTYPE_RSA, 'key_bits' => 2048];
    $on = fn(array $cert, string $host = 'a.example', bool $int = false, int $v = 0) => array_map(fn($f) => $f[0], array_filter(webc_cert($cert, $host, $int, $v, $now)));
    eq([], $on($c())); eq([], $on($c(), 'x.b.example')); eq([], $on($c(), '192.0.2.1'));
    eq(['cert-name' => 'high'], $on($c(), 'x.y.b.example')); eq(['cert-name' => 'low'], $on($c(), 'nas.local', true));
    eq(['cert-expired' => 'high'], $on($c(['validTo_time_t' => $now - 1]), 'a.example', false, 10));
    eq(['cert-expiring' => 'medium'], $on($c(['validFrom_time_t' => $now - 77 * $d, 'validTo_time_t' => $now + 13 * $d])));
    eq([], $on($c(['validFrom_time_t' => $now - 3 * $d, 'validTo_time_t' => $now + 3 * $d])), 'a six-day certificate halfway');
    eq(['cert-trust' => 'medium'], $on($c(), 'a.example', false, 20));
    eq(['cert-trust' => 'medium'], $on($c(['issuer' => ['CN' => 'a.example']]), 'other', false, 18), 'self-signed is one finding, not two');
    eq(['cert-weak' => 'medium'], $on($c(['key_bits' => 1024]), 'a.example', false, 66)); eq(['cert-weak' => 'medium'], $on($c(['signatureTypeSN' => 'ecdsa-with-SHA1'])));
});
test('web services: header rules', function () {
    $on = fn(array $h, bool $s = true) => array_keys(array_filter(webc_headers($h, $s)));
    $ok = ['x-content-type-options' => ['nosniff'], 'content-security-policy' => ["default-src 'self'; frame-ancestors 'none'"]];
    eq([], $on($ok + ['server' => ['nginx'], 'set-cookie' => ['sid=1; Secure; HttpOnly', 'XSRF-TOKEN=1; secure', 'lang=no; Secure']]));
    eq(['headers'], $on([])); eq(['cookies'], $on($ok + ['set-cookie' => ['lang=no']])); eq(['cookies'], $on($ok + ['set-cookie' => ['PHPSESSID=1; Path=/']], false)); eq(['version'], $on($ok + ['server' => ['nginx/1.24.0']]));
    eq('https://a/x/z', webc_abs('https://a/x/y', 'z')); eq('https://a:8443/z', webc_abs('https://a:8443/x/', '/z')); eq('https://b/', webc_abs('https://a/', '//b/')); eq('https://a/z', webc_abs('https://a', 'z'));
});
test('web services: quantum-safe key exchange is read from the answer', function () {
    $hrr = function (int $group, int $cipher = 0x1302, bool $v13 = true): string {
        $e = pack('nnn', 51, 2, $group) . ($v13 ? pack('nnn', 43, 2, 0x0304) : '');
        $b = "\3\3" . str_repeat('R', 32) . "\x20" . str_repeat('S', 32) . pack('n', $cipher) . "\0" . pack('n', strlen($e)) . $e;
        return "\x16\3\3" . pack('n', strlen($b) + 4) . "\2" . substr(pack('N', strlen($b)), 1) . $b;
    };
    eq(['group' => 0x11EC, 'cipher' => 0x1301], pqc_answer($hrr(0x11EC, 0x1301))); eq(false, pqc_answer($hrr(0x11EC, 0x1301, false)), 'not TLS 1.3');
    eq(false, pqc_answer("\x15\3\3\0\2\2\x28")); eq(false, pqc_answer('')); eq(null, pqc_answer('HTTP/1.1 400 Bad Request' . str_repeat(' ', 60))); eq(null, pqc_answer(substr($hrr(0x11EC), 0, -3)), 'cut off');
    $q = fn(string $g, string $pq, string $c = 'AES-256-GCM', bool $v = true) => ['tls13' => $v, 'group' => $g, 'pq' => $pq, 'cipher' => $c];
    eq(['ready', 'partial', 'no', 'no'], array_map('pqc_state', [$q('X25519MLKEM768', 'X25519MLKEM768'), $q('X25519', 'X25519MLKEM768'), $q('X25519', ''), $q('', '', '', false)]));
    eq(false, pqc_finding($q('X25519MLKEM768', 'X25519MLKEM768', 'AES-128-GCM')), '128 bits is information, not a finding');
    eq('low', pqc_finding($q('X25519', ''))[0]); eq(true, str_contains(pqc_finding($q('', '', '', false))[2], 'TLS 1.3: Not offered'));
});
test('web services: a real TLS 1.3 server answers the question about key exchange', function () {
    global $dir;
    $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); $c = openssl_csr_sign(openssl_csr_new(['commonName' => 'localhost'], $k), null, $k, 5);
    openssl_x509_export($c, $x); openssl_pkey_export($k, $y); file_put_contents("$dir/pqc.pem", $x . $y);
    $code = '$c = stream_context_create(["ssl" => ["local_cert" => $argv[1]]]); $s = stream_socket_server("ssl://127.0.0.1:0", $n, $e, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $c); fwrite(STDOUT, stream_socket_get_name($s, false) . "\n"); while (true) { $x = @stream_socket_accept($s, 30); if ($x) fclose($x); }';
    $srv = proc_open([PHP_BINARY, '-r', $code, '--', "$dir/pqc.pem"], [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $p);
    try {
        $t = webc_target(['id' => 'x', 'title' => 'x', 'url' => 'https://' . trim((string)fgets($p[1])) . '/']);
        $q = pqc_probe($t, 'TLS 1.3');
        eq(true, $q !== null && $q['tls13'] && str_contains($q['cipher'], 'AES')); eq(OPENSSL_VERSION_NUMBER >= 0x30500000 ? 'ready' : 'no', pqc_state($q));
    } finally { proc_terminate($srv, 9); proc_close($srv); }
});
test('web services: the server type is read from headers, CDN first', function () {
    $d = function (array $h) { $r = webs_from_headers(array_map(fn($x) => [$x], $h)); return $r ? trim("{$r['id']} {$r['ver']} {$r['os']} {$r['openssl']}") : null; };
    foreach (['nginx/1.24.0 (Ubuntu)' => 'nginx 1.24.0 Ubuntu', 'nginx' => 'nginx', 'Apache/2.4.58 (Ubuntu) OpenSSL/3.0.13' => 'apache 2.4.58 Ubuntu 3.0.13', 'Apache' => 'apache', 'Apache-Coyote/1.1' => 'java', 'Microsoft-IIS/10.0' => 'iis 10.0',
              'Microsoft-HTTPAPI/2.0' => 'iis', 'Kestrel' => 'kestrel', 'Caddy' => 'caddy', 'pve-api-daemon/3.0' => 'proxmox', 'cloudflare' => 'cloudflare', 'awselb/2.0' => 'alb', 'ApacheX' => null, 'gunicorn' => null] as $s => $w) eq($w, preg_replace('/  +/', ' ', $d(['server' => $s]) ?? '') ?: null, $s);
    eq('cloudflare', $d(['server' => 'nginx/1.24.0', 'cf-ray' => 'x'])); eq('iis', $d(['x-powered-by' => 'ASP.NET'])); eq('nginx', $d(['server' => 'nginx', 'x-powered-by' => 'ASP.NET'])); eq(null, $d([]));
});
test('web services: the agent decides which server ends TLS, and which OpenSSL it has', function () {
    $mk = function (string $id, string $ip, string $proc, array $pk, array $meta = []) {
        agents_update(function ($c) use ($id) { $c['agents'][$id] = ['name' => '', 'hostname' => $id]; return $c; });
        agent_save_data($id, ['report' => ['meta' => $meta + ['hostname' => "h-$id", 'ips' => "$ip/24,fe80::1", 'os_id' => 'ubuntu', 'os_name' => 'Ubuntu 24.04'], 'ports' => [['proto' => 'tcp', 'address' => '127.0.0.1', 'port' => '443', 'process' => 'caddy'], ['proto' => 'tcp', 'address' => '0.0.0.0', 'port' => '443', 'process' => $proc]], 'packages' => $pk]]);
    };
    $ossl = fn(string $v) => [['name' => 'libssl3t64', 'version' => $v]];
    $mk('aaaaaaaaaaa1', '10.9.0.1', 'haproxy', $ossl('3.0.13-0ubuntu3.4')); $mk('aaaaaaaaaaa2', '10.9.0.2', 'docker-proxy', $ossl('3.5.5-1')); $mk('aaaaaaaaaaa3', '10.9.0.3', 'nginx', []); $mk('aaaaaaaaaaa4', '10.9.0.3', 'apache2', []);
    $mk('aaaaaaaaaaa5', '10.9.0.5', 'System', [], ['os_id' => 'windows', 'os_family' => 'windows', 'os_name' => 'Windows Server 2022', 'os_build' => '20348']);
    $g = fn(string $ip, array $h = []) => webs_detect(['host' => $ip, 'port' => 443], $h);
    $r = $g('10.9.0.1', ['server' => ['nginx/1.26.0']]); eq(['haproxy', '3.0.13', 'agent'], [$r['id'], $r['openssl'], $r['how']], 'the process on the port, not what is behind it');
    $r = $g('10.9.0.2', ['server' => ['nginx/1.24.0']]); eq(['nginx', '', 'header'], [$r['id'], $r['openssl'], $r['how']], 'a container has its own OpenSSL');
    eq('', $g('10.9.0.3')['id'], 'two machines with the same address'); $r = $g('10.9.0.5'); eq(['iis', 20348], [$r['id'], $r['build']]);
    agents_update(function ($c) { $c['agents'] = []; return $c; });
});
test('web services: advice fits the server and what is missing', function () {
    $no = ['tls13' => true, 'group' => 'X25519', 'pq' => '', 'cipher' => 'AES-256-GCM']; $part = ['pq' => 'X25519MLKEM768'] + $no; $old = ['tls13' => false, 'group' => ''] + $no;
    $s = fn(string $id, array $x = []) => webs_effective($x + ['id' => $id, 'how' => 'header'], '-');
    $has = fn(array $srv, array $q, string $t) => str_contains(webs_guide_text($srv, $q), $t);
    eq(true, $has($s('nginx', ['ver' => '1.24.0', 'os' => 'Ubuntu']), $no, 'suggests Ubuntu 24.04')); eq(false, $has($s('nginx', ['ver' => '1.24.0', 'os' => 'Ubuntu']), $no, 'ssl_ecdh_curve'), 'no setting helps on an old OpenSSL');
    eq(true, $has($s('nginx', ['openssl' => '3.5.5']), $no, 'ssl_ecdh_curve X25519MLKEM768')); eq(true, $has($s('nginx', ['openssl' => '3.5.5']), $no, 'not been restarted'));
    eq(false, $has($s('nginx'), $part, 'nginx -V'), 'partial: the library is fine'); eq(true, $has($s('apache'), $old, 'SSLProtocol')); eq(false, $has($s('apache'), $no, 'SSLProtocol'));
    eq(true, $has($s('iis', ['build' => 20348]), $no, 'Windows Server 2025 is required')); eq(false, $has($s('iis', ['build' => 20348]), $no, 'Enable-TlsEccCurve')); eq(true, $has($s('iis', ['build' => 26100]), $no, 'Enable-TlsEccCurve'));
    eq(true, $has($s('fortigate', ['ver' => '7.4.8']), $no, 'FortiOS 7.4.8 does not support it')); eq(true, $has($s('fortigate', ['ver' => '7.6.10']), $no, 'FortiOS 7.6.10 supports it'));
    foreach (array_merge(array_keys(WEBS_TYPES), ['']) as $id) foreach ([$no, $part, $old] as $q) { $g = webs_guide($s($id), $q); eq(true, count($g['steps']) > 0, "steps for $id"); eq(true, strlen(webs_guide_text($s($id), $q)) > 60, $id); }
});
test('web services: findings follow the service – kept when it is away, resolved when fixed, gone when deselected', function () {
    $links = [['id' => 'w1', 'title' => 'Web', 'url' => 'https://127.0.0.1:1/x', 'client' => 'Oslo'], ['id' => 'w2', 'title' => 'Same', 'url' => 'https://127.0.0.1:1/y'], ['id' => 'w3', 'title' => 'SSH', 'url' => 'ssh://127.0.0.1']];
    write_json('links.json', ['links' => $links]);
    webc_save(['w1', 'w2', 'w3', 'nope']); eq(['w1', 'w2'], webc_selected()); eq(1, count(webc_targets()));
    $ref = 'https:127.0.0.1:1'; $f = ['ts' => time(), 'ok' => true, 'f' => ['hsts' => ['low', 'No HSTS', 'd', 'x'], 'plain' => false]];
    $set = function (array $r) use ($ref) { update_json(WEBC_FILE, function ($d) use ($ref, $r) { $d['targets'][$ref] = $r; return $d; }); sec_sync('web', null, true); };
    $st = fn() => array_values(array_map(fn($x) => $x['title'] . ' ' . $x['status'], array_filter(sec_findings(['status' => 'all']), fn($x) => $x['src'] === 'web')));
    $set($f); eq(['No HSTS: Web open'], $st());
    eq('1 checked, 1 not reached', webc_run(true)); sec_sync('web', null, true); eq(['No HSTS: Web open'], $st(), 'kept while not reached'); eq('fresh', webc_run(), 'not tried again before tomorrow');
    $set(['f' => ['hsts' => false]] + $f); eq(['No HSTS: Web resolved'], $st());
    webc_save([]); eq([], $st()); eq([], array_filter(sec_assets(true), fn($a) => isset($a['links']['web']))); eq([], webc_state()['targets']);
    @unlink(data_file('links.json')); @unlink(data_file(WEBC_FILE));
});

echo "Automatic updates\n";
test('automatic updates: apt settings, sources, reboot and whether it runs', function () {
    $now = 1800000000;
    $au = function (array $kv, string $tool = 'unattended-upgrades') use ($now) {
        $raw = "LPAGENT 15\n@meta\nhostname=a\n@auto\ntool\t$tool\n";
        foreach ($kv as $k => $v) foreach ((array)$v as $x) $raw .= "$k\t$x\n";
        return agent_auto(agent_parse_report($raw), $now);
    };
    eq(null, agent_auto(agent_parse_report("LPAGENT 14\n@meta\nhostname=a\n"), $now), 'older agents');
    $ok = ['installed' => 1, 'enable' => 1, 'every' => 1, 'origin' => ['Ubuntu:noble', 'Ubuntu:noble-security', 'UbuntuESM:noble-infra-security'], 'timer' => 'apt-daily-upgrade.timer', 'timer_enabled' => 'enabled', 'timer_active' => 'active', 'last_run' => $now - 3600];
    $a = $au($ok); eq(['on', 'Security updates only', 'Every day', 'no', 'no reboot', []], [$a['state'], $a['what'], $a['when'], $a['reboot'], $a['reboot_short'], $a['why']]);
    foreach ([['enable' => 0], ['every' => 0], ['installed' => 0], ['timer_enabled' => 'disabled'], ['timer_active' => 'inactive'], ['origin' => []]] as $x) eq('off', $au($x + $ok)['state'], json_encode($x));
    eq('warn', $au(['last_run' => $now - 5 * 86400] + $ok)['state']); eq('warn', $au(['error' => 'x'] + $ok)['state']); eq('warn', $au(['origin' => 'Ubuntu:noble-updates'] + $ok)['state']);
    eq('on', $au(['last_run' => $now - 8 * 86400, 'every' => 7] + $ok)['state'], 'weekly'); eq('on', $au(array_diff_key($ok, ['last_run' => 1]))['state'], 'just turned on');
    $a = $au(['reboot' => 'true', 'reboot_time' => '03:30', 'reboot_users' => 'false'] + $ok); eq(['yes', 'reboots 03:30', 'Yes, at 03:30 when an update needs it, but not while someone is logged in.'], [$a['reboot'], $a['reboot_short'], $a['reboot_text']]);
    eq('reboots itself', $au(['reboot' => '1'] + $ok)['reboot_short']); eq('no', $au(['reboot' => 'false', 'reboot_time' => '03:30'] + $ok)['reboot']); eq('', $au(['reboot' => 'true', 'enable' => 0] + $ok)['reboot_short'], 'off never reboots');
    eq([true, true, []], auto_origins(['origin=Debian,codename=bookworm,label=Debian', 'origin=Debian,codename=bookworm,label=Debian-Security']));
    eq([false, true, ['Docker']], auto_origins(['o=Docker,a=stable', 'Ubuntu:noble-updates'])); eq([true, true, []], auto_origins(['origin=*']));
    // dnf
    $d = ['installed' => 1, 'apply' => 'yes', 'type' => 'security', 'reboot' => 'when-needed', 'timer' => 'dnf-automatic.timer', 'timer_active' => 'active', 'triggered' => $now - 3600];
    $a = $au($d, 'dnf-automatic'); eq(['on', 'Security updates only', 'yes'], [$a['state'], $a['what'], $a['reboot']]);
    eq('notify', $au(['apply' => 'no'] + $d, 'dnf-automatic')['state']); eq('off', $au(array_diff_key($d, ['timer' => 1]), 'dnf-automatic')['state']);
});
test('automatic updates: Windows policy, MDM and the machine itself', function () {
    $now = 1800000000;
    $w = function (array $kv) use ($now) { $raw = "LPAGENT 15\n@meta\nhostname=a\n@auto\ntool\twindows-update\n"; foreach ($kv as $k => $v) $raw .= "$k\t$v\n"; return agent_auto(agent_parse_report($raw), $now); };
    foreach ([['NoAutoUpdate' => 1], ['service' => 'Disabled'], ['level' => 1], ['MDM.AllowAutoUpdate' => 5]] as $x) eq('off', $w($x)['state'], json_encode($x));
    foreach ([['AUOptions' => 2], ['AUOptions' => 3], ['AUOptions' => 7], ['server' => 1, 'level' => 3], ['MDM.AllowAutoUpdate' => 0]] as $x) { $a = $w($x); eq(['notify', 'no'], [$a['state'], $a['reboot']], json_encode($x)); }
    eq('unknown', $w(['server' => 1, 'level' => 0])['state'], 'does not guess on servers'); eq('on', $w(['server' => 0, 'level' => 0])['state']);
    $a = $w(['AUOptions' => 4, 'ScheduledInstallDay' => 1, 'ScheduledInstallTime' => 3, 'UseWUServer' => 1, 'WUServer' => 'http://w:8530']);
    eq(['on', 'Sunday at 03:00 · set by policy', 'yes'], [$a['state'], $a['when'], $a['reboot']]); eq(true, str_contains($a['what_list'][0], 'http://w:8530'));
    eq('cond', $w(['AUOptions' => 4, 'NoAutoRebootWithLoggedOnUsers' => 1])['reboot']);
    $a = $w(['level' => 4, 'UX.ActiveHoursStart' => 8, 'UX.ActiveHoursEnd' => 17]); eq(true, str_contains($a['reboot_text'], '08:00–17:00'));
    eq('warn', $w(['level' => 4, 'UX.PauseUpdatesExpiryTime' => gmdate('Y-m-d\TH:i:s\Z', $now + 86400)])['state']);
});
test('automatic updates: the Linux agent reads the apt history and ini files', function () use ($root) {
    $sh = file_get_contents("$root/agent/linkportal-agent.sh"); $f = tempnam(sys_get_temp_dir(), 'lp');
    file_put_contents($f, "Start-Date: 2026-12-01  06:00:00\nCommandline: /usr/bin/unattended-upgrade\nUpgrade: a:amd64 (1, 2), b:amd64 (1, 2)\n\nStart-Date: 2026-12-01  06:01:00\nCommandline: /usr/bin/unattended-upgrade\nUpgrade: b:amd64 (2, 3)\nInstall: c:amd64 (1, automatic)\n\nStart-Date: 2026-12-02  10:00:00\nCommandline: apt-get install unattended-upgrades\nInstall: unattended-upgrades:amd64 (2)\n");
    eq(1, preg_match("/history\.log; \} 2>\/dev\/null \| (awk '.*?')/s", $sh, $m)); eq("2026-12-01 06:01:00\t3\ta, b, c", trim((string)shell_exec($m[1] . ' ' . escapeshellarg($f))));
    file_put_contents($f, "[commands]\n# apply_updates = yes\napply_updates = no \n[email]\napply_updates = yes\n"); eq(1, preg_match('/\nini_val\(\).*?\n\}\n/s', $sh, $m));
    eq('no', trim((string)shell_exec('bash -c ' . escapeshellarg($m[0] . 'ini_val "$1" commands apply_updates') . ' x ' . escapeshellarg($f)))); unlink($f);
});

echo "Server health, containers, changes and actions\n";
test('health: parsing, thresholds and the disk forecast', function () {
    $G = 1 << 20; $id = str_repeat('a', 12);
    eq(null, health_parse("version=15\nboot=1\n"), 'older agents');
    $h = health_parse("load=0.5,9.0,4\nmem=50,8000,0\ndisk=/|" . 100 * $G . '|' . 92 * $G . "|10\ndisk=/big|" . 4000 * $G . '|' . 3700 * $G . "|1\ndisk=/i|" . 100 * $G . "|1|98\ndisk=x|0|0|0\nfailed=a.service,b.service\ncbad=web|unhealthy\ncbad=job|restarting\nctr=1,3\n");
    eq([3, ['a.service', 'b.service'], [1, 3]], [count($h['disks']), $h['failed'], $h['ctr']]);
    $p = array_column(health_problems(['id' => $id, 'mute' => ['svc:a.service' => 1]], ['h' => $h], ['full' => [], 'mem' => false, 'cpu' => true]), null, 'k');
    eq(['disk:/', 'inode:/i', 'svc:a.service', 'svc:b.service', 'ctr:web', 'ctr:job', 'cpu'], array_keys($p)); eq(['wn', 'dn', true, false, 'dn'], [$p['disk:/']['l'], $p['inode:/i']['l'], $p['svc:a.service']['mute'], $p['svc:b.service']['mute'], $p['ctr:job']['l']]);
    $days = fn(callable $f, int $n = 10, int $sz = 100) => array_combine(array_map(fn($i) => date('Y-m-d', strtotime("2026-03-01 +$i day")), range(0, $n - 1)), array_map(fn($i) => ['/' => [(int)($f($i) * $G), $sz * $G]], range(0, $n - 1)));
    eq(20.0, round(health_forecast($days(fn($i) => 71 + $i), '/', 100 * $G), 1)); eq(null, health_forecast($days(fn($i) => 80), '/', 100 * $G), 'not growing'); eq(null, health_forecast($days(fn($i) => 80 - $i), '/', 100 * $G), 'shrinking');
    eq(null, health_forecast($days(fn($i) => 50 + $i, 3), '/', 100 * $G), 'too few days'); eq(16.0, round(health_forecast($days(fn($i) => $i < 5 ? 92 : 75 + $i), '/', 100 * $G), 1), 'starts again after a clean-up');
    eq('9.6 GB', health_size(9.6 * $G)); eq('2 TB', health_size(2048 * $G));
});
test('health: one notification per problem, worse and solved', function () {
    [$id] = agent_enroll(agents_enroll_key(), ['hostname' => 'h1', 'os_family' => 'linux'], '192.0.2.5'); $a = agents_conf()['agents'][$id]; $G = 1 << 20; $now = time(); $got = [];
    $hb = fn(int $pct, string $failed = '') => agent_contact_save($a, "version=16\nboot=5\nload=0,0,2\nmem=10,1000,0\ndisk=/|" . 100 * $G . '|' . $pct * $G . "|1\nfailed=$failed\nactions=1\n", '192.0.2.5');
    $tick = function (int $t) use (&$got) { $got = []; health_tick($t, function ($l) use (&$got) { $got = $l; }); return count($got); };
    $hb(92, 'x.service'); eq(0, $tick($now)); eq([], health_active()); eq(0, $tick($now + 120), 'waits five minutes'); eq(2, $tick($now + 301)); eq(2, count(health_active())); eq(0, $tick($now + 360), 'only once');
    $hb(98, 'x.service'); eq(1, $tick($now + 400), 'worse'); eq(true, str_contains($got[0], '🔴'));
    require_once dirname(__DIR__) . '/attention.php'; eq(true, in_array('h1', array_column(attention_list(), 't'), true));
    health_mute($id, 'disk:/', true); $hb(98); eq(0, $tick($now + 420)); eq(0, $tick($now + 500)); patch(data_file("agents/$id.contact.json"), fn($c) => ['t' => $now + 1100] + $c); eq(1, $tick($now + 1100), 'service solved, ignored disk is silent'); eq(true, str_contains($got[0], 'x.service')); eq([], health_active());
    $e = array_column(chg_list($id), 'm'); eq(['Service x.service is no longer failed'], array_values(array_filter($e, fn($m) => str_contains($m, 'no longer')))); agent_delete($id); eq([], glob(data_file("agents/$id.*")));
});
test('changes: the difference between two reports', function () {
    $r = fn(string $x) => agent_parse_report("LPAGENT 16\n@meta\nhostname=a\nos_family=linux\nagent_version=16\n$x");
    $a = $r("kernel=1\n@packages\nssl\t1\nold\t1\n@ports\ntcp\t127.0.0.1\t5432\tpg\ntcp\t0.0.0.0\t22\tsshd\ntcp\t0.0.0.0\t60000\tx\n@users\nroot\t1\t1\t\nper\t0\t1\t\n@checks\nfirewall\tpass\tok\n@containers\nweb\tnginx:1\trunning\t\t0\t\t0\t\t\t\t\taaa\n");
    $b = $r("kernel=2\n@packages\nssl\t2\nnew\t1\n@ports\ntcp\t0.0.0.0\t5432\tpg\ntcp\t0.0.0.0\t60001\ty\n@users\nroot\t1\t1\t\nper\t1\t1\t\n@checks\nfirewall\tfail\tno\n@containers\nweb\tnginx:1\texited\t\t0\t\t1\t\t\t\t\tbbb\n");
    eq([], chg_diff($a, $a)); $m = array_column(chg_diff($a, $b), 1);
    foreach (['Kernel: 1 → 2', 'Updated ssl 1 → 2', 'Installed new 1', 'Removed old 1', 'Port 5432/tcp can now be reached from the network (pg)', 'Port 22/tcp closed (sshd)', 'User per got administrator rights', 'Host firewall is no longer OK: no', 'Container web got a new version of nginx:1', 'Container web stopped (exited, exit code 1)'] as $x) eq(true, in_array($x, $m, true), $x);
    eq(10, count($m), 'dynamic ports are left out'); $e = $r("kernel=2\n"); eq(['Kernel: 1 → 2', 'Container web removed'], array_column(chg_diff($a, $e), 1), 'an empty list is not «everything removed»');
});
test('containers: image names, registries and newer versions', function () {
    eq(['docker.io', 'library/nginx', 'latest'], img_ref('nginx')); eq(['docker.io', 'a/b', '1'], img_ref('a/b:1')); eq(['ghcr.io', 'x/y', 'v2'], img_ref('ghcr.io/x/y:v2')); eq(['reg.lan:5000', 'app', '2'], img_ref('reg.lan:5000/app:2'));
    foreach (['nginx@sha256:' . str_repeat('a', 64), str_repeat('a', 64), '', 'a b', '../etc:1', "x\r\ny"] as $x) eq(null, img_ref($x), $x);
    foreach (['reg.lan:5000', '127.0.0.1', 'localhost'] as $x) { try { img_remote($x, 'a', 'b'); throw new LogicException("asked $x"); } catch (RuntimeException $e) { eq(true, str_contains($e->getMessage(), 'not checked')); } }
});
test('actions: off until the machine allows it, once, and with a time limit', function () {
    [$id] = agent_enroll(agents_enroll_key(), ['hostname' => 'h2', 'os_family' => 'linux'], '192.0.2.6'); $a = agents_conf()['agents'][$id];
    $no = function (callable $f, string $has) { try { $f(); } catch (RuntimeException $e) { eq(true, str_contains($e->getMessage(), $has), $e->getMessage()); return; } throw new LogicException("accepted: $has"); };
    agent_contact_save($a, "version=16\nboot=1\nactions=0\n", ''); $no(fn() => act_order($id, 'security', '', 'x'), 'not turned on');
    agent_contact_save($a, "version=16\nboot=1\nactions=1\n", ''); $no(fn() => act_order($id, 'shell', 'id', 'x'), 'Unknown action'); foreach (['', '25:00', '3:00', 'now;id', '03:00 '. "\n-x"] as $t) $no(fn() => act_order($id, 'reboot', $t, 'x'), 'HH:MM');
    eq('', act_line($id)); $x = act_order($id, 'reboot', '03:00', 'x'); $no(fn() => act_order($id, 'security', '', 'x'), 'already under way');
    require_once dirname(__DIR__) . '/agent_pull.php'; eq("{$x['id']} reboot 03:00 {$x['exp']}", act_line($id)); eq(1, preg_match("/^LPC1 {$x['id']} reboot 03:00 \d{10} [a-f0-9]{64}\n$/", act_pull_body($id, str_repeat('b', 64))));
    act_ack($a, str_repeat('0', 16) . ' ok ' . time() . ' other'); eq('sent', act_get($id)['state'], 'another id is ignored'); eq('expired', act_get($id, time() + 1000)['state']);
    agent_contact_save($a, "version=16\nboot=1\nactions=1\nact={$x['id']} ok " . time() . " restart booked\n", ''); eq(['ok', 'restart booked', ''], [act_get($id)['state'], act_get($id)['msg'], act_line($id)]);
    eq('Restart at 03:00: restart booked', chg_list($id, 'act')[0]['m']); agent_delete($id);
});

echo "Agents the portal connects to\n";
require_once "$root/agent_pull.php";
test('agent pull: adding, addresses and the install file', function () {
    foreach (['https://a.no', 'a b', '', '-a.no', 'a..no', '12345'] as $h) { try { pull_clean_host($h); throw new LogicException("accepted: $h"); } catch (RuntimeException) { } }
    eq(['srv.example.no', '192.0.2.1', '2001:db8::1'], array_map('pull_clean_host', ['SRV.example.no', '192.0.2.1', '[2001:db8::1]']));
    $in = ['name' => "Kåre's $(id) `x`", 'os' => 'linux', 'host' => '192.0.2.1', 'port' => '28443', 'allow' => '198.51.100.7, 10.0.0.0/8'];
    $id = pull_add($in); $a = agents_conf()['agents'][$id];
    eq('600', mode('agents.json')); eq(28443, $a['pull']['lport']);
    try { pull_add($in); throw new LogicException('same address and port twice'); } catch (RuntimeException) { }
    foreach (['linux' => 'sh', 'windows' => 'ps1'] as $os => $ext) {
        [$f, $b] = pull_installer(['os_family' => $os] + $a);
        eq(1, preg_match('/^linkportal-agent-[a-z0-9-]+\.' . $ext . '$/', $f), $f); eq(true, str_contains($b, $a['pull']['secret'])); eq(false, str_contains($b, '$(id)'));
        eq(true, str_contains($b, substr(base64_encode(file_get_contents(dirname(__DIR__) . '/agent/linkportal-agent.' . $ext)), 0, 100)));
    }
    eq(true, pull_file_open($a)); write_json(pull_state_file($id), ['ok' => 1]); eq(false, pull_file_open($a), 'the key is not handed out again after the first answer');
    pull_renew($id, ['lport' => '9000', 'allow' => '']); $n = agents_conf()['agents'][$id];
    eq([true, true, 9000, '192.0.2.1'], [pull_file_open($n), $n['pull']['secret'] !== $a['pull']['secret'], $n['pull']['lport'], $n['pull']['host']]);
    // En vanlig agent med samme vertsnavn får sin egen id, og kan ikke overta denne
    agents_update(function ($d) use ($id) { $d['agents'][$id]['hostname'] = 'same'; return $d; });
    [$p] = agent_enroll(agents_enroll_key(), ['hostname' => 'same', 'os_family' => 'linux'], '192.0.2.9');
    eq(true, $p !== $id); eq(null, agents_conf()['agents'][$p]['pull'] ?? null); agent_delete($p); agent_delete($id); eq([], agents_conf()['agents']);
});
test('agent pull: the portal and the real Linux listener understand each other', function () use ($root) {
    foreach (['bash', 'openssl', 'gzip', 'awk'] as $c) if (trim((string)shell_exec("command -v $c")) === '') { echo "        (skipped: no $c)\n"; return; }
    $sh = file_get_contents("$root/agent/linkportal-agent.sh");
    eq(1, preg_match("/serve\.new\" <<'EOF'\n(.*?)\nEOF\n/s", $sh, $m)); $dir = sys_get_temp_dir() . '/lp-pull-' . bin2hex(random_bytes(4));
    foreach (['', '/keys', '/out', '/spool'] as $x) mkdir($dir . $x, 0700);
    file_put_contents("$dir/serve", $m[1]);
    eq(1, preg_match('/\npull_key\(\).*?\n(?=last_run\(\))/s', $sh, $fn));
    $srv = stream_socket_server('tcp://127.0.0.1:0'); $port = (int)substr(strrchr(stream_socket_get_name($srv, false), ':'), 1); fclose($srv);
    $id = pull_add(['name' => 'x', 'os' => 'linux', 'host' => '127.0.0.1', 'port' => $port]); $a = agents_conf()['agents'][$id];
    // Nøkler og innhold lages av agentens egne funksjoner (uten root: «install» byttes med cp)
    $rep = "LPAGENT 14\n@meta\nhostname=srv\nos_family=linux\nips=10.0.0.5/24\n@packages\n" . str_repeat("pæk\t1\n", 5000);
    file_put_contents("$dir/rep", $rep); file_put_contents("$dir/st", "version=14\nboot=5\nlast_run=7\ntransport=portal\nsign=none\n");
    file_put_contents("$dir/mk", "set -uo pipefail\ninstall() { cp \"\${@: -2:1}\" \"\${@: -1}\"; }\nPULL_USER=x PULL_DIR=$dir SECRET={$a['pull']['secret']}\n" . $fn[0]
        . "pull_pads \"\$(pull_key req)\" $dir/keys/req; pull_pads \"\$(pull_key res)\" $dir/keys/res; echo $id > $dir/keys/id; seal status $dir/st && seal report $dir/rep\n");
    exec('bash ' . escapeshellarg("$dir/mk") . ' 2>&1', $o, $rc); eq(0, $rc, implode("\n", $o));
    file_put_contents("$dir/srv.php", '<?php $s = stream_socket_server("tcp://127.0.0.1:' . $port . '"); while ($c = @stream_socket_accept($s, 20)) { proc_close(proc_open(["bash", "' . $dir . '/serve"], [$c, $c, ["file", "' . $dir . '/log", "a"]], $x, null, ["LPA_DIR" => "' . $dir . '", "REMOTE_ADDR" => "127.0.0.1", "PATH" => getenv("PATH")])); fclose($c); }');
    $p = proc_open([PHP_BINARY, "$dir/srv.php"], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $x);
    try {
        for ($i = 0; $i < 50 && !($t = @fsockopen('127.0.0.1', $port)); $i++) usleep(100000);
        if ($t) fclose($t);
        eq('', pull_collect($id)); $st = pull_state($id); $c = agent_contact($id); $d = agent_data($id); $g = agents_conf()['agents'][$id];
        eq([14, 'portal', 'srv', '10.0.0.5', 5000, true], [$c['version'], $g['transport'], $g['hostname'], $g['ip'], count($d['report']['packages']), agent_online($g)]); eq('pæk', $d['report']['packages'][4999]['name']);
        eq([$id], pull_unprocessed());
        $r = pull_talk($a + ['id' => $id], true, $st['have']); eq(null, $r['report'], 'the same report is not sent twice'); eq(true, is_file("$dir/spool/run"));
        $body = pull_update_body($a, 15); pull_talk($a, false, $st['have'], $body); eq(true, file_get_contents("$dir/spool/update") === $body);
        foreach ([['pull' => ['secret' => str_repeat('0', 64)] + $a['pull']], ['id' => str_repeat('0', 12)]] as $w) { try { pull_talk($w + $a, true, 0); throw new LogicException('answered the wrong key'); } catch (RuntimeException $e) { eq(true, str_contains($e->getMessage(), 'without answering'), $e->getMessage()); } }
        foreach (["198.51.100.7\n" => false, "127.0.0.0/8\n" => true, "128.0.0.0/1\n10.0.0.0/8\n" => false, "0.0.0.0/0\n" => true] as $al => $ok) {
            file_put_contents("$dir/keys/allow", $al); $got = true; try { pull_talk($a, false, 0); } catch (RuntimeException) { $got = false; } eq($ok, $got, trim($al));
        }
    } finally { proc_terminate($p, 9); proc_close($p); exec('rm -rf ' . escapeshellarg($dir)); agent_delete($id); }
});

echo "Web traffic and countries\n";
/** Lag en liten MaxMind DB: ['8.8.8.0/24' => ['country' => ['iso_code' => 'US']], …] (IPv6-tre med IPv4 under ::/96) */
function mmdb_make(array $nets): string {
    $enc = function ($v) use (&$enc): string {
        if (is_array($v)) { $o = chr(7 << 5 | count($v)); foreach ($v as $k => $x) $o .= $enc((string)$k) . $enc($x); return $o; }
        if (is_int($v)) { $b = ltrim(pack('N', $v), "\0"); return chr(6 << 5 | strlen($b)) . $b; }
        $n = strlen($v); return ($n < 29 ? chr(2 << 5 | $n) : chr(2 << 5 | 29) . chr($n - 29)) . $v;
    };
    $tree = [[null, null]]; $data = '';
    foreach ($nets as $net => $v) {
        [$ip, $len] = explode('/', $net); $b = inet_pton($ip); if (strlen($b) === 4) { $b = str_repeat("\0", 12) . $b; $len += 96; }
        $at = 0;
        for ($i = 0; $i < $len; $i++) { $bit = (ord($b[$i >> 3]) >> (7 - ($i & 7))) & 1; if ($i === $len - 1) { $tree[$at][$bit] = ['d' => strlen($data)]; break; } if (!is_int($tree[$at][$bit])) { $tree[] = [null, null]; $tree[$at][$bit] = count($tree) - 1; } $at = $tree[$at][$bit]; }
        $data .= $enc($v);
    }
    $n = count($tree); $out = ''; foreach ($tree as $nd) foreach ($nd as $x) $out .= substr(pack('N', is_array($x) ? $n + 16 + $x['d'] : ($x ?? $n)), 1);
    return $out . str_repeat("\0", 16) . $data . "\xAB\xCD\xEFMaxMind.com" . $enc(['node_count' => $n, 'record_size' => 24, 'ip_version' => 6, 'database_type' => 'test']);
}
test('geo: reads the database format, downloads, keeps the old one when it fails', function () {
    $c = mmdb_make(['8.8.8.0/24' => ['country' => ['iso_code' => 'US']], '193.213.0.0/16' => ['country' => ['iso_code' => 'NO']], '2001:4600::/32' => ['country' => ['iso_code' => 'NO']], '81.0.0.0/8' => ['country' => ['iso_code' => 'NL', 'names' => ['en' => str_repeat('N', 40)]]]]);
    $a = mmdb_make(['8.8.8.0/24' => ['autonomous_system_number' => 15169, 'autonomous_system_organization' => 'Google LLC'], '193.213.0.0/16' => ['autonomous_system_number' => 2119, 'autonomous_system_organization' => 'Telenor Norge AS']]);
    $seen = []; $get = function ($u, $f) use ($c, $a, &$seen) { $seen[] = $u; if (count($seen) === 1) throw new RuntimeException('HTTP 404'); file_put_contents($f, gzencode(str_contains($u, '-asn-') ? $a : $c)); };
    eq(['cc' => '', 'asn' => 0, 'org' => ''], geo_ip('8.8.8.8'));
    $m = gmdate('Y-m', strtotime(gmdate('Y-m-01')) - 86400); eq("updated to $m", geo_refresh(false, $get), 'last month when this month is not out');
    eq(sprintf(GEO_URL, 'country', gmdate('Y-m')), $seen[0]);
    eq(['cc' => 'US', 'asn' => 15169, 'org' => 'Google LLC'], geo_ip('8.8.8.8')); eq('NO', geo_ip('2001:4600::1')['cc']); eq('', geo_ip('9.9.9.9')['cc']); eq('NL', geo_ip('81.2.3.4')['cc']);
    eq(['LAN', 'LAN', 'LAN', 'LAN'], array_map(fn($i) => geo_ip($i)['cc'], ['10.1.2.3', '::1', '100.64.0.9', 'fd00::1'])); eq('', geo_ip('not an address')['cc']);
    try { geo_refresh(true, fn($u, $f) => file_put_contents($f, gzencode('<html>'))); throw new LogicException('accepted rubbish'); } catch (RuntimeException) { }
    eq('US', geo_ip('8.8.8.8')['cc'], 'the old one is still in use'); eq([], glob(data_file('geo') . '/*.new')); eq('Norway', geo_name('NO')); eq('🇳🇴', geo_flag('NO')); eq(true, isset(geo_world()['map']['NO']));
    eq(1, preg_match(FULLBK_SKIP, 'geo/country.mmdb')); eq(1, preg_match(FULLBK_SKIP, 'web.db')); eq(0, preg_match(FULLBK_SKIP, 'linkportal.db'));
});
test('web traffic: summaries are stored once, cleaned and given a country', function () {
    $id = 'b00000000001'; agents_update(function ($d) use ($id) { $d['agents'][$id] = ['hostname' => 'web', 'token' => 'x', 'created' => 1]; return $d; });
    $t = intdiv(time(), 60) * 60 - 120; $h = $t - $t % 3600; $d10 = $t - $t % 600; $hb = "version=17\nboot=5\nload=0.1,0.1,2\nweb=on\n";
    $b = fn(string $bid, string $x) => "{$hb}@web $bid\nS\t1\tnginx\t/var/log/a.log\ta.no,www.a.no\nS\t2\tnginx\t/var/log/b.log\tb.no\n$x@end\n";
    $x = "M\t1\t\t$t\t10\t2\t1\t1\t0\t5000\t100\t10\t1\t0\nK\t1\t\t$h\t200\t9\nK\t1\t\t$h\t404\t1\nA\t1\t\t$h\tprobe\t1\nI\t1\t\t$h\t8.8.8.8\t6\t1\t0\t3000\t1\t6\nI\t1\t\t$h\t193.213.1.1\t4\t0\t0\t2000\t0\t4\n"
       . "I\t1\t\t$h\t<script>\t4\t0\t0\t0\t0\t0\nP\t1\t\t$h\t/\t10\t1\t0\t5000\t100\t10\nD\t1\t\t$d10\t8.8.8.8\t404\tGET\t/.env\tprobe\t1\t100\nD\t1\t\t$d10\t8.8.8.8\t404\tGET\t/x\tnonsense\t1\t1\nM\t9\t\t$t\t10\t2\t1\t1\t0\t1\t1\t1\t1\t0\nM\t1\t\t" . ($t - 9 * 86400) . "\t10\t2\t1\t1\t0\t1\t1\t1\t1\t0\n";
    $a = agents_conf()['agents'][$id] + ['id' => $id];
    eq([], agent_contact_save($a, $b('1-1', $x), '10.0.0.1'), 'not stored before it is turned on'); eq(false, is_file(data_file(WT_DB)));
    wt_set($id, true); $a = agents_conf()['agents'][$id] + ['id' => $id];
    eq(['1-1'], agent_contact_save($a, $b('1-1', $x), '10.0.0.1')); eq(['1-1'], agent_contact_save($a, $b('1-1', $x), '10.0.0.1'), 'sent again: acknowledged, but not counted twice');
    eq('on', agent_contact($id)['web']); eq('0600', substr(sprintf('%o', fileperms(data_file(WT_DB))), -4));
    $s = wt_all('SELECT * FROM site ORDER BY label'); eq(['a.no +0', 'b.no'], [$s[0]['label'] . ' +0', $s[1]['label']]); $sid = $s[0]['id'];
    eq([10, 2], array_values(array_map('intval', wt_one('SELECT sum(h) h, max(u) u FROM hr WHERE site = ?', [$sid])))); eq(['8.8.8.8' => 'US', '193.213.1.1' => 'NO'], array_column(wt_all('SELECT ip, cc FROM ip ORDER BY h DESC'), 'cc', 'ip'));
    eq(1, count(wt_all('SELECT * FROM det'))); eq(1, count(wt_all('SELECT * FROM mi'))); eq('Google LLC', wt_one('SELECT n FROM org WHERE asn = 15169')['n']);
    [$x1, $l] = wt_split($b('2-2', $x) . "@web 3-3\nM\t1\n@end\n@web bad id\nM\n@end\n@web 4-4\nno end"); eq([$hb, ['2-2', '3-3']], [$x1 . '', array_column($l, 0)]);
    $big = $b('5-5', str_repeat("P\t1\t\t$h\t/x\t1\t0\t0\t0\t0\t0\n", 60000)); eq(['5-5'], array_column(wt_split($big)[1], 0), 'large summaries');
    eq('', wt_pull_body($a + ['pull' => ['secret' => 's']], ['version' => 17, 'web' => 'on'])); eq('', wt_pull_body($a + ['pull' => ['secret' => 's']], ['version' => 16, 'web' => '']));
    $pb = wt_pull_body($a + ['pull' => ['secret' => 's']], ['version' => 17, 'web' => 'off']); eq(1, preg_match('/^(LPC1 [a-f0-9]{16} web on \d{10}) ([a-f0-9]{64})\n$/', $pb, $m)); eq(hash_hmac('sha256', $m[1], pull_key('s', 'act')), $m[2]);
    wt_prune(time() + 20 * 86400); eq([0, 0, 1], [count(wt_all('SELECT * FROM ip')), count(wt_all('SELECT * FROM mi')), count(wt_all('SELECT * FROM hr'))], 'addresses go first, sums stay');
    agent_delete($id); eq([], wt_all('SELECT * FROM site')); eq([], wt_all('SELECT * FROM hr'));
});
test('web traffic: errors, attacks, leaks, floods, silence and countries', function () {
    $db = wt_db(); $now = intdiv(time(), 3600) * 3600 + 1800; $new = function (int $last) use ($db, $now): array { static $n = 0; $id = sprintf('s%011d', ++$n); $db->prepare("INSERT INTO site (id, agent, label, first, last, seen, err) VALUES (?, 'b00000000002', 'x', ?, ?, ?, '')")->execute([$id, $now - 30 * 86400, $last, $now]); return wt_one('SELECT * FROM site WHERE id = ?', [$id]); };
    $mi = fn($s, $t, $h, $e5) => $db->prepare('INSERT INTO mi (site, t, h, u, e4, nf, e5, b, ms, mn, a, r) VALUES (?, ?, ?, 1, 0, 0, ?, 0, 0, 0, 0, 0)')->execute([$s['id'], $t, $h, $e5]);
    $det = fn($s, $ip, $c, $p, $k, $h, $b = 0) => $db->prepare("INSERT INTO det VALUES (?, ?, ?, ?, 'POST', ?, ?, ?, ?)")->execute([$s['id'], $now - 600, $ip, $c, $p, $k, $h, $b]);
    $keys = fn($s, $fl = []) => array_column(wt_check($s, $fl, $now), 'l', 'k');
    $s = $new($now); $mi($s, $now - 300, 100, 4); eq([], $keys($s)); $mi($s, $now - 240, 100, 8); eq(['err' => 'wn'], $keys($s)); $mi($s, $now - 180, 100, 90); eq(['err' => 'dn'], $keys($s)); eq($now - 300, wt_check($s, [], $now)[0]['s']);
    $s = $new($now); $det($s, '81.0.0.1', 404, '/.env', 'probe', 5000); eq([], $keys($s), 'ordinary scanning is not a warning'); $det($s, '81.0.0.1', 200, '/login', 'login', 29); eq([], $keys($s)); $det($s, '81.0.0.2', 200, '/login', 'login', 31); eq(['login' => 'wn'], $keys($s));
    $det($s, '81.0.0.1', 404, '/a', 'sqli', 25); $p = wt_check($s, ['81.0.0.1' => [$now, 900]], $now); eq(['login', 'inj', 'flood'], array_column($p, 'k')); foreach ($p as $x) eq(0, preg_match('/81\.0\.0/', $x['t']), 'no visitor addresses in notifications'); eq(true, str_contains($p[1]['t'], 'Netherlands'));
    $s = $new($now); $det($s, '81.0.0.1', 200, '/.env', 'leak', 2, 800); eq(1, count($keys($s))); $det($s, '81.0.0.1', 200, '/.git/config', 'leak', 1, 400); eq([], $keys($s), 'the same page for everything is not a leak'); $det($s, '81.0.0.1', 200, '/dump.sql', 'leak', 1, 99999); eq(['dn'], array_values($keys($s)));
    $hr = fn($s, $t, $h) => $db->prepare('INSERT INTO hr (site, t, h, u, e4, nf, e5, b, ms, mn, a, r) VALUES (?, ?, ?, 1, 0, 0, 0, 0, 0, 0, 0, 0)')->execute([$s['id'], $t, $h]); $h0 = $now - 1800;
    $s = $new($now - 2400); for ($d = 1; $d <= 7; $d++) for ($i = 0; $i < 3; $i++) $hr($s, $h0 - $d * 86400 - $i * 3600, 300); eq(['stop' => 'dn'], $keys($s)); $s['last'] = $now - 600; eq([], $keys($s));
    for ($i = 0; $i < 12; $i++) $mi($s, $now - 60 * ($i + 1), 200, 0); eq(['spike' => 'wn'], $keys($s));
    $s = $new($now); for ($d = 1; $d <= 5; $d++) { $hr($s, $h0 - $d * 86400, 300); $db->prepare("INSERT INTO geo VALUES (?, ?, 'NO', 300, 0)")->execute([$s['id'], $h0 - $d * 86400]); } $db->prepare("INSERT INTO geo VALUES (?, ?, 'CN', 900, 0)")->execute([$s['id'], $h0]); eq(['geo' => 'wn'], $keys($s));
    wt_forget('b00000000002');
    eq('a.no – server errors', wt_public('web:0123456789ab:err', 'a.no: 9% of the requests fail: x')); eq('a.no – possible attack or exposure', wt_public('web:0123456789ab:leak:12ab', 'a.no: Answers 200 on /.env – check that it is not public')); eq(null, wt_public('disk:/', 'x'));
});
test('web traffic: the Linux agent reads real logs, and the portal takes the result', function () use ($root) {
    foreach (['bash', 'awk', 'sort'] as $c) if (trim((string)shell_exec("command -v $c")) === '') { echo "        (skipped: no $c)\n"; return; }
    $sh = file_get_contents("$root/agent/linkportal-agent.sh"); eq(1, preg_match('/\n#  Webtrafikk \(av.*?(?=\n# Hvert minutt: send rapport hvis)/s', $sh, $m)); $w = sys_get_temp_dir() . '/lp-web-' . bin2hex(random_bytes(4)); mkdir("$w/web", 0700, true);
    $now = time(); $ln = fn(string $ip, string $rq, int $st, string $x = '') => "$ip - ola [" . date('d/M/Y:H:i:s O', $now - 90) . "] \"$rq\" $st 500 \"https://ref/?q=REF\" \"Mozilla/5.0 UA-SECRET\"$x\n";
    $log = $ln('8.8.8.8', 'GET /?token=QUERY-SECRET HTTP/1.1', 200, ' rt=0.120') . $ln('8.8.8.8', 'GET /reset/a1b2c3d4e5f6a7b8c9d0e1f2 HTTP/1.1', 200, ' rt=0.080') . $ln('8.8.8.8', 'GET /u/ola@example.no HTTP/1.1', 500) . $ln('193.213.1.1', 'GET /item?id=1%27%20UNION%20SELECT%201 HTTP/2.0', 404)
         . $ln('193.213.1.1', 'POST /wp-login.php HTTP/1.1', 200) . $ln('193.213.1.1', 'GET /.git/config HTTP/1.1', 200) . $ln('2001:4600::5', '\x16\x03\x01', 400) . "garbage\n" . $ln('8.8.8.8', 'GET /assets/app-a1b2c3d4e5f6a7b8c9.js HTTP/1.1', 200) . $ln('x.no:443 81.0.0.7', 'GET /v HTTP/1.1', 200);
    file_put_contents("$w/a.log", $log . 'half a li');
    file_put_contents("$w/run", "set -uo pipefail\nT() { shift; \"\$@\"; }\ninfo() { :; }\nSTATE=$w CONF=/dev/null\n{$m[0]}\nweb_state() { echo on; }\nweb_find() { printf 'nginx\\t$w/a.log\\ta.no\\n'; }\nweb_next && cat \$WEB/batch && web_done && web_next && cat \$WEB/batch\n");
    exec('bash ' . escapeshellarg("$w/run") . ' 2>&1', $o, $rc); $txt = implode("\n", $o) . "\n"; exec('rm -rf ' . escapeshellarg($w)); eq(0, $rc, $txt);
    foreach (['SECRET', 'ola', 'REF', 'token', 'a1b2c3d4e5f6a7b8c9d0', 'UNION'] as $x) eq(false, str_contains($txt, $x), "$x leaves the machine");
    $id = 'b00000000003'; agents_update(function ($d) use ($id) { $d['agents'][$id] = ['hostname' => 'l', 'token' => 'y', 'created' => 1, 'web' => 1]; return $d; }); [, $l] = wt_split($txt); eq(2, count($l));
    foreach ($l as [$bid, $x]) eq(true, wt_store(['id' => $id], $bid, $x));
    $q = fn(string $s) => array_column(wt_all("SELECT k, sum(h) h FROM $s GROUP BY k ORDER BY k"), 'h', 'k');
    eq(['leak' => 1, 'login' => 1, 'probe' => 1, 'sqli' => 1], $q('kind')); eq([200 => 6, 400 => 1, 404 => 1, 500 => 1], $q('code')); eq(['NL' => 1, 'NO' => 4, 'US' => 4], $q('geo'));
    $x = wt_one('SELECT sum(h) h, sum(ms) ms, sum(mn) mn FROM mi'); eq([9, 200.0, 2], [(int)$x['h'], (float)$x['ms'], (int)$x['mn']]); eq([1, 1], array_map('intval', array_values(wt_one('SELECT sum(p = \'/reset/*\') a, sum(p = \'/assets/app-a1b2c3d4e5f6a7b8c9.js\') b FROM page'))));
    agent_delete($id);
});

echo "Ping and traceroute from the agents\n";
test('network tests: ordering, delivery, results and limits', function () {
    $id = 'd00000000001'; $o = 'd00000000002'; agents_update(function ($d) use ($id, $o) { foreach ([$id, $o] as $i) $d['agents'][$i] = ['hostname' => "h$i", 'token' => $i, 'created' => 1, 'last_seen' => time()]; return $d; });
    $a = agents_conf()['agents'][$id] + ['id' => $id]; $hb = fn(int $v, string $s) => agent_contact_save($a, "version=$v\nboot=5\ndiag=$s\n", '');
    $no = function (callable $f, string $has) { try { $f(); } catch (RuntimeException $e) { eq(true, str_contains($e->getMessage(), $has), $e->getMessage()); return; } throw new LogicException("accepted: $has"); };
    $go = fn(string $t = '10.0.0.1', string $k = 'ping') => diag_order($id, $k, $t, 5, 'me');
    $hb(17, ''); $no($go, 'v18'); $hb(18, 'block'); $no($go, 'blocked'); $hb(18, 'unsafe'); $no($go, 'HTTPS'); $hb(18, 'on');
    foreach (['-f', '', 'a b', 'a;id', '$(id)', "a\nb", 'https://a.no', 'a..b', '10.0.0', '1.2.3.4/24', str_repeat('a', 254)] as $t) $no(fn() => $go($t), 'Enter an IP'); $no(fn() => $go('a.no', 'shell'), 'Unknown test');
    eq('', diag_line($id)); $t = $go('fe80::1'); $no($go, 'already running'); $l = diag_line($id); eq(1, preg_match("/^$t ping 5 fe80::1 \d{10}$/", $l)); eq($l, diag_line($id), 'offered until the machine answers'); eq('', diag_line($o));
    eq('ok', diag_talk(['id' => $o], "$t done\nfake")); eq('sent', diag_get($id)['l'][0]['state'], 'another machine cannot answer');
    eq('ok', diag_talk($a, "$t running\npart")); eq(['running', 'part'], [diag_get($id)['l'][0]['state'], diag_get($id)['l'][0]['txt']]); eq('ok', diag_talk($a, "$t done\nall\x00\x1b[31m")); diag_talk($a, "$t done\nlater"); eq('all[31m', diag_get($id)['l'][0]['txt'], 'cleaned, and closed when it is done');
    eq(true, diag_get($id)['live'] > time()); $t = $go('a.no', 'trace'); eq(1, preg_match("/^diag=$t trace 10 a\\.no \\d{10}$/", diag_talk($a, "-\n")), 'the next one comes at once');
    eq('failed', diag_get($id, time() + DIAG_TTL + 1)['l'][0]['state']); diag_talk($a, "$t running\n"); eq('running', diag_get($id, time() + DIAG_TTL - 200)['l'][0]['state']); eq('failed', diag_get($id, time() + DIAG_RUN + 1)['l'][0]['state']);
    [$r, $x] = diag_split("version=18\nweb=on\n@diag $t done 1798300000\n 1  10.0.0.1\nversion=99\n@enddiag\n"); eq(["version=18\nweb=on\n", [$t, 'done', " 1  10.0.0.1\nversion=99", 1798300000]], [$r, $x]); eq(['x', null], diag_split('x'));
    agent_contact_save($a, "version=18\ndiag=on\n@diag $t done " . (time() + 300) . "\nversion=99\n@enddiag\n@web 1-1\nS\n@end\n", ''); eq([18, 'done'], [agent_contact($id)['version'], diag_get($id)['l'][0]['state']]);
    eq('', diag_pull_body($id, agent_contact($id), 's')); $t = $go(); eq('', diag_pull_body($id, ['version' => 17, 'diag' => ''], 's')); eq(1, preg_match("/^(LPC1 $t ping 5 10\.0\.0\.1 \d{10}) ([a-f0-9]{64})\n$/", diag_pull_body($id, agent_contact($id), 's'), $m)); eq(hash_hmac('sha256', $m[1], pull_key('s', 'act')), $m[2]);
    for ($i = 0; $i < 20; $i++) { diag_talk($a, diag_get($id)['l'][0]['id'] . " done\nx"); $go(); } eq(DIAG_KEEP, count(diag_get($id)['l'])); agent_delete($id); agent_delete($o); eq(false, is_file(data_file(diag_file($id))));
});
test('network tests: reads ping, traceroute and tracepath', function () {
    $p = ping_parse("PING a (1.2.3.4) 56(84) bytes of data.\n64 bytes from 1.2.3.4: icmp_seq=1 ttl=60 time=10.0 ms\n64 bytes from 1.2.3.4: icmp_seq=3 ttl=60 time=14.0 ms\n\n--- a ping statistics ---\n4 packets transmitted, 2 received, 50% packet loss, time 3ms");
    eq([4, 2, 50.0, 10.0, 12.0, 14.0, 4.0, [10.0, null, 14.0, null], true], array_values($p)); $p = ping_parse("PING a\n32 bytes from 1.2.3.4: icmp_seq=1 ttl=60 time=1.5 ms\n"); eq([1, 1, false], [$p['sent'], $p['received'], $p['done']]); eq(null, ping_parse('ping: a: Name or service not known'));
    $t = trace_parse("traceroute to dns.google (8.8.8.8), 30 hops max, 60 byte packets\n 1  10.0.0.1  0.512 ms  0.490 ms  0.480 ms\n 2  * * *\n 3  192.0.2.1  5.1 ms 192.0.2.2  6.2 ms *\n 4  8.8.8.8  9.0 ms  9.1 ms  9.2 ms");
    eq(['8.8.8.8', true, 4], [$t['dst'], $t['reached'], count($t['hops'])]); eq(['n' => 3, 'ip' => ['192.0.2.1', '192.0.2.2'], 'ms' => [5.1, 6.2], 'lost' => 1, 'note' => ''], $t['hops'][2]); eq(3, $t['hops'][1]['lost']);
    $t = trace_parse("traceroute to a (10.9.9.9), 30 hops max\n 1  10.0.0.1  1 ms\n 2  10.0.0.2  2.0 ms !H"); eq([false, 'Host unreachable'], [$t['reached'], $t['hops'][1]['note']]);
    $t = trace_parse(" 1?: [LOCALHOST]                      pmtu 1500\n 1:  10.0.0.1                                0.5ms \n 1:  10.0.0.1                                0.4ms \n 2:  no reply\n 3:  8.8.8.8                                 9.5ms asymm  5 reached\n     Resume: pmtu 1500 hops 3 back 5 ");
    eq([true, [1, 2, 3], [0.5, 0.4], [9.5]], [$t['reached'], array_column($t['hops'], 'n'), $t['hops'][0]['ms'], $t['hops'][2]['ms']]); eq(false, trace_parse('')['reached']);
});
test('network tests: the Linux agent only takes ping and traceroute to one address', function () use ($root) {
    if (trim((string)shell_exec('command -v bash')) === '') { echo "        (skipped: no bash)\n"; return; }
    $sh = file_get_contents("$root/agent/linkportal-agent.sh"); eq(1, preg_match('/\ndiag_state\(\) \{.*?\n\}\n/s', $sh, $s)); eq(1, preg_match('/\ndiag_take\(\) \{.*?\n\}\n/s', $sh, $k)); $w = sys_get_temp_dir() . '/lp-diag-' . bin2hex(random_bytes(4)); mkdir($w, 0700); $i = str_repeat('a', 16);
    $run = function (string $args, string $conf = '', string $tr = 'https') use ($s, $k, $w): string { file_put_contents("$w/t", "set -uo pipefail\ninfo() { :; }\ntransport() { echo $tr; }\nDIAG=$w/d DIAG_CONF='$conf'\n{$s[0]}{$k[0]}rm -f \$DIAG/order\ndiag_take $args\ncat \$DIAG/order 2>/dev/null\n"); return trim((string)shell_exec('bash ' . escapeshellarg("$w/t") . ' 2>&1')); };
    eq("$i ping 5 a-b_c.no 1798300000", $run("$i ping 5 a-b_c.no 1798300000")); eq("$i trace 10 ::1 1798300000", $run("$i trace 10 ::1 1798300000"));
    foreach (["$i ping 5 -f 1798300000", "$i ping 5 '\$(id)' 1798300000", "$i ping 5 'a;b' 1798300000", "$i ping 5 '../x' 1798300000", "$i reboot 5 a 1798300000", "$i ping 500 a 1798300000", "$i ping 5 a 1798300000 -f", 'x ping 5 a 1798300000'] as $x) eq('', $run($x), $x);
    eq('', $run("$i ping 5 a 1798300000", 'block')); eq('', $run("$i ping 5 a 1798300000", '', 'http')); file_put_contents("$w/d/done", "$i\n"); eq('', $run("$i ping 5 a 1798300000"), 'never twice'); exec('rm -rf ' . escapeshellarg($w));
});

echo "Live connection to the agents\n";
test('live line: wakes the right agent, keeps asking until it has called, and answers nobody else', function () {
    $tok = str_repeat('a1', 32); $t2 = str_repeat('b2', 32); $i1 = 'e00000000001'; $i2 = 'e00000000002';
    agents_update(function ($d) use ($tok, $t2, $i1, $i2) { $d['agents'][$i1] = ['id' => $i1, 'hostname' => 'one', 'th' => hash('sha256', $tok), 'created' => 1]; $d['agents'][$i2] = ['id' => $i2, 'hostname' => 'two', 'th' => hash('sha256', $t2), 'created' => 1]; return $d; });
    $f = sys_get_temp_dir() . '/lpw-' . bin2hex(random_bytes(4)); $srv = stream_socket_server("unix://$f"); $w = new AgentWait($srv);
    $ask = function (string $t, string $x = '', string $p = '/agent-wait') use ($f, $w) { $s = stream_socket_client("unix://$f"); fwrite($s, "POST $p HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer $t\r\n{$x}Content-Length: 0\r\n\r\n"); for ($i = 0; $i < 4; $i++) $w->tick(.01); stream_set_blocking($s, false); return $s; };
    $end = fn($s) => ($b = (string)preg_replace('/^.*\r\n\r\n/s', '', $x = (function () use ($s, $w) { for ($i = 0; $i < 3; $i++) $w->tick(.01); return (string)stream_get_contents($s); })())) === '' ? '-' : substr($x, 9, 3) . ' ' . trim($b);
    eq('401 unknown agent', $end($ask(str_repeat('c', 64)))); eq('401 unknown agent', $end($ask("x\r\nX: y"))); eq('404 not found', $end($ask($tok, '', '/admin.php')));
    $a = $ask($tok); $b = $ask($t2); eq(['-', '-', 2], [$end($a), $end($b), $w->count()]); $w->save(); live_data(true); eq([true, true, false], [live_on($i1), live_on($i2), live_on('e00000000003')]);
    agent_wake([$i1, 'finnes-ikke', '../x']); eq(['200 wake', '-'], [$end($a), $end($b)]); eq(true, is_file(data_file("wake/$i1")), 'kept until the agent has called');
    $a = $ask($tok); eq('-', $end($a), 'not again at once'); clearstatcache(); touch(data_file("wake/$i1"), (int)filemtime(data_file("wake/$i1")) - 1); eq('200 wake', $end($a), 'another wish goes out');
    if (!is_dir(data_file('agents'))) mkdir(data_file('agents')); file_put_contents(data_file("agents/$i1.contact.json"), '{}'); touch(data_file("agents/$i1.contact.json"), time() + 1); $a = $ask($tok); eq('-', $end($a)); eq(false, is_file(data_file("wake/$i1")));
    $a2 = $ask($tok); eq(['200 idle', '-', 2], [$end($a), $end($a2), $w->count()], 'a new line replaces the old'); fclose($a2); $w->tick(.01); $w->tick(.01); eq(1, $w->count());
    touch(data_file("agents/$i1.contact.json"), time() - 5); agent_wake([$i1]); $w->tick(.01); $a = $ask($tok); eq('200 wake', $end($a), 'waits for the next connection');
    agents_update(function ($d) { $d['allow'] = ['10.0.0.0/8']; return $d; }); $w->tick(.01); eq('403 not allowed', $end($ask($tok, "X-Real-IP: 192.0.2.1\r\n"))); eq('-', $end($a = $ask($tok, "X-Real-IP: 10.1.1.1\r\n")));
    agents_update(function ($d) { $d['allow'] = []; unset($d['agents']['e00000000002']); return $d; }); $w->tick(.01); eq('401 unknown agent', $end($b), 'a deleted agent loses its line');
    $w->max = 1; $s = stream_socket_client("unix://$f"); for ($i = 0; $i < 3; $i++) $w->tick(.01); stream_set_blocking($s, false); eq('503', substr((string)stream_get_contents($s), 9, 3)); unlink($f); agent_delete($i1);
});
test('live line: a machine that disappears is reported, and only then', function () {
    $id = 'e00000000004'; $pc = 'e00000000005'; $n = time(); $set = function (int $ago, int $t, int $start = 9999) use ($id, $pc, $n) { write_json(LIVE_FILE, ['t' => $t, 'start' => $t - $start, 'ids' => [$id => $n - $ago, $pc => $n - $ago]]); live_data(true); };
    agents_update(function ($d) use ($id, $pc) { $d['agents'][$id] = ['id' => $id, 'hostname' => 'srv', 'os_family' => 'linux', 'created' => 1]; $d['agents'][$pc] = ['id' => $pc, 'hostname' => 'pc', 'os_family' => 'windows', 'os' => 'Windows 11 Pro', 'created' => 1]; return $d; });
    foreach ([$id, $pc] as $i) write_json("agents/$i.contact.json", ['t' => $n - 100, 'version' => 19, 'h' => ['disks' => [], 'failed' => [], 'cbad' => [], 'cpu' => null, 'load' => null]]); $c = agent_contact($id); $a = agents_conf()['agents'][$id];
    $set(40, $n); eq([true, 0], [agent_online($a), live_gone($id, $c)]); $set(100, $n); eq([false, $n - 100], [agent_online($a), live_gone($id, $c)]); eq('offline', health_problems($a, $c)[0]['k']);
    $set(100, $n - 60); eq([true, 0], [agent_online($a), live_gone($id, $c)], 'the service is down: the old rule'); $set(100, $n, 30); eq(true, agent_online($a), 'just started'); $set(900, $n); eq(true, agent_online($a), 'polls, but has no line');
    $got = []; $tick = function (int $t) use (&$got, $set, $n) { $got = []; $set($n - ($n - 100), $t); health_tick($t, function ($l, $h) use (&$got) { $got = $l; }); return $got; };
    write_json('agent-alerts.json', []); eq([], $tick($n)); eq(1, count($tick($n + 100))); eq(true, str_contains($got[0], '🔴 srv: No contact with the machine since')); eq([], $tick($n + 160), 'once, and not for a PC');
    write_json("agents/$id.contact.json", ['t' => $n + 400] + $c); $set(-400, $n + 401); health_tick($n + 401, function ($l) use (&$got) { $got = $l; }); eq(['🟢 srv: in contact again after 8 min'], $got);
    // Bestilt omstart varsles ikke
    write_json("agents/$id.contact.json", ['t' => $n - 100, 'reboot_at' => $n - 90] + $c); write_json('agent-alerts.json', []); eq([], $tick($n + 100)); write_json("agents/$id.contact.json", ['t' => $n - 100, 'reboot_at' => $n + 30000] + $c); eq(1, count($tick($n + 100)), 'gone long before the restart'); agent_delete($id); agent_delete($pc); @unlink(data_file(LIVE_FILE)); live_data(true);
});

echo "Front page\n";
test('front page: the layout is cleaned, and old layouts still work', function () {
    eq(null, dash_clean(['x' => 1])); eq(null, dash_clean('x'));
    $old = dash_clean(['items' => [['id' => 'vuln', 'w' => 4], ['id' => 'fgt:a', 'w' => 6, 'h' => true]]]); eq(['fgt:a'], array_column($old['items'], 'id'), 'the old security card is gone'); eq(false, isset($old['front']));
    $r = dash_clean(['items' => null, 'front' => ['order' => ['ql', 'x', 'ql', ['a'], 'btn'], 'off' => ['ql', 'cards', 'y'], 'btn' => ['tool:dns', 'tool:dns', 'ag:e00000000001', '<b>', 'do:"x', "p:a\nb", 5, 'site:Ålesund & co']]]);
    eq(['items' => null, 'front' => ['order' => ['ql', 'btn', 'att', 'cards'], 'off' => ['ql'], 'btn' => ['tool:dns', 'ag:e00000000001', 'site:Ålesund & co']]], $r, 'every section once, cards cannot be hidden');
    eq($r, dash_clean($r)); eq(12, count(dash_clean(['front' => ['btn' => array_map(fn($i) => "ln:$i", range(1, 50))]])['front']['btn'])); eq(false, isset(dash_clean(['front' => ['order' => []]])['front']['btn']), 'no choice made');
});

echo "Starlink map\n";
test('starlink map: fetches rarely, keeps the old data when it fails, and lets only orbital data through', function () {
    require_once dirname(__DIR__) . '/satmap.php'; save_settings(['satmap' => ['on' => true]]); $n = 0; $t = 1800000000; $h = 3600;
    $ok = function () use (&$n) { $n++; return sat_mock(500); }; $bad = function () use (&$n) { $n++; throw new RuntimeException('HTTP 403'); };
    $st = fn() => sat_state();
    eq(true, str_contains(sat_run(false, $ok, $t), 'satellites')); eq('fresh', sat_run(false, $ok, $t + 2 * $h)); eq('fresh', sat_run(true, $ok, $t + $h), 'Fetch now cannot go under two hours'); eq(1, $n);
    $was = gzdecode(file_get_contents(data_file(SAT_FILE))); $e = ''; try { sat_run(false, $bad, $t + 4 * $h); } catch (RuntimeException $x) { $e = $x->getMessage(); }
    eq(['HTTP 403', 2, $t], [$e, $n, $st()['t']]); eq($was, gzdecode(file_get_contents(data_file(SAT_FILE))), 'the old data are kept');
    eq('waiting', sat_run(false, $ok, $t + 9 * $h), 'six hours after an error'); eq('waiting', sat_run(true, $ok, $t + 4 * $h + 60)); eq(2, $n);
    sat_run(false, $ok, $t + 11 * $h); eq(['', $t + 11 * $h], [$st()['error'], $st()['t']]);
    save_settings(['satmap' => ['on' => false]]); eq('off', sat_run(true, $ok, $t + 99 * $h)); save_settings(['satmap' => null]);
    // Bare linjer med gyldig navn og tall slipper gjennom, og rekkefølgen på kolonnene spiller ingen rolle
    $c = sat_mock(300); $rows = explode("\n", trim($c)); $k = count($rows) - 1;
    [$x, $m] = sat_convert("\xEF\xBB\xBF" . $c . "<script>,2025-1A,2026-01-01T00:00:00,1,1,1,1,1,1,1,1,1,1\nSTARLINK-1,2025-1A,2026-01-01T00:00:00,x,1,1,1,1,1,1,1,1,1\n"); eq($k, $m); eq(false, str_contains($x, '<'));
    $rev = implode("\n", array_map(fn($l) => implode(',', array_reverse(explode(',', $l))), $rows)); eq([$x, $k], sat_convert($rev));
    foreach (['<html>Blocked</html>', '', $rows[0] . "\n" . $rows[1]] as $b) { $e = ''; try { sat_convert($b); } catch (RuntimeException $q) { $e = $q->getMessage(); } eq(true, $e !== ''); }
});
test('starlink map: places are checked, and rounded so the front page does not show an address', function () {
    eq([['name' => 'Home', 'lat' => 59.91, 'lon' => 10.75], ['name' => 'South, west', 'lat' => -33.87, 'lon' => -70.0]], sat_places_parse("Home, 59.913868, 10.752245\n\nSouth, west; -33.8688; -70"));
    foreach (['Home', 'Home, 91, 10', 'Home, 59, 181', 'Home, north, 10', implode("\n", array_fill(0, 9, 'a, 1, 1'))] as $b) { $e = ''; try { sat_places_parse($b); } catch (RuntimeException $q) { $e = $q->getMessage(); } eq(true, $e !== '', $b); }
    eq([5, true, []], [sat_settings()['min'] - 20, sat_settings()['on'], sat_settings()['places']]);
    $w = json_decode(file_get_contents(dirname(__DIR__) . '/vendor/worldmap.json'), true); eq(true, count($w['land']) > 1000 && count($w['borders']) > 100);
    foreach ($w['land'] as $a) for ($i = 2; $i < count($a); $i += 2) if (abs($a[$i]) > 3000 && $a[$i + 1] !== 0) throw new RuntimeException('a line across the whole map');
});

echo "Quick search\n";
test('quick search: machines only when logged in, nothing sensitive, and one broken source does not stop the rest', function () use ($root) {
    require_once "$root/search.php"; $id = 'e0000000000a';
    agents_update(function ($d) use ($id) { $d['agents'][$id] = ['id' => $id, 'hostname' => 'srv-q', 'name' => 'Quick', 'th' => str_repeat('f', 64), 'secret' => 'hemmelig-nokkel', 'os_family' => 'linux', 'created' => 1]; return $d; });
    write_json("agents/$id.contact.json", ['t' => time(), 'version' => 19, 'diag' => 'on', 'actions' => true]);
    $was = load_links(); write_json('links.json', ['links' => [['id' => 'q1', 'title' => 'Quick link', 'url' => 'https://q.example.no', 'client' => 'Kunde', 'notes' => 'hemmelig-notat']]]);
    $pub = search_items(false); eq([[], []], [$pub['agents'], $pub['web']]); eq(false, str_contains(json_encode($pub), 'srv-q'), 'no machine names without login');
    eq(['id' => 'q1', 'title' => 'Quick link', 'url' => 'https://q.example.no', 'client' => 'Kunde', 'category' => ''], $pub['links'][0]);
    $adm = search_items(true); $a = array_column($adm['agents'], null, 'id')[$id]; eq(['Quick', 'srv-q', true, true, true], [$a['name'], $a['host'], $a['online'], $a['test'], $a['act']]);
    eq(['id', 'name', 'host', 'os', 'ips', 'online', 'test', 'act'], array_keys($a)); eq(false, str_contains(json_encode($adm), 'hemmelig'), 'no keys or notes');
    foreach ($adm['mon'] as $m) eq(false, str_contains(json_encode($m), 'q.example.no'), 'links are not listed twice');
    write_json('links.json', ['links' => $was]); agent_delete($id);
});
test('quick search: every page it links to exists', function () use ($root) {
    $js = (string)file_get_contents("$root/app.js"); $adm = (string)file_get_contents("$root/admin.php"); $sec = (string)file_get_contents("$root/security.php"); $idx = (string)file_get_contents("$root/index.php");
    $i = strpos($js, '(function quickSearch'); $q = substr($js, $i, strpos($js, 'const cfgEl =') - $i);
    preg_match('/const pages = \[(.*?)\n  \];/s', $q, $m); [$secPart, $admPart] = explode("['settings', 'Admin: Settings'", $m[1]); $admPart = "['settings', 'Admin: Settings'" . $admPart;
    preg_match_all("/\['(\w+)', '(?:Admin:|What's|Security:)|\['(\w+)', \"What's new\"/", $admPart, $a); preg_match_all("/\['(\w+)', 'Security:/", $secPart, $s); preg_match_all("/ T\('(\w+)'/", $m[1], $t);
    $ad = array_filter(array_merge($a[1], $a[2])); eq([true, true, true], [count($ad) >= 13, count($s[1]) >= 6, count($t[1]) >= 13]);
    foreach ($ad as $p) if (!str_contains($adm, "\$p === '$p'")) throw new RuntimeException("admin.php has no page $p");
    foreach ($s[1] as $p) if (!preg_match("/^const SEC_TABS = .*'$p' =>/m", $sec)) throw new RuntimeException("security.php has no tab $p");
    foreach ($t[1] as $p) if (!str_contains($idx, "data-pane=\"tools-$p\"") && !preg_match("/sub === '$p'/", $js)) throw new RuntimeException("no tool $p");
    preg_match_all("/k: '(\w)'/", $m[1], $k); eq(count($k[1]), count(array_unique($k[1])), 'one page per key');
});

test('network scanner is retired: old findings are closed quietly, and imported checks can be deleted together', function () {
    $f = fn($st, $src) => ['src' => $src, 'key' => "k$st$src", 'ref' => 'r', 'asset' => 'a1', 'title' => 'x', 'severity' => 'critical', 'cves' => [], 'detail' => '', 'fix' => '', 'kind' => '', 'where' => '', 'refs' => [],
        'last_seen' => 1, 'first_seen' => time() - 9999999, 'status' => $st, 'reopened' => 0, 'hist' => [], 'note' => '', 'owner' => ''];
    $was = kv_all('findings'); $ev = count(sec_events(0, 1000));
    kv_update('findings', fn($s) => $s + ['zn1' => $f('open', 'net'), 'zn2' => $f('accepted', 'net'), 'za1' => $f('open', 'agent')]); sec_store(true);
    eq(2, sec_retire_scan()); $s = sec_store(); eq(['resolved', 'resolved', 'open'], [$s['zn1']['status'], $s['zn2']['status'], $s['za1']['status']]); eq('Scanner retired', end($s['zn1']['hist'])[2]);
    eq(0, sec_retire_scan(), 'only once'); eq($ev, count(sec_events(0, 1000)), 'no events, so no notifications'); eq(false, isset(sec_resolution_stats()['src']['net']));
    kv_update('findings', fn() => $was); sec_store(true);
    $before = read_json('monitors.json', []);
    mon_update(function ($c) { foreach (['ab01', 'ab02', 'ab03'] as $i) $c['monitors'][$i] = ['src' => 'scan'] + mon_clean(['type' => 'ping', 'host' => '192.0.2.9']); return $c; });
    eq(2, mon_delete_many(['ab01', 'ab02', 'ab02', 'lxyz', 'unknown', ['x']])); eq([false, false, true], array_map(fn($i) => isset(mon_conf()['monitors'][$i]), ['ab01', 'ab02', 'ab03'])); write_json('monitors.json', $before);
});
test('network scanner is retired; legacy checks and history remain', function () use ($root) {
    $before = read_json('monitors.json', []);
    $id = 'e0ff1234'; $now = time();
    try {
        write_json('scanner.json', ['dir' => sys_get_temp_dir(), 'nmap' => '/unused', 'nuclei' => '/unused']);
        eq(false, isset(sec_sources(true)['net']));
        eq(false, function_exists('scan_trigger'));
        eq(false, function_exists('mon_suggest'));
        eq([], mh_range($id, 0));
        $legacy = mon_clean(['type' => 'tcp', 'host' => '192.0.2.40', 'port' => 443]) + ['id' => $id];
        $legacy['src'] = 'scan';
        mon_update(function ($c) use ($id, $legacy) { $c['monitors'][$id] = $legacy; return $c; });
        mh_add([[$id, $now, 12.5, 1]]);
        eq('scan', mon_all()[$id]['src']);
        eq('manual', mon_clean(['type' => 'ping', 'host' => '192.0.2.40', 'src' => 'scan'])['src']);
        mon_save($id, array_merge($legacy, ['name' => 'Imported']));
        eq('Imported', mon_all()[$id]['name']);
        eq('scan', mon_all()[$id]['src']);
        eq([[$now, 12.5]], mh_range($id, 0));
        eq(false, is_file("$root/scanner.php"));
        eq(false, is_file("$root/bin/scan.php"));
        eq(false, is_file("$root/views/sec-net.php"));
        eq(false, str_contains(file_get_contents("$root/admin.php"), "case 'mon_pick':"));
        eq(false, str_contains(file_get_contents("$root/security.php"), "case 'scan_now':"));
        eq(true, str_contains(file_get_contents("$root/index.php"), 'data-pane="tools-scan"'));
    } finally {
        write_json('monitors.json', $before);
        @unlink(data_file('scanner.json'));
        mh_delete($id);
    }
});

echo "Rules for the pages\n";
test('no inline style, inline script or foreign CDN (strict CSP)', function () use ($root) {
    foreach (array_merge(glob("$root/*.php"), glob("$root/views/*.php"), ["$root/app.js"]) as $f) {
        foreach (file($f) as $i => $l) {
            if (preg_match('/^\s*(\/\/|\*)/', $l)) continue;
            if (preg_match('/<[a-z][^>]*\sstyle="|<script(?![^>]*(?:\bsrc=|type="application\/json"))[^>]*>|\son(click|load|error|change|submit)="|(src|href)="https?:\/\/[^"]*\.(js|css)"/i', $l)) throw new RuntimeException(basename($f) . ':' . ($i + 1) . ' ' . trim(substr($l, 0, 90)));
        }
    }
});
test('install.sh ships every PHP file the portal uses', function () use ($root) {
    $sh = (string)file_get_contents("$root/install.sh");
    foreach (['', 'bin/', 'sources/', 'views/'] as $d) foreach (glob("$root/$d*.php") as $f) {
        $rel = $d . basename($f);
        if (!preg_match('/^\s*(readonly |local )?\w*FILES\w*\+?=\(.*?(?<![\w\/])' . preg_quote($rel, '/') . '(?![\w])/ms', $sh)) throw new RuntimeException("$rel is not in the file list");
    }
});

echo "\n$pass passed, " . count($fail) . " failed\n";
exit($fail ? 1 : 0);
