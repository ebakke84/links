<?php
// Link Portal – kjører sårbarhetsskanningen (nmap + Nuclei).
// Startes av systemd (linkportal-scan.service) hvert 15. minutt og når admin trykker «Skann nå».
// Skanner bare når tidsplanen sier det, eller når admin har bedt om det. --now tvinger en kjøring.
//
// Kjører som egen bruker (linkportal-scan) med CAP_NET_RAW, aldri i PHP-FPM.
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../scanner.php';

$inst = scan_install();
if (!$inst) { fwrite(STDERR, "The scanner is not installed (scanner.json missing).\n"); exit(0); }
$dir    = scan_dir();
$nmap   = (string)($inst['nmap'] ?? '/usr/bin/nmap');
$nuclei = (string)($inst['nuclei'] ?? '/usr/local/lib/linkportal/bin/nuclei');
$force  = in_array('--now', $argv, true);
umask(027);

// --cleanup (ExecStopPost): står status fortsatt som «kjører», ble skanningen stoppet eller krasjet
if (in_array('--cleanup', $argv, true)) {
    $st = scan_read('status.json') ?? [];
    if (($st['state'] ?? '') === 'running') {
        $f = data_file('scan-stop.trigger');
        $stopped = is_file($f) && filemtime($f) >= (int)($st['started'] ?? 0);
        $st = array_merge($st, ['state' => 'idle', 'phase' => '', 'pct' => 0, 'detail' => '', 'finished' => time(), 'updated' => time(),
            'message' => ($stopped ? 'The scan was stopped' : 'The scan was interrupted') . ' after ' . scan_fmt_dur(time() - (int)($st['started'] ?? time())) . ' – showing the results from the last completed scan.']);
        $tmp = "$dir/status.json.tmp." . getmypid();
        file_put_contents($tmp, json_encode($st, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        rename($tmp, "$dir/status.json");
        file_put_contents("$dir/scan.log", '[' . date('Y-m-d H:i:s') . '] ' . ($stopped ? 'Stopped by admin' : 'Interrupted') . "\n", FILE_APPEND);
        lplog('skann', 'warn', $st['message'], [], "$dir/log");
    }
    exit(0);
}

// ---------- Hjelpere ----------
function sw(string $file, array $data): void {   // atomisk skriving i resultatmappa
    global $dir;
    $tmp = "$dir/$file.tmp." . getmypid();
    file_put_contents($tmp, json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    rename($tmp, "$dir/$file");
}
/** Den viktigste feilmeldingen fra et verktøy (uten fargekoder), til admin */
function why(string $out): string {
    $lines = array_values(array_filter(array_map('trim', explode("\n", preg_replace('/\e\[[0-9;]*m/', '', $out) ?? ''))));
    $lines = array_values(array_filter($lines, fn($l) => $l[0] !== '{'));   // hopp over statistikk-JSON
    $hit = array_values(array_filter($lines, fn($l) => preg_match('/\[(FTL|ERR|ERROR|FATAL)\]|error|failed|could not|denied|no such/i', $l)));
    $l = $hit ? end($hit) : (end($lines) ?: 'no message');
    return str_cut(preg_replace('/^\[[A-Z]{3}\]\s*/', '', $l) ?? $l, 220);
}
function logln(string $msg, ?string $lvl = null): void {
    global $dir;
    file_put_contents("$dir/scan.log", '[' . date('Y-m-d H:i:s') . "] $msg\n", FILE_APPEND);
    // Til systemloggen (skannerens egen loggmappe – den har ikke skrivetilgang til portalens data)
    $lvl ??= preg_match('/failed|error:|exit [1-9]/i', $msg) ? 'err' : (preg_match('/^(Interrupted|Stopped)/', $msg) ? 'warn' : (str_starts_with($msg, 'Finished') ? 'ok' : 'info'));
    if (preg_match('/^(nuclei -update-templates: exit 0|templates in )/', $msg)) return;   // støy
    lplog('skann', $lvl, str_cut($msg, 500), [], "$dir/log");
}
function status(array $s, bool $throttle = false): void {
    static $base = [], $last = 0.0;
    $base = array_merge($base, $s, ['updated' => time()]);
    if ($throttle && microtime(true) - $last < 2) return;     // fremdrift skrives maks hvert 2. sekund
    $last = microtime(true);
    sw('status.json', $base);
}
/** Fremdrift i hele skanningen (0–100): maler 0–5 %, nmap 5–60 % fordelt på målene, Nuclei 60–100 % */
function progress(float $phaseFrom, float $phaseTo, float $pct): void {
    status(['pct' => (int)round($phaseFrom + ($phaseTo - $phaseFrom) * max(0, min(100, $pct)) / 100)], true);
}
/** Har admin trykket «Stopp» etter at denne skanningen startet? (sjekkes maks én gang i sekundet) */
function stop_requested(): bool {
    static $last = 0.0, $res = false;
    if ($res || microtime(true) - $last < 1) return $res;
    $last = microtime(true);
    $f = data_file('scan-stop.trigger');
    clearstatcache(true, $f);
    return $res = is_file($f) && filemtime($f) >= (int)($GLOBALS['started'] ?? PHP_INT_MAX);
}
/** Avslutt pent etter «Stopp»: forrige resultat beholdes */
function finish_stopped(): never {
    global $started;
    logln('Stopped by admin');
    status(['state' => 'idle', 'phase' => '', 'pct' => 0, 'finished' => time(), 'detail' => '',
            'message' => 'The scan was stopped after ' . scan_fmt_dur(time() - $started) . ' – showing the results from the last completed scan.']);
    exit(0);
}
/** Kjør kommando uten skall; returnerer [exit-kode, stdout+stderr]. $onOut får hver ny bit av utdataene. */
function run(array $cmd, int $timeout = 0, ?callable $onOut = null): array {
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
    if (!is_resource($p)) return [127, 'could not start ' . $cmd[0]];
    stream_set_blocking($pipes[1], false);
    $out = ''; $start = time();
    while (true) {
        $chunk = stream_get_contents($pipes[1]);
        if ($chunk !== false && $chunk !== '') { $out .= $chunk; if ($onOut) $onOut($chunk); }
        $st = proc_get_status($p);
        if (!$st['running']) { $out .= (string)stream_get_contents($pipes[1]); break; }
        if ($timeout && time() - $start > $timeout) { proc_terminate($p); $out .= "\n[aborted after {$timeout} s]"; break; }
        if (stop_requested()) { proc_terminate($p); usleep(300000); proc_terminate($p, 9); proc_close($p); finish_stopped(); }
        usleep(200000);
    }
    fclose($pipes[1]);
    $code = proc_close($p);
    return [$st['running'] ? 124 : (int)($st['exitcode'] ?? $code), $out];
}

// ---------- Skal vi kjøre? ----------
$lock = fopen("$dir/run.lock", 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);   // kjører allerede

$scfg     = scan_config();
$prevSt  = scan_read('status.json') ?? [];
$trigger = data_file('scan-now.trigger');
$manual  = is_file($trigger) && filemtime($trigger) > (int)($prevSt['started'] ?? 0);
$due     = scan_is_due($scfg, (int)($prevSt['started'] ?? 0), time());
if (!$force && !$manual && !$due) exit(0);

$targets = array_values(array_filter($scfg['targets'], fn($t) => !empty($t['enabled'])));
$started = time();
$GLOBALS['started'] = $started;
file_put_contents("$dir/scan.log", '');
status(['state' => 'running', 'phase' => 'Starter', 'pct' => 0, 'detail' => '', 'started' => $started, 'reason' => $manual || $force ? 'manuell' : 'tidsplan',
        'target' => 0, 'targets' => count($targets), 'finished' => $prevSt['finished'] ?? null, 'message' => '']);
logln('Start (' . ($manual || $force ? 'manual' : 'schedule') . '), ' . count($targets) . ' targets');

if (!$targets) {
    status(['state' => 'idle', 'phase' => '', 'finished' => time(), 'message' => 'No active targets – add networks under Targets.']);
    exit(0);
}

$opt  = $scfg['options'];
$rate = max(50, min(2000, (int)$opt['rate']));
$top  = in_array((int)$opt['top_ports'], [100, 1000], true) ? (int)$opt['top_ports'] : 1000;

// ---------- 1. Oppdater Nuclei-malene ----------
status(['phase' => 'Updating vulnerability templates', 'pct' => 1]);
// Fast mappe for malene (ikke avhengig av HOME/standardstier), oppdateres før hver skanning.
// NB: ikke -duc her – den slår av selve mal-oppdateringen i nyere Nuclei.
$tplDir = "$dir/nuclei-templates";
[$rc, $o] = run([$nuclei, '-update-templates', '-update-template-dir', $tplDir, '-nc'], 900);
logln("nuclei -update-templates: exit $rc " . trim(substr($o, -800)));
$tplCount = 0;
if (is_dir($tplDir)) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tplDir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) if (str_ends_with($f->getFilename(), '.yaml') && ++$tplCount >= 50) break;
}
$tplErr = $rc !== 0 ? 'template update failed: ' . why($o) : '';
if ($tplCount === 0) $tplErr = "found no templates in $tplDir after the update" . ($rc !== 0 || $o !== '' ? ': ' . why($o) : '') . ' – check that the server can reach github.com';
logln("templates in $tplDir: " . ($tplCount >= 50 ? '50+' : $tplCount));
[, $o] = run([$nuclei, '-version', '-duc', '-nc'], 60);
$nucleiVer = preg_match('/Nuclei Engine Version:\s*(v[\d.]+)/i', $o, $m) ? $m[1] : '';
if ($tplCount && is_file("$tplDir/.version")) $tplVerFile = trim((string)file_get_contents("$tplDir/.version"));
$tplVer    = preg_match('/Templates Version:\s*(v[\d.]+)/i', $o, $m) ? $m[1] : ($tplVerFile ?? '');

// ---------- 2. nmap: verter, åpne porter og versjoner ----------
$hosts = []; $errors = [];
foreach ($targets as $i => $t) {
    status(['phase' => "Finding hosts and ports in {$t['name']} ({$t['cidr']})", 'target' => $i + 1, 'pct' => (int)(5 + 55 * $i / count($targets))]);
    $from = 5 + 55 * $i / count($targets); $to = 5 + 55 * ($i + 1) / count($targets);
    // nmap skriver «About 37.50% done» hvert 5. sekund (--stats-every); fasene går 0→100 flere ganger, så vi tar høyeste
    $best = 0.0;
    $nmapProg = function (string $chunk) use ($from, $to, &$best) {
        if (preg_match_all('/About ([\d.]+)% done/', $chunk, $mm)) { $best = max($best, (float)end($mm[1])); progress($from, $to, $best); }
    };
    $gnmap = "$dir/nmap-{$t['id']}.gnmap";
    @unlink($gnmap);
    $args = ['--stats-every', '5s', '-sV', '--version-light', '-T4', '--top-ports', (string)$top, '--open', '--max-retries', '2',
             '--host-timeout', '10m', '--max-rate', (string)$rate, '-oG', $gnmap];
    if ($t['exclude'] !== '') array_push($args, '--exclude', $t['exclude']);
    // SYN-skann med CAP_NET_RAW; faller tilbake til vanlig TCP-tilkobling uten
    [$rc, $o] = run(array_merge([$nmap, '--privileged', '-sS', '-PE', '-PS22,80,443,3389,8080', '-PA80,443'], $args, [$t['cidr']]), 5400, $nmapProg);
    if ($rc !== 0 && !is_file($gnmap)) {
        logln("nmap --privileged failed (exit $rc), trying without: " . trim(substr($o, -200)));
        [$rc, $o] = run(array_merge([$nmap, '-sT', '-PS22,80,443,3389,8080'], $args, [$t['cidr']]), 5400, $nmapProg);
    }
    if ($rc !== 0) { $errors[] = "{$t['name']}: nmap failed (exit $rc): " . why($o); logln("nmap failed for {$t['cidr']}: " . trim(substr($o, -600))); }
    foreach (is_file($gnmap) ? file($gnmap, FILE_IGNORE_NEW_LINES) : [] as $line) {
        if (!preg_match('/^Host: (\S+) \(([^)]*)\)\t(.*)$/', $line, $m)) continue;
        $ip = $m[1];
        $hosts[$ip] ??= ['name' => $m[2], 'target' => $t['name'], 'ports' => []];
        if ($m[2] !== '') $hosts[$ip]['name'] = $m[2];
        if (preg_match('/Ports: (.*?)(\t|$)/', $m[3], $pm)) {
            foreach (explode(', ', $pm[1]) as $p) {
                $f = explode('/', $p);
                if (($f[1] ?? '') !== 'open') continue;
                $hosts[$ip]['ports'][(int)$f[0]] = ['port' => (int)$f[0], 'proto' => $f[2] ?? 'tcp', 'service' => str_replace('|', '/', $f[4] ?? ''),
                    'version' => trim(str_replace('|', '/', $f[6] ?? ''))];
            }
        }
    }
    @unlink($gnmap);
    logln("{$t['cidr']}: ferdig");
}
foreach ($hosts as &$h) { ksort($h['ports']); $h['ports'] = array_values($h['ports']); }
unset($h);
uksort($hosts, fn($a, $b) => ip2long($a) <=> ip2long($b));
$nPorts = array_sum(array_map(fn($h) => count($h['ports']), $hosts));
logln(count($hosts) . " hosts, $nPorts open ports");

// ---------- 3. Nuclei mot det som er funnet ----------
$findings = [];
if ($nPorts && $tplCount === 0) {
    $errors[] = 'Nuclei was not run: ' . $tplErr;
} elseif ($nPorts) {
    status(['phase' => "Looking for vulnerabilities on $nPorts open ports", 'target' => count($targets), 'pct' => 60]);
    $nucProg = function (string $chunk) {   // -stats -sj skriver JSON-linjer med «percent», «requests» og «total»
        if (preg_match_all('/"percent"\s*:\s*"?(\d+)/', $chunk, $mm)) progress(60, 99, (float)end($mm[1]));
        if (preg_match_all('/"requests"\s*:\s*"?(\d+)"?\s*,.*?"total"\s*:\s*"?(\d+)/', $chunk, $mm) || preg_match_all('/"total"\s*:\s*"?(\d+)"?.*?"requests"\s*:\s*"?(\d+)/', $chunk, $mm2)) {
            if (!empty($mm[1])) { $req = (int)end($mm[1]); $tot = (int)end($mm[2]); } else { $tot = (int)end($mm2[1]); $req = (int)end($mm2[2]); }
            if ($tot > 0) status(['detail' => number_format($req) . ' of ' . number_format($tot) . ' requests'], true);
        }
    };
    $list = "$dir/nuclei-targets.txt"; $outF = "$dir/nuclei-out.jsonl";
    $lines = [];
    foreach ($hosts as $ip => $h) foreach ($h['ports'] as $p) $lines[] = "$ip:{$p['port']}";
    file_put_contents($list, implode("\n", $lines) . "\n");
    @unlink($outF);
    $etags = 'dos,fuzz,intrusive,bruteforce' . (!empty($opt['default_login']) ? '' : ',default-login');
    // Omfang: «known» = kjente sårbarheter (standard), «smart» = bare maler for teknologien som finnes, «all» = alt
    $scope = $opt['scope'] ?? 'known';
    $scopeArgs = match ($scope) {
        'smart' => ['-as'],
        'all'   => [],
        default => ['-tags', 'cve,kev,vuln,exposure,misconfig' . (!empty($opt['default_login']) ? ',default-login' : '')],
    };
    $conc = $scope === 'all' ? '15' : '25';
    logln("Nuclei-omfang: $scope");
    [$rc, $o] = run([$nuclei, '-t', $tplDir, '-l', $list, '-jsonl', '-o', $outF, '-silent', '-nc', '-duc',
        '-ni',                                   // ingen interactsh: ingenting sendes til eksterne OAST-tjenester
        '-severity', implode(',', SCAN_SEVERITIES), '-etags', $etags,
        '-rl', (string)min(300, $rate), '-c', $conc, '-bs', $conc, '-timeout', '5', '-retries', '1', '-mhe', '5',
        '-stats', '-sj', '-si', '5', ...$scopeArgs], 14400, $nucProg);
    if ($rc !== 0) { $errors[] = "Nuclei failed (exit $rc): " . why($o) . ($tplErr ? " – $tplErr" : ''); logln("nuclei exit $rc: " . trim(substr($o, -1500))); }
    elseif ($tplErr) $errors[] = ucfirst($tplErr) . ' (scanned with the templates already there)';
    foreach (is_file($outF) ? file($outF, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [] as $line) {
        $j = json_decode($line, true);
        if (!is_array($j)) continue;
        $info = $j['info'] ?? [];
        $sev = strtolower((string)($info['severity'] ?? ''));
        if (!in_array($sev, SCAN_SEVERITIES, true)) continue;
        $matched = (string)($j['matched-at'] ?? $j['host'] ?? '');
        $key = ($j['template-id'] ?? '') . '|' . $matched;
        $cves = array_values(array_filter((array)($info['classification']['cve-id'] ?? []), 'is_string'));
        $findings[$key] = [
            'key' => $key, 'id' => (string)($j['template-id'] ?? ''), 'name' => (string)($info['name'] ?? ''), 'severity' => $sev,
            'cve' => array_map('strtoupper', $cves), 'cvss' => $info['classification']['cvss-score'] ?? null,
            'ip' => (string)($j['ip'] ?? ''), 'port' => (string)($j['port'] ?? ''), 'matched' => $matched,
            'description' => trim((string)($info['description'] ?? '')), 'remediation' => trim((string)($info['remediation'] ?? '')),
            'refs' => array_slice(array_values(array_filter((array)($info['reference'] ?? []), 'is_string')), 0, 5),
            'extracted' => array_slice(array_values((array)($j['extracted-results'] ?? [])), 0, 5),
        ];
    }
    @unlink($list); @unlink($outF);
}
$order = array_flip(SCAN_SEVERITIES);
uasort($findings, fn($a, $b) => [$order[$a['severity']], $a['matched']] <=> [$order[$b['severity']], $b['matched']]);
$counts = array_fill_keys(SCAN_SEVERITIES, 0);
foreach ($findings as $f) $counts[$f['severity']]++;

// ---------- 4. Endringer siden forrige kjøring ----------
$prev = scan_read('latest.json');
$changes = ['first' => $prev === null, 'new_hosts' => [], 'gone_hosts' => [], 'new_ports' => [], 'closed_ports' => [], 'new_findings' => [], 'resolved' => []];
if ($prev) {
    // Bare sammenlign adresser som ble skannet begge gangene (et nytt mål gir ikke «nye verter»)
    $ranges = fn(array $ts) => array_filter(array_map(fn($t) => scan_cidr_range((string)($t['cidr'] ?? '')), $ts));
    $nowR = $ranges($targets); $prevR = $ranges((array)($prev['targets'] ?? []));
    $in = function (int $n, array $rs): bool { foreach ($rs as $r) if ($n >= $r[0] && $n <= $r[1]) return true; return false; };
    $inScope = fn(string $ip) => ($n = ip2long($ip)) !== false && $in($n, $nowR) && $in($n, $prevR);
    $ph = array_filter((array)($prev['hosts'] ?? []), fn($ip) => $inScope((string)$ip), ARRAY_FILTER_USE_KEY);
    $portKeys = fn($hs) => array_merge([], ...array_map(fn($ip, $h) => array_map(fn($p) => "$ip:{$p['port']}", $h['ports']), array_keys($hs), array_values($hs)));
    $hs = array_filter($hosts, fn($ip) => $inScope((string)$ip), ARRAY_FILTER_USE_KEY);
    $changes['new_hosts']    = array_values(array_diff(array_keys($hs), array_keys($ph)));
    $changes['gone_hosts']   = array_values(array_diff(array_keys($ph), array_keys($hosts)));
    $nowPorts = $portKeys($hs); $oldPorts = $portKeys($ph);
    $changes['new_ports']    = array_values(array_diff($nowPorts, $oldPorts));
    $changes['closed_ports'] = array_values(array_diff($oldPorts, $nowPorts));
    $pf = [];
    foreach ((array)($prev['findings'] ?? []) as $f) if ($inScope((string)($f['ip'] ?? ''))) $pf[$f['key']] = $f;
    $nf = array_filter($findings, fn($f) => $inScope($f['ip']));
    $changes['new_findings'] = array_values(array_diff(array_keys($nf), array_keys($pf)));
    foreach (array_diff_key($pf, $nf) as $f) $changes['resolved'][] = ['name' => $f['name'], 'severity' => $f['severity'], 'matched' => $f['matched']];
}

// ---------- 5. Lagre ----------
$finished = time();
$result = [
    'started' => $started, 'finished' => $finished, 'duration' => $finished - $started,
    'targets' => array_map(fn($t) => ['name' => $t['name'], 'cidr' => $t['cidr']], $targets),
    'hosts' => $hosts, 'findings' => array_values($findings), 'counts' => $counts, 'ports' => $nPorts,
    'changes' => $changes, 'errors' => $errors, 'nuclei' => $nucleiVer, 'templates' => $tplVer,
];
@mkdir("$dir/runs", 0750);
sw('runs/' . date('Ymd-His', $started) . '.json', $result);
sw('latest.json', $result);
$runs = glob("$dir/runs/*.json") ?: [];
sort($runs);
foreach (array_slice($runs, 0, max(0, count($runs) - SCAN_KEEP_RUNS)) as $f) @unlink($f);

status(['state' => 'idle', 'phase' => '', 'pct' => 100, 'detail' => '', 'finished' => $finished, 'message' => $errors ? implode('; ', $errors) : '']);
logln("Finished in " . scan_fmt_dur($finished - $started) . ': ' . count($findings) . ' findings (' .
      implode(', ', array_map(fn($s) => "$s {$counts[$s]}", SCAN_SEVERITIES)) . ')');
