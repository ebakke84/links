<?php
// Link Portal – agenter på Linux og Windows.
// Agenten sender en tekstrapport hver time (agent.php). Her lagres den, og funn regnes ut:
//   - kjente sårbarheter i installerte pakker (OSV.dev for Debian/Ubuntu)
//   - manglende sikkerhetsoppdateringer (fra pakkehåndtereren / Windows Update på maskinen)
//   - herdingssjekker, OS uten støtte, ventende omstart
declare(strict_types=1);
require_once __DIR__ . '/vuln.php';
require_once __DIR__ . '/agent_auto.php';
require_once __DIR__ . '/agent_health.php';
require_once __DIR__ . '/agent_docker.php';
require_once __DIR__ . '/webtraffic.php';
require_once __DIR__ . '/agent_diag.php';
require_once __DIR__ . '/agent_live.php';
require_once __DIR__ . '/agent_changes.php';
require_once __DIR__ . '/agent_actions.php';

const AGENT_VERSION_MIN   = 1;
const AGENT_LATEST        = 19;                // agentene oppdaterer seg selv når portalen har en nyere versjon
const AGENT_ONLINE_SEC    = 3 * 3600;          // rapporterer hver time – borte etter 3 t uten rapport (agenter før v2)
const AGENT_CONTACT_SEC   = 10 * 60;           // spør hvert minutt – borte etter 10 min uten kontakt
const AGENT_MAX_REPORT    = 8 * 1024 * 1024;
const AGENT_MIN_INTERVAL  = 20;                // sekunder mellom rapporter fra samme agent
const OSV_QUERY_TTL       = 12 * 3600;         // nye CVE-er fanges opp innen et halvt døgn
const OSV_MAX_FETCH       = 1500;              // maks nye sårbarhetsdetaljer per rapport (resten neste gang)

/** Herdingssjekker: tittel, alvorlighet per OS (null = bare info, aldri et funn) og tiltak */
const AGENT_CHECKS = [
    'firewall'          => ['The host firewall is not active', ['linux' => 'medium', 'windows' => 'high'],
                            'Linux: enable ufw/nftables. Windows: enable Windows Firewall for all profiles.'],
    'ssh_root'          => ['SSH allows root login with a password', 'high', 'Set “PermitRootLogin prohibit-password” or “no” in sshd_config.'],
    'ssh_password'      => ['SSH allows password login', 'medium', 'Use keys and set “PasswordAuthentication no”.'],
    'auto_updates'      => ['Automatic security updates are off', 'low', 'Debian/Ubuntu: install unattended-upgrades, run “dpkg-reconfigure unattended-upgrades”, and check that APT::Periodic::Enable is not 0. RHEL: enable dnf-automatic.timer with apply_updates = yes.'],
    'uid0'              => ['Several accounts with full root access (UID 0)', 'critical', 'Only “root” should have UID 0. Remove or change the other accounts.'],
    'empty_password'    => ['Accounts without a password', 'critical', 'Set a password or lock the accounts (passwd -l).'],
    'insecure_services' => ['Insecure services listening (telnet, FTP, rsh)', 'high', 'Turn off the services and use SSH/SFTP.'],
    'disk_encryption'   => ['The disk is not encrypted', null, ''],
    'smb1'              => ['SMBv1 is enabled', 'high', 'Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false'],
    'rdp_nla'           => ['Remote Desktop is on without NLA', 'high', 'Require Network Level Authentication (NLA) for Remote Desktop.'],
    'bitlocker'         => ['The system disk is not encrypted with BitLocker', 'medium', 'Enable BitLocker for the system disk.'],
    'antivirus'         => ['Antivirus / real-time protection is off', 'critical', 'Enable Microsoft Defender or make sure another antivirus is running.'],
    'av_signatures'     => ['Antivirus definitions are out of date', 'medium', 'Check that Defender gets updates (Update-MpSignature).'],
    'uac'               => ['UAC (User Account Control) is disabled', 'high', 'Set EnableLUA = 1 and restart.'],
    'guest'             => ['The guest account is enabled', 'medium', 'Disable the guest account.'],
];

/** Korte navn til tabellen over sjekker */
const AGENT_CHECK_LABEL = [
    'firewall' => 'Host firewall', 'ssh_root' => 'SSH: root login', 'ssh_password' => 'SSH: password login',
    'auto_updates' => 'Automatic security updates', 'uid0' => 'Accounts with UID 0', 'empty_password' => 'Accounts without a password',
    'insecure_services' => 'Insecure services', 'disk_encryption' => 'Disk encryption', 'smb1' => 'SMBv1', 'rdp_nla' => 'Remote Desktop (NLA)',
    'bitlocker' => 'BitLocker', 'antivirus' => 'Antivirus', 'av_signatures' => 'Antivirus definitions', 'uac' => 'UAC', 'guest' => 'Guest account',
];

/** Slutt på sikkerhetsoppdateringer (standard støtte). Windows: byggnummer. */
const AGENT_EOL = [
    'ubuntu'  => ['16.04' => '2021-04-30', '18.04' => '2023-05-31', '20.04' => '2025-05-31', '22.04' => '2027-06-01', '24.04' => '2029-05-31', '26.04' => '2031-05-31'],
    'debian'  => ['9' => '2022-06-30', '10' => '2024-06-30', '11' => '2026-08-31', '12' => '2028-06-30', '13' => '2030-06-30'],
    'winsrv'  => ['9200' => '2023-10-10', '9600' => '2023-10-10', '14393' => '2027-01-12', '17763' => '2029-01-09', '20348' => '2031-10-14'],
    'winpc'   => ['19044' => '2024-06-11', '19045' => '2025-10-14', '22621' => '2024-10-08', '22631' => '2025-11-11', '26100' => '2026-10-13', '26200' => '2027-10-12'],
];

// =====================================================================
//  Konfigurasjon og registrering
// =====================================================================
function agents_conf(): array {
    $c = read_json('agents.json', []);
    return ['key' => (string)($c['key'] ?? ''), 'agents' => (array)($c['agents'] ?? []), 'allow' => array_values((array)($c['allow'] ?? []))];
}
function agents_update(callable $fn): array {
    $r = update_json('agents.json', fn($d) => $fn(['key' => (string)($d['key'] ?? ''), 'agents' => (array)($d['agents'] ?? []), 'allow' => array_values((array)($d['allow'] ?? []))]));
    @chmod(data_file('agents.json'), 0600);   // inneholder registreringsnøkkelen
    return $r;
}
/** Registreringsnøkkel som agentene bruker første gang (lages ved behov) */
function agents_enroll_key(bool $rotate = false): string {
    $c = agents_conf();
    if ($c['key'] !== '' && !$rotate) return $c['key'];
    $key = bin2hex(random_bytes(20));
    agents_update(function ($d) use ($key) { $d['key'] = $key; return $d; });
    return $key;
}

// ---------- Tillatte nett (redigeres i Sikkerhet → Agenter) ----------
/** Rens en liste fra admin: «10.0.0.0/8, 192.168.1.5» → gyldige nett, eller unntak med hva som er feil */
function agents_clean_allow(string $in): array {
    $out = [];
    foreach (preg_split('/[\s,;]+/', trim($in)) ?: [] as $x) {
        if ($x === '') continue;
        [$net, $bits] = array_pad(explode('/', $x, 2), 2, null);
        $bin = @inet_pton($net);
        $max = $bin === false ? 0 : strlen($bin) * 8;
        if ($bin === false || ($bits !== null && (!ctype_digit($bits) || (int)$bits > $max))) throw new RuntimeException("Invalid network: $x");
        $out[] = $bits === null ? $net : $net . '/' . (int)$bits;
    }
    if (count($out) > 100) throw new RuntimeException('Max 100 networks.');
    return array_values(array_unique($out));
}
function agents_set_allow(array $list): void {
    agents_update(function ($d) use ($list) { $d['allow'] = $list; return $d; });
}
/** Tom liste = alle som når agent.php (styres da bare av nginx/brannmur + token) */
function agent_ip_allowed(string $ip): bool {
    $allow = agents_conf()['allow'];
    if (!$allow) return true;
    foreach ($allow as $c) if (ip_in_cidr($ip, (string)$c)) return true;
    return false;
}

/** «Sjekk nå»: agenten spør portalen hvert minutt (v2+) og kjører når dette er satt */
function agents_request_check(array $ids): void {
    agents_update(function ($d) use ($ids) {
        foreach ($ids as $id) if (isset($d['agents'][$id])) $d['agents'][$id]['check_req'] = time();
        return $d;
    });
}
// ---------- Livstegn (agent.php?a=poll hvert minutt) ----------
/** Lagre siste kontakt i en egen liten fil per agent (ingen lås på agents.json hvert minutt) */
/** Lagre livstegnet, og ev. sammendrag av webtrafikken. Returnerer ID-ene til sammendragene som er tatt hånd om. */
function agent_contact_save(array $a, string $raw, string $ip): array {
    $id = (string)$a['id']; [$raw, $web] = wt_split($raw); [$raw, $diag] = diag_split($raw); $done = [];
    $in = [];
    foreach (explode("\n", substr($raw, 0, 8192)) as $l) if (preg_match('/^(version|boot|last_run|error|transport|sign|actions|act|reboot_at|web|diag)=(.*)$/', trim($l), $m)) $in[$m[1]] = str_cut($m[2], 330);
    $old = agent_contact($id);
    $c = ['t' => time(), 'ip' => $ip, 'version' => (int)($in['version'] ?? 0), 'boot' => (int)($in['boot'] ?? 0),
          'last_run' => (int)($in['last_run'] ?? 0), 'error' => (string)($in['error'] ?? ''), 'transport' => (string)($in['transport'] ?? ''),
          'sign' => preg_match('/^(pinned [A-F0-9]{64}|none)$/', (string)($in['sign'] ?? '')) ? (string)$in['sign'] : '',
          'actions' => ($in['actions'] ?? '') === '1', 'reboot_at' => (int)($in['reboot_at'] ?? 0),
          'web' => in_array($in['web'] ?? '', ['on', 'off', 'block', 'unsafe'], true) ? $in['web'] : '',
          'diag' => in_array($in['diag'] ?? '', ['on', 'block', 'unsafe'], true) ? $in['diag'] : ''];
    if ($h = health_parse(substr($raw, 0, 8192))) $c['h'] = $h;
    $name = agent_display($a);
    if ($old && $c['boot'] && $old['boot'] && abs($c['boot'] - $old['boot']) > 120) lplog('agent', 'info', "$name has restarted", ['id' => $id]);
    if ($old && $old['t'] < time() - AGENT_CONTACT_SEC) lplog('agent', 'ok', "$name is in contact again after " . round((time() - $old['t']) / 60) . ' min', ['id' => $id]);
    if ($c['error'] !== '' && $c['error'] !== ($old['error'] ?? '')) lplog('agent', 'warn', "$name reported an error: " . preg_replace('/^\d+ /', '', $c['error']), ['id' => $id]);
    @file_put_contents(data_file('agents/' . $id . '.contact.json'), json_encode($c, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    // Historikk, endringer og svar på handlinger skal aldri kunne stoppe livstegnet
    try {
        if ($h) health_sample($id, $h);
        chg_add($id, chg_contact($old, $c));
        if (isset($in['act'])) act_ack($a, $in['act']);
        if ($diag) diag_result($id, ...$diag);
    } catch (Throwable $e) { lplog_throttled("ops:$id", 3600, 'agent', 'err', "Health data from $name could not be saved: " . $e->getMessage()); }
    if (wt_want($a)) foreach ($web as [$bid, $txt]) {
        try { wt_store($a, $bid, $txt); $done[] = $bid; }
        catch (Throwable $e) { lplog_throttled("web:$id", 3600, 'agent', 'err', "Web traffic from $name could not be saved: " . $e->getMessage()); }
    }
    return $done;
}
function agent_contact(string $id): ?array {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) return null;
    $j = json_decode((string)@file_get_contents(data_file('agents/' . $id . '.contact.json')), true);
    return is_array($j) ? $j : null;
}
/** Siste gang portalen hørte fra agenten – rapport eller livstegn */
function agent_last_contact(array $a): int {
    $id = (string)($a['id'] ?? ''); $c = agent_contact($id);
    return max((int)($a['last_seen'] ?? 0), (int)($c['t'] ?? 0), live_last($id, $c));
}
/** På nett: på linjen siste halvannet minutt (v19+), livstegn siste 10 min (v2+), eller rapport siste 3 t for eldre agenter som ikke spør */
function agent_online(array $a): bool {
    $id = (string)($a['id'] ?? ''); $c = agent_contact($id);
    if ($c && ($l = live_last($id, $c))) return max($l, $c['t']) > time() - LIVE_GONE;
    if ($c) return $c['t'] > time() - AGENT_CONTACT_SEC;
    return ($a['last_seen'] ?? 0) > time() - AGENT_ONLINE_SEC;
}

function agent_check_pending(array $a): bool { return ($a['check_req'] ?? 0) > ($a['last_seen'] ?? 0); }

function agent_clean_meta(array $m): array {
    $out = [];
    foreach ($m as $k => $v) {
        if (!preg_match('/^[a-z0-9_]{1,32}$/', (string)$k)) continue;
        $out[$k] = str_cut(trim(preg_replace('/[\x00-\x1f]/', ' ', (string)$v) ?? ''), 300);
    }
    return $out;
}

/** Første kontakt: gyldig nøkkel gir egen token. Samme vertsnavn + OS gjenbruker agenten (reinstallasjon). */
function agent_enroll(string $key, array $meta, string $ip): array {
    $c = agents_conf();
    if ($c['key'] === '' || !hash_equals($c['key'], $key)) throw new RuntimeException('Invalid enrolment key', 403);
    $meta = agent_clean_meta($meta);
    $host = strtolower($meta['hostname'] ?? '');
    if ($host === '' || !preg_match('/^[a-z0-9._-]{1,100}$/', $host)) throw new RuntimeException('Missing valid hostname', 400);
    $token = bin2hex(random_bytes(32));
    $id = null;
    agents_update(function ($d) use ($host, $meta, $ip, $token, &$id) {
        if (count($d['agents']) >= 2000) throw new RuntimeException('Too many agents', 409);
        foreach ($d['agents'] as $aid => $a) {
            if (empty($a['pull']) && ($a['hostname'] ?? '') === $host && ($a['os_family'] ?? '') === ($meta['os_family'] ?? '')) { $id = (string)$aid; break; }
        }
        $id ??= bin2hex(random_bytes(6));
        $d['agents'][$id] = array_merge($d['agents'][$id] ?? ['name' => '', 'created' => time(), 'last_seen' => 0], [
            'id' => $id, 'hostname' => $host, 'os_family' => $meta['os_family'] ?? '', 'th' => hash('sha256', $token), 'enrolled_ip' => $ip,
        ]);
        return $d;
    });
    return [$id, $token];
}

function agent_by_token(string $token): ?array {
    if (!preg_match('/^[a-f0-9]{64}$/', $token)) return null;
    $th = hash('sha256', $token);
    foreach (agents_conf()['agents'] as $a) if (hash_equals((string)($a['th'] ?? ''), $th)) return $a;
    return null;
}

function agent_file(string $id): string {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) throw new RuntimeException('Invalid agent id');
    return 'agents/' . $id . '.json';
}
function agent_data(string $id): ?array {
    $d = read_json(agent_file($id), null);
    return is_array($d) ? $d : null;
}
function agent_save_data(string $id, array $data): void {
    if (!is_dir(data_file('agents'))) @mkdir(data_file('agents'), 0750);
    write_json(agent_file($id), $data);
}
function agent_delete(string $id): void {
    agents_update(function ($d) use ($id) { unset($d['agents'][$id]); return $d; });
    @unlink(data_file(agent_file($id)));
    @unlink(data_file('agents/' . $id . '.sum.json'));
    foreach (['.contact.json', '.pull.json', '.pull.lock', '.hist.json', '.calc.json', '.changes.json', '.action.json', '.diag.json', '.diag.lock'] as $x) @unlink(data_file('agents/' . $id . $x));
    try { wt_forget($id); } catch (Throwable $e) { lplog('agent', 'warn', 'Web traffic data could not be deleted: ' . $e->getMessage()); }
    unaccept_prefix('agt:' . $id . ':');
    require_once __DIR__ . '/sec_core.php';
    sec_forget('agent', $id);
}
function agent_rename(string $id, string $name): void {
    agents_update(function ($d) use ($id, $name) {
        if (isset($d['agents'][$id])) $d['agents'][$id]['name'] = str_cut(trim($name), 80);
        return $d;
    });
}
function agent_display(array $a): string { return ($a['name'] ?? '') !== '' ? $a['name'] : (($a['hostname'] ?? '') ?: '?'); }

// =====================================================================
//  Rapportformat (tekst – agentene trenger verken jq eller Python)
//
//    LPAGENT 1
//    @meta        key=value
//    @packages    navn \t versjon \t kildepakke \t kildeversjon \t ekstra
//    @updates     id \t nå \t ny \t sikkerhet(0/1) \t alvorlighet \t tittel \t CVE,CVE
//    @ports       proto \t adresse \t port \t prosess
//    @users       navn \t admin(0/1) \t aktiv(0/1) \t detaljer
//    @checks      id \t pass|fail|info|na \t detaljer
//    @containers  navn \t image \t tilstand \t helse \t … (fra v16, aldri miljøvariabler)
//    @log         tidspunkt \t melding   (agentens egen logg, siste linjer – fra v11)
// =====================================================================
function agent_parse_report(string $raw): array {
    $raw = str_replace("\r", '', $raw);
    if (!str_starts_with($raw, 'LPAGENT ')) throw new RuntimeException('Unknown report format', 400);
    $limits = ['packages' => 30000, 'updates' => 3000, 'ports' => 3000, 'users' => 2000, 'checks' => 200, 'meta' => 200, 'log' => 120, 'auto' => 200, 'containers' => 200];
    $cols = ['packages' => ['name', 'version', 'source', 'source_version', 'extra'],
             'updates'  => ['id', 'current', 'new', 'security', 'severity', 'title', 'cves'],
             'ports'    => ['proto', 'address', 'port', 'process'],
             'users'    => ['name', 'admin', 'enabled', 'detail'],
             'checks'   => ['id', 'status', 'detail'],
             'log'      => ['ts', 'msg'],
             'auto'     => ['key', 'value', 'count', 'by', 'title'],
             'containers' => ['name', 'image', 'state', 'health', 'restarts', 'policy', 'exit', 'started', 'finished', 'project', 'version', 'imgid', 'digests', 'made', 'ports']];
    $r = ['meta' => [], 'packages' => [], 'updates' => [], 'ports' => [], 'users' => [], 'checks' => [], 'log' => [], 'auto' => [], 'containers' => []];
    $sec = null;
    foreach (explode("\n", $raw) as $i => $line) {
        if ($i === 0) { $r['format'] = (int)substr($line, 8); continue; }
        if ($line === '') continue;
        if ($line[0] === '@') { $sec = substr($line, 1); if (!isset($r[$sec])) $sec = null; continue; }
        if ($sec === null || count($r[$sec]) >= $limits[$sec]) continue;
        if ($sec === 'meta') {
            $p = strpos($line, '=');
            if ($p) $r['meta'][substr($line, 0, $p)] = substr($line, $p + 1);
            continue;
        }
        $f = explode("\t", $line);
        $row = [];
        if ($sec === 'log') $f = [$f[0], implode(' ', array_slice($f, 1))];   // tab i meldingen
        foreach ($cols[$sec] as $j => $c) $row[$c] = str_cut(trim((string)($f[$j] ?? '')), in_array($c, ['title', 'detail', 'msg', 'digests'], true) ? 300 : 200);
        if ($sec === 'log') {   // kontrolltegn ut, og skjul noe som ligner en hemmelighet også her (eldre/egne agenter)
            $row['msg'] = (string)preg_replace(['/[\x00-\x08\x0b-\x1f\x7f]/', '/((?:token|key|secret|pass(?:word)?)[=:] ?|bearer )[^ &"]+/i'], ['', '$1***'], $row['msg']);
        }
        if ($row[$cols[$sec][0]] === '') continue;
        $r[$sec][] = $row;
    }
    $r['meta'] = agent_clean_meta($r['meta']);
    if (($r['meta']['hostname'] ?? '') === '') throw new RuntimeException('The report has no hostname', 400);
    return $r;
}

/** Lagre rapporten med en gang (svaret til agenten), funnene regnes ut etterpå */
function agent_store_report(array $agent, array $rep, string $ip): void {
    $id = $agent['id'];
    $old = agent_data($id) ?? [];
    $data = array_merge($old, ['report' => $rep, 'received' => time(), 'ip' => $ip, 'processing' => true]);
    agent_save_data($id, $data);
    try { chg_add($id, isset($old['report']['meta']) ? chg_diff($old['report'], $rep) : [['os', 'First report from the agent']]); }
    catch (Throwable $e) { lplog_throttled("chg:$id", 3600, 'agent', 'err', 'Changes could not be saved: ' . $e->getMessage(), ['id' => $id]); }
    agents_update(function ($d) use ($id, $rep, $ip, $agent) {
        if (!isset($d['agents'][$id])) return $d;
        $m = $rep['meta'];
        $d['agents'][$id] = array_merge($d['agents'][$id], ['last_seen' => time(), 'ip' => $ip, 'hostname' => strtolower($m['hostname']),
            'os' => $m['os_name'] ?? '', 'os_family' => $m['os_family'] ?? '', 'agent_version' => $m['agent_version'] ?? '',
            'transport' => empty($agent['pull']) ? agent_transport($m) : 'portal']);
        return $d;
    });
}

/**
 * Hvordan agenten snakker med portalen: http | https-unverified | https-pinned | https.
 * Det portalen selv ser (kom forespørselen over HTTPS?) vinner over det agenten melder.
 */
function agent_transport(array $meta): string {
    $tls = ($_SERVER['HTTPS'] ?? '') === 'on' || ($_SERVER['HTTPS'] ?? '') === '1';
    if (!$tls && PHP_SAPI !== 'cli') return 'http';
    $t = (string)($meta['transport'] ?? '');
    return in_array($t, ['https', 'https-pinned', 'https-unverified'], true) ? $t : ($tls ? 'https' : 'http');
}
const AGENT_TRANSPORT = [
    'http'             => ['gone', 'HTTP', 'Unencrypted: token and reports travel in clear text. Reinstall the agent with https://.'],
    'https-unverified' => ['warn', 'Not verified', 'Encrypted, but the agent does not verify the certificate (--insecure). Reinstall with the command under “Add agent”, and it is verified against the portal CA.'],
    'https-pinned'     => ['ok',   'Portal CA', 'Encrypted, and the certificate is verified against the portal’s own CA.'],
    'https'            => ['ok',   'HTTPS', 'Encrypted and the certificate is verified.'],
    'portal'           => ['ok',   'Portal connects', 'The portal connects to the agent through a port forward. The content is encrypted (AES-256) and both sides prove who they are with a key only this agent and the portal have.'],
];
// ---------------------------------------------------------------------
//  Signerte agentoppdateringer
// ---------------------------------------------------------------------
// Agentskriptene signeres med bin/sign-agent.sh på en maskin du stoler på (nøkkelen er aldri på portalen).
// Portalen har bare den offentlige nøkkelen (agent/signing-pub.pem) og sjekker signaturene her.
// Stemmer de ikke, får agentene ikke tilbud om oppdatering – og agenter med festet nøkkel nekter uansett.
const AGENT_SIGN_FILES = ['linkportal-agent.sh', 'linkportal-agent.ps1'];

/** Fingeravtrykk: SHA-256 av RSA-modulus som store heks-tegn (samme regel i sign-agent.sh og agentene) */
function agent_sign_fp_of(string $pem): ?string {
    $k = @openssl_pkey_get_public($pem);
    $d = $k ? openssl_pkey_get_details($k) : null;
    if (!$d || ($d['type'] ?? -1) !== OPENSSL_KEYTYPE_RSA || empty($d['rsa']['n'])) return null;
    $hex = preg_replace('/^(00)+/', '', strtoupper(bin2hex($d['rsa']['n'])));
    return strtoupper(hash('sha256', $hex));
}

/** ['on' => bool, 'fp' => string, 'ok' => bool, 'bad' => [filer], 'bits' => int] */
function agent_signing(): array {
    static $c = null;
    if ($c !== null) return $c;
    $dir = __DIR__ . '/agent/';
    $pem = @file_get_contents($dir . 'signing-pub.pem');
    if ($pem === false || trim($pem) === '') return $c = ['on' => false, 'fp' => '', 'ok' => false, 'bad' => [], 'bits' => 0];
    $fp = agent_sign_fp_of($pem);
    $key = $fp ? openssl_pkey_get_public($pem) : false;
    $bad = [];
    foreach (AGENT_SIGN_FILES as $f) {
        $data = @file_get_contents($dir . $f);
        $sig = base64_decode(trim((string)@file_get_contents($dir . $f . '.sig')), true);
        if (!$key || $data === false || !$sig || openssl_verify($data, $sig, $key, OPENSSL_ALGO_SHA256) !== 1) $bad[] = $f;
    }
    if (!is_file($dir . 'signing-pub.xml')) $bad[] = 'signing-pub.xml';
    return $c = ['on' => true, 'fp' => (string)$fp, 'ok' => $fp !== null && !$bad, 'bad' => $bad,
                 'bits' => $key ? (int)(openssl_pkey_get_details($key)['bits'] ?? 0) : 0];
}

/** Versjonen agentene får tilbud om. Med signering på, men ugyldige signaturer, tilbys ingen oppdatering. */
function agent_latest_offered(): int {
    $s = agent_signing();
    return $s['on'] && !$s['ok'] ? 0 : AGENT_LATEST;
}

/** SSL-oppsettet fra install.sh (tls.json) */
function portal_tls(): array {
    static $c = null;
    return $c ??= (array)read_json('tls.json', []) + ['mode' => '', 'proxy' => '', 'ca_sha256' => '', 'ca_not_after' => 0, 'cert_not_after' => 0];
}

// =====================================================================
//  Funn
// =====================================================================

/** CVSS 3.x basisscore fra vektor */
function cvss3_score(string $vec): ?float {
    if (!preg_match('#^CVSS:3\.[01]/(.+)$#', $vec, $m)) return null;
    $v = [];
    foreach (explode('/', $m[1]) as $p) { [$k, $x] = array_pad(explode(':', $p, 2), 2, ''); $v[$k] = $x; }
    foreach (['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'] as $k) if (!isset($v[$k])) return null;
    $changed = $v['S'] === 'C';
    $av = ['N' => .85, 'A' => .62, 'L' => .55, 'P' => .2][$v['AV']] ?? null;
    $ac = ['L' => .77, 'H' => .44][$v['AC']] ?? null;
    $ui = ['N' => .85, 'R' => .62][$v['UI']] ?? null;
    $pr = ['N' => .85, 'L' => $changed ? .68 : .62, 'H' => $changed ? .5 : .27][$v['PR']] ?? null;
    $cia = fn($x) => ['H' => .56, 'L' => .22, 'N' => 0.0][$x] ?? null;
    [$c, $i, $a] = [$cia($v['C']), $cia($v['I']), $cia($v['A'])];
    if (in_array(null, [$av, $ac, $ui, $pr, $c, $i, $a], true)) return null;
    $iss = 1 - (1 - $c) * (1 - $i) * (1 - $a);
    $impact = $changed ? 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15) : 6.42 * $iss;
    if ($impact <= 0) return 0.0;
    $expl = 8.22 * $av * $ac * $pr * $ui;
    $raw = $changed ? min(1.08 * ($impact + $expl), 10) : min($impact + $expl, 10);
    return ceil(round($raw * 100000) / 10000) / 10;
}
function cvss_level(?float $s): ?string {
    if ($s === null) return null;
    return $s >= 9 ? 'critical' : ($s >= 7 ? 'high' : ($s >= 4 ? 'medium' : ($s > 0 ? 'low' : null)));
}

/** OSV-økosystem for maskinen, eller null hvis det ikke støttes */
function osv_ecosystem(array $m): ?string {
    $id = strtolower($m['os_id'] ?? ''); $v = (string)($m['os_version'] ?? '');
    if ($id === 'ubuntu' && preg_match('/^(\d+)\.(\d+)/', $v, $x)) {
        $lts = (int)$x[1] % 2 === 0 && $x[2] === '04';
        return 'Ubuntu:' . $x[1] . '.' . $x[2] . ($lts ? ':LTS' : '');
    }
    if ($id === 'debian' && preg_match('/^(\d+)/', $v, $x)) return 'Debian:' . $x[1];
    return null;
}
function osv_base(): string { return rtrim(getenv('LINKPORTAL_OSV_URL') ?: 'https://api.osv.dev', '/'); }

function osv_http(string $method, string $path, ?array $body = null): array {
    $ch = curl_init(osv_base() . $path);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60, CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'User-Agent: linkportal-agent-matcher']]);
    if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    $res = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($res === false || $code !== 200) throw new RuntimeException('OSV did not respond (' . ($res === false ? curl_error($ch) : "HTTP $code") . ')');
    $j = json_decode((string)$res, true);
    if (!is_array($j)) throw new RuntimeException('Invalid response from OSV');
    return $j;
}

/** Hvilke sårbarhets-ID-er gjelder for pakke@versjon. Cachet per økosystem i 12 t. */
function osv_query(string $eco, array $pkgs): array {
    if (!is_dir(data_file('osv'))) @mkdir(data_file('osv'), 0750);
    $cf = 'osv/q-' . substr(sha1($eco), 0, 12) . '.json';
    $cache = read_json($cf, []);
    $now = time(); $todo = []; $out = [];
    foreach ($pkgs as $name => $ver) {
        $k = "$name@$ver";
        if (isset($cache[$k]) && $cache[$k][0] > $now - OSV_QUERY_TTL) $out[$name] = $cache[$k][1];
        else $todo[] = [$name, $ver];
    }
    foreach (array_chunk($todo, 800) as $chunk) {
        $res = osv_http('POST', '/v1/querybatch', ['queries' => array_map(fn($p) => ['package' => ['name' => $p[0], 'ecosystem' => $eco], 'version' => $p[1]], $chunk)]);
        foreach ($chunk as $i => [$name, $ver]) {
            $ids = array_values(array_filter(array_map(fn($v) => (string)($v['id'] ?? ''), $res['results'][$i]['vulns'] ?? [])));
            $cache["$name@$ver"] = [$now, $ids];
            $out[$name] = $ids;
        }
    }
    if ($todo) {
        $cache = array_filter($cache, fn($e) => $e[0] > $now - 7 * 86400);   // rydd gamle versjoner
        write_json($cf, $cache);
    }
    return $out;
}

/** Detaljer for sårbarheter (cachet på disk; hentes parallelt) */
function osv_details(array $ids): array {
    $dir = data_file('osv/v');
    if (!is_dir($dir)) @mkdir($dir, 0750, true);
    $out = []; $miss = [];
    foreach (array_unique($ids) as $id) {
        if (!preg_match('/^[A-Za-z0-9._:-]{3,80}$/', $id)) continue;
        $f = "$dir/" . str_replace(':', '_', $id) . '.json';
        if (is_file($f) && filemtime($f) > time() - 14 * 86400 && ($j = json_decode((string)file_get_contents($f), true))) $out[$id] = $j;
        else $miss[] = $id;
    }
    $miss = array_slice($miss, 0, OSV_MAX_FETCH);
    $mh = curl_multi_init(); $handles = []; $queue = $miss;
    $start = function () use (&$queue, &$handles, $mh) {
        $id = array_shift($queue);
        $ch = curl_init(osv_base() . '/v1/vulns/' . rawurlencode($id));
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_HTTPHEADER => ['User-Agent: linkportal-agent-matcher']]);
        curl_multi_add_handle($mh, $ch);
        $handles[(int)$ch] = [$ch, $id];
    };
    for ($n = 0; $n < 12 && $queue; $n++) $start();
    do {
        curl_multi_exec($mh, $running);
        while ($info = curl_multi_info_read($mh)) {
            [$ch, $id] = $handles[(int)$info['handle']];
            $body = curl_multi_getcontent($ch);
            if ((int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE) === 200 && ($j = json_decode((string)$body, true))) {
                $slim = osv_slim($j);
                @file_put_contents("$dir/" . str_replace(':', '_', $id) . '.json', json_encode($slim));
                $out[$id] = $slim;
            }
            curl_multi_remove_handle($mh, $ch);
            unset($handles[(int)$info['handle']]);
            if ($queue) $start();
        }
        if ($running) curl_multi_select($mh, 1.0);
    } while ($running || $handles);
    curl_multi_close($mh);
    return $out;
}

/** Bare det vi trenger fra en OSV-post */
function osv_slim(array $j): array {
    $sev = null; $score = null;
    foreach ((array)($j['severity'] ?? []) as $s) {
        if (($s['type'] ?? '') === 'CVSS_V3' && ($x = cvss3_score((string)($s['score'] ?? ''))) !== null) { $score = $x; $sev = cvss_level($x); }
        if (($s['type'] ?? '') === 'Ubuntu' && !$sev) $sev = ['critical' => 'critical', 'high' => 'high', 'medium' => 'medium', 'low' => 'low', 'negligible' => 'low'][strtolower((string)($s['score'] ?? ''))] ?? null;
    }
    $fixed = [];
    foreach ((array)($j['affected'] ?? []) as $a) {
        $k = ($a['package']['ecosystem'] ?? '') . '|' . ($a['package']['name'] ?? '');
        foreach ((array)($a['ranges'] ?? []) as $r) foreach ((array)($r['events'] ?? []) as $e) if (isset($e['fixed'])) $fixed[$k] = (string)$e['fixed'];
        if (!$sev && !empty($a['ecosystem_specific']['urgency'])) {
            $sev = ['high' => 'high', 'medium' => 'medium', 'low' => 'low', 'unimportant' => 'low', 'not yet assigned' => null][strtolower((string)$a['ecosystem_specific']['urgency'])] ?? null;
        }
    }
    $cves = array_values(array_filter(array_merge([(string)($j['id'] ?? '')], (array)($j['aliases'] ?? []), (array)($j['upstream'] ?? [])), fn($x) => str_starts_with((string)$x, 'CVE-')));
    return ['id' => (string)($j['id'] ?? ''), 'cves' => array_values(array_unique($cves)), 'summary' => str_cut((string)($j['summary'] ?? $j['details'] ?? ''), 240),
            'sev' => $sev, 'score' => $score, 'fixed' => $fixed, 'published' => substr((string)($j['published'] ?? ''), 0, 10)];
}

function agent_eol(array $m): ?array {
    // Først endoflife.date (oppdateres ukentlig), ellers den innebygde tabellen under
    require_once __DIR__ . '/eol.php';
    if (($pc = eol_os_cycle($m)) && ($e = eol_lookup($pc[0], $pc[1]))) return $e;
    $fam = $m['os_family'] ?? ''; $id = strtolower($m['os_id'] ?? '');
    $date = null; $label = $m['os_name'] ?? '';
    if ($fam === 'windows') {
        $build = (string)(int)($m['os_build'] ?? '');
        $server = stripos($label, 'server') !== false;
        $date = AGENT_EOL[$server ? 'winsrv' : 'winpc'][$build] ?? null;
        if ($date && !$server && preg_match('/enterprise|education/i', $label) && (int)$build >= 22000) $date = date('Y-m-d', strtotime("$date +1 year"));
    } elseif (isset(AGENT_EOL[$id])) {
        $v = $id === 'debian' ? (string)(int)($m['os_version'] ?? '') : (string)($m['os_version'] ?? '');
        $date = AGENT_EOL[$id][$v] ?? null;
    }
    return $date ? ['date' => $date, 'ts' => strtotime($date . ' 23:59:59'), 'eoes' => null, 'src' => 'built-in table', 'product' => $id] : null;
}

/** Regn ut funn for agenten (kjøres etter at agenten har fått svar) */
/**
 * CVE-funn fra forrige behandling som fortsatt gjelder: samme kildepakke med samme versjon.
 * Er pakken oppgradert eller borte, slippes funnet (det kan være rettet – neste vellykkede OSV-oppslag avgjør).
 */
function agent_keep_cve_findings(array $old, array $src): array {
    $out = [];
    foreach ($old as $f) {
        if (($f['kind'] ?? '') !== 'cve' || !preg_match('/^pkg:([^@]+)@/', (string)($f['key'] ?? ''), $m)) continue;
        $pkg = $m[1];
        // Versjonen funnet gjaldt: eget felt fra 1.16, ellers fra tittelen «pakke versjon – …»
        $ver = (string)($f['pkgver'] ?? (preg_match('/^' . preg_quote($pkg, '/') . ' (\S+) – /u', (string)$f['title'], $t) ? $t[1] : ''));
        if ($ver === '' || ($src[$pkg] ?? null) !== $ver) continue;
        $out[$f['key']] = $f + ['pkgver' => $ver, 'pkg' => $pkg];
    }
    return $out;
}

function agent_process(string $id): void {
    $data = agent_data($id);
    if (!$data || empty($data['report'])) return;
    $r = $data['report']; $m = $r['meta']; $fam = $m['os_family'] ?? 'linux';
    $find = [];
    $add = function (string $key, string $sev, string $title, string $detail = '', string $fix = '', array $cves = [], string $kind = 'check') use (&$find) {
        $find[$key] = ['key' => $key, 'severity' => $sev, 'title' => $title, 'detail' => $detail, 'fix' => $fix, 'cves' => $cves, 'kind' => $kind];
    };

    // --- Kjente sårbarheter i pakker (OSV) ---
    $osv = ['status' => 'not supported for this OS', 'unfixed' => 0, 'vulns' => 0];
    $covered = [];
    $eco = $fam === 'linux' ? osv_ecosystem($m) : null;
    if ($eco) {
        $src = [];
        foreach ($r['packages'] as $p) {
            $n = $p['source'] !== '' ? $p['source'] : $p['name'];
            $v = $p['source_version'] !== '' ? $p['source_version'] : $p['version'];
            if ($n !== '' && $v !== '') $src[$n] = $v;
        }
        try {
            $hits = osv_query($eco, $src);
            $det = osv_details(array_merge([], ...array_values($hits)));
            foreach ($hits as $pkg => $ids) {
                if (!$ids) continue;
                $byCve = []; $sev = 'low'; $fix = '';
                foreach ($ids as $vid) {
                    $d = $det[$vid] ?? null;
                    if (!$d) continue;
                    $fx = $d['fixed']["$eco|$pkg"] ?? '';
                    if ($fx === '') { $osv['unfixed']++; continue; }       // ingen rettelse fra distroen ennå – bare telles
                    $s = $d['sev'] ?? 'medium';
                    foreach ($d['cves'] ?: [$d['id']] as $c) {
                        if (!isset($byCve[$c]) || sev_rank($s) > sev_rank($byCve[$c]['sev'])) $byCve[$c] = ['sev' => $s, 'sum' => $d['summary'], 'score' => $d['score']];
                    }
                    $sev = sev_max($sev, $s);
                    if (strcmp($fx, $fix) > 0) $fix = $fx;
                }
                if (!$byCve) continue;
                uasort($byCve, fn($a, $b) => sev_rank($b['sev']) <=> sev_rank($a['sev']));
                $osv['vulns'] += count($byCve);
                $covered[$pkg] = true;
                $lines = [];
                foreach (array_slice($byCve, 0, 12, true) as $c => $x) $lines[] = $c . ' (' . (VULN_SEV_NO[$x['sev']] ?? $x['sev']) . ($x['score'] ? ' ' . $x['score'] : '') . ')' . ($x['sum'] ? ': ' . $x['sum'] : '');
                if (count($byCve) > 12) $lines[] = '… and ' . (count($byCve) - 12) . ' more';
                $add("pkg:$pkg@$fix", $sev, "$pkg {$src[$pkg]} – " . count($byCve) . ' known vulnerabilit' . (count($byCve) === 1 ? 'y' : 'ies'),
                    implode("\n", $lines), "Update to $fix or newer (apt upgrade).", array_keys($byCve), 'cve');
                $find["pkg:$pkg@$fix"]['pkgver'] = $src[$pkg];
            }
            $osv['status'] = 'ok';
        } catch (Throwable $e) {
            $osv['status'] = 'error: ' . $e->getMessage();
            // OSV svarte ikke: behold CVE-funnene fra forrige vellykkede oppslag for pakker som har samme versjon,
            // ellers blir de «løst» nå og «gjenåpnet» ved neste rapport (falske hendelser og varsler)
            $kept = agent_keep_cve_findings((array)($data['findings'] ?? []), $src);
            foreach ($kept as $k => $f) { $find[$k] = $f; $covered[$f['pkg']] = true; unset($find[$k]['pkg']); }
            if (isset($data['osv']['vulns'])) $osv['vulns'] = count($kept);
            $osv['kept'] = count($kept);
        }
    }

    // --- Manglende oppdateringer ---
    $srcOf = [];
    foreach ($r['packages'] as $p) $srcOf[$p['name']] = $p['source'] !== '' ? $p['source'] : $p['name'];
    $secUpd = 0; $allUpd = count($r['updates']); $bySrc = [];
    $msrc = ['critical' => 'critical', 'important' => 'high', 'moderate' => 'medium', 'low' => 'low'];
    foreach ($r['updates'] as $u) {
        if ($u['security'] !== '1') continue;
        $secUpd++;
        if ($fam === 'windows') {
            $sev = $msrc[strtolower($u['severity'])] ?? 'medium';
            $cves = array_values(array_filter(array_map('trim', explode(',', $u['cves']))));
            $add('kb:' . $u['id'], $sev, $u['title'] !== '' ? $u['title'] : 'Security update ' . $u['id'],
                $cves ? 'Fixes ' . implode(', ', array_slice($cves, 0, 15)) . (count($cves) > 15 ? ' …' : '') : '', 'Install via Windows Update.', $cves, 'update');
        } else {
            $src = $srcOf[$u['id']] ?? $u['id'];
            if (!isset($covered[$src])) $bySrc[$src][] = $u;      // samles per kildepakke (som distroens sikkerhetsvarsler)
        }
    }
    foreach ($bySrc as $src => $us) {
        $new = max(array_column($us, 'new'));
        $names = array_column($us, 'id');
        $add("upd:$src@$new", 'medium', 'Security update pending: ' . $src . (count($us) > 1 ? ' (' . count($us) . ' packages)' : ''),
            implode(', ', array_slice($names, 0, 20)) . (count($names) > 20 ? ' …' : '') . "\n{$us[0]['current']} → $new", 'Run apt upgrade / dnf upgrade.', [], 'update');
    }
    if (($m['reboot_required'] ?? '0') === '1') {
        $add('reboot', 'medium', 'Reboot pending to complete updates', $m['reboot_reason'] ?? '', 'Restart the machine in a suitable window.');
    }

    // --- OS uten støtte ---
    // Utløpt = høy, innen 90 dager = middels, innen 180 dager = lav (eol.php)
    if (($eol = agent_eol($m)) && ($sv = eol_severity($eol['ts']))) {
        [$sev, $left] = $sv;
        [$title, $detail, $fix] = eol_finding_text($m['os_name'] ?? 'The operating system', $eol, $left);
        $add($left < 0 ? 'eol' : 'eol-soon', $sev, $title, $detail, $fix, [], 'eol');
    }

    // --- Herding ---
    foreach ($r['checks'] as $c) {
        if ($c['status'] !== 'fail' || !isset(AGENT_CHECKS[$c['id']])) continue;
        [$title, $sev, $fix] = AGENT_CHECKS[$c['id']];
        if (is_array($sev)) $sev = $sev[$fam] ?? 'medium';
        if ($sev === null) continue;
        $add('chk:' . $c['id'], $sev, $title, $c['detail'], $fix, [], 'check');
    }

    uasort($find, fn($a, $b) => [sev_rank($b['severity']), $a['title']] <=> [sev_rank($a['severity']), $b['title']]);
    $now = time();
    $seen = (array)($data['seen'] ?? []);
    foreach ($find as $k => $_) $seen[$k] ??= $now;
    $seen = array_intersect_key($seen, $find);
    $data = agent_data($id) ?? $data;   // kan ha kommet ny rapport i mellomtiden
    $data['findings'] = array_values($find);
    $data['seen'] = $seen;
    $data['osv'] = $osv + ['eco' => $eco];
    $data['updates_total'] = $allUpd;
    $data['updates_security'] = $secUpd;
    $data['eol'] = $eol;
    $data['processed'] = $now;
    $data['processing'] = false;
    agent_save_data($id, $data);
    // Lite sammendrag til oversikten og forsiden (så de slipper å lese hele rapporten for hver maskin)
    write_json('agents/' . $id . '.sum.json', [
        'f' => array_map(fn($f) => [$f['key'], $f['severity']], array_values($find)),
        'updates_security' => $secUpd, 'updates_total' => $allUpd, 'eol' => $eol,
        'auto' => ($au = agent_auto($r)) ? array_intersect_key($au, array_flip(['state', 'label', 'why', 'what', 'reboot_short', 'last'])) : null,
        'os_name' => $m['os_name'] ?? '', 'reboot' => ($m['reboot_required'] ?? '0') === '1',
    ]);
    $ag = agents_conf()['agents'][$id] ?? ['hostname' => $id];
    $sevc = array_count_values(array_column($find, 'severity'));
    lplog('agent', str_starts_with((string)$osv['status'], 'error') ? 'warn' : 'info',
        'Report from ' . agent_display($ag) . ': ' . count($find) . ' findings' . ($sevc ? ' (' . implode(', ', array_map(fn($k) => $sevc[$k] . ' ' . mb_strtolower(VULN_SEV_NO[$k]), array_keys(array_intersect_key(array_flip(VULN_SEVERITIES), $sevc)))) . ')' : '')
        . ", $secUpd security updates" . (str_starts_with((string)$osv['status'], 'error') ? ' – CVE lookup ' . $osv['status'] : ''),
        ['id' => $id, 'packages' => count($r['packages'] ?? []), 'agent' => 'v' . ($m['agent_version'] ?? '?')]);
    agent_sec_sync($id);
}
/** Oppdater sikkerhetsoversikten (funndatabasen og enhetene) for denne agenten */
function agent_sec_sync(string $id): void {
    try { require_once __DIR__ . '/sec_core.php'; sec_sync('agent', $id); }
    catch (Throwable $e) { error_log('linkportal sec_sync: ' . $e->getMessage()); }
}
function agent_sum(string $id): array {
    agent_file($id);
    return read_json('agents/' . $id . '.sum.json', []);
}

// =====================================================================
//  Oversikt
// =====================================================================
function agent_counts(string $id, ?array $data): array {
    $c = array_fill_keys(VULN_SEVERITIES, 0);
    if (isset($data['f'])) { foreach ($data['f'] as [$k, $sev]) if (!is_accepted("agt:$id:$k") && isset($c[$sev])) $c[$sev]++; return $c; }
    foreach ((array)($data['findings'] ?? []) as $f) if (!is_accepted("agt:$id:" . $f['key']) && isset($c[$f['severity']])) $c[$f['severity']]++;
    return $c;
}
function agents_list(): array {
    $out = [];
    foreach (agents_conf()['agents'] as $id => $a) {
        $d = agent_sum((string)$id);
        $out[] = $a + ['data' => $d, 'counts' => agent_counts((string)$id, $d), 'online' => agent_online($a), 'contact' => agent_last_contact($a)];
    }
    usort($out, fn($a, $b) => strcasecmp(agent_display($a), agent_display($b)));
    return $out;
}
/** Uten agenter som er lagt til, men ikke installert ennå (der portalen kobler til) – de er ikke «borte» */
function agents_active(): array { return array_values(array_filter(agents_list(), fn($a) => empty($a['pull']) || $a['contact'])); }
function agents_summary(): ?array {
    $list = agents_active();
    if (!$list) return null;
    $c = array_fill_keys(VULN_SEVERITIES, 0); $off = 0; $upd = 0;
    foreach ($list as $a) {
        foreach (VULN_SEVERITIES as $s) $c[$s] += $a['counts'][$s];
        if (!$a['online']) $off++;
        $upd += (int)($a['data']['updates_security'] ?? 0);
    }
    return ['total' => count($list), 'offline' => $off, 'counts' => $c, 'security_updates' => $upd];
}
