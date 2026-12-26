<?php
// Link Portal – agenter der portalen kobler til (i stedet for at agenten kontakter portalen).
// For servere som ikke når portalen: brannmuren der sender en port (NAT) inn til agenten, og bin/agent-pull.php
// kobler til hvert minutt. Vanlige agenter (agent.php) berøres ikke av noe her.
//
//   Portalen → agenten:  LPA1 id nonce run have lengde sha256 mac \n [oppdatering]
//   Agenten → portalen:  LPA1 nonce lengde1 lengde2 sha256 sha256 mac \n [status] [rapport]
//   Status og rapport:   LPB1 navn tid mac \n  AES-256-CBC(gzip(tekst))   (HMAC over hode og kryptert innhold)
//
// Hver agent har sin egen tilfeldige 256-bits nøkkel. Egne nøkler utledes for hver bruk, så den delen av agenten som
// lytter på nettet, bare har nøklene til selve samtalen – ikke til innholdet eller til oppdateringer.
declare(strict_types=1);
require_once __DIR__ . '/agents.php';

const PULL_PORT        = 28443;                 // forslag til port
const PULL_TIMEOUT     = 8;                     // sekunder for å koble til
const PULL_DEADLINE    = 40;                    // sekunder for hele samtalen
const PULL_MAX_STATUS  = 8 * 1024 * 1024;       // webtrafikken følger med livstegnet
const PULL_STALE       = 15 * 60;               // agenten svarer, men statusen dens er ikke fornyet
const PULL_RUN_RETRY   = 10 * 60;               // be om ny sjekk på nytt hvis det ikke kom noen rapport
const PULL_UPD_RETRY   = 3600;                  // tilby samme oppdatering på nytt

function agent_is_pull(array $a): bool { return !empty($a['pull']); }
function pull_key(string $secret, string $use): string { return hash('sha256', "linkportal-agent:$use:$secret"); }

// ---------- Tilstand (egen fil per agent, så agents.json ikke låses hvert minutt) ----------
function pull_state_file(string $id): string {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) throw new RuntimeException('Invalid agent id');
    return 'agents/' . $id . '.pull.json';
}
function pull_state(string $id): array {
    return (array)read_json(pull_state_file($id), []) + ['tried' => 0, 'ok' => 0, 'error' => '', 'have' => 0, 'st_ts' => 0, 'st_at' => 0, 'run' => 0, 'run_at' => 0, 'upd' => 0, 'upd_at' => 0];
}
function pull_trigger(): void { @file_put_contents(data_file('agent-pull.trigger'), date('c') . "\n"); }

// ---------- Opprette og endre ----------
/** Adresse uten skjema og port: vertsnavn, IPv4 eller IPv6 */
function pull_clean_host(string $h): string {
    $h = trim($h, " \t\r\n[]");
    if (filter_var($h, FILTER_VALIDATE_IP)) return $h;
    if (strlen($h) > 253 || !preg_match('/^(?=.*[a-z])[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i', $h) || str_contains($h, '..')) throw new RuntimeException('Enter the address as an IP address or hostname, without https:// and port.');
    return strtolower($h);
}
function pull_clean_port(mixed $p, string $what): int {
    $p = trim((string)$p);
    if (!ctype_digit($p) || (int)$p < 1 || (int)$p > 65535) throw new RuntimeException("$what must be 1–65535.");
    return (int)$p;
}
function pull_add(array $in): string {
    $name = str_cut(trim((string)($in['name'] ?? '')), 80);
    if ($name === '') throw new RuntimeException('Enter a name for the machine.');
    $fam = ($in['os'] ?? '') === 'windows' ? 'windows' : 'linux';
    $port = pull_clean_port($in['port'] ?? '', 'The port');
    $pull = ['host' => pull_clean_host((string)($in['host'] ?? '')), 'port' => $port,
             'lport' => trim((string)($in['lport'] ?? '')) === '' ? $port : pull_clean_port($in['lport'], 'The port on the server'),
             'allow' => agents_clean_allow((string)($in['allow'] ?? '')), 'secret' => bin2hex(random_bytes(32)), 'since' => time()];
    $id = bin2hex(random_bytes(6));
    agents_update(function ($d) use ($id, $name, $fam, $pull) {
        if (count($d['agents']) >= 2000) throw new RuntimeException('Too many agents');
        foreach ($d['agents'] as $a) if (agent_is_pull($a) && $a['pull']['host'] === $pull['host'] && $a['pull']['port'] === $pull['port']) {
            throw new RuntimeException("{$pull['host']} port {$pull['port']} is already used by " . agent_display($a) . '. Behind the same address, each machine needs its own port.');
        }
        $d['agents'][$id] = ['id' => $id, 'name' => $name, 'hostname' => '', 'os_family' => $fam, 'created' => time(), 'last_seen' => 0, 'transport' => 'portal', 'pull' => $pull];
        return $d;
    });
    return $id;
}
/** Adresse og port portalen kobler til. Resten ligger i installasjonsfilen (pull_renew). */
function pull_save(string $id, array $in): void {
    $host = pull_clean_host((string)($in['host'] ?? '')); $port = pull_clean_port($in['port'] ?? '', 'The port');
    agents_update(function ($d) use ($id, $host, $port) {
        if (!agent_is_pull($d['agents'][$id] ?? [])) throw new RuntimeException('Unknown agent');
        foreach ($d['agents'] as $k => $a) if ((string)$k !== $id && agent_is_pull($a) && $a['pull']['host'] === $host && $a['pull']['port'] === $port) throw new RuntimeException("$host port $port is already used by " . agent_display($a) . '.');
        $d['agents'][$id]['pull'] = ['host' => $host, 'port' => $port] + $d['agents'][$id]['pull'];
        return $d;
    });
}
/** Ny nøkkel og ny installasjonsfil. Den gamle nøkkelen slutter å virke. */
function pull_renew(string $id, array $in): void {
    $lport = pull_clean_port($in['lport'] ?? '', 'The port on the server'); $allow = agents_clean_allow((string)($in['allow'] ?? ''));
    agents_update(function ($d) use ($id, $lport, $allow) {
        if (!agent_is_pull($d['agents'][$id] ?? [])) throw new RuntimeException('Unknown agent');
        $d['agents'][$id]['pull'] = ['lport' => $lport, 'allow' => $allow, 'secret' => bin2hex(random_bytes(32)), 'since' => time()] + $d['agents'][$id]['pull'];
        return $d;
    });
    @unlink(data_file(pull_state_file($id)));
}
/** Installasjonsfilen (med nøkkelen) kan bare lastes ned til agenten har svart første gang */
function pull_file_open(array $a): bool { return agent_is_pull($a) && !pull_state((string)$a['id'])['ok']; }

// ---------- Installasjonsfil ----------
function pull_file_name(array $a): string {
    $slug = trim((string)preg_replace('/[^a-z0-9]+/', '-', strtolower((string)iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', agent_display($a)))), '-') ?: 'server';
    return "linkportal-agent-$slug." . (($a['os_family'] ?? '') === 'windows' ? 'ps1' : 'sh');
}
/** [filnavn, innhold]: agenten, signeringsnøkkelen og innstillingene i én fil. Serveren trenger ikke nå portalen. */
function pull_installer(array $a): array {
    $p = $a['pull']; $win = ($a['os_family'] ?? '') === 'windows'; $dir = __DIR__ . '/agent/';
    $sg = agent_signing();
    if ($sg['on'] && !$sg['ok']) throw new RuntimeException('The agent scripts are not signed with the current key. Run ./bin/sign-agent.sh first, and deploy.');
    $code = (string)@file_get_contents($dir . ($win ? 'linkportal-agent.ps1' : 'linkportal-agent.sh'));
    if ($code === '') throw new RuntimeException('The agent script is missing on the portal.');
    $pub = $sg['on'] ? (string)file_get_contents($dir . ($win ? 'signing-pub.xml' : 'signing-pub.pem')) : '';
    $b64 = fn(string $s) => rtrim(chunk_split(base64_encode($s), 100, "\n"));
    $allow = implode(',', $p['allow']); $lport = (int)$p['lport'];
    $file = pull_file_name($a);
    if ($win) {
        return [$file, "# Link Portal agent for one server. Contains the key for this server: delete the file after installing.\n"
            . "# Run in PowerShell as administrator:  powershell -ExecutionPolicy Bypass -File .\\$file\n"
            . "\$ErrorActionPreference = 'Stop'\n"
            . "\$w = Join-Path \$env:TEMP ('lpa-' + [Guid]::NewGuid().ToString('N'))\nNew-Item -ItemType Directory -Path \$w | Out-Null\n"
            . "try {\n  [IO.File]::WriteAllBytes((Join-Path \$w 'agent.ps1'), [Convert]::FromBase64String(@'\n" . $b64($code) . "\n'@))\n"
            . ($pub !== '' ? "  [IO.File]::WriteAllBytes((Join-Path \$w 'key.xml'), [Convert]::FromBase64String(@'\n" . $b64($pub) . "\n'@))\n" : '')
            . "  \$global:LASTEXITCODE = 0\n"
            . "  & (Join-Path \$w 'agent.ps1') -Install -Pull -Id '{$a['id']}' -Port $lport -Allow '$allow' -Secret '{$p['secret']}'" . ($pub !== '' ? " -SignKeyFile (Join-Path \$w 'key.xml')" : '') . "\n"
            . "  if (\$LASTEXITCODE) { throw 'not installed' }\n  Write-Host 'Done. Delete this file - it contains the key for this server.'\n"
            . "} finally { Remove-Item -Path \$w -Recurse -Force -ErrorAction SilentlyContinue }\n"];
    }
    return [$file, "#!/bin/bash\n# Link Portal agent for one server. Contains the key for this server: the file deletes itself after installing.\n"
        . "# Run as root:  sudo bash $file\n"
        . "set -eu\n[ \"\$(id -u)\" = 0 ] || { echo 'Run it with sudo'; exit 1; }\numask 077; w=\$(mktemp -d); trap 'rm -rf \"\$w\"' EXIT\n"
        . "base64 -d > \"\$w/agent.sh\" <<'B64'\n" . $b64($code) . "\nB64\n"
        . ($pub !== '' ? "base64 -d > \"\$w/sign.pem\" <<'B64'\n" . $b64($pub) . "\nB64\n" : '')
        . "bash \"\$w/agent.sh\" --install --pull --id {$a['id']} --port $lport --allow '$allow'" . ($pub !== '' ? ' --sign-pem "$w/sign.pem"' : '') . " <<'KEY'\n{$p['secret']}\nKEY\n"
        . "rm -f -- \"\$0\"\n"];
}

// ---------- Samtalen ----------
/** Oppdateringen agenten får med: skript, signatur og offentlig nøkkel i én pakke, beskyttet med egen nøkkel */
function pull_update_body(array $a, int $ver): string {
    $win = ($a['os_family'] ?? '') === 'windows'; $dir = __DIR__ . '/agent/'; $f = $win ? 'linkportal-agent.ps1' : 'linkportal-agent.sh';
    $sg = agent_signing();
    $code = (string)file_get_contents($dir . $f);
    $sig = $sg['on'] ? trim((string)@file_get_contents("$dir$f.sig")) : '';
    $pub = $sg['on'] ? (string)@file_get_contents($dir . ($win ? 'signing-pub.xml' : 'signing-pub.pem')) : '';
    $body = $code . $sig . $pub;
    $head = sprintf('LPU1 %d %s %d %d %d', $ver, $win ? 'windows' : 'linux', strlen($code), strlen($sig), strlen($pub));
    return "$head " . hash_hmac('sha256', "$head " . hash('sha256', $body), pull_key($a['pull']['secret'], 'upd')) . "\n$body";
}

/** Åpne status eller rapport fra agenten → [tidspunkt på agenten, tekst] */
function pull_open(string $blob, string $name, string $secret, int $max): array {
    $nl = strpos($blob, "\n");
    if ($nl === false || $nl > 200 || !preg_match('/^(LPB1 ([a-z]+) (\d{1,12})) ([a-f0-9]{64})$/', substr($blob, 0, $nl), $m) || $m[2] !== $name) throw new RuntimeException('The agent sent something the portal does not understand.');
    $c = substr($blob, $nl + 1);
    if (!hash_equals(hash_hmac('sha256', $m[1] . ' ' . hash('sha256', $c), pull_key($secret, 'blob')), $m[4])) throw new RuntimeException('The content from the agent is not protected with the right key.');
    if (!str_starts_with($c, 'Salted__') || strlen($c) < 32) throw new RuntimeException('The agent sent something the portal does not understand.');
    $dk = hash_pbkdf2('sha256', pull_key($secret, 'enc'), substr($c, 8, 8), 1, 48, true);
    $gz = openssl_decrypt(substr($c, 16), 'aes-256-cbc', substr($dk, 0, 32), OPENSSL_RAW_DATA, substr($dk, 32));
    $txt = $gz === false ? false : @gzdecode($gz, $max);
    if ($txt === false) throw new RuntimeException('Could not unpack the content from the agent (too large or damaged).');
    return [(int)$m[3], $txt];
}

/** Én samtale med agenten: ['status' => [t, tekst]|null, 'report' => [t, tekst]|null] – eller unntak med en forklaring */
function pull_talk(array $a, bool $run, int $have, string $body = ''): array {
    $p = $a['pull']; $where = "{$p['host']} port {$p['port']}"; $end = microtime(true) + PULL_DEADLINE;
    $s = @stream_socket_client('tcp://' . (str_contains($p['host'], ':') ? "[{$p['host']}]" : $p['host']) . ":{$p['port']}", $no, $err, PULL_TIMEOUT);
    if (!$s) {
        $err = trim((string)preg_replace('/^.*(getaddrinfo[^:]*).*$/', '$1', $err));
        throw new RuntimeException(match (true) {
            str_contains($err, 'refused')     => "Connection refused by $where. The port forward works only if the agent is running and the port on the server is right.",
            str_contains($err, 'getaddrinfo') => "The name {$p['host']} cannot be looked up from the portal.",
            str_contains($err, 'timed out') || $err === '' => "No answer from $where. Check the port forward (NAT), the rule in the firewall and the local firewall on the server.",
            default => "Could not connect to $where: $err",
        });
    }
    try {
        stream_set_timeout($s, 15);
        $nonce = bin2hex(random_bytes(16));
        $q = sprintf('LPA1 %s %s %d %d %d %s', $a['id'], $nonce, $run ? 1 : 0, max(0, $have), strlen($body), hash('sha256', $body));
        $out = $q . ' ' . hash_hmac('sha256', $q, pull_key($p['secret'], 'req')) . "\n" . $body;
        for ($i = 0; $i < strlen($out); $i += $n) { $n = (int)@fwrite($s, substr($out, $i, 65536)); if ($n <= 0) break; }
        $line = (string)@fgets($s, 400);
        if ($line === '') {
            throw new RuntimeException(stream_get_meta_data($s)['timed_out']
                ? "$where accepts the connection, but does not answer. Is it the agent that has this port?"
                : "$where closed the connection without answering. Either the key is not the one in the last install file, the portal’s address is not in the list the agent accepts, or something else has this port. On the server, " . (($a['os_family'] ?? '') === 'windows' ? 'C:\ProgramData\LinkPortalAgentPull\spool\refused.log' : '“sudo linkportal-agent --status”') . ' shows whether it refused the portal.');
        }
        if (!preg_match('/^(LPA1 ([a-f0-9]{32}) (\d{1,8}) (\d{1,8}) ([a-f0-9]{64}) ([a-f0-9]{64})) ([a-f0-9]{64})\n$/', $line, $m)) throw new RuntimeException("Something other than the agent answers on $where.");
        if ($m[2] !== $nonce || !hash_equals(hash_hmac('sha256', $m[1], pull_key($p['secret'], 'res')), $m[7])) throw new RuntimeException("The answer from $where is not signed with this agent’s key.");
        if ((int)$m[3] > PULL_MAX_STATUS || (int)$m[4] > AGENT_MAX_REPORT) throw new RuntimeException('The answer from the agent is too large.');
        $read = function (int $len, string $sha) use ($s, $end): string {
            $b = '';
            while (strlen($b) < $len && microtime(true) < $end) { $x = @fread($s, min(65536, $len - strlen($b))); if ($x === false || ($x === '' && (feof($s) || stream_get_meta_data($s)['timed_out']))) break; $b .= $x; }
            if (strlen($b) !== $len || !hash_equals($sha, hash('sha256', $b))) throw new RuntimeException('The connection was cut before everything had arrived.');
            return $b;
        };
        $st = $read((int)$m[3], $m[5]); $rp = $read((int)$m[4], $m[6]);
    } finally { fclose($s); }
    return ['status' => $st !== '' ? pull_open($st, 'status', $p['secret'], PULL_MAX_STATUS) : null,
            'report' => $rp !== '' ? pull_open($rp, 'report', $p['secret'], AGENT_MAX_REPORT) : null];
}

/** Hent fra én agent og lagre. Returnerer '' når alt er i orden, ellers feilen. Nye rapporter behandles av pull_process(). */
function pull_collect(string $id): string {
    if (!is_dir(data_file('agents'))) @mkdir(data_file('agents'), 0750);
    $lock = fopen(data_file('agents/' . $id . '.pull.lock'), 'c');   // jobben og «Test connection» samtidig
    if ($lock) flock($lock, LOCK_EX);
    try {
        $a = agents_conf()['agents'][$id] ?? null;
        if (!$a || !agent_is_pull($a)) return 'Unknown agent';
        $a['id'] = $id; $st = pull_state($id); $now = time(); $c = agent_contact($id); $name = agent_display($a);
        $req = (int)($a['check_req'] ?? 0);
        $run = agent_check_pending($a) && ($st['run'] !== $req || $st['run_at'] < $now - PULL_RUN_RETRY);
        // Oppdatering: når agenten har svart med denne nøkkelen og kjører en eldre versjon enn den portalen tilbyr
        $offer = agent_latest_offered(); $have = $st['ok'] ? (int)($c['version'] ?? 0) : 0; $body = '';
        if ($have && $offer > $have && ($st['upd'] !== $offer || $st['upd_at'] < $now - PULL_UPD_RETRY)) $body = pull_update_body($a, $offer);
        $upd = $body !== '';
        if (!$upd) $body = act_pull_body($id, $a['pull']['secret']);   // en bestilt handling
        if ($body === '' && $st['ok']) $body = diag_pull_body($id, $c, $a['pull']['secret']);
        if ($body === '' && $st['ok']) $body = wt_pull_body($a, $c);
        $err = '';
        try {
            $r = pull_talk($a, $run, (int)$st['have'], $body);
            $st['ok'] = $now;
            if ($run) { $st['run'] = $req; $st['run_at'] = $now; }
            if ($upd) { $st['upd'] = $offer; $st['upd_at'] = $now; }
            if ($r['status']) {
                if ($r['status'][0] !== $st['st_ts']) { $st['st_ts'] = $r['status'][0]; $st['st_at'] = $now; }
                if ($st['st_at'] > $now - PULL_STALE) agent_contact_save($a, $r['status'][1], '');
                else $err = 'The agent answers, but its own job has not run since ' . date('d.m H:i', $st['st_at']) . '. Check linkportal-agent.timer (Linux) or the scheduled task “Link Portal Agent” (Windows).';
            }
            if ($r['report']) {
                $rep = agent_parse_report($r['report'][1]);
                // Adressen er serverens egen, ikke brannmurens: ellers blir den slått sammen med brannmuren i enhetslisten
                agent_store_report($a, $rep, trim(explode('/', explode(',', (string)($rep['meta']['ips'] ?? ''))[0])[0]));
                $st['have'] = $r['report'][0];
            }
        } catch (Throwable $e) { $err = $e->getMessage(); }
        // Logg når det slutter og begynner å virke, ikke hvert minutt
        if ($err !== '' && $st['error'] === '' && $st['ok']) lplog('agent', 'warn', "The portal cannot reach $name: $err", ['id' => $id]);
        if ($err === '' && $st['error'] !== '') lplog('agent', 'ok', "The portal reaches $name", ['id' => $id]);
        $st['tried'] = $now; $st['error'] = $err;
        write_json(pull_state_file($id), $st);
        return $err;
    } finally { if ($lock) { flock($lock, LOCK_UN); fclose($lock); } }
}
/** Agenter med en rapport som ikke er behandlet ennå */
function pull_unprocessed(): array {
    $ids = [];
    foreach (agents_conf()['agents'] as $id => $a) if (agent_is_pull($a) && !empty(agent_data((string)$id)['processing'])) $ids[] = (string)$id;
    return $ids;
}
