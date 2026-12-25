<?php
// Link Portal – hva slags webserver en tjeneste kjører, og hva som skal til for å få kvantesikker nøkkelutveksling (PQC) der
//
// Kildene, sikreste først: agenten på maskinen (hvilken prosess som lytter på porten, OS og OpenSSL-versjon), svarheadere fra
// CDN-er og webservere, og utstyr som er satt opp i portalen (FortiGate, Proxmox, Synology) med samme IP. Ser vi ikke hva det
// er, kan du velge det selv i Security → Web services. Rådene er generelle for hver type og endrer ingenting på serveren.
declare(strict_types=1);

const WEBS_TYPES = [
    'nginx' => 'nginx', 'apache' => 'Apache httpd', 'iis' => 'Microsoft IIS', 'caddy' => 'Caddy', 'traefik' => 'Traefik', 'haproxy' => 'HAProxy',
    'java' => 'Java (Tomcat, Jetty …)', 'kestrel' => 'ASP.NET Core (Kestrel)', 'node' => 'Node.js', 'openssl' => 'Other server that uses OpenSSL', 'fortigate' => 'FortiGate',
    'proxmox' => 'Proxmox VE', 'synology' => 'Synology DSM', 'cloudflare' => 'Cloudflare', 'cloudfront' => 'Amazon CloudFront', 'alb' => 'AWS load balancer',
    'akamai' => 'Akamai', 'afd' => 'Azure Front Door', 'other' => 'Something else',
];
const WEBS_PROC = ['nginx' => 'nginx', 'openresty' => 'nginx', 'angie' => 'nginx', 'apache2' => 'apache', 'httpd' => 'apache', 'caddy' => 'caddy', 'traefik' => 'traefik', 'haproxy' => 'haproxy',
    'java' => 'java', 'node' => 'node', 'pveproxy' => 'proxmox', 'lighttpd' => 'openssl', 'w3wp' => 'iis', 'System' => 'iis'];

/** Fra svarheadere (små bokstaver => liste). ['id', 'ver', 'os', 'openssl', 'text'] eller null når de ikke sier noe */
function webs_from_headers(array $h): ?array {
    $v = fn(string $k) => implode(', ', (array)($h[$k] ?? [])); $s = $v('server'); $x = $v('x-powered-by');
    $r = ['id' => '', 'ver' => '', 'os' => '', 'openssl' => '', 'text' => str_cut($s !== '' ? $s : $x, 120)];
    // CDN-er og lastbalanserere først: det er der TLS ender, uansett hva som ligger bak
    $id = match (true) {
        isset($h['cf-ray']) || stripos($s, 'cloudflare') === 0 => 'cloudflare',
        isset($h['x-amz-cf-id']) => 'cloudfront',
        isset($h['x-azure-ref']) => 'afd',
        stripos($s, 'akamai') === 0 => 'akamai',
        stripos($s, 'awselb') === 0 => 'alb',
        default => '',
    };
    if ($id !== '') return ['id' => $id] + $r;
    foreach (['nginx' => '#^(?:nginx|openresty|angie|tengine)(?:/([\d.]+))?#i', 'java' => '#^(?:Apache-Coyote|Apache Tomcat|Jetty|GlassFish|WildFly|JBoss)#i', 'apache' => '#^Apache(?:/([\d.]+))?(?![\w-])#',
              'iis' => '#^Microsoft-(?:IIS/([\d.]+)|HTTPAPI)#i', 'kestrel' => '#^Kestrel#i', 'caddy' => '#^Caddy#i', 'proxmox' => '#^pve-api-daemon#i', 'openssl' => '#^lighttpd(?:/([\d.]+))?#i'] as $k => $re) {
        if (!preg_match($re, $s, $m)) continue;
        $r['id'] = $k; $r['ver'] = $m[1] ?? '';
        if (preg_match('#\((Ubuntu|Debian|Red Hat[^)]*|Rocky[^)]*|AlmaLinux|CentOS[^)]*|Fedora[^)]*|Win64|Win32)\)#i', $s, $m)) $r['os'] = $m[1];
        if (preg_match('#OpenSSL/(\d[\w.]*)#', $s, $m)) $r['openssl'] = $m[1];
        return $r;
    }
    if ($s === '' && stripos($x, 'ASP.NET') === 0) return ['id' => 'iis'] + $r;
    if ($s === '' && stripos($x, 'Express') === 0) return ['id' => 'node'] + $r;
    return null;
}

/** OpenSSL-versjonen i pakkelista fra agenten */
function webs_openssl(array $pkgs): string {
    $best = '';
    foreach ($pkgs as $p) if (preg_match('/^(libssl3(t64)?|libssl1\.1|openssl-libs|libopenssl3)$/', (string)$p['name']) && preg_match('/^(?:\d+:)?(\d+\.\d+\.\d+)/', (string)$p['version'], $m) && version_compare($m[1], $best ?: '0', '>')) $best = $m[1];
    return $best;
}
/** Hva agenten sier om maskinen med denne IP-en. Tvetydig (flere maskiner med samme IP, f.eks. hos ulike kunder) = null */
function webs_from_agent(array $ips, int $port): ?array {
    require_once __DIR__ . '/vuln.php'; require_once __DIR__ . '/agents.php';
    static $agents = null;   // rapportene er store: les dem én gang per kjøring, og ta vare på bare det vi trenger
    if ($agents === null) {
        $agents = [];
        foreach (array_keys((array)agents_conf()['agents']) as $id) {
            if (!($x = agent_data((string)$id)['report'] ?? null)) continue;
            $agents[$id] = ['meta' => $x['meta'], 'ports' => $x['ports'], 'openssl' => webs_openssl($x['packages']), 'ips' => array_map(fn($i) => explode('/', trim($i))[0], explode(',', (string)($x['meta']['ips'] ?? '')))];
        }
    }
    $hit = array_filter($agents, fn($a) => (bool)array_intersect($ips, $a['ips']));
    if (count($hit) !== 1) return null;
    $id = (string)array_key_first($hit); $rep = $hit[$id]; $m = $rep['meta']; $proc = '';
    foreach ($rep['ports'] as $p) if ((int)$p['port'] === $port && str_starts_with($p['proto'], 'tcp') && !in_array($p['address'], ['127.0.0.1', '::1'], true) && $p['process'] !== '') { $proc = $p['process']; break; }
    $win = ($m['os_family'] ?? '') === 'windows' || ($m['os_id'] ?? '') === 'windows';
    if ($proc === 'System' && !$win) $proc = '';
    return ['agent' => (string)($m['hostname'] ?? $id), 'proc' => $proc, 'id' => WEBS_PROC[$proc] ?? '', 'os' => (string)($m['os_name'] ?? ''), 'osid' => strtolower((string)($m['os_id'] ?? '')),
            'osver' => (string)($m['os_version'] ?? ''), 'build' => $win ? (int)($m['os_build'] ?? 0) : 0, 'openssl' => $win ? '' : $rep['openssl']];
}
/** Utstyr som er satt opp i portalen med samme adresse */
function webs_from_portal(string $host, array $ips): ?array {
    $same = fn(string $h) => strtolower($h) === $host || in_array($h, $ips, true);
    require_once __DIR__ . '/fgt_vulns.php'; require_once __DIR__ . '/snmphost.php';
    foreach (fgtv_devices() as $d) if ($same($d['host'])) return ['id' => 'fortigate', 'ver' => $d['version'], 'text' => $d['name']];
    foreach (snmph_hosts() as $d) if ($same((string)$d['host']) && isset(WEBS_TYPES[$d['type']])) return ['id' => $d['type'], 'ver' => '', 'text' => (string)$d['name']];
    return null;
}
/** Alt samlet for en tjeneste. Kjøres av bakgrunnsjobben, og lagres med resultatet. */
function webs_detect(array $t, array $headers): array {
    $ips = filter_var($t['host'], FILTER_VALIDATE_IP) ? [$t['host']] : (gethostbynamel($t['host']) ?: []);
    $h = webs_from_headers($headers); $a = $ips ? webs_from_agent($ips, (int)$t['port']) : null;
    $r = ['id' => '', 'ver' => '', 'os' => '', 'openssl' => '', 'text' => '', 'how' => ''];
    if ($h && in_array($h['id'], ['cloudflare', 'cloudfront', 'afd', 'akamai', 'alb'], true)) return $h + $r + ['how' => 'header'];
    if ($a && $a['id'] !== '') {   // prosessen på porten er den som avslutter TLS, selv om svaret kommer fra noe bak
        $r = ['id' => $a['id'], 'ver' => $h && $h['id'] === $a['id'] ? $h['ver'] : '', 'how' => 'agent'] + $a + $r;
    } elseif ($h) $r = ['how' => 'header'] + $h + $r;
    elseif ($p = webs_from_portal($t['host'], $ips)) $r = ['how' => 'portal'] + $p + $r;
    elseif ($a) $r = ['how' => ''] + ['id' => '', 'openssl' => ''] + $a + $r;
    // Container eller ukjent prosess: OpenSSL på verten sier ingenting om den i containeren
    return $r;
}

/** Valget ditt går foran det vi fant */
function webs_effective(?array $s, string $ref): array {
    $s = (array)$s + ['id' => '', 'ver' => '', 'os' => '', 'openssl' => '', 'text' => '', 'how' => ''];
    $m = (string)(((array)setting('webcheck_srv', []))[$ref] ?? '');
    if ($m === '' || !isset(WEBS_TYPES[$m])) return $s;
    return $m === $s['id'] ? $s : ['id' => $m, 'ver' => '', 'openssl' => $s['how'] === 'agent' ? $s['openssl'] : '', 'text' => '', 'how' => 'manual'] + $s;
}
function webs_set(string $ref, string $id): void {
    if ($id !== '' && !isset(WEBS_TYPES[$id])) throw new RuntimeException('Unknown server type.');
    update_json('settings.json', function ($d) use ($ref, $id) { if ($id === '') unset($d['webcheck_srv'][$ref]); else $d['webcheck_srv'][$ref] = $id; return $d; });
    settings(true);
}
/** «nginx 1.24.0 · Ubuntu 24.04 · OpenSSL 3.0.13» */
function webs_label(array $s): string {
    if ($s['id'] === '') return '';
    $v = $s['id'] === 'fortigate' && $s['ver'] !== '' ? "FortiOS {$s['ver']}" : $s['ver'];
    return implode(' · ', array_filter([trim(WEBS_TYPES[$s['id']] . ' ' . $v), $s['os'], $s['openssl'] !== '' ? "OpenSSL {$s['openssl']}" : '']));
}

/** Er OpenSSL ny nok? null når vi ikke vet. $why forklarer hvor vi har det fra. */
function webs_openssl_ok(array $s, string &$why = ''): ?bool {
    if ($s['openssl'] !== '') { $ok = version_compare(preg_replace('/[a-z].*$/', '', $s['openssl']), '3.5', '>='); $why = "It uses OpenSSL {$s['openssl']}"; return $ok; }
    // Ubuntu viser seg i Server-headeren, og pakkeversjonen røper utgaven
    if ($s['how'] === 'header' && stripos($s['os'], 'Ubuntu') === 0) {
        $rel = ['nginx' => ['1.18.0' => '20.04 or 22.04', '1.24.0' => '24.04'], 'apache' => ['2.4.41' => '20.04', '2.4.52' => '22.04', '2.4.58' => '24.04']][$s['id']][$s['ver']] ?? '';
        if ($rel !== '') { $why = "The version suggests Ubuntu $rel, where OpenSSL is older than 3.5"; return false; }
    }
    return null;
}

/** Hva som må gjøres: ['why' => …, 'steps' => [[tekst, kommando|''], …], 'url' => …]. $q er resultatet fra pqc_probe(). */
function webs_guide(array $s, array $q): array {
    $no13 = !$q['tls13']; $part = !$no13 && $q['pq'] !== ''; $id = $s['id']; $why = ''; $st = []; $url = '';
    $ossl = webs_openssl_ok($s, $why);
    $up = [['Upgrade to a system with OpenSSL 3.5 or newer: Ubuntu 26.04 or Debian 13. Setting the group on an older OpenSSL does not work, and can stop the server from starting.', ''],
           ['If you cannot upgrade now, put a proxy that supports it in front, for example Caddy 2.10 or newer.', '']];
    $known = $ossl === false && !$part;
    if ($known) $why .= ($s['openssl'] !== '' ? ', which' : ' and') . ' does not support X25519MLKEM768.';
    elseif ($ossl === true && !$part) $why .= ', which supports it. So a setting is probably turning it off, or the server has not been restarted since the upgrade.';
    else $why = '';
    switch ($id) {
        case 'nginx':
            $url = 'https://blog.nginx.org/blog/pqc-nginx';
            if ($known) $st = $up;
            elseif ($ossl === null && !$part) $st[] = ['Check which OpenSSL nginx uses. It must be 3.5 or newer (included in Ubuntu 26.04 and Debian 13).', 'nginx -V 2>&1 | grep -i openssl'];
            if ($no13) $st[] = ['Turn on TLS 1.3.', 'ssl_protocols TLSv1.2 TLSv1.3;'];
            if (!$known) {
                $st[] = ['Find lines that set the groups. Without such a line, nginx uses the list from OpenSSL, which has X25519MLKEM768 first.', 'grep -rn ssl_ecdh_curve /etc/nginx'];
                $st[] = ['Remove the line, or put the hybrid group first.', 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;'];
                $st[] = ['Test and restart.', 'sudo nginx -t && sudo systemctl restart nginx'];
            }
            break;
        case 'apache':
            $url = 'https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd';
            if ($known) $st = $up;
            elseif ($ossl === null && !$part) $st[] = ['Check the OpenSSL version. It must be 3.5 or newer (included in Ubuntu 26.04 and Debian 13).', 'openssl version'];
            if ($no13) $st[] = ['Turn on TLS 1.3.', 'SSLProtocol -all +TLSv1.2 +TLSv1.3'];
            if (!$known) {
                $st[] = ['Find lines that set the groups. Without such a line, Apache uses the list from OpenSSL.', 'grep -rnE "SSLOpenSSLConfCmd +(Groups|Curves)" /etc/apache2 /etc/httpd'];
                $st[] = ['Remove the line, or put the hybrid group first.', 'SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:P-256:P-384'];
                $st[] = ['Test and restart. The service is called httpd on Red Hat systems.', 'sudo apachectl configtest && sudo systemctl restart apache2'];
            }
            break;
        case 'iis':
            $url = 'https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/asp-net-kestrel-and-schannel-ga-with-tls-1-3-post-quantum-cryptography/4536649';
            $b = (int)($s['build'] ?? 0); $old = $b > 0 && $b < 26100;
            $why = $old ? 'This Windows version cannot do it. Windows Server 2025 is required.' : ($b >= 26100 ? 'Windows Server 2025 can do it, but it is off by default.' : 'Only Windows Server 2025 can do it, and it is off by default.' . ($no13 ? '' : ' The service offers TLS 1.3, so it runs Windows Server 2022 or 2025.'));
            if ($old) { $st = [['Upgrade to Windows Server 2025.', ''], ['If you cannot upgrade now, put a proxy that supports it in front.', '']]; break; }
            if (!$b) $st[] = ['Check the Windows version.', 'Get-ComputerInfo -Property OsName, OsBuildNumber'];
            if ($no13) $st[] = ['Check that TLS 1.3 is not turned off for the site (IIS Manager → Bindings) or in the registry under SCHANNEL\\Protocols.', ''];
            $st[] = ['Install the update from July 2026 (KB5099536) or a newer cumulative update.', ''];
            $st[] = ['Turn on the hybrid group and put it first (PowerShell as administrator).', 'Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0'];
            $st[] = ['Check the order. If Group Policy sets the curve order, it overrides this and must be changed there.', 'Get-TlsEccCurve'];
            $st[] = ['Restart IIS.', 'iisreset'];
            break;
        case 'kestrel':
            $st = [['Kestrel uses the TLS of the operating system. On Linux: OpenSSL 3.5 or newer (Ubuntu 26.04, Debian 13, or a container image with it).', 'openssl version'],
                   ['On Windows: Windows Server 2025 with the update from July 2026, and turn on the hybrid group.', 'Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0'], ['Restart the application.', '']];
            $url = 'https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/asp-net-kestrel-and-schannel-ga-with-tls-1-3-post-quantum-cryptography/4536649'; $why = '';
            break;
        case 'caddy':
            $why = 'Caddy 2.10 and newer have it on by default.'; $url = 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/';
            $st = [['Check the version, and upgrade if it is older than 2.10.', 'caddy version'], ['Look for “curves” (and “protocols”) under tls in the Caddyfile. Remove the line, or put the hybrid group first.', 'curves x25519mlkem768 x25519 secp256r1'], ['Reload.', 'sudo systemctl reload caddy']];
            break;
        case 'traefik':
            $why = 'Traefik 3.4.2 and 2.11.26, and newer versions of both, have it on by default.'; $url = 'https://doc.traefik.io/traefik/security/tls-algorithms/';
            $st = [['Check the version, and upgrade if it is older.', 'traefik version'], ['Look for curvePreferences in the TLS options. Remove it, or add X25519MLKEM768 to the list.', 'curvePreferences: [X25519MLKEM768, X25519, CurveP256]']];
            if ($no13) $st[] = ['Check that maxVersion is not set to VersionTLS12.', ''];
            break;
        case 'haproxy':
            $url = 'https://cdn.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy';
            if ($known) $st[] = ['Use a HAProxy that is built with a library that supports it: HAProxy Enterprise, the HAProxy Community Performance Packages, or a system with OpenSSL 3.5 (Ubuntu 26.04 or Debian 13).', ''];
            else $st[] = ['Check which TLS library HAProxy is built with. It must be OpenSSL 3.5 or newer, or AWS-LC.', 'haproxy -vv | grep -iE "openssl|aws-lc"'];
            if ($no13) $st[] = ['Check that TLS 1.3 is not turned off in ssl-default-bind-options or on the bind line (no-tlsv13, ssl-max-ver).', ''];
            $st[] = ['Put the hybrid group first in the global section, or on the bind line (curves).', 'ssl-default-bind-curves X25519MLKEM768:X25519:P-256'];
            $st[] = ['Test and restart.', 'sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl restart haproxy'];
            break;
        case 'java':
            $why = 'Java has it on by default from JDK 27.'; $url = 'https://openjdk.org/jeps/527';
            $st = [['Check the version. For older long-term versions, ask the supplier whether it has been added.', 'java -version'], ['Check that jdk.tls.namedGroups is not set to a list without X25519MLKEM768.', ''], ['If you cannot upgrade, let nginx or another proxy handle TLS in front.', '']];
            break;
        case 'node':
            $why = 'Node.js has it on by default from 24.5.'; $url = 'https://hackernoon.com/x25519mlkem768-explained-how-the-web-is-preparing-for-quantum-attacks';
            $st = [['Check the version. If a proxy handles TLS in front, the change must be made there instead.', 'node -p "process.version + \' \' + process.versions.openssl"'], ['Check that ecdhCurve is not set in the code without X25519MLKEM768.', '']];
            break;
        case 'fortigate':
            $url = 'https://docs.fortinet.com/document/fortigate/7.6.8/administration-guide/980825/enhanced-https-management-security-with-post-quantum-tls-algorithms';
            $new = $s['ver'] !== '' ? version_compare($s['ver'], '7.6.5', '>=') : null;
            $why = $new === false ? "FortiOS {$s['ver']} does not support it. It came in 7.6.5." : ($new ? "FortiOS {$s['ver']} supports it for the admin page and agentless VPN." : 'It came in FortiOS 7.6.5.');
            if (!$new) $st[] = ['Admin page: upgrade to FortiOS 7.6.5 or newer. It is then used automatically.', ''];
            $st[] = ['Agentless VPN (SSL VPN web mode): from 7.6.5 the groups are set here.', "config vpn ssl settings\n    set tls-groups <groups>\nend"];
            $st[] = ['Virtual server (SSL offloading): support was added in FortiOS 8.0.', ''];
            $st[] = ['Plain port forwarding: the FortiGate does not touch TLS. Make the change on the server behind, and choose its type below.', ''];
            break;
        case 'proxmox':
            $why = 'Proxmox VE 9 is based on Debian 13, which has OpenSSL 3.5.';
            $st = [['Check the versions, and upgrade if it is Proxmox VE 8 or older.', 'pveversion; openssl version'], ['If it is still missing on version 9, put nginx on Debian 13 in front of port 8006.', '']];
            break;
        case 'synology':
            $why = 'The TLS version and groups are decided by DSM. We have not found that Synology documents support for this.';
            $st = [['Set the TLS profile to “Modern compatibility”: Control Panel → Security → Advanced.', ''], ['Keep DSM up to date.', ''], ['If you need it now, put a proxy that supports it in front of the NAS.', '']];
            break;
        case 'cloudflare':
            $why = 'Cloudflare has it on for all sites with TLS 1.3.'; $url = 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/';
            $st = [['Turn on TLS 1.3 in the Cloudflare dashboard: SSL/TLS → Edge Certificates.', ''], ['The connection from Cloudflare to your own server is separate, and depends on the server.', '']];
            break;
        case 'cloudfront':
            $why = 'CloudFront supports it in all its TLS security policies.'; $url = 'https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support';
            $st = [['Choose a security policy with TLS 1.3 for the distribution, for example TLSv1.2_2021 or TLS1.3_2025.', '']];
            break;
        case 'alb':
            $why = 'The load balancer needs a security policy with PQ in its name.'; $url = 'https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html';
            $st = [['Change the policy on the HTTPS listener.', 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09']];
            break;
        case 'afd':
            $why = 'Azure Front Door got it in November 2026.'; $st = [['Choose a TLS policy with TLS 1.3 and hybrid post-quantum key exchange for the domain.', '']];
            break;
        case 'akamai':
            $why = 'Akamai supports it on its edge servers.'; $url = 'https://www.akamai.com/blog/security/2025/aug/akamai-enables-post-quantum-cryptography-edge';
            $st = [['Ask Akamai, or check the TLS settings of the certificate, to turn on TLS 1.3 and X25519MLKEM768.', '']];
            break;
        default:
            if ($id === '') $why = 'The service does not say what it runs. Choose the type below to get exact steps.';
            $st = [['Turn on TLS 1.3 where TLS ends: the web server, firewall, load balancer or CDN.', ''], ['Use a TLS library that supports X25519MLKEM768. For OpenSSL that is 3.5 or newer (Ubuntu 26.04, Debian 13).', 'openssl version'],
                   ['Check that no list of curves or groups leaves out X25519MLKEM768.', '']];
            if (!$no13) array_shift($st);
    }
    return ['why' => $why, 'steps' => $st, 'url' => $url];
}
/** Samme råd som ren tekst, til feltet «Fix» på funnet */
function webs_guide_text(array $s, array $q): string {
    $g = webs_guide($s, $q); $n = 0; $lb = webs_label($s);
    return trim(($lb !== '' ? "$lb. " : '') . $g['why'] . ' ' . implode(' ', array_map(function ($x) use (&$n) { return ++$n . ') ' . $x[0] . ($x[1] !== '' ? ' [' . preg_replace('/\s+/', ' ', $x[1]) . ']' : ''); }, $g['steps'])));
}
