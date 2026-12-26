<?php
// Link Portal – den åpne linjen til agentene (v19+).
//
// Agenten holder en forespørsel til /agent-wait åpen. bin/agent-wait.php (linkportal-wait.service) venter med å svare til
// portalen har noe til den, og sier da bare «wake»: agenten spør med en gang via agent.php som ellers. Ingen bestillinger går over linjen.
//
//   Portalen vil ha kontakt:  agent_wake() legger en fil i wake/ID, som blir liggende til agenten faktisk har spurt
//   Hvem som er på linjen:    agent-live.json: ['t' => skrevet, 'start' => tjenesten startet, 'ids' => [id => sist på linjen]]
declare(strict_types=1);

const LIVE_FILE  = 'agent-live.json';
const LIVE_AGENT = 19;
const LIVE_HOLD  = 45;       // så lenge holdes en forespørsel uten nytt (under grensen i vanlige brannmurer og proxyer)
const LIVE_GONE  = 90;       // borte så lenge: maskinen er uten kontakt
const LIVE_FRESH = 20;       // eldre fil enn dette: tjenesten går ikke, og de gamle reglene gjelder
const LIVE_WARM  = 150;      // så lenge etter start vet vi ikke hvem som mangler
const LIVE_ALERT = [0, 1, 3, 5, 15, 60];

function live_data(bool $again = false): array {
    static $d = null;
    if ($d === null || $again) $d = (array)read_json(LIVE_FILE, []) + ['t' => 0, 'start' => 0, 'ids' => []];
    return $d;
}
/** Sist på linjen, eller 0 når vi ikke kan bruke det (tjenesten går ikke, eller agenten når portalen bare på den gamle måten) */
function live_last(string $id, ?array $c, ?int $now = null): int {
    $d = live_data(); $now ??= time(); $l = (int)($d['ids'][$id] ?? 0);
    if (!$l || $d['t'] < $now - LIVE_FRESH || $d['start'] > $now - LIVE_WARM || (int)($c['t'] ?? 0) > $l + 300) return 0;
    return $l;
}
/** Er maskinen på linjen nå, så den svarer med en gang? */
function live_on(string $id): bool {
    $d = live_data();
    return $d['t'] >= time() - LIVE_FRESH && ($d['ids'][$id] ?? 0) > time() - LIVE_HOLD - 15;
}
/** Maskinen var på linjen, men er borte: siden når. 0 ellers. */
function live_gone(string $id, ?array $c, ?int $now = null): int {
    $now ??= time(); $l = live_last($id, $c, $now); if (!$l) return 0;
    $l = max($l, (int)($c['t'] ?? 0));
    return $l < $now - LIVE_GONE ? $l : 0;
}
/** Be maskinene ta kontakt nå. De som ikke er på linjen, får det ved neste vanlige kontakt. */
function agent_wake(array $ids): void {
    $ag = agents_conf()['agents']; $pull = false; $dir = data_file('wake');
    foreach ($ids as $id) {
        if (!isset($ag[$id])) continue;
        if (!empty($ag[$id]['pull'])) { $pull = true; continue; }
        if (!is_dir($dir)) @mkdir($dir, 0750);
        @touch("$dir/$id");
    }
    if ($pull) { require_once __DIR__ . '/agent_pull.php'; pull_trigger(); }
}
/** Svarer maskinen i løpet av noen sekunder? Også når portalen kobler til, for der ser agenten (v19+) etter bestillinger hele tiden. */
function live_quick(string $id): bool {
    return live_on($id) || (!empty(agents_conf()['agents'][$id]['pull']) && (int)(agent_contact($id)['version'] ?? 0) >= LIVE_AGENT);
}
/** «within seconds» eller «within a couple of minutes» til meldingene */
function live_when(string $id): string { return live_quick($id) ? 'within seconds' : 'within a couple of minutes'; }

// ---------- Tjenesten (bin/agent-wait.php) ----------
final class AgentWait {
    /** @var array<int, array{s: resource, b: string, id: string, t: float}> */
    private array $c = [];
    private array $by = [];         // agent → forbindelse
    private array $live = [];
    private array $woke = [];
    private array $map = []; private array $allow = []; private string $sig = '';
    private int $start; private float $saved = 0;
    public int $max = 900;          // select() tåler 1024 forbindelser

    function __construct(private $srv) {
        stream_set_blocking($srv, false); $this->start = time();
        foreach (live_data(true)['ids'] as $id => $t) if ((int)$t > time() - 7 * 86400) $this->live[(string)$id] = (int)$t;   // husk hvem som skal være der
    }
    /** Én runde: nye forbindelser, det de har sendt, og de som skal ha svar */
    function tick(float $wait = .25): void {
        $r = [-1 => $this->srv]; foreach ($this->c as $k => $x) $r[$k] = $x['s'];
        $w = $e = null; $n = @stream_select($r, $w, $e, (int)$wait, (int)(fmod($wait, 1) * 1e6));
        if ($n === false) { usleep(100000); $r = []; }
        foreach ($r as $k => $s) if ($k === -1) $this->accept(); else $this->read($k);
        $this->agents(); $this->wake();
        $now = microtime(true);
        foreach ($this->c as $k => $x) {
            if ($x['id'] === '') { if ($now - $x['t'] > 10) $this->close($k); }
            elseif ($now - $x['t'] >= LIVE_HOLD) $this->answer($k, 200, 'idle');
        }
        if ($now - $this->saved >= 5) $this->save();
    }
    private function accept(): void {
        for ($i = 0; $i < 64 && ($s = @stream_socket_accept($this->srv, 0)); $i++) {
            stream_set_blocking($s, false);
            if (count($this->c) >= $this->max) { @fwrite($s, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); fclose($s); continue; }
            $this->c[(int)$s] = ['s' => $s, 'b' => '', 'id' => '', 't' => microtime(true)];
        }
    }
    private function read(int $k): void {
        if (!isset($this->c[$k])) return;
        $b = @fread($this->c[$k]['s'], 8192);
        if ($b === false || ($b === '' && feof($this->c[$k]['s']))) { $this->close($k); return; }
        if ($this->c[$k]['id'] !== '') return;
        $this->c[$k]['b'] .= $b;
        if (strlen($this->c[$k]['b']) > 16384) { $this->answer($k, 431, 'too large'); return; }
        if (($p = strpos($this->c[$k]['b'], "\r\n\r\n")) === false) return;
        $h = substr($this->c[$k]['b'], 0, $p); $this->c[$k]['b'] = '';
        if (!preg_match('#^(GET|POST) /agent-wait[ ?]#', $h)) { $this->answer($k, 404, 'not found'); return; }
        $ip = preg_match('/^X-Real-IP:\s*(\S+)/mi', $h, $m) ? $m[1] : '';
        if ($this->allow && !array_filter($this->allow, fn($n) => ip_in_cidr($ip, (string)$n))) { $this->answer($k, 403, 'not allowed'); return; }
        $id = preg_match('/^Authorization:\s*Bearer\s+([a-f0-9]{64})\s*$/mi', $h, $m) ? ($this->map[hash('sha256', strtolower($m[1]))] ?? '') : '';
        if ($id === '') { $this->answer($k, 401, 'unknown agent'); return; }
        if (isset($this->by[$id])) $this->answer($this->by[$id], 200, 'idle');   // den gamle linjen er trolig død
        $this->c[$k]['id'] = $id; $this->c[$k]['t'] = microtime(true); $this->by[$id] = $k; $this->seen($id);
    }
    private function seen(string $id): void { $this->live[$id] = time(); }
    private function answer(int $k, int $code, string $txt): void {
        $x = $this->c[$k]; if ($x['id'] !== '') $this->seen($x['id']);
        @fwrite($x['s'], "HTTP/1.1 $code " . ([200 => 'OK', 401 => 'Unauthorized', 403 => 'Forbidden', 404 => 'Not Found'][$code] ?? 'Error') . "\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: " . (strlen($txt) + 1) . "\r\nConnection: close\r\n\r\n$txt\n");
        $this->close($k);
    }
    private function close(int $k): void {
        $x = $this->c[$k]; if ($x['id'] !== '' && ($this->by[$x['id']] ?? null) === $k) unset($this->by[$x['id']]);
        @fclose($x['s']); unset($this->c[$k]);
    }
    /** Tokenene leses på nytt når agentlisten er endret. En slettet agent mister linjen. */
    private function agents(): void {
        $f = data_file('agents.json'); clearstatcache(true, $f); $sig = @filemtime($f) . '-' . @filesize($f) . '-' . @fileinode($f);
        if ($sig === $this->sig) return;
        $this->sig = $sig; $a = agents_conf(); $this->allow = $a['allow']; $this->map = [];
        foreach ($a['agents'] as $id => $x) if (!empty($x['th'])) $this->map[(string)$x['th']] = (string)$id;
        foreach ($this->by as $id => $k) if (!isset($a['agents'][$id])) $this->answer($k, 401, 'unknown agent');
        $this->live = array_intersect_key($this->live, $a['agents']);
    }
    /** Filene i wake/: vekk agenten til den har spurt, og gi opp etter to minutter */
    private function wake(): void {
        $dir = data_file('wake'); $now = time(); clearstatcache();
        foreach (@scandir($dir) ?: [] as $id) {
            if (!preg_match('/^[a-f0-9]{12}$/', $id)) continue;
            $t = (int)@filemtime("$dir/$id");
            if ($t < $now - 120 || (int)@filemtime(data_file("agents/$id.contact.json")) > $t) { @unlink("$dir/$id"); unset($this->woke[$id]); continue; }
            $w = $this->woke[$id] ?? [0, 0];   // samme ønske på nytt først etter tre sekunder, et nyere med en gang
            if (isset($this->by[$id]) && ($w[0] < $now - 3 || $w[1] !== $t)) { $this->woke[$id] = [$now, $t]; $this->answer($this->by[$id], 200, 'wake'); }
        }
    }
    function save(): void {
        $this->saved = microtime(true); 
        $f = data_file(LIVE_FILE);
        if (@file_put_contents("$f.new", json_encode(['t' => time(), 'start' => $this->start, 'n' => count($this->by), 'ids' => (object)$this->live])) !== false) @rename("$f.new", $f);
    }
    function count(): int { return count($this->by); }
}
