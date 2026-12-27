// Link Portal – all JavaScript ligger her (ingen inline-skript eller -stil, slik at CSP kan være streng)
'use strict';

// ---------------------------------------------------------------
//  Felles for alle sider: lys/mørk og bekreftelse på skjema
// ---------------------------------------------------------------
// Skjema med felt som bare gjelder ett valg (f.eks. vedlikeholdsvindu: engang / ukentlig)
document.getElementById('maint-kind')?.addEventListener('change', (ev) => {
  ev.target.form.querySelectorAll('[data-kind]').forEach((el) => { el.hidden = el.dataset.kind !== ev.target.value; });
});
document.getElementById('unifi-type')?.addEventListener('change', (ev) => {
  const t = ev.target.value;
  ev.target.form.querySelectorAll('[data-utype]').forEach((el) => { el.hidden = el.dataset.utype !== t; });
  const u = document.getElementById('unifi-url');
  if (u) u.required = t === 'local';
  const k = document.getElementById('unifi-key');
  if (k && k.required) k.placeholder = t === 'cloud' ? (k.dataset.phCloud || '') : (k.dataset.phLocal || '');
});
// Stolper med bredde fra data-w (prosent) – CSP tillater ikke style="" i HTML
document.querySelectorAll('.src-track i[data-w]').forEach((el) => { el.style.width = el.dataset.w + '%'; });
document.getElementById('theme')?.addEventListener('click', () => {
  const r = document.documentElement;
  const dark = r.dataset.theme ? r.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  r.dataset.theme = dark ? 'light' : 'dark';
  try { localStorage.setItem('lp-theme', r.dataset.theme); } catch (e) {}
  window.dispatchEvent(new Event('themechange'));
});
document.addEventListener('submit', (e) => {
  const msg = e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});

// Toast-varsler (erstatter alert() og gir myk tilbakemelding)
function toast(msg, type = 'ok', ms = 2600) {
  const host = document.getElementById('toasts');
  if (!host) return;
  while (host.children.length >= 4) host.firstElementChild.remove();
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  const dot = document.createElement('span');
  dot.className = 'dot ' + (type === 'err' ? 'down' : type === 'warn' ? 'warn' : 'up');
  const txt = document.createElement('span');
  txt.textContent = msg;
  el.append(dot, txt);
  host.appendChild(el);
  setTimeout(() => { el.classList.add('toast-out'); setTimeout(() => el.remove(), 220); }, ms);
}

// ---------------------------------------------------------------
//  App-Rail (kollaps / mobilskuff) og TV / Wallboard-modus
// ---------------------------------------------------------------
(function shellControls() {
  const railCompact = document.getElementById('rail-compact');
  const railToggle = document.getElementById('rail-toggle');
  const railClose = document.getElementById('rail-close');
  const railScrim = document.getElementById('rail-scrim');
  const tvToggle = document.getElementById('tv-toggle');
  const tvExit = document.getElementById('tv-exit');
  const tvRot = document.getElementById('tv-rot');
  const tvBar = document.getElementById('tv-bar');
  const tvClock = document.getElementById('tv-clock');
  const isPortal = !!document.querySelector('.rail-item[data-view="links"]');
  let tvTick = null, tvRotOn = false, tvRotLeft = 30;
  try { tvRotOn = localStorage.getItem('lp.tvRot') === '1'; } catch (e) {}

  const setRailOpen = (open) => {
    document.body.classList.toggle('rail-open', open);
    if (railScrim) railScrim.hidden = !open;
  };
  railCompact?.addEventListener('click', () => {
    const slim = document.documentElement.classList.toggle('rail-slim');
    try { localStorage.setItem('lp-rail', slim ? 'slim' : 'full'); } catch (e) {}
    setTimeout(() => window.dispatchEvent(new Event('resize')), 190);
  });
  railToggle?.addEventListener('click', () => setRailOpen(!document.body.classList.contains('rail-open')));
  document.getElementById('bn-more')?.addEventListener('click', () => setRailOpen(true));
  document.getElementById('bn-search')?.addEventListener('click', () => document.getElementById('cmd-open')?.click());
  document.getElementById('adm-pick')?.addEventListener('change', (e) => { location.href = '?p=' + e.target.value; });
  railClose?.addEventListener('click', () => setRailOpen(false));
  railScrim?.addEventListener('click', () => setRailOpen(false));
  document.getElementById('rail-nav')?.addEventListener('click', (e) => {
    if (e.target.closest('.rail-item') && window.innerWidth <= 960) setRailOpen(false);
  });

  const tvRoutes = () => {
    const list = ['links', 'monitor/checks'];
    const slBtn = document.getElementById('rail-starlink');
    if (slBtn && !slBtn.hidden) list.push('monitor/starlink');
    return list;
  };
  const paintTvRot = () => {
    if (!tvRot) return;
    tvRot.hidden = !isPortal;
    tvRot.classList.toggle('on', tvRotOn);
    tvRot.textContent = tvRotOn ? `Auto-rotate · ${tvRotLeft}s` : 'Auto-rotate 30s';
  };
  const stepTvRot = () => {
    const routes = tvRoutes();
    const cur = (location.hash || '#links').replace(/^#/, '');
    const idx = routes.findIndex((r) => cur === r || (r === 'monitor/checks' && cur === 'monitor'));
    const next = routes[(idx + 1) % routes.length];
    location.hash = '#' + next;
    tvRotLeft = 30;
  };
  const paintTvClock = () => {
    if (tvClock) tvClock.textContent = new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    if (isPortal && tvRotOn && document.body.classList.contains('tv-mode') && !document.querySelector('dialog[open]')) {
      tvRotLeft--;
      if (tvRotLeft <= 0) stepTvRot();
      paintTvRot();
    }
  };
  const setTvMode = (on) => {
    document.body.classList.toggle('tv-mode', on);
    if (tvBar) tvBar.hidden = !on;
    clearInterval(tvTick);
    if (on) {
      setRailOpen(false);
      tvRotLeft = 30;
      paintTvRot();
      paintTvClock();
      tvTick = setInterval(paintTvClock, 1000);
    }
    setTimeout(() => window.dispatchEvent(new Event('resize')), 120);
  };
  tvToggle?.addEventListener('click', () => setTvMode(!document.body.classList.contains('tv-mode')));
  tvExit?.addEventListener('click', () => setTvMode(false));
  tvRot?.addEventListener('click', () => {
    tvRotOn = !tvRotOn;
    tvRotLeft = 30;
    try { localStorage.setItem('lp.tvRot', tvRotOn ? '1' : '0'); } catch (e) {}
    paintTvRot();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (document.body.classList.contains('rail-open')) { setRailOpen(false); return; }
      if (document.body.classList.contains('tv-mode') && !document.querySelector('dialog[open]')) { setTvMode(false); return; }
    }
    const tag = (e.target?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key.toLowerCase() === 't' && keysOn() && Date.now() - keySeq.t >= 1500 && !document.querySelector('dialog[open]')) {   // «G T» er Tools
      setTvMode(!document.body.classList.contains('tv-mode'));
    }
  });

  if (new URLSearchParams(location.search).get('tv') === '1' || location.hash === '#kiosk') setTvMode(true);
})();

// ---------------------------------------------------------------
//  Admin: live status for nettverksskanning og «Sjekk nå» på agenter
// ---------------------------------------------------------------
// Hjelp: ?-knapper med forklaring (data-help), og systemloggen live
(function helpAndLog() {
  let pop = null, owner = null;
  const close = () => { if (pop) { pop.remove(); pop = null; owner = null; } };
  const open = (btn) => {
    close();
    pop = document.createElement('div');
    pop.className = 'help-pop';
    pop.setAttribute('role', 'tooltip');
    pop.textContent = btn.dataset.help;
    document.body.appendChild(pop);
    const r = btn.getBoundingClientRect();
    const w = pop.offsetWidth;
    let left = r.left + r.width / 2 - w / 2 + window.scrollX;
    left = Math.max(8 + window.scrollX, Math.min(left, window.scrollX + document.documentElement.clientWidth - w - 8));
    pop.style.left = left + 'px';
    const below = r.bottom + 8 + pop.offsetHeight < window.innerHeight;
    pop.style.top = (below ? r.bottom + 8 : r.top - pop.offsetHeight - 8) + window.scrollY + 'px';
    owner = btn;
  };
  document.addEventListener('click', (e) => {
    const b = e.target.closest('.help-q');
    if (b) { e.preventDefault(); e.stopPropagation(); owner === b ? close() : open(b); return; }
    if (!e.target.closest('.help-pop')) close();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(); });
  window.addEventListener('scroll', close, { passive: true });

  // Admin → Status: last inn på nytt hvert minutt (ikke mens en hjelpeboks er åpen, eller fanen er skjult)
  const ar = document.querySelector('[data-autoreload]');
  if (ar) {
    const sec = Math.max(30, +ar.dataset.autoreload || 60);
    setInterval(() => { if (!document.hidden && !document.querySelector('.help-pop:not([hidden])')) location.reload(); }, sec * 1000);
  }

  const tbl = document.querySelector('[data-live-log]');
  if (!tbl) return;
  const live = document.getElementById('log-live');
  const body = tbl.tBodies[0];
  let since = +tbl.dataset.since;
  const td = (cls, txt) => { const c = document.createElement('td'); if (cls) c.className = cls; c.textContent = txt; return c; };
  const tick = async () => {
    if (!live || !live.checked || document.hidden) return;
    try {
      const r = await fetch('admin.php?json=log&since=' + since + '&' + tbl.dataset.q, { headers: { Accept: 'application/json' }, cache: 'no-store' });
      if (!r.ok) return;
      const j = await r.json();
      const rows = (j.rows || []).filter((x) => x.t > since);
      if (rows.length) body.querySelector('.log-empty')?.remove();
      rows.reverse().forEach((x) => {
        const tr = document.createElement('tr');
        tr.className = 'lv-' + x.lvl + ' log-new';
        const lv = document.createElement('td');
        const sp = document.createElement('span'); sp.className = 'lvl lvl-' + x.lvl; sp.textContent = x.lvl_no; lv.appendChild(sp);
        const m = td('small', x.msg);
        if (x.ctx) { const d = document.createElement('div'); d.className = 'muted mono log-ctx'; d.textContent = x.ctx; m.appendChild(d); }
        tr.append(td('mono small nowrap', x.time), lv, td('small nowrap', x.src_no), m);
        body.insertBefore(tr, body.firstChild);
      });
      since = Math.max(since, ...rows.map((x) => x.t), since);
    } catch (_) { /* prøver igjen */ }
  };
  setInterval(tick, 4000);
})();

// Security → Web traffic: tallene for stolpen under pekeren vises over kurven
document.querySelectorAll('[data-wt-chart]').forEach((c) => {
  const out = c.querySelector('.wt-read'), base = out?.textContent;
  c.addEventListener('pointerover', (e) => { const r = e.target.closest?.('.hit'); if (r && out) out.textContent = r.dataset.tip; });
  c.addEventListener('focusin', (e) => { const r = e.target.querySelector?.('.hit'); if (r && out) out.textContent = r.dataset.tip; });
  c.addEventListener('pointerleave', () => { if (out) out.textContent = base; });
});

// Security → Web services: velg alle eksterne, eller ingen
document.querySelectorAll('[data-web-pick]').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('#web-pick input[type=checkbox]').forEach((c) => {
    if (b.dataset.webPick === 'none') c.checked = false; else if (c.dataset.net === 'ext') c.checked = true;
  });
}));

// På telefon ruller fanene i Admin sidelengs: vis den valgte
(() => { const on = document.querySelector('.adminbar .seg .on'); if (on && window.innerWidth <= 760) on.parentNode.scrollLeft = on.offsetLeft - on.parentNode.offsetLeft - 40; })();

// Security → Settings → Push: vis bare feltene til tjenesten som er valgt
(() => {
  const sel = document.getElementById('push-type');
  if (!sel) return;
  const sync = () => document.querySelectorAll('#push-form [data-push]').forEach((l) => { l.hidden = l.dataset.push !== sel.value; });
  sel.addEventListener('change', sync); sync();
})();

// Tabeller med class="tt": klikk på en kolonne for å sortere, og data-filter gir et søkefelt over tabellen.
// En celle kan ha data-v med verdien det skal sorteres på (tidspunkt, IP som tall, alvorlighet …).
(function tableTools() {
  const ipNum = (s) => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)/.exec(s); return m ? ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4] : null; };
  const numOf = (s) => (/^-?\d[\d\s]*([.,]\d+)?$/.test(s) ? parseFloat(s.replace(/\s/g, '').replace(',', '.')) : null);
  const val = (td) => (td ? (td.dataset.v ?? td.textContent.replace(/\s+/g, ' ').trim()) : '');
  const cmp = (a, b) => {
    const ia = ipNum(a), ib = ipNum(b);
    if (ia !== null && ib !== null) return ia - ib;
    const na = numOf(a), nb = numOf(b);
    if (na !== null && nb !== null) return na - nb;
    if (a === '' && b !== '') return 1;
    if (b === '' && a !== '') return -1;
    return a.localeCompare(b, 'nb', { numeric: true, sensitivity: 'base' });
  };
  document.querySelectorAll('table.tt').forEach((t) => {
    const body = t.tBodies[0];
    if (!body || !t.tHead) return;
    const ths = [...t.tHead.rows[0].cells];
    ths.forEach((th, i) => {
      if (th.classList.contains('nosort') || !th.textContent.trim()) return;
      th.classList.add('sort-th');
      th.tabIndex = 0;
      th.title = th.title || 'Click to sort';
      const go = () => {
        const dir = th.dataset.dir === 'asc' ? 'desc' : 'asc';
        ths.forEach((x) => { delete x.dataset.dir; x.removeAttribute('aria-sort'); });
        th.dataset.dir = dir;
        th.setAttribute('aria-sort', dir === 'asc' ? 'ascending' : 'descending');
        const rows = [...body.rows];
        rows.sort((r1, r2) => (dir === 'asc' ? 1 : -1) * cmp(val(r1.cells[i]), val(r2.cells[i])));
        rows.forEach((r) => body.appendChild(r));
      };
      th.addEventListener('click', (e) => { if (!e.target.closest('.help-q, input, a, button')) go(); });
      th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });
    if (t.dataset.filter === undefined || body.rows.length < 6) return;
    const bar = document.createElement('div');
    bar.className = 'tt-bar';
    const inp = document.createElement('input');
    inp.type = 'search'; inp.placeholder = t.dataset.filter || 'Filter …'; inp.autocomplete = 'off';
    const cnt = document.createElement('span');
    cnt.className = 'muted small';
    bar.append(inp, cnt);
    t.parentNode.insertBefore(bar, t);
    const upd = () => {
      const q = inp.value.trim().toLowerCase();
      let n = 0;
      [...body.rows].forEach((r) => {
        const hay = (r.textContent + ' ' + [...r.querySelectorAll('input')].map((x) => x.value).join(' ')).toLowerCase();
        r.hidden = !!q && !q.split(/\s+/).every((w) => hay.includes(w));
        if (!r.hidden) n++;
      });
      cnt.textContent = q ? `${n} of ${body.rows.length}` : `${body.rows.length} rows`;
    };
    inp.addEventListener('input', upd);
    inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });   // ikke send skjemaet tabellen ligger i
    upd();
  });
})();

// Sikkerhet: velg flere funn, skriv ut rapport
(function secPage() {
  const bulk = document.getElementById('bulk');
  if (bulk) {
    const bar = bulk.querySelector('.bulk-bar');
    const n = bulk.querySelector('.bulk-n');
    const all = bulk.querySelector('.bulk-all');
    const cbs = () => [...bulk.querySelectorAll('.bulk-cb')];
    const upd = () => {
      const k = cbs().filter((c) => c.checked).length;
      if (n) n.textContent = k;
      if (bar) bar.hidden = k === 0;
      if (all) { all.checked = k > 0 && k === cbs().length; all.indeterminate = k > 0 && k < cbs().length; }
    };
    bulk.addEventListener('change', (e) => {
      if (e.target === all) cbs().forEach((c) => { if (!c.closest('tr').hidden) c.checked = all.checked; });
      upd();
    });
    upd();
  }
  // Kopier-knapp på kodeblokker (installasjonskommandoer o.l.)
  document.querySelectorAll('pre.code').forEach((pre) => {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'btn small copy-btn'; b.textContent = 'Copy';
    b.addEventListener('click', async () => {
      const txt = [...pre.childNodes].filter((n) => n !== b).map((n) => n.textContent).join('');
      try { await navigator.clipboard.writeText(txt.trim()); b.textContent = 'Copied ✓'; }
      catch (_) { const r = document.createRange(); r.selectNodeContents(pre); getSelection().removeAllRanges(); getSelection().addRange(r); b.textContent = 'Selected – Ctrl+C'; }
      setTimeout(() => { b.textContent = 'Copy'; }, 1800);
    });
    pre.appendChild(b);
  });
  document.querySelectorAll('[data-print]').forEach((b) => b.addEventListener('click', () => window.print()));
})();

(function adminLive() {
  const scan = document.querySelector('[data-live="scan"]');
  const agent = document.querySelector('[data-live="agent"]');
  const get = async (q) => {
    const page = /security\.php$/.test(location.pathname) ? 'security.php' : 'admin.php';
    const r = await fetch(page + '?' + q, { headers: { Accept: 'application/json' }, cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  };
  if (scan) {
    const bar = document.getElementById('scan-bar');
    const prog = scan.querySelector('.scan-prog');
    const setBar = (p) => { if (bar) bar.style.width = Math.max(2, Math.min(100, p)) + '%'; };
    setBar(+(bar?.dataset.pct || 0));
    let active = scan.dataset.active === '1', seenRun = false, timer = null;
    const tick = async () => {
      let s;
      try { s = await get('json=scan'); } catch (e) { return; }
      const running = s.state === 'running';
      seenRun = seenRun || running;
      if (running || s.pending) {
        scan.classList.add('running');
        document.getElementById('scan-dot').className = 'dot wn pulse';
        document.getElementById('scan-phase').textContent = s.pending ? 'Waiting for the scan to start …' : (s.phase || 'Scanning');
        const el = Math.max(0, s.now - s.started);
        const dur = (x) => (x >= 3600 ? `${Math.floor(x / 3600)} h ${Math.floor((x % 3600) / 60)} min` : `${Math.floor(x / 60)} min ${x % 60} s`);
        // Grovt anslag på gjenstående tid når vi har litt fremdrift å regne på
        const eta = s.pct >= 8 && s.pct < 100 ? Math.round((el * (100 - s.pct)) / s.pct) : null;
        const stale = s.updated && s.now - s.updated > 120 ? ' · no progress for ' + dur(s.now - s.updated) : '';
        document.getElementById('scan-sub').textContent = s.pending ? 'Starting within a few seconds'
          : `Started ${s.started_txt} · ${dur(el)}` + (s.targets > 1 ? ` · target ${s.target} of ${s.targets}` : '') + ` · ${s.pct} %`
            + (eta != null ? ` · approx. ${dur(eta)} left` : '') + (s.detail ? ` · ${s.detail}` : '') + stale;
        document.getElementById('scan-btn').hidden = true;
        const stop = document.getElementById('scan-stop'); if (stop) stop.hidden = s.pending;
        if (prog) prog.hidden = s.pending;
        setBar(s.pct);
      } else if (active || seenRun) {
        // Ferdig: last siden på nytt for å vise resultatene
        setBar(100);
        clearInterval(timer);
        setTimeout(() => location.reload(), 600);
      }
    };
    if (active) { tick(); timer = setInterval(tick, 2000); }
  }
  if (agent) {
    const id = agent.dataset.id, since = +agent.dataset.since;
    const msg = document.getElementById('agent-live');
    let timer = null;
    const tick = async () => {
      let s;
      try { s = await get('json=agent&id=' + encodeURIComponent(id)); } catch (e) { return; }
      if (s.received > since && !s.processing) { clearInterval(timer); msg.textContent = 'New report received – loading …'; setTimeout(() => location.reload(), 400); return; }
      if (s.received > since) msg.textContent = 'Report received – computing findings …';
      else {
        const w = Math.max(0, s.now - s.check_req);
        msg.textContent = `Waiting for the agent … ${Math.floor(w / 60) ? Math.floor(w / 60) + ' min ' : ''}${w % 60} s${s.live ? '' : ' (asks every 1–2 min)'}`;
      }
    };
    if (agent.dataset.pending === '1') { tick(); timer = setInterval(tick, 3000); }
  }
})();

// ---------------------------------------------------------------
//  Hurtigsøk (Ctrl+K / ⌘K) og hurtigtaster – på alle sider
// ---------------------------------------------------------------
let quick = null;          // hurtigsøket: slå opp og kjøre valg fra andre steder (hurtigknappene på forsiden)
let cmdHost = null;       // forsiden melder seg her (portal()), så søket kan bytte visning uten å laste siden på nytt
const keySeq = { t: 0 };  // tidspunktet «G» ble trykket: neste tast velger side
const keysOn = () => { try { return localStorage.getItem('lp.keys') !== '0'; } catch { return true; } };
(function quickSearch() {
  const dlg = document.getElementById('cmd-dlg');
  if (!dlg) return;
  const $ = (id) => document.getElementById(id);
  const CFG = JSON.parse($('cmd-cfg').textContent), L = (k) => CFG.labels[k] ?? k;
  const q = $('cmd-q'), list = $('cmd-list'), keysDlg = $('keys-dlg');
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const icon = (n) => `<svg class="i" aria-hidden="true"><use href="#i-${n}"/></svg>`;
  const mac = /mac|iphone|ipad/i.test(navigator.userAgent);
  const kbd = document.querySelector('#cmd-open kbd');
  if (kbd && !mac) kbd.textContent = 'Ctrl+K';

  let data = { links: [], fleet: [], mon: [], agents: [], web: [] }, got = 0, err = '', busy = null;
  let hits = [], idx = 0, pick = null;   // pick: søket brukes til å velge noe (hurtigknapper), ikke til å åpne det

  // --- Gå til noe. På forsiden byttes visningen direkte; fra de andre sidene tas målet med over (sessionStorage). ---
  function go(d) {
    if (cmdHost) { cmdHost.go(d); return; }
    try { sessionStorage.setItem('lp.go', JSON.stringify(d)); } catch (e) { /* siden åpnes, men uten utfylte felt */ }
    location.href = 'index.php#' + d.view + (d.sub ? '/' + d.sub : '');
  }
  const url = (u) => () => { location.href = u; };
  function post(fields) {
    const f = document.createElement('form');
    f.method = 'post'; f.action = 'security.php'; f.hidden = true;
    for (const [k, v] of Object.entries({ csrf: CFG.csrf, ...fields })) { const i = document.createElement('input'); i.type = 'hidden'; i.name = k; i.value = v; f.appendChild(i); }
    document.body.appendChild(f); f.submit();
  }

  // --- Hva som kan søkes i. key er fast, så «Recent» kjenner igjen det samme neste gang. ---
  // g = gruppe, x = ekstra søkeord, main = vises før du har skrevet noe
  const V = (key, t, s, ic, d, o = {}) => ({ key, t, s, ic, g: 'Pages', run: () => go(d), ...o });
  const U = (key, t, s, ic, u, o = {}) => ({ key, t, s, ic, g: 'Pages', run: url(u), ...o });
  const T = (sub, t, s, x = '') => V('tool:' + sub, t, s, 'term', { view: 'tools', sub }, { g: 'Tools', x });
  const pages = [
    V('p:links', 'Overview', 'The front page', 'grid', { view: 'links' }, { main: 1, k: 'O' }),
    V('p:library', 'Links', 'All links', 'link', { view: 'library' }, { main: 1, k: 'L' }),
    V('p:fleet', 'Fleet', 'FortiGate, UniFi, Meraki, Synology and Proxmox', 'site', { view: 'fleet' }, { main: 1, k: 'F' }),
    U('p:agents', 'Servers & Agents', 'Server health, updates and actions', 'server', 'security.php?t=agents', { main: 1, k: 'A' }),
    V('p:monitor', 'Monitor', 'All checks', 'pulse', { view: 'monitor', sub: 'checks' }, { main: 1, k: 'M' }),
    V('p:map', 'Topology Map', 'What depends on what', 'topo', { view: 'monitor', sub: 'map' }),
    V('p:inc', 'Incidents', 'Ongoing and earlier incidents', 'warn', { view: 'monitor', sub: 'incidents' }, { main: 1, k: 'I' }),
    ...(CFG.starlink ? [V('p:starlink', 'Starlink', 'Dish status, sky map and alignment', 'dish', { view: 'monitor', sub: 'starlink' })] : []),
    V('p:tools', 'NetOps & Tools', 'Network tools and calculators', 'term', { view: 'tools' }, { main: 1, k: 'T' }),
    U('p:sec', 'Security & EOL', 'Score, trend and what to fix first', 'shield', 'security.php', { main: 1, k: 'S' }),
    U('p:admin', L('top.admin'), 'Settings', 'admin', 'admin.php', { main: 1, k: 'D' }),
    ...[['agents&v=containers', 'Containers', 'Docker containers on all machines', 'docker'], ['agents&v=changes', 'What changed', 'Changes on the machines', ''], ['agents&add=1', 'Add agent', 'Install the agent on a new machine', 'new server']].map(([u, t, s, x]) => U('s:' + u, t, s, 'server', 'security.php?t=' + u, { x })),
    ...[['funn', 'Security: Findings', 'All open findings', 'vulnerabilities cve'], ['enheter', 'Security: Devices', 'Every device found', 'assets'], ['net', 'Security: Network scan', 'Scan now, targets and schedule', 'nmap'], ['web', 'Security: Web services', 'TLS, headers and post-quantum', 'pqc certificates'],
      ['traffic', 'Security: Web traffic', 'Visitors, errors and attacks', 'geoip map'], ['rapport', 'Security: Report', 'Print or save as PDF', ''], ['innst', 'Security: Settings', 'Deadlines, sources and customers', '']].map(([u, t, s, x]) => U('s:' + u, t, s, 'shield', 'security.php?t=' + u, { x })),
    ...[['settings', 'Admin: Settings', 'Title, password and intervals', ''], ['labels', 'Admin: Texts', 'Change menus, buttons and headings', 'labels'], ['notify', 'Admin: Notifications', 'Teams, push and e-mail', 'webhook ntfy smtp'], ['data', 'Admin: Data', 'Backup, restore and import', 'off-site export'],
      ['fgt', 'Admin: FortiGate', 'Firewalls over SNMPv3', 'fortinet'], ['unifi', 'Admin: UniFi', 'Controllers', 'hostifi ubiquiti'], ['meraki', 'Admin: Meraki', 'API keys and organisations', ''], ['snmp', 'Admin: Synology & Proxmox', 'SNMP hosts', 'nas'],
      ...(CFG.dns ? [['dns', 'Admin: DNS', 'Internal DNS records', 'powerdns']] : []), ['mon', 'Admin: Monitoring', 'Checks, intervals and maintenance', ''], ['status', 'Admin: Status', 'Jobs and services on the portal', 'system timers'], ['log', 'Admin: System log', 'What has happened', ''], ['news', "What's new", 'Changes in every version', 'changelog version']]
      .map(([u, t, s, x]) => U('a:' + u, t, s, 'admin', 'admin.php?p=' + u, { x })),
    T('scan', L('tools.scan'), 'Open TCP ports on a host or network', 'portscan'), T('ping', L('tools.ping'), 'Response time, packet loss and jitter'), T('agent', L('tools.agent'), 'Test the network from a machine with an agent', 'traceroute'),
    T('dns', L('tools.dns'), 'A, MX, TXT, PTR …', 'nslookup dig'), T('vlsm', L('calc.vlsm'), 'Subnets and splitting', 'subnet calculator'), T('agg', L('calc.agg'), 'IP lookup and CIDR summarisation'), T('mask', L('calc.mask'), 'Mask, wildcard, Cisco ACL and FortiGate'),
    T('mac', L('calc.mac'), 'Format and vendor', 'oui'), T('pw', L('calc.pw'), 'Password and PSK generator', 'wpa'), T('mail', L('tools.mail'), 'MX, SPF, DMARC and DKIM', 'e-mail'), T('ssl', L('tools.ssl'), 'Check the certificate of one host', 'tls'),
    T('sslall', L('tools.sslall'), 'Expiry for all HTTPS links', 'tls certificates'), T('diff', L('tools.diff'), 'Compare two configs', 'fortios'),
  ];
  function openLink(l) {
    const u = String(l.url || '').trim();
    // samme regel som på forsiden: bare kjente skjema, aldri javascript: eller data:
    if (/^[a-z][a-z0-9+.\-]*:/i.test(u.replace(/[\s\u0000-\u001f]/g, '')) && !/^(https?|ssh|rdp|vnc|smb|telnet|ftp|sftp|winbox|mailto):/i.test(u)) return;
    if (/^https?:/i.test(u)) { window.open(u, '_blank', 'noopener,noreferrer'); return; }
    const a = document.createElement('a');
    a.href = u; a.className = 'sprite'; document.body.appendChild(a); a.click(); a.remove();
  }
  const KIND = { fortigate: 'FortiGate', unifi: 'UniFi', meraki: 'Meraki', synology: 'Synology', proxmox: 'Proxmox' };
  const FD = { ok: 'up', wn: 'warn', dn: 'down' }, MD = { up: 'up', warn: 'warn', down: 'down' };
  function items() {
    const out = [];
    for (const a of data.agents) {
      const x = `${a.host} ${a.ips} ${a.os} server agent`;
      out.push({ key: 'ag:' + a.id, t: a.name, s: [a.os, a.ips.split(' ')[0], a.online ? '' : 'offline'].filter(Boolean).join(' · '), x, dot: a.online ? 'up' : 'down', g: 'Machines', run: url('security.php?t=agents&id=' + a.id) });
      const act = (k, t, s, ic, run) => out.push({ key: `do:${k}:${a.id}`, t: `${t} ${a.name}`, s, ic, x, g: 'Actions', act: 1, run });
      act('check', 'Check now:', a.online ? 'Ask for a new report' : 'Runs when the machine is back', 'pulse', () => post({ a: 'agent_check', t: 'agents', id: a.id }));
      if (a.test) act('ping', 'Ping from', 'Also traceroute', 'term', () => go({ view: 'tools', sub: 'agent', from: a.id, focus: 'nt-target' }));
      if (a.act) act('act', 'Updates and restart:', 'Opens the page where you choose', 'server', url(`security.php?t=agents&id=${a.id}#actions`));
    }
    if (data.agents.length > 1) out.push({ key: 'do:check:all', t: 'Check now: all machines', s: 'Ask every agent for a new report', ic: 'pulse', g: 'Actions', run: () => post({ a: 'agent_check', t: 'agents', id: 'all' }) });
    for (const r of data.fleet) out.push({ key: 'fl:' + r.pin, t: r.name, s: [KIND[r.kind] || r.kind, r.group, r.host].filter(Boolean).join(' · '), x: r.sub, dot: FD[r.level] || '', g: 'Devices and sites', run: () => go({ view: 'fleet', open: r.open }) });
    for (const m of data.mon) out.push({ key: 'mon:' + m.id, t: m.name, s: [m.target, m.group].filter(Boolean).join(' · '), dot: MD[m.st] || '', g: 'Checks', run: () => go({ view: 'monitor', sub: 'checks', mon: m.id }) });
    for (const w of data.web) out.push({ key: 'web:' + w.id, t: w.name, s: 'Web traffic · ' + w.agent, x: w.names, ic: 'globe', g: 'Web traffic', run: url('security.php?t=traffic&site=' + w.id) });
    for (const l of cmdHost?.links() || data.links) out.push({ key: 'ln:' + l.id, t: l.title, s: l.url, x: `${l.client || ''} ${l.category || ''}`, copy: l.url, ic: 'link', dot: cmdHost?.state(l), tag: l.client, g: 'Links', run: () => openLink(l) });
    if (cmdHost?.sites().length > 1) {
      out.push({ key: 'site:', t: 'All sites', s: 'Show every site', ic: 'site', g: 'Switch site', act: 1, run: () => cmdHost.site('') });
      for (const s of cmdHost.sites()) out.push({ key: 'site:' + s, t: s, s: 'Show only this site', ic: 'site', g: 'Switch site', act: 1, run: () => cmdHost.site(s) });
    }
    return [...out, ...pages];
  }
  // Skriver du en IP eller et domene, kan det testes direkte. Feltet fylles ut, men testen startes av deg.
  function hostItems(raw) {
    const h = raw.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    const ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(h) && h.split('.').every((n) => +n < 256), v6 = /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*$/i.test(h);
    const dom = /^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(h);
    if (!ip && !v6 && !dom) return [];
    const m = (sub, t, s, id) => ({ key: '', t: `${t} ${h}`, s, ic: 'term', g: 'Test this address', run: () => go({ view: 'tools', sub, fill: [id, h], focus: id }) });
    return [m('ping', 'Ping', 'From the portal', 'ping-target'), ...(CFG.isAdmin && data.agents.some((a) => a.test) ? [m('agent', 'Ping or traceroute', 'From a machine with an agent', 'nt-target')] : []),
      ...(v6 ? [] : [m('dns', 'DNS lookup', '', 'dns-domain'), m('scan', 'Port scan', '', 'scan-target')]), ...(dom ? [m('ssl', 'SSL check', '', 'ssl-target'), m('mail', 'E-mail check', 'MX, SPF, DMARC and DKIM', 'mail-domain')] : [])];
  }

  // --- Treff: alle ordene må finnes. Navn teller mest, så starten av et ord, så resten. ---
  const fold = (s) => String(s ?? '').toLowerCase();
  function score(it, words, whole) {
    const t = fold(it.t), s = fold(it.s), x = fold(it.x) + ' ' + fold(it.tag);
    let n = t === whole ? 60 : t.startsWith(whole) ? 30 : 0;
    for (const w of words) {
      const i = t.indexOf(w);
      if (i === 0) n += 20; else if (i > 0) n += /[a-z0-9æøå]/.test(t[i - 1]) ? 8 : 14;
      else if (s.includes(w)) n += 5; else if (x.includes(w)) n += 3; else return 0;
    }
    return it.act ? n - 4 : n;   // selve maskinen før handlingene på den
  }
  const recent = () => { try { const r = JSON.parse(localStorage.getItem('lp.recent') || '[]'); return Array.isArray(r) ? r.filter((k) => typeof k === 'string') : []; } catch { return []; } };
  const remember = (k) => { if (k) try { localStorage.setItem('lp.recent', JSON.stringify([k, ...recent().filter((o) => o !== k)].slice(0, 12))); } catch (e) { /* privat vindu */ } };
  const PER = 6;
  function find(raw) {
    const all = items(), whole = fold(raw.trim());
    if (!whole) {
      const by = new Map(all.map((i) => [i.key, i]));
      const r = recent().map((k) => by.get(k)).filter(Boolean).slice(0, PER).map((i) => ({ ...i, g: 'Recent' })), seen = new Set(r.map((i) => i.key));
      return [...r, ...pages.filter((p) => p.main && !seen.has(p.key))];
    }
    const words = whole.split(/\s+/), g = new Map(), rec = recent();
    for (const it of all) {
      const n = score(it, words, whole); if (!n) continue;
      if (!g.has(it.g)) g.set(it.g, []);
      g.get(it.g).push([n + (rec.includes(it.key) ? 3 : 0), it]);
    }
    const groups = [...g.values()].map((l) => l.sort((a, b) => b[0] - a[0])).sort((a, b) => b[0][0] - a[0][0]);
    const only = groups.length === 1 ? 20 : PER;
    return [...groups.flatMap((l) => l.slice(0, only).map((e) => e[1])), ...(pick ? [] : hostItems(raw))];
  }
  function mark(i) {
    idx = i;
    list.querySelectorAll('.cmd-item').forEach((b, n) => { b.classList.toggle('sel', n === i); b.setAttribute('aria-selected', String(n === i)); });
    q.setAttribute('aria-activedescendant', hits[i] ? 'cmd-i' + i : '');
  }
  function paint() {
    hits = find(q.value);
    idx = Math.min(idx, Math.max(0, hits.length - 1));
    let g = '';
    const more = pick && !q.value.trim() ? '<p class="cmd-note">Choose what the button opens or does. Search for a machine, a tool, a link or a page.</p>' : err ? `<p class="cmd-note">${esc(err)}</p>` : busy && !got ? '<p class="cmd-note">Loading machines and devices …</p>' : '';
    list.innerHTML = hits.map((it, i) => {
      const head = it.g !== g ? `<div class="cmd-g" role="presentation">${esc(g = it.g)}</div>` : '';
      return `${head}<button type="button" class="cmd-item" id="cmd-i${i}" data-cidx="${i}" role="option" tabindex="-1">
        <span class="ci-main"><span class="lic">${it.dot !== undefined && it.dot !== null ? `<span class="dot ${esc(it.dot)}"></span>` : icon(it.ic || 'go')}</span><span class="ci-title">${esc(it.t)}</span><span class="ci-sub">${esc(it.s)}</span></span>
        ${it.k && keysOn() ? `<span class="ci-key"><kbd>G</kbd> <kbd>${it.k}</kbd></span>` : it.tag ? `<span class="ci-group">${esc(it.tag)}</span>` : ''}</button>`;
    }).join('') + (hits.length ? more : more || `<div class="cmd-empty">No matches for “${esc(q.value.trim())}”</div>`);
    mark(idx);
  }
  const waiting = [];
  function load() {
    if (busy || Date.now() - got < 20000) return;
    busy = fetch('api.php?a=search' + (CFG.isAdmin ? '&admin=1' : ''), { headers: { 'X-Portal': '1' }, cache: 'no-store', credentials: 'same-origin' })
      .then(async (r) => { const d = await r.json(); if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`); return d; })
      .then((d) => { data = d; got = Date.now(); err = d.expired ? 'You have been logged out, so machines are not shown. Log in under Admin.' : ''; })
      .catch((e) => { err = 'Could not load machines and devices: ' + e.message; })
      .finally(() => {
        busy = null;
        waiting.splice(0).forEach((f) => f());
        if (!dlg.open) return;
        const cur = hits[idx]?.key, moved = idx > 0;   // behold valget når treffene kommer mens du blar
        paint();
        const n = moved ? hits.findIndex((h) => h.key === cur) : 0;
        if (n > 0) mark(n);
      });
  }
  function open(cb) {
    if (dlg.open) { dlg.close(); return; }
    pick = typeof cb === 'function' ? cb : null;
    if (!pick && document.querySelector('dialog[open]')) return;   // ikke oppå et detaljvindu
    q.value = ''; idx = 0;
    load(); paint();
    dlg.showModal(); q.focus(); list.scrollTop = 0;
  }
  async function exec(i, copy) {
    const it = hits[i];
    if (!it) return;
    if (copy && it.copy) {
      dlg.close();
      let ok = false;
      if (cmdHost) ok = await cmdHost.copy(it.copy);
      else try { await navigator.clipboard.writeText(it.copy); ok = true; } catch (e) { /* uten HTTPS */ }
      toast(ok ? 'Copied: ' + it.copy : 'Could not copy', ok ? 'ok' : 'err', 2200);
      return;
    }
    if (pick) { if (it.key) { const cb = pick; dlg.close(); cb(it.key); } return; }
    remember(it.key); dlg.close(); it.run();
  }
  $('cmd-open').addEventListener('click', () => open());
  q.addEventListener('input', () => { idx = 0; paint(); list.scrollTop = 0; });
  q.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!hits.length) return;
      mark((idx + (e.key === 'ArrowDown' ? 1 : -1) + hits.length) % hits.length);
      list.querySelector('.cmd-item.sel')?.scrollIntoView({ block: 'nearest' });
      if (idx === 0) list.scrollTop = 0;
    } else if (e.key === 'Enter') { e.preventDefault(); exec(idx, e.shiftKey); }
    else if (e.key === 'Escape') { e.preventDefault(); dlg.close(); }   // type=search tømmer ellers feltet på første Esc
  });
  list.addEventListener('click', (e) => { const b = e.target.closest('[data-cidx]'); if (b) exec(+b.dataset.cidx, e.shiftKey); });
  $('cmd-close').addEventListener('click', () => dlg.close());
  for (const d of [dlg, keysDlg]) d.addEventListener('click', (e) => { if (e.target === d) d.close(); });

  quick = {
    pick: open,
    // Slår opp nøkler. Maskiner og enheter må hentes først; da kalles done når de er klare.
    find: (keys, done) => {
      const need = keys.some((k) => /^(ag|do|fl|mon|web):/.test(k));
      if (need && !got && !err) { waiting.push(done); load(); }
      const by = new Map(items().map((i) => [i.key, i]));
      return { items: keys.map((k) => by.get(k) || null), ready: !need || !!got || !!err };
    },
    icon: (it) => (it.dot !== undefined && it.dot !== null ? `<span class="dot ${esc(it.dot)}"></span>` : icon(it.ic || 'go')),
    isAdmin: CFG.isAdmin,
  };

  // --- Hurtigtaster ---
  $('keys-close').addEventListener('click', () => keysDlg.close());
  $('cmd-keys').addEventListener('click', () => { dlg.close(); showKeys(); });
  const cb = $('keys-on');
  cb.addEventListener('change', () => { try { localStorage.setItem('lp.keys', cb.checked ? '1' : '0'); } catch (e) { /* privat vindu */ } });
  function showKeys() {
    cb.checked = keysOn();
    $('keys-go').innerHTML = pages.filter((p) => p.k).map((p) => `<li><span>${esc(p.t)}</span><span><kbd>G</kbd> <kbd>${p.k}</kbd></span></li>`).join('');
    $('keys-pal').innerHTML = `<kbd>${mac ? '⌘' : 'Ctrl'}</kbd> <kbd>K</kbd>`;
    keysDlg.showModal();
  }
  window.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') { e.preventDefault(); open(); return; }
    if (e.key === 'Shift') return;
    const wait = Date.now() - keySeq.t < 1500; keySeq.t = 0;
    if (!keysOn() || e.metaKey || e.ctrlKey || e.altKey || e.repeat || document.querySelector('dialog[open]')) return;
    if (e.target?.closest?.('input, textarea, select, [contenteditable]')) return;
    const k = e.key.toUpperCase();
    if (wait) { const p = pages.find((x) => x.k === k); if (p) { e.preventDefault(); p.run(); } return; }
    if (k === 'G') keySeq.t = Date.now();
    else if (k === '/') { e.preventDefault(); open(); }
    else if (k === '?') { e.preventDefault(); showKeys(); }
  });

  // Maskinsiden du har åpen, legges også i «Recent»
  const m = location.pathname.endsWith('security.php') && new URLSearchParams(location.search);
  if (m && m.get('t') === 'agents' && /^[a-f0-9]{12}$/.test(m.get('id') || '')) remember('ag:' + m.get('id'));
})();

const cfgEl = document.getElementById('cfg');
if (cfgEl) portal(JSON.parse(cfgEl.textContent));

function portal(CFG) {
  // -------------------------------------------------------------
  //  Hjelpere
  // -------------------------------------------------------------
  const $ = (id) => document.getElementById(id);
  const L = (k) => CFG.labels[k] ?? k;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const icon = (n) => `<svg class="i" aria-hidden="true"><use href="#i-${n}"/></svg>`;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

  // Konverterer CSS-farge (#hex eller rgb) til rgba for canvas-gradient
  function withAlpha(col, a) {
    if (col.startsWith('#')) {
      const h = col.length === 4 ? col.slice(1).replace(/./g, (c) => c + c) : col.slice(1, 7);
      const n = parseInt(h, 16);
      return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
    }
    const m = col.match(/\d+/g);
    return m && m.length >= 3 ? `rgba(${m[0]},${m[1]},${m[2]},${a})` : col;
  }

  // Tillat kjente URL-skjema; blokker javascript:, data: o.l. (også med skjulte tegn)
  const SAFE = /^(https?|ssh|rdp|vnc|smb|telnet|ftp|sftp|winbox|mailto):/i;
  function safeHref(u) {
    u = String(u ?? '').trim();
    const probe = u.replace(/[\s\u0000-\u001f]/g, '');
    if (/^[a-z][a-z0-9+.\-]*:/i.test(probe) && !SAFE.test(probe)) return '#';
    return u;
  }
  const isHttp = (u) => /^https?:/i.test(String(u ?? '').trim());
  function protoLabel(u) {
    const s = String(u ?? '').trim();
    const m = s.match(/^([a-z][a-z0-9+.\-]*):/i);
    if (m) return m[1].toUpperCase() === 'MAILTO' ? 'MAIL' : m[1].toUpperCase();
    return ipRe.test(s) ? 'IP' : '';
  }
  function catClass(cat) {
    let h = 0;
    for (const c of String(cat || '').trim().toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return 'cat-' + (h % 8);
  }

  // Alle API-kall sender X-Portal (CSRF-sperre på serveren)
  async function api(params, opts = {}) {
    const headers = { 'X-Portal': '1' };
    if (opts.body) headers['Content-Type'] = 'application/json';
    const res = await fetch('api.php?' + new URLSearchParams(params), { ...opts, headers, cache: 'no-store', credentials: 'same-origin' });
    let data;
    try { data = await res.json(); } catch { throw new Error(`HTTP ${res.status}`); }
    if (!res.ok && data && !data.error) data.error = `HTTP ${res.status}`;
    if (res.status === 409 && data) data.conflict = true;
    return data;
  }

  // Clipboard-API krever HTTPS – fallback for vanlig http
  async function copyText(text) {
    try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch {}
    const ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', ''); ta.className = 'sprite';
    document.body.appendChild(ta); ta.select();
    let ok = false; try { ok = document.execCommand('copy'); } catch {}
    ta.remove();
    return ok;
  }
  function flashBtn(btn, ok, msg) {
    const orig = btn.innerHTML;
    btn.innerHTML = icon(ok ? 'check' : 'x') + (btn.dataset.label ? ' ' + esc(btn.dataset.label) : '');
    btn.classList.add(ok ? 'ok-t' : 'err-t');
    setTimeout(() => { btn.innerHTML = orig; btn.classList.remove('ok-t', 'err-t'); }, 1400);
    if (msg) toast(ok ? msg : 'Could not copy', ok ? 'ok' : 'err', 2000);
  }
  const busy = (form, on) => form?.querySelectorAll('button:not(#scan-stop)').forEach((b) => { b.disabled = on; });
  const errBox = (msg) => `<div class="flash err">${esc(msg)}</div>`;

  function parseIp(ip) {
    const p = String(ip ?? '').trim().split('.');
    if (p.length !== 4 || !p.every((o) => /^\d{1,3}$/.test(o) && +o <= 255)) return null;
    return p.reduce((a, o) => a * 256 + +o, 0);
  }
  const intToIp = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const prefixSize = (p) => 2 ** (32 - p);
  const netOf = (ip, p) => Math.floor(ip / prefixSize(p)) * prefixSize(p);
  const maskNum = (p) => (p === 0 ? 0 : (~0 << (32 - p)) >>> 0);
  function maskToPrefix(num) {
    const inv = (~num) >>> 0;
    if ((inv & (inv + 1)) !== 0) return null;   // ikke sammenhengende
    return 32 - Math.round(Math.log2(inv + 1));
  }

  // -------------------------------------------------------------
  //  Lås (standard: låst) og live status
  // -------------------------------------------------------------
  const body = document.body;
  function setLocked(on) {
    body.classList.toggle('locked', on);
    if (on && body.classList.contains('dash-edit')) $('dash-done').click();
    $('lock').title = L(on ? 'top.locked' : 'top.unlocked');
    $('lock').classList.toggle('warn-on', !on);
  }
  setLocked(CFG.lockDefault !== false);
  $('lock').addEventListener('click', () => {
    const next = !body.classList.contains('locked');
    setLocked(next);
    toast(next ? 'Locked again' : 'Unlocked – edit buttons visible', next ? 'ok' : 'warn', 2000);
  });

  let liveStatus = CFG.liveDefault !== false;
  try { const v = localStorage.getItem('lp-live'); if (v !== null) liveStatus = v === '1'; } catch {}
  $('live').classList.toggle('on', liveStatus);
  $('live').addEventListener('click', () => {
    liveStatus = !liveStatus;
    try { localStorage.setItem('lp-live', liveStatus ? '1' : '0'); } catch {}
    $('live').classList.toggle('on', liveStatus);
    if (!liveStatus) statusFilter = 'all';
    stopMonitor(); render();
    toast(liveStatus ? 'Live status on' : 'Live status off', 'ok', 1800);
  });

  // -------------------------------------------------------------
  //  Navigasjon (#visning/undervalg i adressen, så F5 beholder plassen)
  // -------------------------------------------------------------
  let view = 'links';
  let pinDirty = false;   // stjerne endret i Fleet → forsiden lastes på nytt
  const subState = { tools: 'scan', monitor: 'checks' };
  const CALC_SUBS = ['vlsm', 'agg', 'mask', 'mac', 'pw'];
  let activeSite = '';
  let siteList = [];
  try { activeSite = sessionStorage.getItem('lp.site') || ''; } catch (e) {}

  function syncRail() {
    document.querySelectorAll('#rail-nav [data-view]').forEach((b) => {
      const match = b.dataset.view === view && (!b.dataset.vsub || b.dataset.vsub === subState[view]
        || (view === 'monitor' && b.dataset.vsub === 'checks' && (subState.monitor === 'map' || subState.monitor === 'incidents')));
      b.classList.toggle('on', match);
    });
    document.querySelectorAll('.bnav [data-bn]').forEach((b) => { const on = b.dataset.bn === view; b.classList.toggle('on', on); if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
    const h = $('page-heading');
    if (h) {
      h.textContent = view === 'monitor'
        ? (subState.monitor === 'starlink' ? 'Starlink' : subState.monitor === 'incidents' ? 'Incidents' : subState.monitor === 'map' ? 'Topology Map' : 'Monitor & Map')
        : view === 'tools' ? 'NetOps & Tools' : view === 'fleet' ? 'Fleet' : view === 'library' ? 'Links' : 'Overview';
    }
    const sb = $('site-bar');
    if (sb) sb.hidden = (view !== 'links' && !(view === 'monitor' && (subState.monitor === 'checks' || subState.monitor === 'map'))) || siteList.length < 2;
  }

  function setPingMode(m) {
    const mode = m === 'agent' ? 'agent' : 'portal';
    $('ping-mode')?.querySelectorAll('[data-pm]').forEach((b) => b.classList.toggle('on', b.dataset.pm === mode));
    if ($('ping-portal-wrap')) $('ping-portal-wrap').hidden = mode !== 'portal';
    if ($('ping-agent-wrap')) $('ping-agent-wrap').hidden = mode !== 'agent';
  }
  function setSslMode(m) {
    const mode = m === 'all' ? 'all' : 'single';
    $('ssl-mode')?.querySelectorAll('[data-sm]').forEach((b) => b.classList.toggle('on', b.dataset.sm === mode));
    if ($('ssl-single-wrap')) $('ssl-single-wrap').hidden = mode !== 'single';
    if ($('ssl-all-wrap')) $('ssl-all-wrap').hidden = mode !== 'all';
  }
  $('ping-mode')?.addEventListener('click', (e) => { const b = e.target.closest('[data-pm]'); if (b) setPingMode(b.dataset.pm); });
  $('ssl-mode')?.addEventListener('click', (e) => { const b = e.target.closest('[data-sm]'); if (b) setSslMode(b.dataset.sm); });

  function setView(v, sub) {
    // Kalkulatorer og Diff ligger nå under Verktøy – gamle lenker (#calc/vlsm, #diff) virker fortsatt
    if (v === 'kiosk') v = 'links';
    if (v === 'calc') v = 'tools';
    if (v === 'diff') { v = 'tools'; sub = 'diff'; }
    if (!$('v-' + v)) v = 'links';
    // Stjerner endret i Fleet: forsiden bygges på serveren, så last den på nytt
    if (v === 'links' && view !== 'links' && pinDirty) { history.replaceState(null, '', '#links'); location.reload(); return; }
    view = v;
    document.querySelectorAll('#nav [data-view]').forEach((b) => b.classList.toggle('on', b.dataset.view === v));
    document.querySelectorAll('main > section').forEach((s) => { s.hidden = s.id !== 'v-' + v; });
    if (subState[v]) setSub(v, sub || subState[v], false);
    syncRail();
    history.replaceState(null, '', '#' + v + (subState[v] ? '/' + subState[v] : ''));
    stopMonitor();
    render();
  }
  function setSub(group, sub, updateHash = true) {
    if (group === 'tools' && sub === 'agent') { sub = 'ping'; setPingMode('agent'); }
    if (group === 'tools' && sub === 'sslall') { sub = 'ssl'; setSslMode('all'); }
    const nav = document.querySelector(`[data-subnav="${group}"]`);
    if (!nav.querySelector(`[data-sub="${sub}"]`)) sub = nav.querySelector('[data-sub]').dataset.sub;
    subState[group] = sub;
    nav.querySelectorAll('[data-sub]').forEach((b) => b.classList.toggle('on', b.dataset.sub === sub));
    document.querySelectorAll(`[data-pane^="${group}-"]`).forEach((p) => { p.hidden = p.dataset.pane !== `${group}-${sub}`; });
    if (updateHash) history.replaceState(null, '', `#${group}/${sub}`);
    syncRail();
    if (CALC_SUBS.includes(sub)) runCalc(sub);
    if (updateHash && group === 'monitor' && view === 'monitor') renderMonitor();
    const pane = document.querySelector(`[data-pane="${group}-${sub}"]`);
    if (updateHash && pane && window.innerWidth < 900) pane.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  // Finn verktøy: filtrer menyen mens du skriver, Enter åpner det første treffet
  $('tool-find')?.addEventListener('input', (e) => {
    const q = e.target.value.trim().toLowerCase();
    document.querySelectorAll('.tool-nav [data-sub]').forEach((b) => { b.hidden = !!q && !b.textContent.toLowerCase().includes(q); });
    document.querySelectorAll('.tool-nav .tn-group').forEach((g) => { g.hidden = ![...g.querySelectorAll('[data-sub]')].some((b) => !b.hidden); });
  });
  $('tool-find')?.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    const b = document.querySelector('.tool-nav [data-sub]:not([hidden])');
    if (!b) return;
    setSub('tools', b.dataset.sub);
    e.target.value = ''; e.target.dispatchEvent(new Event('input'));   // vis hele menyen igjen
  });
  document.querySelectorAll('#nav [data-view], #rail-nav [data-view], #rail-live-pill[data-view]').forEach((b) =>
    b.addEventListener('click', () => setView(b.dataset.view, b.dataset.vsub || undefined))
  );
  document.querySelectorAll('[data-subnav]').forEach((nav) => nav.addEventListener('click', (e) => {
    const b = e.target.closest('[data-sub]');
    if (b) setSub(nav.dataset.subnav, b.dataset.sub);
  }));

  // -------------------------------------------------------------
  //  Lenker
  // -------------------------------------------------------------
  let links = [], loaded = false, rev = '';
  let statusFilter = 'all';
  let libFav = false;   // Links: bare de som vises på forsiden
  const statusCache = {};
  const pingHistory = {};
  let gridQueue = [], monQueue = [];

  const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
  function hasHost(url) {
    const u = String(url ?? '').trim();
    if (/^(mailto|file|javascript|data):/i.test(u)) return false;
    return /^[a-z][a-z0-9+.\-]*:\/\/[^\/\s]+/i.test(u) || ipRe.test(u);
  }
  const linkIcon = (u) => (/^ssh:/i.test(u) ? 'term' : /^(rdp|vnc):/i.test(u) ? 'desk' : 'link');
  function linkState(id) {
    const s = statusCache[String(id)];
    if (!s) return 'pending';
    return s.up ? 'up' : s.hostUp ? 'warn' : 'down';
  }

  async function loadLinks() {
    try {
      const d = await api({ a: 'links' });
      if (d.error) throw new Error(d.error);
      links = Array.isArray(d.links) ? d.links : [];
      rev = d.rev || '';
      loaded = true;
    } catch (e) {
      setGroups(`<div class="w-msg">${errBox('Could not load links: ' + e.message)}</div>`);
      return;
    }
    render();
  }
  async function saveLinks(next, okMsg = 'Saved') {
    try {
      const d = await api({ a: 'links' }, { method: 'POST', body: JSON.stringify({ links: next, rev }) });
      if (d.conflict) { toast(d.error, 'warn', 6000); await loadLinks(); return false; }
      if (d.error) throw new Error(d.error);
      links = d.links;
      rev = d.rev || '';
      render();
      if (okMsg) toast(okMsg, 'ok', 2200);
      return true;
    } catch (e) {
      toast('Could not save: ' + e.message, 'err', 5000);
      return false;
    }
  }

  const has = (v, q) => typeof v === 'string' && v.toLowerCase().includes(q);
  function filteredLinks() {
    const q = $('q').value.trim().toLowerCase();
    return links.filter((l) => {
      const grp = (l.client || '').trim() || L('links.group');
      if (activeSite && grp !== activeSite) return false;
      if (q && !(has(l.title, q) || has(l.url, q) || has(l.category, q) || has(l.client, q))) return false;
      if (statusFilter !== 'all' && linkState(l.id) !== statusFilter) return false;
      if (libFav && !l.fav) return false;
      return true;
    });
  }

  // -------------------------------------------------------------
  //  Forsiden som widgets: rekkefølge, bredde, kompakt og skjult.
  //  Oppsettet lagres på serveren (a=layout), så det er likt på alle enheter.
  // -------------------------------------------------------------
  const Dash = (() => {
    const grid = $('groups');
    const WIDTHS = [3, 4, 6, 8, 12];
    const WLABEL = { 3: '¼', 4: '⅓', 6: '½', 8: '⅔', 12: '1/1' };
    const COMPACTABLE = (id) => id.startsWith('fgt:') || id === 'status';
    let state = CFG.dashboard && Array.isArray(CFG.dashboard.items) ? CFG.dashboard.items.map((x) => ({ ...x })) : null;
    let front = CFG.dashboard?.front ? { ...CFG.dashboard.front } : null;   // delene på forsiden og hurtigknappene
    let editing = false, dragEl = null, saveTimer = null, knownGroups = null;

    const els = () => [...grid.querySelectorAll(':scope > .w')];
    const present = (el) => !el.hidden;
    function nameOf(id) {
      if (id === 'status') return L('status.title');
      if (id === 'vpn') return 'Locations & Site-to-Site VPN Map';
      if (id.startsWith('grp:')) return id.slice(4);
      const d = (CFG.fgt?.devices || []).find((x) => 'fgt:' + x.id === id);
      if (d) return d.name;
      const u = (CFG.unifi?.ctrls || []).find((x) => 'unifi:' + x.id === id);
      if (u) return 'UniFi Fleet · ' + u.name;
      const sh = (CFG.snmp?.hosts || []).find((x) => 'snmp:' + x.id === id);
      if (sh) return sh.name;
      const mk = (CFG.meraki?.accts || []).find((x) => 'meraki:' + x.id === id);
      return mk ? 'Meraki Fleet · ' + mk.name : id;
    }
    // Standardoppsett: brannmurer på halv bredde, status og sårbarheter fyller resten av raden, lenkegrupper i to kolonner
    function defaults(ids) {
      const m = {}, fgt = ids.filter((i) => i.startsWith('fgt:'));
      fgt.forEach((i) => { m[i] = 6; });
      ids.filter((i) => i.startsWith('unifi:') || i.startsWith('meraki:') || i.startsWith('snmp:')).forEach((i) => { m[i] = 6; });
      if (ids.includes('vpn')) m.vpn = 12;
      const rest = fgt.length % 2 ? 6 : 12;
      const st = ids.includes('status') && present(grid.querySelector('[data-w="status"]'));
      if (st) m.status = rest;
      if (!st && ids.includes('status')) m.status = rest === 6 ? 3 : 8;
      ids.filter((i) => i.startsWith('grp:')).forEach((i) => { m[i] = 6; });
      return m;
    }
    function items() {
      const ids = els().map((e) => e.dataset.w);
      const def = defaults(ids);
      if (!state) return ids.map((id) => ({ id, w: def[id] || 6, c: false, h: false }));
      // Rydd bort det som ikke finnes lenger (slettet brannmur, kunde uten lenker), legg nye bakerst
      const alive = (id) => (id.startsWith('grp:') ? false   // lenkegrupper ligger nå på Links-siden
        : id.startsWith('fgt:') ? (CFG.fgt?.devices || []).some((d) => 'fgt:' + d.id === id)
        : id.startsWith('unifi:') ? (CFG.unifi?.ctrls || []).some((d) => 'unifi:' + d.id === id)
        : id.startsWith('meraki:') ? (CFG.meraki?.accts || []).some((d) => 'meraki:' + d.id === id)
        : id.startsWith('snmp:') ? (CFG.snmp?.hosts || []).some((d) => 'snmp:' + d.id === id) : ids.includes(id));
      state = state.filter((it) => alive(it.id));
      ids.forEach((id) => { if (!state.some((it) => it.id === id)) state.push({ id, w: def[id] || 6, c: false, h: false }); });
      return state;
    }
    function apply(groupIds) {
      if (groupIds) knownGroups = new Set(groupIds);
      const byId = new Map(els().map((e) => [e.dataset.w, e]));
      items().forEach((it) => {
        const el = byId.get(it.id);
        if (!el) return;
        grid.appendChild(el);   // rekkefølge
        el.dataset.span = String(it.w);
        el.style.height = it.hgt ? it.hgt + 'px' : '';
        el.classList.toggle('w-fixh', !!it.hgt);
        el.classList.toggle('w-compact', !!it.c);
        el.classList.toggle('w-off', !!it.h);
        if (editing) decorate(el, it);
      });
      grid.querySelectorAll(':scope > .w-msg').forEach((m) => grid.appendChild(m));
      if (editing) renderHidden();
      els().forEach((el) => ro?.observe(el));
      pack();
    }

    // Murstein-pakking: rutenettet har 4 px høye rader, og hver widget får så mange rader som den er høy.
    // Da fyller korte kort hullene under andre i stedet for at hele raden blir like høy.
    // Brannmur-, status- og sårbarhetskort som står på samme rad, gjøres like høye.
    const ROW = 4, GAP = 14;
    let packing = false, packQueued = false;
    function pack() {
      if (packing) return;
      packing = true;
      const list = [...grid.querySelectorAll(':scope > .w, :scope > .w-msg')].filter((e) => !e.hidden && !e.classList.contains('w-off') && !e.classList.contains('site-off'));
      list.forEach((el) => { el.style.minHeight = ''; });
      const hs = list.map((el) => el.getBoundingClientRect().height);
      list.forEach((el, i) => { el.style.gridRowEnd = 'span ' + Math.max(1, Math.ceil((hs[i] + GAP) / ROW)); });
      const rows = new Map();
      list.forEach((el, i) => {
        if (!el.matches('.fw-card, .w-unifi, .w-vpn') || el.classList.contains('w-fixh')) return;
        const k = el.offsetTop;
        if (!rows.has(k)) rows.set(k, []);
        rows.get(k).push(i);
      });
      rows.forEach((idx) => {
        if (idx.length < 2) return;
        const max = Math.max(...idx.map((i) => hs[i]));
        idx.forEach((i) => {
          list[i].style.minHeight = max + 'px';
          list[i].style.gridRowEnd = 'span ' + Math.ceil((max + GAP) / ROW);
        });
      });
      packing = false;
    }
    const ro = 'ResizeObserver' in window ? new ResizeObserver(() => {
      if (packing || packQueued) return;
      packQueued = true;
      requestAnimationFrame(() => { packQueued = false; pack(); });
    }) : null;
    window.addEventListener('resize', () => requestAnimationFrame(pack));
    function decorate(el, it) {
      el.draggable = true;
      let c = el.querySelector(':scope > .w-ctl');
      if (!c) { c = document.createElement('div'); c.className = 'w-ctl'; el.prepend(c); }
      c.innerHTML = `<span class="w-grip" title="Drag to move">${icon('grip')}</span>
        <span class="w-name">${esc(nameOf(it.id))}</span>
        <button type="button" data-dmove="-1" title="Move back">${icon('left')}</button>
        <button type="button" data-dmove="1" title="Move forward">${icon('right')}</button>
        <span class="w-sizes">${WIDTHS.map((w) => `<button type="button" data-dw="${w}" class="${it.w === w ? 'on' : ''}" title="Width ${WLABEL[w]}">${WLABEL[w]}</button>`).join('')}</span>
        ${COMPACTABLE(it.id) ? `<button type="button" data-dc title="${it.c ? 'Expanded view' : 'Compact view'}">${icon(it.c ? 'expand' : 'shrink')}</button>` : ''}
        ${it.hgt ? `<button type="button" data-dah title="Automatic height (${it.hgt} px now)">↕ auto</button>` : ''}
        <button type="button" data-dh title="Hide">${icon('eyeoff')}</button>`;
      if (!el.querySelector(':scope > .w-rs')) {
        const h = document.createElement('span');
        h.className = 'w-rs';
        h.title = 'Drag to change width and height · double-click for automatic height';
        el.appendChild(h);
      }
    }
    function renderHidden() {
      const off = items().filter((it) => it.h && grid.querySelector(`[data-w="${CSS.escape(it.id)}"]`));
      $('dash-hidden').innerHTML = off.length
        ? `<span class="muted small">${esc(L('dash.hidden'))}:</span>` + off.map((it) => `<button type="button" class="small" data-dshow="${esc(it.id)}">${icon('plus')} ${esc(nameOf(it.id))}</button>`).join('')
        : '';
    }
    const saved = (t) => { $('dash-saved').textContent = t; $('fr-saved').textContent = t; };
    function save() {
      clearTimeout(saveTimer);
      saved('saving …');
      saveTimer = setTimeout(async () => {
        try {
          const r = await api({ a: 'layout' }, { method: 'POST', body: JSON.stringify({ layout: state || front ? { items: state, ...(front ? { front } : {}) } : null }) });
          if (r.error) throw new Error(r.error);
          saved('Saved ✓');
        } catch (e) {
          saved('');
          toast('Could not save the layout: ' + e.message, 'err', 4000);
        }
      }, 350);
    }
    function change(fn) {
      state = items().map((x) => ({ ...x }));   // fra standard til eget oppsett ved første endring
      fn(state);
      apply();
      save();
    }
    function setEditing(on) {
      editing = on;
      body.classList.toggle('dash-edit', on);
      $('dash-bar').hidden = !on;
      $('dash-edit').classList.toggle('on', on);
      if (!on) {
        els().forEach((el) => { el.draggable = false; el.querySelector(':scope > .w-ctl')?.remove(); el.querySelector(':scope > .w-rs')?.remove(); });
        $('dash-saved').textContent = '';
      }
      apply();
    }

    $('dash-edit').addEventListener('click', () => (editing ? setEditing(false) : openFront()));
    $('dash-done').addEventListener('click', () => setEditing(false));
    $('dash-reset').addEventListener('click', () => {
      if (!confirm('Reset the cards to the default layout?')) return;
      state = null; apply(); save();
    });
    $('dash-hidden').addEventListener('click', (e) => {
      const b = e.target.closest('[data-dshow]');
      if (b) change((s) => { const it = s.find((x) => x.id === b.dataset.dshow); if (it) it.h = false; });
    });
    grid.addEventListener('click', (e) => {
      if (!editing) return;
      const b = e.target.closest('.w-ctl button');
      if (!b) return;
      e.preventDefault(); e.stopPropagation();
      const id = b.closest('.w').dataset.w;
      change((s) => {
        const i = s.findIndex((x) => x.id === id);
        if (i < 0) return;
        if (b.dataset.dw) s[i].w = +b.dataset.dw;
        else if ('dc' in b.dataset) s[i].c = !s[i].c;
        else if ('dh' in b.dataset) s[i].h = true;
        else if ('dah' in b.dataset) s[i].hgt = null;
        else if (b.dataset.dmove) {
          // hopp over skjulte og widgets som ikke vises nå
          const vis = (x) => !x.h && grid.querySelector(`[data-w="${CSS.escape(x.id)}"]:not([hidden])`);
          let j = i;
          do { j += +b.dataset.dmove; } while (j >= 0 && j < s.length && !vis(s[j]));
          if (j < 0 || j >= s.length) return;
          const [it] = s.splice(i, 1); s.splice(j, 0, it);
        }
      });
    }, true);

    // Endre størrelse: håndtaket nede til høyre. Bredden snapper til kolonner (2–12), høyden er fri.
    grid.addEventListener('pointerdown', (e) => {
      const hnd = e.target.closest('.w-rs');
      if (!editing || !hnd) return;
      e.preventDefault(); e.stopPropagation();
      const el = hnd.closest('.w'), id = el.dataset.w;
      const gr = grid.getBoundingClientRect(), r0 = el.getBoundingClientRect();
      const colW = (gr.width - 11 * GAP) / 12;
      const single = getComputedStyle(grid).gridTemplateColumns.split(' ').length < 12 || window.innerWidth <= 760;
      el.draggable = false; el.classList.add('resizing');
      hnd.setPointerCapture(e.pointerId);
      let cols = +el.dataset.span || 6, hgt = Math.round(r0.height);
      const move = (ev) => {
        if (!single) cols = Math.max(2, Math.min(12, Math.round((ev.clientX - r0.left + GAP) / (colW + GAP))));
        hgt = Math.max(90, Math.min(2000, Math.round(ev.clientY - r0.top)));
        el.dataset.span = String(cols);
        el.style.height = hgt + 'px';
        el.classList.add('w-fixh');
        el.dataset.sizeTip = `${cols}/12 · ${hgt} px`;
        pack();
      };
      const up = () => {
        hnd.removeEventListener('pointermove', move);
        hnd.removeEventListener('pointerup', up);
        el.classList.remove('resizing'); delete el.dataset.sizeTip;
        change((st) => { const it = st.find((x) => x.id === id); if (it) { it.w = cols; it.hgt = hgt; } });
      };
      hnd.addEventListener('pointermove', move);
      hnd.addEventListener('pointerup', up);
    });
    grid.addEventListener('dblclick', (e) => {
      const hnd = e.target.closest('.w-rs');
      if (!editing || !hnd) return;
      const id = hnd.closest('.w').dataset.w;
      change((st) => { const it = st.find((x) => x.id === id); if (it) it.hgt = null; });
    });

    // Dra og slipp (mus/styreflate). På mobil brukes pilene.
    grid.addEventListener('dragstart', (e) => {
      const w = e.target.closest?.('.w');
      if (!editing || !w) return;
      dragEl = w; w.classList.add('dragging');
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', w.dataset.w);
    });
    grid.addEventListener('dragover', (e) => {
      if (!dragEl) return;
      e.preventDefault();
      const t = e.target.closest('.w');
      if (!t || t === dragEl || t.parentNode !== grid) return;
      const r = t.getBoundingClientRect();
      const before = e.clientY < r.top + r.height * 0.25 || (e.clientY < r.bottom - r.height * 0.25 && e.clientX < r.left + r.width / 2);
      const ref = before ? t : t.nextSibling;
      if (ref !== dragEl && ref !== dragEl.nextSibling) grid.insertBefore(dragEl, ref);
    });
    grid.addEventListener('drop', (e) => { if (dragEl) e.preventDefault(); });
    grid.addEventListener('dragend', () => {
      if (!dragEl) return;
      dragEl.classList.remove('dragging'); dragEl = null;
      const order = els().map((e) => e.dataset.w);
      change((s) => s.sort((a, b) => {
        const ia = order.indexOf(a.id), ib = order.indexOf(b.id);
        return (ia < 0 ? 1e6 : ia) - (ib < 0 ? 1e6 : ib);
      }));
    });

    // --- Delene på forsiden: status, hurtigknapper, Quick Launch og kortene. Virker likt på telefon og PC (lister med piler). ---
    const PARTS = { att: ['Status', 'What needs a look, and the security score'], btn: ['Quick buttons', 'Your own shortcuts'], ql: ['Quick Launch', 'Links with ★'], cards: ['Cards', 'Firewalls, sites and link status'] };
    const BTN_DEF = ['tool:agent', 'tool:dns', 'tool:scan', 'p:inc'];
    const fr = () => ({ order: Object.keys(PARTS), off: [], ...(front || {}) });
    const btns = () => fr().btn || BTN_DEF;
    function changeFront(fn) { const f = structuredClone(fr()); fn(f); front = f; applyFront(); paintFront(); save(); }
    function applyFront() {
      const box = $('front'), f = fr();
      f.order.forEach((k) => { const el = box.querySelector(`:scope > [data-f="${k}"]`); if (el) { box.appendChild(el); el.classList.toggle('f-off', f.off.includes(k)); } });
      paintBtns();
    }
    function paintBtns() {
      const box = $('front-btn'), keys = btns();
      if (!quick || fr().off.includes('btn')) { box.hidden = true; return; }
      const r = quick.find(keys, paintBtns), n = r.items.filter(Boolean).length, gone = r.ready ? keys.length - n : 0;
      box.innerHTML = r.items.map((it, i) => (it ? `<button type="button" class="fb" data-i="${i}"><span class="lic">${quick.icon(it)}</span><span class="fb-t">${esc(it.t)}</span></button>` : r.ready ? '' : '<span class="fb wait" aria-hidden="true"></span>')).join('')
        + (gone && !quick.isAdmin ? `<a class="fb fb-login" href="admin.php"><span class="lic">${icon('lock')}</span><span class="fb-t">Log in to see ${gone} more</span></a>` : '');
      box.hidden = !box.children.length;
    }
    $('front-btn').addEventListener('click', (e) => { const b = e.target.closest('[data-i]'); if (b) quick.find([btns()[+b.dataset.i]]).items[0]?.run(); });

    const frDlg = $('front-dlg');
    const row = (id, name, sub, i, n, o = {}) => `<li data-id="${esc(id)}" class="${o.off ? 'off' : ''}"><span class="fr-n">${esc(name)}${sub ? `<small>${esc(sub)}</small>` : ''}</span>
      <button type="button" class="icon ghost" data-mv="-1" aria-label="Move ${esc(name)} up"${i ? '' : ' disabled'}><span class="fr-up">${icon('left')}</span></button><button type="button" class="icon ghost" data-mv="1" aria-label="Move ${esc(name)} down"${i < n - 1 ? '' : ' disabled'}><span class="fr-down">${icon('left')}</span></button>
      ${o.del ? `<button type="button" class="icon ghost" data-del aria-label="Remove ${esc(name)}">${icon('x')}</button>` : o.fixed ? '<span class="fr-gap"></span>' : `<label class="fr-sw"><input type="checkbox" data-show aria-label="Show ${esc(name)}"${o.off ? '' : ' checked'}></label>`}</li>`;
    const cards = () => items().filter((it) => grid.querySelector(`[data-w="${CSS.escape(it.id)}"]:not([hidden])`));
    function paintFront() {
      if (!frDlg.open) return;
      const act = document.activeElement, li = act?.closest?.('.fr-list li'), keep = li && [li.parentNode.id, li.dataset.id, act.dataset.mv];   // behold fokus når lista tegnes på nytt
      const f = fr(), keys = btns(), r = quick.find(keys, paintFront), cs = cards();
      $('fr-sec').innerHTML = f.order.map((k, i) => row(k, PARTS[k][0], PARTS[k][1], i, f.order.length, { off: f.off.includes(k), fixed: k === 'cards' })).join('');
      $('fr-btn').innerHTML = keys.map((k, i) => row(k, r.items[i]?.t || (r.ready ? quick.isAdmin ? 'No longer exists' : 'Log in to see this button' : '…'), '', i, keys.length, { del: 1 })).join('') || '<li class="muted small">No buttons.</li>';
      $('fr-add').disabled = keys.length >= 12;
      $('fr-cards').innerHTML = cs.map((it, i) => row(it.id, nameOf(it.id), '', i, cs.length, { off: it.h })).join('') || '<li class="muted small">No cards yet. Put devices on the front page with ★ in Fleet.</li>';
      if (keep) { const l = [...$(keep[0]).children].find((x) => x.dataset.id === keep[1]); (l?.querySelector(`[data-mv="${keep[2]}"]:not(:disabled)`) || l?.querySelector('button:not(:disabled), input'))?.focus(); }
    }
    function openFront() { saved(''); frDlg.showModal(); paintFront(); }
    const swap = (l, i, d) => { if (i >= 0 && i + d >= 0 && i + d < l.length) [l[i], l[i + d]] = [l[i + d], l[i]]; };
    const onRow = (id, fn) => $(id).addEventListener('click', (e) => { const b = e.target.closest('button, input'), l = b?.closest('li'); if (l?.dataset.id) fn(l.dataset.id, b); });
    onRow('fr-sec', (k, b) => changeFront((f) => { if (b.dataset.mv) swap(f.order, f.order.indexOf(k), +b.dataset.mv); else f.off = b.checked ? f.off.filter((x) => x !== k) : [...f.off, k]; }));
    onRow('fr-btn', (k, b) => changeFront((f) => { f.btn = [...btns()]; if (b.dataset.mv) swap(f.btn, f.btn.indexOf(k), +b.dataset.mv); else f.btn = f.btn.filter((x) => x !== k); }));
    onRow('fr-cards', (k, b) => {
      const vis = cards().map((x) => x.id), to = b.dataset.mv ? vis[vis.indexOf(k) + +b.dataset.mv] : null;
      change((s) => { const at = (id) => s.findIndex((x) => x.id === id); if (to) { const i = at(k), j = at(to); [s[i], s[j]] = [s[j], s[i]]; } else if (!b.dataset.mv) s[at(k)].h = !b.checked; });
      paintFront();
    });
    $('fr-add').addEventListener('click', () => quick.pick((k) => { if (btns().includes(k)) { toast('That button is already there', 'warn'); return; } changeFront((f) => { f.btn = [...btns(), k].slice(0, 12); }); }));
    $('fr-drag').addEventListener('click', () => { frDlg.close(); setEditing(true); });
    $('fr-reset').addEventListener('click', () => { if (!confirm('Reset sections, buttons and cards to the default?')) return; state = null; front = null; apply(); applyFront(); paintFront(); save(); });
    for (const id of ['fr-close', 'fr-done']) $(id).addEventListener('click', () => frDlg.close());
    frDlg.addEventListener('click', (e) => { if (e.target === frDlg) frDlg.close(); });

    return { apply, applyFront, pack, setEditing, get editing() { return editing; } };
  })();

  // Grupper og meldinger byttes ut uten å røre brannmur-, status- og sårbarhetswidgets
  // Lenkegruppene ligger på sin egen side (Links); forsiden har bare Quick Launch (★)
  function setGroups(html) {
    const lib = $('lib-groups');
    if (lib) lib.innerHTML = html;
  }

  // Én felles «LIVE»-indikator for lenkestatus og brannmurer
  let fwState = 'off';
  function updateLivePill() {
    const pill = $('live-pill');
    if (!pill) return;
    const parts = [];
    if (liveStatus) parts.push(`link status every ${CFG.gridInterval} s`);
    if (CFG.fgt) parts.push(fwState === 'err' ? 'firewalls: fetch failed' : `firewalls every ${CFG.fgt.interval} s`);
    pill.hidden = !parts.length;
    pill.classList.toggle('err', fwState === 'err');
    pill.title = 'Updates automatically: ' + parts.join(' · ');
    $('live-pill-txt').textContent = fwState === 'err' ? 'LIVE · error' : 'LIVE';
  }

  function updateRailLive(up, warn, down, checked, total) {
    const dot = $('rail-live-dot'), txt = $('rail-live-txt');
    if (!dot || !txt) return;
    if (!liveStatus) { dot.className = 'dot idle'; txt.textContent = 'Live status off'; return; }
    if (!total) { dot.className = 'dot idle'; txt.textContent = 'No hosts checked'; return; }
    if (down > 0) { dot.className = 'dot down'; txt.textContent = `${down} down · ${up}/${total} up`; }
    else if (warn > 0) { dot.className = 'dot warn'; txt.textContent = `${warn} warn · ${up}/${total} up`; }
    else if (checked > 0) { dot.className = 'dot up'; txt.textContent = `Live · ${up}/${total} up`; }
    else { dot.className = 'dot'; txt.textContent = 'Checking hosts …'; }
  }

  function siteHealth(site) {
    let up = 0, warn = 0, down = 0;
    links.forEach((l) => {
      if (((l.client || '').trim() || L('links.group')) !== site) return;
      const st = linkState(l.id);
      if (st === 'down') down++;
      else if (st === 'warn') warn++;
      else if (st === 'up') up++;
    });
    return down ? 'down' : warn ? 'warn' : up ? 'up' : 'idle';
  }

  function buildSiteBar() {
    const sb = $('site-bar');
    if (!sb) return;
    const set = new Set();
    links.forEach((l) => set.add((l.client || '').trim() || L('links.group')));
    if (set.size < 2) {
      monData.forEach((m) => {
        const g = String(m.group || '').trim();
        if (g && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(g) && !g.includes(':')) set.add(g);
      });
    }
    siteList = [...set].sort((a, b) => a.localeCompare(b, 'no'));
    if (activeSite && !siteList.includes(activeSite)) activeSite = '';
    if (siteList.length < 2) { sb.hidden = true; sb.innerHTML = ''; return; }
    sb.innerHTML = `<button type="button" class="site-pill${!activeSite ? ' on' : ''}" data-site="">All sites</button>`
      + siteList.map((s) => {
        const st = liveStatus ? siteHealth(s) : 'idle';
        return `<button type="button" class="site-pill${activeSite === s ? ' on' : ''}" data-site="${esc(s)}"><span class="dot ${st}"></span>${esc(s)}</button>`;
      }).join('');
    sb.hidden = view !== 'links' && !(view === 'monitor' && (subState.monitor === 'checks' || subState.monitor === 'map'));
  }

  let lastFgtDevs = [], lastUnifiCtrls = [];

  function setActiveSite(site) {
    activeSite = site || '';
    try { sessionStorage.setItem('lp.site', activeSite); } catch (e) {}
    buildSiteBar();
    applySiteToInfra();
    if (lastFgtDevs.length && typeof renderVpnMap === 'function') renderVpnMap(lastFgtDevs);
    if (view === 'links') renderLinks();
    else if (view === 'monitor') paintMonitor();
  }

  $('site-bar')?.addEventListener('click', (e) => {
    const b = e.target.closest('.site-pill');
    if (!b) return;
    setActiveSite(b.dataset.site || '');
  });

  function applySiteToInfra() {
    const cards = [...document.querySelectorAll('#groups > .fw-card, #groups > .w-unifi')];
    if (!activeSite) { cards.forEach((el) => el.classList.remove('site-off')); return; }
    const q = activeSite.toLowerCase();
    const hits = cards.filter((el) => {
      const site = (el.dataset.site || '').trim().toLowerCase();
      if (site) return site === q || site.includes(q);
      const id = el.dataset.fw || el.dataset.uc || '';
      const txt = (el.querySelector('.fw-id b, .w-title')?.textContent || '').toLowerCase();
      return txt.includes(q) || id.toLowerCase().includes(q);
    });
    if (!hits.length) { cards.forEach((el) => el.classList.remove('site-off')); return; }
    cards.forEach((el) => el.classList.toggle('site-off', !hits.includes(el)));
  }

  const isMonitored = (l) => l && hasHost(l.url) && l.check !== 'none';
  const checkBadge = (l) => {
    if (!l || !l.check) return protoLabel(l?.url);
    if (l.check === 'none') return protoLabel(l.url);
    if (l.check === 'ping') return 'PING';
    if (l.check === 'tcp') return l.check_port ? `TCP:${l.check_port}` : 'TCP';
    return l.check.toUpperCase() + (l.check_port ? ':' + l.check_port : '');
  };

  // «Needs a look»: det som er galt nå, øverst på forsiden. Borte når alt er i orden. × skjuler én linje i denne
  // nettleseren til feilen er borte (kommer den tilbake senere, vises den igjen).
  let attItems = null, attAll = false, attShowHid = false, attHid = {}, attBusy = false;
  try { attHid = JSON.parse(localStorage.getItem('lp.attHide') || '{}') || {}; } catch (e) { attHid = {}; }
  const attSave = () => { try { localStorage.setItem('lp.attHide', JSON.stringify(attHid)); } catch (e) { /* ignore */ } };
  async function loadAttention() {
    if (attBusy || !$('attention')) return;
    attBusy = true;
    try {
      const d = await api({ a: 'attention' });
      if (!Array.isArray(d.items)) return;
      attItems = d.items;
      const now = new Set(attItems.map((i) => i.key)), old = Object.keys(attHid);
      old.forEach((k) => { if (!now.has(k)) delete attHid[k]; });
      if (Object.keys(attHid).length !== old.length) attSave();
      paintAttention();
    } catch (e) { /* lista blir stående til neste gang */ } finally { attBusy = false; }
  }
  function paintAttention() {
    const box = $('attention'), main = $('att-main'), sec = !!box?.querySelector('.att-sec');
    if (!box || !attItems) return;
    const q = activeSite.toLowerCase();
    const mine = attItems.filter((i) => !q || !i.sites.length || i.sites.some((s) => s.toLowerCase().includes(q)));
    const shown = mine.filter((i) => attShowHid || !attHid[i.key]), nHid = mine.filter((i) => attHid[i.key]).length;
    box.hidden = !mine.length && !sec;
    box.classList.toggle('ok', !shown.length);
    if (!shown.length) box.classList.remove('dn');
    if (!shown.length) { main.innerHTML = `<div class="att-h">${icon('check')}<span>Nothing needs a look</span>${nHid ? `<button type="button" class="linkbtn att-hid" data-att-hid>${nHid} dismissed – show</button>` : ''}</div>`; return; }
    const top = attAll ? shown : shown.slice(0, 5);
    box.classList.toggle('dn', shown.some((i) => i.l === 'dn'));
    main.innerHTML = `<div class="att-h">${icon('warn')}<span>${shown.length === 1 ? '1 thing needs a look' : shown.length + ' things need a look'}</span>${nHid ? `<button type="button" class="linkbtn att-hid" data-att-hid>${attShowHid ? 'Hide dismissed' : nHid + ' dismissed'}</button>` : ''}</div><ul>`
      + top.map((i) => {
        const inner = `<span class="dot ${i.l === 'dn' ? 'down' : 'warn'}"></span><b>${esc(i.t)}</b>${i.since ? `<span class="att-t">${esc(fmtAgo(i.since))}</span>` : ''}<span class="att-s">${esc(i.s)}</span>`;
        const x = attHid[i.key] ? ['Show again', 'plus'] : ['Dismiss in this browser until it is fixed', 'x'];
        return `<li>${i.href ? `<a class="att-go" href="${esc(i.href)}">${inner}</a>` : `<button type="button" class="att-go" data-att="${esc(i.key)}">${inner}</button>`}<button type="button" class="att-x" data-att-x="${esc(i.key)}" title="${x[0]}" aria-label="${x[0]}: ${esc(i.t)}">${icon(x[1])}</button></li>`;
      }).join('') + '</ul>'
      + (shown.length > 5 ? `<button type="button" class="att-more" data-att-more>${attAll ? 'Show fewer' : `Show ${shown.length - 5} more`}</button>` : '');
  }
  $('attention')?.addEventListener('click', (e) => {
    const x = e.target.closest('[data-att-x]'), g = e.target.closest('[data-att]');
    if (x) { const k = x.dataset.attX; if (attHid[k]) delete attHid[k]; else attHid[k] = 1; attSave(); if (!Object.keys(attHid).length) attShowHid = false; paintAttention(); }
    else if (e.target.closest('[data-att-more]')) { attAll = !attAll; paintAttention(); }
    else if (e.target.closest('[data-att-hid]')) { attShowHid = !attShowHid; paintAttention(); }
    else if (g) { const i = attItems.find((y) => y.key === g.dataset.att); if (i?.mon) openMon(i.mon); else if (i?.open) openFleetItem(i); }
  });
  if ($('attention')) { loadAttention(); setInterval(() => { if (view === 'links' && !document.hidden) loadAttention(); }, 30000); }

  function renderQuickLaunch() {
    const dock = $('quick-launch');
    if (!dock) return;
    const favs = links.filter((l) => {
      if (!l.fav) return false;
      const grp = (l.client || '').trim() || L('links.group');
      if (activeSite && grp !== activeSite) return false;
      return true;
    }).sort((a, b) => (a.title || '').localeCompare(b.title || '', 'no'));
    if (!favs.length) {
      dock.hidden = !links.length;
      dock.innerHTML = links.length ? `<div class="ql-head"><span class="ql-lbl">${icon('star')} Quick Launch</span><a class="muted small" href="#library">Star links under Links to show them here →</a></div>` : '';
      return;
    }
    dock.hidden = false;
    const siteTag = activeSite ? ` <span class="muted">· ${esc(activeSite)}</span>` : '';
    dock.innerHTML = `<div class="ql-head"><span class="ql-lbl">${icon('star')} Quick Launch Favorites${siteTag}</span><a class="muted small ql-all" href="#library">${favs.length} pinned · all ${links.length} links →</a></div><div class="ql-grid">${favs.map((l) => {
      const id = esc(l.id);
      const tgt = isHttp(l.url) ? ' target="_blank" rel="noopener noreferrer"' : '';
      const dot = liveStatus && isMonitored(l) ? `<span class="dot" id="ql-dot-${id}"></span>` : '';
      const ms = liveStatus && isMonitored(l) ? `<span class="lms" id="ql-ms-${id}"></span>` : '';
      const cat = l.category ? `<span class="tag ${catClass(l.category)}">${esc(l.category)}</span>` : '';
      const grp = !activeSite ? `<span class="ql-grp">${esc((l.client || '').trim() || L('links.group'))}</span>` : '';
      return `<a class="ql-tile" href="${esc(safeHref(l.url))}"${tgt} title="${esc(l.url)}">
        <div class="ql-t-top">${dot}<span class="lic">${icon(linkIcon(l.url))}</span>${ms}</div>
        <div class="ql-t-name">${esc(l.title)}</div>
        <div class="ql-t-foot">${cat}${grp}</div>
      </a>`;
    }).join('')}</div>`;
  }

  function updateKpi() {
    const bar = $('kpi-bar');
    if (!bar) return;
    const hosts = links.filter(isMonitored);
    const wasHidden = $('w-status').hidden;
    $('w-status').hidden = !loaded || !hosts.length;
    if (wasHidden !== $('w-status').hidden) Dash.apply();
    updateLivePill();
    let up = 0, warn = 0, down = 0, latSum = 0, latN = 0;
    hosts.forEach((l) => {
      const s = statusCache[String(l.id)];
      if (!s) return;
      if (s.up) { up++; if (s.latency > 0) { latSum += s.latency; latN++; } }
      else if (s.hostUp) warn++;
      else down++;
    });
    const checked = up + warn + down;
    updateRailLive(up, warn, down, checked, hosts.length);
    if ($('w-status').hidden) return;
    $('kpi-up').textContent = String(up);
    $('kpi-up-sub').textContent = checked ? `of ${hosts.length} · ${Math.round((up / checked) * 100)} %` : (liveStatus ? 'checking …' : 'live off');
    $('kpi-warn').textContent = String(warn);
    $('kpi-down').textContent = String(down);
    $('kpi-lat').textContent = latN ? `${Math.round(latSum / latN)} ms` : '–';
    $('kpi-checked').textContent = liveStatus ? `${checked}/${hosts.length} checked` : 'live status is off';

    bar.querySelectorAll('[data-kfilter]').forEach((b) => b.classList.toggle('active', b.dataset.kfilter === statusFilter));
    const chip = $('filter-clear');
    const names = { up: L('kpi.up'), warn: L('kpi.warn'), down: L('kpi.down') };
    chip.hidden = statusFilter === 'all';
    if (!chip.hidden) chip.textContent = `${L('kpi.filter')}: ${names[statusFilter]} ×`;
  }

  function updateGroupHealth() {
    document.querySelectorAll('#lib-groups .lgroup').forEach((card) => {
      let up = 0, warn = 0, down = 0;
      card.querySelectorAll('.lrow').forEach((r) => {
        const st = linkState(r.dataset.id);
        if (st === 'down') down++;
        else if (st === 'warn') warn++;
        else if (st === 'up') up++;
      });
      card.classList.remove('health-up', 'health-warn', 'health-down');
      if (down) card.classList.add('health-down');
      else if (warn) card.classList.add('health-warn');
      else if (up) card.classList.add('health-up');
    });
    buildSiteBar();
  }

  $('kpi-bar')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-kfilter]');
    if (!b) return;
    if (!liveStatus) { toast('Turn on live status to filter by health', 'warn'); return; }
    statusFilter = statusFilter === b.dataset.kfilter ? 'all' : b.dataset.kfilter;
    if (view !== 'library' && statusFilter !== 'all') setView('library'); else renderLinks();
  });
  $('filter-clear')?.addEventListener('click', () => { statusFilter = 'all'; renderLinks(); });

  function renderLinks() {
    if (!loaded) return;
    buildSiteBar();
    applySiteToInfra();
    renderQuickLaunch();
    paintAttention();
    const list = filteredLinks();
    const groups = {};
    list.forEach((l) => { const c = (l.client || '').trim() || L('links.group'); (groups[c] ||= []).push(l); });
    $('link-count').textContent = list.length === links.length ? `${links.length}` : `${list.length} / ${links.length}`;

    if (!list.length) {
      setGroups(`<div class="w-msg card"><p class="empty">${esc(links.length ? L('links.nohits') : L('links.empty'))}</p></div>`);
    } else {
      setGroups(Object.keys(groups).sort((a, b) => a.localeCompare(b, 'no')).map((g) => {
        const rows = groups[g].sort((a, b) => (a.category || '').localeCompare(b.category || '', 'no') || (a.title || '').localeCompare(b.title || '', 'no')).map((l) => {
          const id = esc(l.id);
          const tgt = isHttp(l.url) ? ' target="_blank" rel="noopener noreferrer"' : '';
          const dot = liveStatus && isMonitored(l) ? `<span class="dot" id="dot-${id}"></span>` : '';
          const proto = checkBadge(l);
          const cat = l.category ? `<span class="tag ${catClass(l.category)}">${esc(l.category)}</span>` : '';
          const favMark = '';
          const host = (String(l.url || '').match(/^[a-z][a-z0-9+.\-]*:\/\/(?:[^@\/\s]*@)?(\[[^\]]+\]|[^\/:\s?#]+)/i) || [])[1] || '';
          return `<div class="lrow" data-id="${id}">
            <span class="lmain">${dot}<span class="lic">${icon(linkIcon(l.url))}</span><a class="ltitle" href="${esc(safeHref(l.url))}"${tgt} title="${esc(l.url)}">${esc(l.title)}</a>${favMark}${cat}</span>
            <span class="lmeta">
              ${liveStatus && isMonitored(l) ? `<span class="lms" id="ms-${id}"></span>` : ''}
              ${proto ? `<span class="proto" title="${l.check ? 'Monitoring: ' + esc(proto) : ''}">${esc(proto)}</span>` : ''}
              <span class="lhost mono" title="${esc(host)}">${esc(host)}</span>
            </span>
            <span class="lact">
              <button type="button" data-act="fav" class="fav-btn${l.fav ? ' is-fav' : ''}" aria-pressed="${!!l.fav}" title="${l.fav ? 'On the Overview (Quick Launch) – click to remove' : 'Show in Quick Launch on the Overview'}">${icon('star')}</button>
              <button type="button" data-act="copy" title="${esc(L('links.copy'))}">${icon('copy')}</button>
              <button type="button" data-act="edit" class="edit-only" title="${esc(L('links.edit'))}">${icon('edit')}</button>
              <button type="button" data-act="del" class="edit-only danger" title="${esc(L('links.delete'))}">${icon('trash')}</button>
            </span></div>`;
        }).join('');
        return `<div class="w-grp lgroup card" data-g="${esc(g)}"><h2><span class="gh-dot"></span><span class="gh-k">Links ·</span> ${esc(g)}<span class="sc">${groups[g].length} ${groups[g].length === 1 ? 'service' : 'services'}</span></h2>${rows}</div>`;
      }).join(''));
    }

    gridQueue = liveStatus ? links.filter(isMonitored).map((l) => ({ id: String(l.id), url: l.url, check: l.check || '', check_port: l.check_port || 0 })) : [];
    gridQueue.forEach((t) => paintDot(t.id));
    updateGroupHealth();
    updateKpi();
    if (gridQueue.length) startMonitor();

    // Forslag i dialogen
    const uniq = (k) => [...new Set(links.map((l) => l[k]).filter(Boolean))].sort();
    $('dl-clients').innerHTML = uniq('client').map((v) => `<option value="${esc(v)}">`).join('');
    $('dl-cats').innerHTML = uniq('category').map((v) => `<option value="${esc(v)}">`).join('');
  }

  $('q').addEventListener('input', () => { if (view === 'library') render(); });
  $('lib-show')?.addEventListener('click', (e) => { const b = e.target.closest('[data-s]'); if (!b) return; libFav = b.dataset.s === 'fav'; segSet('lib-show', 's', b.dataset.s); renderLinks(); });
  $('lib-groups').addEventListener('click', async (e) => {
    const b = e.target.closest('[data-act]');
    if (!b) return;
    const id = b.closest('.lrow').dataset.id;
    const l = links.find((x) => String(x.id) === id);
    if (!l) return;
    if (b.dataset.act === 'copy') flashBtn(b, await copyText(l.url || ''), 'Copied: ' + l.url);
    // Stjerne (Quick Launch på forsiden) virker som ★ i Fleet – også når siden er låst
    if (b.dataset.act === 'fav') {
      const nextFav = !l.fav;
      const next = links.map((x) => {
        if (String(x.id) !== id) return x;
        const copy = { ...x };
        if (nextFav) copy.fav = true; else delete copy.fav;
        return copy;
      });
      saveLinks(next, nextFav ? 'Added to Quick Launch on the Overview' : 'Removed from Quick Launch');
      return;
    }
    if (body.classList.contains('locked')) return;   // rediger/slett bare når ulåst
    if (b.dataset.act === 'edit') openDialog(l);
    if (b.dataset.act === 'del' && confirm(L('links.confirm').replace('{title}', l.title))) {
      saveLinks(links.filter((x) => String(x.id) !== id), 'Deleted: ' + l.title);
    }
  });

  // Dialog for ny/rediger lenke
  const dlg = $('dlg');
  const syncCheckPort = () => {
    const chk = $('f-check')?.value || '';
    const wrap = $('f-cport-wrap'), inp = $('f-cport');
    if (!wrap || !inp) return;
    const needPort = chk === 'tcp' || chk === 'http' || chk === 'https';
    wrap.hidden = !needPort;
    inp.required = chk === 'tcp';
    inp.placeholder = chk === 'https' ? '443' : chk === 'http' ? '80' : '22';
  };
  $('f-check')?.addEventListener('change', syncCheckPort);
  function openDialog(l = null) {
    $('dlg-title').textContent = L(l ? 'modal.edit' : 'modal.add');
    $('f-id').value = l ? l.id : '';
    $('f-client').value = l ? l.client || '' : '';
    $('f-title').value = l ? l.title || '' : '';
    $('f-url').value = l ? l.url || '' : '';
    $('f-cat').value = l ? l.category || '' : '';
    if ($('f-check')) $('f-check').value = l && l.check ? l.check : '';
    if ($('f-cport')) $('f-cport').value = l && l.check_port ? String(l.check_port) : '';
    syncCheckPort();
    if ($('f-fav')) $('f-fav').checked = !!(l && l.fav);
    dlg.showModal();
    (l ? $('f-title') : $('f-client')).focus();
  }
  $('add-link').addEventListener('click', () => { if (!body.classList.contains('locked')) openDialog(); });
  $('dlg-cancel').addEventListener('click', () => dlg.close());
  $('dlg-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const item = {
      id: $('f-id').value || String(Date.now()),
      client: $('f-client').value.trim(), title: $('f-title').value.trim(),
      url: $('f-url').value.trim(), category: $('f-cat').value.trim(),
    };
    const chk = $('f-check')?.value || '';
    if (chk) {
      item.check = chk;
      const cp = parseInt($('f-cport')?.value || '', 10);
      if ((chk === 'tcp' || chk === 'http' || chk === 'https') && cp >= 1 && cp <= 65535) item.check_port = cp;
    }
    if ($('f-fav')?.checked) item.fav = true;
    if (!item.title || !item.url) return;
    delete statusCache[item.id];
    const isEdit = links.some((x) => String(x.id) === item.id);
    const next = isEdit ? links.map((x) => (String(x.id) === item.id ? item : x)) : [...links, item];
    if (await saveLinks(next, isEdit ? 'Updated: ' + item.title : 'Added: ' + item.title)) dlg.close();
  });

  // -------------------------------------------------------------
  //  Status: dashboard (prikker) og Monitor (tabell)
  //  Ny runde starter først når forrige er ferdig.
  // -------------------------------------------------------------
  let monitorActive = false, monitorGen = 0;
  const statusQueue = () => (view === 'monitor' ? monQueue : view === 'links' && liveStatus ? gridQueue : []);

  function startMonitor() {
    if (monitorActive) return;
    monitorActive = true;
    const gen = ++monitorGen;
    (async () => {
      while (monitorActive && gen === monitorGen) {
        const q = statusQueue();
        if (!q.length) break;
        const work = [...q];
        await Promise.all(Array.from({ length: Math.min(6, work.length) }, async () => {
          while (work.length && gen === monitorGen) await checkOne(work.shift());
        }));
        const wait = (view === 'monitor' ? CFG.monInterval : CFG.gridInterval) * 1000;
        for (let t = 0; t < wait && monitorActive && gen === monitorGen; t += 500) await sleep(500);
      }
      if (gen === monitorGen) monitorActive = false;
    })();
  }
  function stopMonitor() { monitorActive = false; monitorGen++; }

  async function checkOne(task) {
    const hist = (pingHistory[task.id] ||= []);
    let up = false, latency = 0, err = false;
    let via = '', port = 0, hostUp = false;
    try {
      const q = { a: 'status', target: task.url };
      if (task.check) q.check = task.check;
      if (task.check_port) q.port = task.check_port;
      const d = await api(q);
      up = !!d.up; latency = d.latency || 0; via = d.via || ''; port = d.port || 0; hostUp = !!d.host_up;
    } catch { err = true; }
    statusCache[task.id] = { up, latency, err, via, port, hostUp, ts: Date.now() };
    hist.push(up ? latency || 0.1 : 0);
    if (hist.length > 30) hist.shift();
    paintDot(task.id); paintMonRow(task.id);
    if (view === 'links') { updateGroupHealth(); updateKpi(); }
  }
  function paintDot(id) {
    const s = statusCache[id];
    const dotCls = 'dot' + (s ? (s.up ? ' up' : s.hostUp ? ' warn' : ' down') : '');
    const dotTitle = s ? `${statusText(s)} · ${new Date(s.ts).toLocaleTimeString('en-GB')}` : '…';
    ['dot-', 'ql-dot-'].forEach((pfx) => {
      const el = $(pfx + id);
      if (el) { el.className = dotCls; el.title = dotTitle; }
    });
    ['ms-', 'ql-ms-'].forEach((pfx) => {
      const ms = $(pfx + id);
      if (!ms) return;
      if (!s) { ms.textContent = ''; ms.className = 'lms'; }
      else if (s.up) { ms.textContent = `${fmtMs(s.latency)} ms`; ms.className = 'lms up'; ms.title = statusText(s); }
      else if (s.hostUp) { ms.textContent = 'SERVICE'; ms.className = 'lms warn'; ms.title = statusText(s); }
      else { ms.textContent = s.err ? 'ERROR' : 'DOWN'; ms.className = 'lms down'; ms.title = statusText(s); }
    });
  }
  const fmtMs = (n) => (n < 10 ? String(Math.max(0.1, Math.round(n * 10) / 10)) : String(Math.round(n)));
  function statusText(s) {
    if (s.err) return 'Check failed';
    if (s.up) return `Up · ${s.latency} ms${s.via === 'ping' ? ' (ping)' : s.port ? ` (port ${s.port})` : ''}`;
    return s.hostUp ? `The service is not responding${s.port ? ` on port ${s.port}` : ''} – the host answers ping` : 'Down';
  }
  function paintMonRow(id) {
    const s = statusCache[id];
    const b = $('st-' + id), lat = $('lat-' + id);
    if (s && b) {
      b.textContent = s.err ? 'ERROR' : s.up ? 'UP' : s.hostUp ? 'SERVICE DOWN' : 'DOWN';
      b.className = 'badge ' + (s.up ? 'up' : s.hostUp ? 'warn' : 'down');
      b.title = statusText(s);
    }
    if (s && lat) lat.textContent = s.up ? s.latency + ' ms' : '–';
    drawSpark($('sp-' + id), pingHistory[id] || [], s ? (s.up ? 'up' : s.hostUp ? 'warn' : 'down') : 'up');
  }
  // ---- Myke kurver: monoton kubisk interpolasjon (Fritsch–Carlson) ----
  // Kurven går aldri over eller under datapunktene mellom to punkter, så den kan ikke gå under 0 eller
  // lage falske topper. pts: [[x, y], …] i skjermkoordinater. yMax = bunnlinjen (verdi 0) – klemmes dit.
  function monoTangents(pts) {
    const n = pts.length, d = [], m = new Array(n).fill(0);
    for (let i = 0; i < n - 1; i++) { const dx = pts[i + 1][0] - pts[i][0]; d.push(dx ? (pts[i + 1][1] - pts[i][1]) / dx : 0); }
    if (n < 3) { m[0] = m[n - 1] = d[0] || 0; return m; }
    m[0] = d[0]; m[n - 1] = d[n - 2];
    for (let i = 1; i < n - 1; i++) m[i] = d[i - 1] * d[i] <= 0 ? 0 : (d[i - 1] + d[i]) / 2;
    for (let i = 0; i < n - 1; i++) {
      if (!d[i]) { m[i] = m[i + 1] = 0; continue; }
      const a = m[i] / d[i], b = m[i + 1] / d[i], s = a * a + b * b;
      if (s > 9) { const t = 3 / Math.sqrt(s); m[i] = t * a * d[i]; m[i + 1] = t * b * d[i]; }
    }
    return m;
  }
  function smoothPath(pts, yMax, move = true) {
    if (!pts.length) return '';
    const c = (y) => (yMax != null ? Math.min(yMax, y) : y);
    let d = (move ? 'M' : 'L') + pts[0][0].toFixed(1) + ',' + c(pts[0][1]).toFixed(1);
    if (pts.length === 1) return d;
    const m = monoTangents(pts);
    for (let i = 0; i < pts.length - 1; i++) {
      const [x0, y0] = pts[i], [x1, y1] = pts[i + 1], h = (x1 - x0) / 3;
      d += `C${(x0 + h).toFixed(1)},${c(y0 + m[i] * h).toFixed(1)} ${(x1 - h).toFixed(1)},${c(y1 - m[i + 1] * h).toFixed(1)} ${x1.toFixed(1)},${c(y1).toFixed(1)}`;
    }
    return d;
  }
  function smoothCanvas(ctx, pts, yMax) {
    const m = monoTangents(pts), c = (y) => Math.min(yMax, y);
    ctx.moveTo(pts[0][0], c(pts[0][1]));
    for (let i = 0; i < pts.length - 1; i++) {
      const [x0, y0] = pts[i], [x1, y1] = pts[i + 1], h = (x1 - x0) / 3;
      ctx.bezierCurveTo(x0 + h, c(y0 + m[i] * h), x1 - h, c(y1 - m[i + 1] * h), x1, c(y1));
    }
  }
  // Glatt ut tette serier (f.eks. 1440 minuttpunkter) til høyst n punkter: snitt per bøtte, tid fra midten
  function thin(arr, n) {
    if (arr.length <= n) return arr;
    const out = [], step = arr.length / n;
    for (let i = 0; i < n; i++) {
      const sl = arr.slice(Math.floor(i * step), Math.max(Math.floor(i * step) + 1, Math.floor((i + 1) * step)));
      const row = [sl[Math.floor(sl.length / 2)][0]];
      for (let k = 1; k < sl[0].length; k++) row.push(sl.reduce((p, r) => p + (r[k] || 0), 0) / sl.length);
      out.push(row);
    }
    return out;
  }
  let gradSeq = 0;   // unike id-er for SVG-gradienter
  // Liten kurve i KPI-kort (bare form, ingen akser)
  function kpiSpark(arr, cls = 'c-in') {
    // Hull i målingene tas bort først – ellers teller de som 0 og gir en flat strek der det ikke finnes data
    const v = thin((arr || []).filter((x) => x != null).map((x) => [0, x]), 40).map((r) => r[1]);
    if (v.length < 3) return '';
    const W = 120, H = 28, lo = Math.min(...v), hi = Math.max(...v), span = hi - lo || 1;
    const pts = v.map((x, i) => [(i * W) / (v.length - 1), H - 3 - ((x - lo) / span) * (H - 6)]);
    const id = 'ks' + ++gradSeq, line = smoothPath(pts, H);
    return `<svg class="kpi-spark ${cls}" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="ks0"/><stop offset="1" class="ks1"/></linearGradient></defs>
      <path class="ks-area" fill="url(#${id})" d="${line}L${W},${H}L0,${H}Z"/><path class="ks-line" d="${line}"/></svg>`;
  }

  function drawSpark(c, data, state) {
    if (!c || data.length < 2) return;
    const dpr = window.devicePixelRatio || 1;
    const w = c.clientWidth * dpr, h = c.clientHeight * dpr;
    if (!w || !h) return;
    c.width = w; c.height = h;
    const ctx = c.getContext('2d');
    const col = css(state === 'up' ? '--up' : state === 'warn' ? '--wn' : '--dn') || css('--blue');
    const max = Math.max(...data, 40), step = (w - 4 * dpr) / (data.length - 1);
    const pts = data.map((v, i) => [2 * dpr + i * step, v === 0 ? h - 2 * dpr : h - 3 * dpr - (v / max) * (h - 7 * dpr)]);
    ctx.clearRect(0, 0, w, h);

    // Fylt gradient under linjen
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, withAlpha(col, 0.34));
    grad.addColorStop(1, withAlpha(col, 0.0));
    ctx.beginPath();
    smoothCanvas(ctx, pts, h - 2 * dpr);
    ctx.lineTo(pts[pts.length - 1][0], h);
    ctx.lineTo(pts[0][0], h);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Selve graf-linjen (myk) + siste punkt med en svak glorie
    ctx.beginPath();
    smoothCanvas(ctx, pts, h - 2 * dpr);
    ctx.strokeStyle = col; ctx.lineWidth = 1.75 * dpr; ctx.lineJoin = 'round'; ctx.lineCap = 'round'; ctx.stroke();
    const [lx, ly] = pts[pts.length - 1];
    ctx.beginPath(); ctx.arc(lx, ly, 4.5 * dpr, 0, Math.PI * 2); ctx.fillStyle = withAlpha(col, 0.22); ctx.fill();
    ctx.beginPath(); ctx.arc(lx, ly, 2.3 * dpr, 0, Math.PI * 2); ctx.fillStyle = col; ctx.fill();
  }

  // -------------------------------------------------------------
  //  Monitor: overvåking kjørt av serveren (bin/mon-check.php) – lenker, tjenester fra skann og egne sjekker
  // -------------------------------------------------------------
  let monData = [], monMaint = [], monTimer = null, monFilter = 'all', monPlat = 'all', monQ = '', monBusy = false;
  const monFold = new Set();   // sammenklappede grupper (huskes i nettleseren)
  try { (JSON.parse(localStorage.getItem('lp.monFold') || '[]') || []).forEach((k) => monFold.add(String(k))); } catch (e) { /* privat modus */ }
  const saveFold = () => { try { localStorage.setItem('lp.monFold', JSON.stringify([...monFold])); } catch (e) { /* ignore */ } };
  const MON_NO = { up: 'UP', down: 'DOWN', warn: 'WARNING', unknown: 'PENDING', off: 'OFF', unreach: 'UNREACHABLE' };
  const MON_CLS = { up: 'up', down: 'down', warn: 'warn', unreach: 'unreach' };
  const MON_PLAT_DEF = [
    ['all', 'All'], ['agent', 'Servers'], ['fortinet', 'FortiGate'], ['unifi', 'UniFi'],
    ['meraki', 'Meraki'], ['snmp', 'Synology & Proxmox'], ['other', 'Links & Services'],
  ];
  const monPlatOf = (m) => (['agent', 'fortinet', 'unifi', 'meraki', 'snmp'].includes(m.src) ? m.src : 'other');
  const fmtUp = (v) => (v == null ? '–' : (v >= 99.995 ? '100' : v.toFixed(v >= 99 ? 2 : 1)) + ' %');
  const fmtAgo = (ts) => {
    if (!ts) return '–';
    const d = Math.max(0, Date.now() / 1000 - ts);
    return d < 90 ? Math.round(d) + ' s' : d < 5400 ? Math.round(d / 60) + ' min' : d < 172800 ? Math.round(d / 3600) + ' h' : Math.round(d / 86400) + ' d';
  };
  // Oppetidsstolper: 1 oppe, 2 advarsel/feilet, 3 vedlikehold, 4 unreachable, 5 nede (0 = ingen data)
  const BAR_CLS = ['none', 'up', 'warn', 'maint', 'unreach', 'down'];
  const BAR_TXT = ['no data', 'up', 'failed checks / warning', 'maintenance', 'unreachable', 'down'];
  let monBars = { range: '24h', bars: {} };
  try { monBars.range = localStorage.getItem('lp.monBars') === '14d' ? '14d' : '24h'; } catch (e) { /* privat modus */ }
  function barsHtml(id) {
    const b = monBars.bars[id];
    if (!b) return '<span class="muted small">–</span>';
    let ok = 0, tot = 0;
    const fmt = (t) => new Date(t * 1000).toLocaleString('en-GB', monBars.step >= 21600 ? { weekday: 'short', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit' });
    // Feil under vedlikehold teller ikke som nedetid
    const spans = b.map(([c, o, n, mt = 0], i) => {
      ok += o; tot += n - mt;
      const t0 = monBars.from + i * monBars.step;
      const tip = `${fmt(t0)}–${fmt(t0 + monBars.step)} · ${n - mt > 0 ? Math.round((o / (n - mt)) * 1000) / 10 + ' % · ' : ''}${BAR_TXT[c]}`;
      return `<i class="b-${BAR_CLS[c] || 'none'}" title="${esc(tip)}"></i>`;
    }).join('');
    const pct = tot ? Math.round((ok / tot) * 1000) / 10 : null;
    return `<span class="ubars${b.length > 50 ? ' dense' : ''}">${spans}</span><span class="ubars-pct mono small ${pct != null && pct < 99 ? (pct < 95 ? 'bad' : 'warn-t') : 'muted'}">${pct == null ? '–' : (pct === 100 ? '100' : pct.toFixed(1)) + ' %'}</span>`;
  }
  $('mon-bars-range')?.addEventListener('click', (e) => {
    const r = e.target.closest('[data-r]')?.dataset.r;
    if (!r || r === monBars.range) return;
    monBars.range = r;
    try { localStorage.setItem('lp.monBars', r); } catch (err) { /* ignore */ }
    $('mon-bars-range').querySelectorAll('[data-r]').forEach((x) => x.classList.toggle('on', x.dataset.r === r));
    loadMonitor();
  });
  $('mon-bars-range')?.querySelectorAll('[data-r]').forEach((x) => x.classList.toggle('on', x.dataset.r === monBars.range));

  async function loadMonitor() {
    if (monBusy) return;
    monBusy = true;
    try {
      const d = await api({ a: 'mon', bars: monBars.range });
      monData = d.checks || [];
      monMaint = d.maint || [];
      if (d.bars) monBars = { ...d.bars, bars: d.bars.bars || {} };
      $('mon-stale').hidden = !!d.running || !monData.length;
      buildSiteBar();
      paintMonitor();
    } catch (e) { $('mon-sum').textContent = 'Could not fetch status: ' + e.message; }
    finally { monBusy = false; }
  }

  // ---- Topology Map (egen fullbredde-fane under Monitor med zoom, pan og gruppefilter) ----
  let monTopoMode = 'all', monTopoGrp = '';
  let topoScale = 1, topoPanX = 0, topoPanY = 0, topoSvgW = 0, topoSvgH = 0, topoAutoFit = true;
  try { monTopoMode = localStorage.getItem('lp.topoMode') === 'issues' ? 'issues' : 'all'; } catch (e) {}
  const syncTopoModeUi = () => {
    $('topo-mode')?.querySelectorAll('button[data-tm]').forEach((b) => b.classList.toggle('on', b.dataset.tm === monTopoMode));
  };
  const applyTopoTransform = () => {
    const host = $('mon-topo'), lbl = $('topo-z-lbl');
    if (host) host.style.transform = `translate(${topoPanX.toFixed(1)}px, ${topoPanY.toFixed(1)}px) scale(${topoScale.toFixed(3)})`;
    if (lbl) lbl.textContent = Math.round(topoScale * 100) + '%';
  };
  const fitTopology = () => {
    const stage = $('mon-topo-stage');
    if (!stage || !topoSvgW || !topoSvgH) { topoScale = 1; topoPanX = 0; topoPanY = 0; applyTopoTransform(); return; }
    const sw = Math.max(320, stage.clientWidth - 24);
    const sh = Math.max(260, stage.clientHeight - 24);
    const s = Math.min(1.15, Math.max(0.35, Math.min(sw / topoSvgW, sh / topoSvgH)));
    topoScale = s;
    topoPanX = Math.max(0, (stage.clientWidth - topoSvgW * s) / 2);
    topoPanY = Math.max(12, (stage.clientHeight - topoSvgH * s) / 2);
    applyTopoTransform();
  };
  syncTopoModeUi();
  $('topo-mode')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-tm]');
    if (!b) return;
    monTopoMode = b.dataset.tm === 'issues' ? 'issues' : 'all';
    try { localStorage.setItem('lp.topoMode', monTopoMode); } catch (err) {}
    topoAutoFit = true;
    syncTopoModeUi();
    renderMonTopology();
  });
  $('topo-grp')?.addEventListener('change', (e) => {
    monTopoGrp = e.target.value || '';
    topoAutoFit = true;
    renderMonTopology();
  });
  $('topo-z-in')?.addEventListener('click', () => { topoAutoFit = false; topoScale = Math.min(2, topoScale * 1.2); applyTopoTransform(); });
  $('topo-z-out')?.addEventListener('click', () => { topoAutoFit = false; topoScale = Math.max(0.35, topoScale / 1.2); applyTopoTransform(); });
  $('topo-z-fit')?.addEventListener('click', () => { topoAutoFit = true; fitTopology(); });
  (() => {
    const stage = $('mon-topo-stage');
    if (!stage) return;
    let drag = false, sx = 0, sy = 0, ox = 0, oy = 0, moved = false;
    stage.addEventListener('pointerdown', (e) => {
      if (e.button !== 0 || e.target.closest('[data-mon], [data-tgrp], button')) return;
      drag = true; moved = false; sx = e.clientX; sy = e.clientY; ox = topoPanX; oy = topoPanY;
      stage.classList.add('dragging'); stage.setPointerCapture(e.pointerId);
    });
    stage.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const dx = e.clientX - sx, dy = e.clientY - sy;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) moved = true;
      topoPanX = ox + dx; topoPanY = oy + dy; topoAutoFit = false;
      applyTopoTransform();
    });
    const end = (e) => { if (!drag) return; drag = false; stage.classList.remove('dragging'); try { stage.releasePointerCapture(e.pointerId); } catch (err) {} };
    stage.addEventListener('pointerup', end);
    stage.addEventListener('pointercancel', end);
    stage.addEventListener('wheel', (e) => {
      if (!topoSvgW) return;
      e.preventDefault();
      topoAutoFit = false;
      const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
      const ns = Math.min(2, Math.max(0.35, topoScale * factor));
      const rect = stage.getBoundingClientRect();
      const mx = e.clientX - rect.left, my = e.clientY - rect.top;
      topoPanX = mx - ((mx - topoPanX) * ns) / topoScale;
      topoPanY = my - ((my - topoPanY) * ns) / topoScale;
      topoScale = ns;
      applyTopoTransform();
    }, { passive: false });
    stage.dataset.moved = () => moved;
  })();

  function renderMonTopology() {
    const host = $('mon-topo'), meta = $('mon-topo-meta'), sel = $('topo-grp');
    if (!host) return;
    if (subState.monitor !== 'map') return;
    syncTopoModeUi();
    const sq = activeSite.toLowerCase();
    const baseRows = monData.filter((m) => !sq || String(m.group || '').toLowerCase().includes(sq));
    const allById = new Map(monData.map((r) => [String(r.id), r]));
    const scopeMap = new Map(baseRows.map((r) => [String(r.id), r]));
    if (activeSite) {
      baseRows.forEach((r) => {
        let cur = r, guard = 0;
        while (cur && cur.parent_id && guard++ < 6) {
          const p = allById.get(String(cur.parent_id));
          if (!p || scopeMap.has(String(p.id))) break;
          scopeMap.set(String(p.id), p);
          cur = p;
        }
      });
    }
    const allTopoRows = [...scopeMap.values()];
    const allScopeById = new Map(allTopoRows.map((r) => [String(r.id), r]));
    const allEdges = [];
    allTopoRows.forEach((r) => {
      const pid = String(r.parent_id || '');
      if (pid && pid !== String(r.id) && allScopeById.has(pid)) allEdges.push([pid, String(r.id)]);
    });

    // Fyll gruppevelgeren basert på kjeder (eller alle grupper hvis ingen kjeder)
    const grpSet = new Set();
    if (allEdges.length) {
      const usedAll = new Set();
      allEdges.forEach(([p, c]) => { usedAll.add(p); usedAll.add(c); });
      allTopoRows.forEach((r) => { if (usedAll.has(String(r.id)) && r.group) grpSet.add(r.group); });
    } else {
      allTopoRows.forEach((r) => { if (r.group) grpSet.add(r.group); });
    }
    const grpList = [...grpSet].sort((a, b) => a.localeCompare(b));
    if (monTopoGrp && !grpSet.has(monTopoGrp)) monTopoGrp = '';
    if (sel) {
      sel.innerHTML = `<option value="">All groups (${grpList.length})</option>` + grpList.map((g) => `<option value="${esc(g)}"${g === monTopoGrp ? ' selected' : ''}>${esc(g)}</option>`).join('');
      sel.hidden = grpList.length < 2;
    }

    const topoRows = monTopoGrp ? allTopoRows.filter((r) => r.group === monTopoGrp) : allTopoRows;
    if (!topoRows.length) {
      topoSvgW = 0; topoSvgH = 0;
      if (meta) meta.textContent = '0 nodes';
      host.innerHTML = '<div class="topo-ok"><span class="dot"></span><span>No monitored checks to map yet.</span></div>';
      applyTopoTransform();
      return;
    }
    const byId = new Map(topoRows.map((r) => [String(r.id), r]));
    const edges = [];
    topoRows.forEach((r) => {
      const pid = String(r.parent_id || '');
      if (pid && pid !== String(r.id) && byId.has(pid)) edges.push([pid, String(r.id)]);
    });

    const nodeW = 212, nodeH = 58, gapX = 22, gapY = 48, padX = 24, padY = 20;
    const cut = (s, n) => { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
    const pillTxt = (m) => (m.st === 'up' && m.ms != null && (m.type === 'ping' || m.type === 'tcp' || m.type === 'http' || m.type === 'https' || m.kind === 'sla') ? fmtMs(m.ms) + ' ms' : (MON_NO[m.st] || m.st));
    const subTxt = (m) => (m.st === 'unreach' ? 'Alerts suppressed' : (m.st === 'down' || m.st === 'warn') && m.err ? m.err : (m.model || m.target || m.host || ''));
    const isBad = (m) => m && (m.st === 'down' || m.st === 'unreach' || m.st === 'warn');

    if (edges.length > 0) {
      const used = new Set();
      edges.forEach(([p, c]) => { used.add(p); used.add(c); });
      let active = topoRows.filter((r) => used.has(String(r.id)));
      const totalChainCount = active.length;
      const hiddenOrphans = topoRows.length - totalChainCount;
      if (monTopoMode === 'issues') {
        const pMap = new Map(), cMap = new Map();
        edges.forEach(([p, c]) => {
          if (!pMap.has(c)) pMap.set(c, p);
          if (!cMap.has(p)) cMap.set(p, []);
          cMap.get(p).push(c);
        });
        const keep = new Set();
        const addUp = (id) => { let cur = id, g = 0; while (cur && g++ < 8) { keep.add(cur); cur = pMap.get(cur); } };
        const addDown = (id, g = 0) => { if (g > 8) return; keep.add(id); (cMap.get(id) || []).forEach((ch) => addDown(ch, g + 1)); };
        active.filter(isBad).forEach((r) => { const id = String(r.id); addUp(id); addDown(id); });
        if (!keep.size) {
          topoSvgW = 0; topoSvgH = 0;
          if (meta) meta.textContent = `0 issues · ${totalChainCount} linked nodes`;
          host.innerHTML = `<div class="topo-ok"><span class="dot up"></span><span>All ${totalChainCount} dependency-linked nodes are healthy</span><button type="button" class="btn small ghost" data-topo-all="1">Show all</button></div>`;
          applyTopoTransform();
          return;
        }
        active = active.filter((r) => keep.has(String(r.id)));
      }
      const activeIds = new Set(active.map((r) => String(r.id)));
      const aEdges = edges.filter(([p, c]) => activeIds.has(p) && activeIds.has(c));
      const parentOf = new Map(), kidsOf = new Map();
      aEdges.forEach(([p, c]) => {
        if (!parentOf.has(c)) parentOf.set(c, p);
        if (!kidsOf.has(p)) kidsOf.set(p, []);
        kidsOf.get(p).push(c);
      });
      const roots = active.filter((r) => !parentOf.has(String(r.id)));
      roots.sort((a, b) => (isBad(b) - isBad(a)) || String(a.group || '').localeCompare(String(b.group || '')) || String(a.name).localeCompare(String(b.name)));

      // Rekursiv tre-layout per rot, så søsken og barn ligger rett under sin egen forelder
      const subW = new Map();
      const measure = (id, seen = new Set()) => {
        if (subW.has(id)) return subW.get(id);
        if (seen.has(id)) return nodeW;
        seen.add(id);
        const kids = (kidsOf.get(id) || []).filter((k) => !seen.has(k));
        if (!kids.length) { subW.set(id, nodeW); return nodeW; }
        const w = kids.reduce((sum, k) => sum + measure(k, new Set(seen)), 0) + (kids.length - 1) * gapX;
        const out = Math.max(nodeW, w);
        subW.set(id, out);
        return out;
      };
      roots.forEach((r) => measure(String(r.id)));

      const pos = new Map();
      let maxX = padX, maxY = padY;
      const place = (id, leftX, depth, seen = new Set()) => {
        if (seen.has(id) || pos.has(id)) return;
        seen.add(id);
        const m = byId.get(id);
        const w = subW.get(id) || nodeW;
        const x = leftX + (w - nodeW) / 2;
        const y = padY + depth * (nodeH + gapY);
        pos.set(id, { x, y, m });
        if (x + nodeW > maxX) maxX = x + nodeW;
        if (y + nodeH > maxY) maxY = y + nodeH;
        const kids = (kidsOf.get(id) || []).filter((k) => !seen.has(k));
        kids.sort((a, b) => (isBad(byId.get(b)) - isBad(byId.get(a))) || String(byId.get(a)?.name || '').localeCompare(String(byId.get(b)?.name || '')));
        const kidsTot = kids.reduce((s, k) => s + (subW.get(k) || nodeW), 0) + Math.max(0, kids.length - 1) * gapX;
        let cx = leftX + (w - kidsTot) / 2;
        kids.forEach((k) => {
          place(k, cx, depth + 1, new Set(seen));
          cx += (subW.get(k) || nodeW) + gapX;
        });
      };

      let curX = padX;
      roots.forEach((r) => {
        const id = String(r.id);
        place(id, curX, 0);
        curX += (subW.get(id) || nodeW) + gapX * 1.8;
      });

      const svgW = Math.ceil(maxX + padX), svgH = Math.ceil(maxY + padY);
      topoSvgW = svgW; topoSvgH = svgH;
      const paths = aEdges.map(([p, c]) => {
        const a = pos.get(p), b = pos.get(c);
        if (!a || !b) return '';
        const x1 = a.x + nodeW / 2, y1 = a.y + nodeH, x2 = b.x + nodeW / 2, y2 = b.y;
        const cy = (y1 + y2) / 2;
        return `<path class="topo-edge st-${esc(b.m.st)}" d="M${x1},${y1} C${x1},${cy} ${x2},${cy} ${x2},${y2}"/>`;
      }).join('');
      const nodes = [...pos.values()].map(({ x, y, m }) => `
        <g class="topo-node st-${esc(m.st)}" data-mon="${esc(m.id)}" transform="translate(${x.toFixed(1)},${y.toFixed(1)})" tabindex="0" role="button" aria-label="${esc(m.name)} – ${esc(MON_NO[m.st] || m.st)}">
          <rect width="${nodeW}" height="${nodeH}" rx="10"/>
          <circle class="tn-dot" cx="14" cy="21" r="4"/>
          <text class="tn-name" x="24" y="25">${esc(cut(m.name, 16))}</text>
          <text class="tn-pill" x="${nodeW - 10}" y="24" text-anchor="end">${esc(cut(pillTxt(m), 9))}</text>
          <text class="tn-sub" x="14" y="44">${esc(cut(subTxt(m), 28))}</text>
        </g>`).join('');
      const impacted = active.filter(isBad).length;
      if (meta) meta.textContent = (impacted
        ? `${impacted} impacted · ${active.length} nodes`
        : `${active.length} nodes · ${aEdges.length} links`) + (hiddenOrphans > 0 ? ` · ${hiddenOrphans} standalone hidden` : '');
      host.innerHTML = `<svg class="topo-svg" width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}" role="img" aria-label="Live Dependency Topology">${paths}${nodes}</svg>`;
      if (topoAutoFit) requestAnimationFrame(fitTopology); else applyTopoTransform();
      return;
    }

    // Gruppebasert oversikt når ingen eksplisitte parent-avhengigheter er satt
    const groups = new Map();
    topoRows.forEach((m) => { const g = m.group || m.host || 'Checks'; if (!groups.has(g)) groups.set(g, []); groups.get(g).push(m); });
    let gList = [...groups.entries()];
    if (monTopoMode === 'issues') {
      gList = gList.filter(([, list]) => list.some(isBad));
      if (!gList.length) {
        topoSvgW = 0; topoSvgH = 0;
        if (meta) meta.textContent = `0 issues · ${topoRows.length} checks`;
        host.innerHTML = `<div class="topo-ok"><span class="dot up"></span><span>All ${topoRows.length} monitored checks are healthy</span><button type="button" class="btn small ghost" data-topo-all="1">Show all</button></div>`;
        applyTopoTransform();
        return;
      }
    }
    gList.sort((a, b) => (b[1].some(isBad) - a[1].some(isBad)) || a[0].localeCompare(b[0]));
    const svgW = padX * 2 + Math.max(1, gList.length) * nodeW + Math.max(0, gList.length - 1) * gapX;
    const svgH = padY * 2 + nodeH * 2 + gapY;
    topoSvgW = svgW; topoSvgH = svgH;
    const rx = (svgW - nodeW) / 2, ry = padY;
    const rowW = gList.length * nodeW + Math.max(0, gList.length - 1) * gapX;
    const startX = (svgW - rowW) / 2, gy = padY + nodeH + gapY;
    const paths = [], nodes = [];
    gList.forEach(([name, list], i) => {
      const x = startX + i * (nodeW + gapX);
      const bad = list.filter((z) => z.st === 'down' || z.st === 'unreach').length;
      const wn = list.filter((z) => z.st === 'warn').length;
      const st = bad ? 'down' : wn ? 'warn' : 'up';
      const x1 = rx + nodeW / 2, y1 = ry + nodeH, x2 = x + nodeW / 2, y2 = gy, cy = (y1 + y2) / 2;
      paths.push(`<path class="topo-edge st-${st}" d="M${x1},${y1} C${x1},${cy} ${x2},${cy} ${x2},${y2}"/>`);
      nodes.push(`<g class="topo-node topo-grp st-${st}" data-tgrp="${esc(name)}" transform="translate(${x},${gy})" tabindex="0" role="button">
        <rect width="${nodeW}" height="${nodeH}" rx="10"/>
        <circle class="tn-dot" cx="14" cy="21" r="4"/>
        <text class="tn-name" x="24" y="25">${esc(cut(name, 16))}</text>
        <text class="tn-pill" x="${nodeW - 10}" y="24" text-anchor="end">${bad ? bad + ' dn' : wn ? wn + ' wn' : 'UP'}</text>
        <text class="tn-sub" x="14" y="44">${list.length - bad - wn}/${list.length} healthy</text>
      </g>`);
    });
    const rootNode = `<g class="topo-node st-up" transform="translate(${rx},${ry})">
      <rect width="${nodeW}" height="${nodeH}" rx="10"/>
      <circle class="tn-dot" cx="14" cy="21" r="4"/>
      <text class="tn-name" x="24" y="25">Link Portal</text>
      <text class="tn-pill" x="${nodeW - 10}" y="24" text-anchor="end">${topoRows.length}</text>
      <text class="tn-sub" x="14" y="44">Set parent checks for chains</text>
    </g>`;
    if (meta) meta.textContent = `${gList.length} groups · set parent checks in Admin → Monitoring for chains`;
    host.innerHTML = `<svg class="topo-svg" width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}" role="img" aria-label="Monitor group topology">${paths.join('')}${rootNode}${nodes.join('')}</svg>`;
    if (topoAutoFit) requestAnimationFrame(fitTopology); else applyTopoTransform();
  }
  $('mon-topo')?.addEventListener('click', (e) => {
    if (e.target.closest('[data-topo-all]')) {
      monTopoMode = 'all';
      try { localStorage.setItem('lp.topoMode', 'all'); } catch (err) {}
      topoAutoFit = true;
      syncTopoModeUi();
      renderMonTopology();
      return;
    }
    const grp = e.target.closest('[data-tgrp]');
    if (grp) {
      monQ = grp.dataset.tgrp;
      if ($('mon-q')) $('mon-q').value = monQ;
      setSub('monitor', 'checks');
      paintMonitor();
      return;
    }
    const n = e.target.closest('[data-mon]');
    if (n && monDlg) {
      mdId = n.dataset.mon;
      $('md-body').innerHTML = '<div class="fw-skel"></div>';
      if (!monDlg.open) monDlg.showModal();
      loadMonDetail();
    }
  });
  $('mon-topo')?.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[data-mon], [data-tgrp]')) {
      e.preventDefault();
      e.target.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    }
  });

  // Klikk på KPI-kort, plattform-chips og aktiv vedlikeholds-/ack-linje
  const syncMonFilterUi = () => {
    $('mon-filter')?.querySelectorAll('button[data-f]').forEach((x) => x.classList.toggle('on', x.dataset.f === monFilter));
  };
  $('mon-kpis')?.addEventListener('click', (e) => {
    const k = e.target.closest('[data-kf]')?.dataset.kf;
    if (!k) return;
    monFilter = monFilter === k ? 'all' : k;
    syncMonFilterUi();
    paintMonitor();
  });
  $('mon-plat')?.addEventListener('click', (e) => {
    const p = e.target.closest('[data-plat]')?.dataset.plat;
    if (!p) return;
    monPlat = p;
    paintMonitor();
  });
  $('mon-active-bar')?.addEventListener('click', async (e) => {
    const endBtn = e.target.closest('[data-end-maint]');
    if (endBtn) {
      endBtn.disabled = true;
      try {
        const r = await api({ a: 'mon_mute' }, { method: 'POST', body: JSON.stringify({ maint_id: endBtn.dataset.endMaint, unmute: true, csrf: CFG.csrf }) });
        if (r.error) throw new Error(r.error);
        toast('Maintenance window ended', 'ok');
        loadMonitor();
      } catch (err) { toast('Could not end maintenance: ' + err.message, 'err'); endBtn.disabled = false; }
      return;
    }
    const ackBtn = e.target.closest('[data-clear-ack]');
    if (ackBtn) {
      ackBtn.disabled = true;
      try {
        const ids = ackBtn.dataset.clearAck.split(',').filter(Boolean);
        const r = await api({ a: 'mon_ack' }, { method: 'POST', body: JSON.stringify({ ids, clear: true, csrf: CFG.csrf }) });
        if (r.error) throw new Error(r.error);
        toast('Acknowledgement removed', 'ok');
        loadMonitor();
      } catch (err) { toast('Could not clear acknowledgement: ' + err.message, 'err'); ackBtn.disabled = false; }
    }
  });
  $('mon-fold-ok')?.addEventListener('click', () => {
    document.querySelectorAll('#mon tr.mon-grp').forEach((tr) => {
      if (tr.dataset.healthy === '1') monFold.add(tr.dataset.grp);
      else monFold.delete(tr.dataset.grp);
    });
    saveFold();
    paintMonitor();
  });

  function paintMonitor() {
    const sq = activeSite.toLowerCase();
    const scoped = monData.filter((m) => !sq || String(m.group || '').toLowerCase().includes(sq));
    const nowSec = Date.now() / 1000;
    const certDays = (m) => (m.cert_end ? Math.floor((m.cert_end - nowSec) / 86400) : null);

    const c = { up: 0, down: 0, warn: 0, unreach: 0, other: 0 };
    scoped.forEach((m) => { c[m.st in c ? m.st : 'other']++; });
    const nMaint = scoped.filter((m) => m.maint).length;
    const nAck = scoped.filter((m) => m.ack && m.st !== 'up').length;
    const nMuted = scoped.filter((m) => m.maint || (m.ack && m.st !== 'up')).length;
    const nCert = scoped.filter((m) => { const d = certDays(m); return d !== null && d < 30; }).length;
    const nCertCrit = scoped.filter((m) => { const d = certDays(m); return d !== null && d < 14; }).length;
    const upVals = scoped.map((m) => m.up24).filter((v) => v != null);
    const avgUp = upVals.length ? upVals.reduce((a, b) => a + b, 0) / upVals.length : (scoped.length ? (100 * (c.up + c.warn)) / Math.max(1, scoped.length - c.other) : null);

    // 1. Klikkbare KPI-kort
    const kpiHost = $('mon-kpis');
    if (kpiHost) {
      const kTile = (kf, lbl, val, sub, cls = '') => `<button type="button" class="mon-kpi ${cls}${monFilter === kf ? ' on' : ''}" data-kf="${kf}"><span>${lbl}</span><b>${val}</b><small>${sub}</small></button>`;
      kpiHost.innerHTML = [
        kTile('all', 'Availability (24h)', avgUp == null ? '–' : fmtUp(avgUp), `${c.up} of ${scoped.length} up`, avgUp != null && avgUp < 99 ? (avgUp < 95 ? 'dn' : 'wn') : 'ok'),
        kTile('down', 'Down / Unreachable', c.down + c.unreach, c.unreach ? `${c.down} down · ${c.unreach} unreachable` : (c.down ? 'needs attention' : 'all reachable'), c.down ? 'dn' : c.unreach ? 'wn' : 'ok'),
        kTile('warn', 'Warnings', c.warn, c.warn ? 'health, SLA or cert' : 'no warnings', c.warn ? 'wn' : 'zero'),
        kTile('muted', 'Maint / Known', nMuted, `${nMaint} maint · ${nAck} known`, nMuted ? 'mt' : 'zero'),
        kTile('cert', 'Expiring certs', nCert, nCertCrit ? `${nCertCrit} under 14 days` : (nCert ? 'within 30 days' : 'all valid > 30 d'), nCertCrit ? 'dn' : nCert ? 'wn' : 'zero'),
      ].join('');
    }

    // 2. Aktiv vedlikeholds- og «kjent feil»-linje
    const bar = $('mon-active-bar');
    if (bar) {
      const acked = scoped.filter((m) => m.ack && m.st !== 'up');
      const pills = [];
      monMaint.forEach((w) => {
        pills.push(`<span class="ma-pill maint"><b>MAINT</b> ${esc(w.name)} <span class="muted">(${esc(w.when)})</span>${CFG.isAdmin ? `<button type="button" class="ma-x" data-end-maint="${esc(w.id)}" title="End maintenance window now">End</button>` : ''}</span>`);
      });
      if (acked.length) {
        const ids = acked.map((m) => m.id).join(',');
        const lbl = acked.length === 1 ? acked[0].name + (acked[0].ack.note ? ' – ' + acked[0].ack.note : '') : `${acked.length} acknowledged checks`;
        pills.push(`<span class="ma-pill ack"><b>KNOWN</b> ${esc(lbl)}${CFG.isAdmin ? `<button type="button" class="ma-x" data-clear-ack="${esc(ids)}" title="Remove acknowledgement">Clear</button>` : ''}</span>`);
      }
      bar.hidden = !pills.length;
      bar.innerHTML = pills.join('');
    }

    // 3. Sammendrag i tabellhodet
    $('mon-sum').innerHTML = `<span class="ms-k up"><b>${c.up}</b> up</span><span class="ms-k down"><b>${c.down}</b> down</span><span class="ms-k warn"><b>${c.warn}</b> warning</span>`
      + (c.unreach ? `<span class="ms-k unreach" title="Down because a check they depend on is down"><b>${c.unreach}</b> unreachable</span>` : '')
      + (c.other ? `<span class="ms-k"><b>${c.other}</b> pending/off</span>` : '');

    // 4. Plattform-filterchips (kun plattformer som faktisk har sjekker)
    const platHost = $('mon-plat');
    if (platHost) {
      const pStats = {};
      scoped.forEach((m) => {
        const p = monPlatOf(m);
        if (!pStats[p]) pStats[p] = { n: 0, dn: 0, wn: 0 };
        pStats[p].n++;
        if (m.st === 'down' || m.st === 'unreach') pStats[p].dn++;
        else if (m.st === 'warn') pStats[p].wn++;
      });
      const activePlats = MON_PLAT_DEF.filter(([k]) => k === 'all' || (pStats[k] && pStats[k].n > 0));
      if (monPlat !== 'all' && !pStats[monPlat]) monPlat = 'all';
      platHost.hidden = activePlats.length <= 2;
      platHost.innerHTML = activePlats.map(([k, lbl]) => {
        const cnt = k === 'all' ? scoped.length : pStats[k].n;
        const dot = k === 'all' ? '' : (pStats[k].dn ? '<span class="dot down"></span>' : pStats[k].wn ? '<span class="dot warn"></span>' : '');
        return `<button type="button" class="mon-pchip${monPlat === k ? ' on' : ''}" data-plat="${k}">${dot}${esc(lbl)} <span class="mp-n">${cnt}</span></button>`;
      }).join('');
    }

    // 5. Filtrer sjekker
    const q = monQ.toLowerCase();
    const rows = scoped.filter((m) => {
      if (monPlat !== 'all' && monPlatOf(m) !== monPlat) return false;
      if (monFilter === 'bad' && !(m.st === 'down' || m.st === 'warn' || m.st === 'unreach')) return false;
      if (monFilter === 'down' && !(m.st === 'down' || m.st === 'unreach')) return false;
      if (monFilter === 'warn' && m.st !== 'warn') return false;
      if (monFilter === 'up' && m.st !== 'up') return false;
      if (monFilter === 'muted' && !(m.maint || (m.ack && m.st !== 'up'))) return false;
      if (monFilter === 'cert') { const d = certDays(m); if (d === null || d >= 30) return false; }
      return !q || `${m.name} ${m.target} ${m.group} ${m.host} ${m.model || ''} ${m.err || ''}`.toLowerCase().includes(q);
    });

    renderMonTopology();

    const tb = $('mon').tBodies[0];
    if (!rows.length) {
      tb.innerHTML = `<tr><td colspan="6" class="empty">${monData.length ? 'No checks match this filter.' : esc(L('mon.empty'))}</td></tr>`;
      if ($('mon-fold')) $('mon-fold').hidden = true;
      if ($('mon-fold-ok')) $('mon-fold-ok').hidden = true;
      return;
    }

    // 6. Gruppering: feil øverst (både grupper med feil først, og sjekker med feil først i gruppa)
    const RANK = { down: 0, unreach: 1, warn: 2, unknown: 3, up: 4, off: 5 };
    const SRC_TAG = { unifi: 'UniFi', meraki: 'Meraki', fortinet: 'FortiGate', snmp: 'SNMP', agent: 'Agent' };
    const groups = new Map();
    rows.forEach((m) => {
      const k = (m.src in SRC_TAG) ? m.src + '|' + m.group : 'g|' + m.group;
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(m);
    });
    const sortedGroups = [...groups.entries()].map(([k, g]) => {
      g.sort((a, b) => (RANK[a.st] ?? 3) - (RANK[b.st] ?? 3) || String(a.name).localeCompare(String(b.name)));
      const bad = g.filter((x) => x.st === 'down' || x.st === 'unreach').length;
      const warn = g.filter((x) => x.st === 'warn').length;
      return [k, g, bad, warn];
    }).sort((a, b) => (b[2] > 0) - (a[2] > 0) || (b[3] > 0) - (a[3] > 0) || String(a[1][0].group).localeCompare(String(b[1][0].group)));

    const forced = !!q || monFilter !== 'all';
    let html = '', hasHealthyGrp = false, hasProblemGrp = false;
    for (const [k, g, bad, warn] of sortedGroups) {
      const m0 = g[0], tagLbl = SRC_TAG[m0.src] || '', fleet = !!tagLbl;
      const up = g.filter((x) => x.st === 'up').length, off = g.length - bad - warn - up;
      const healthy = bad === 0 && warn === 0;
      if (healthy) hasHealthyGrp = true; else hasProblemGrp = true;
      const shut = !forced && monFold.has(k);
      const hosts = [...new Set(g.map((x) => x.host).filter(Boolean))];
      const unit = m0.src === 'agent' ? 'server' : (fleet ? 'device' : 'check');
      html += `<tr class="mon-grp${shut ? ' shut' : ''}${!healthy ? ' has-issue' : ''}" data-grp="${esc(k)}" data-healthy="${healthy ? '1' : '0'}" tabindex="0" aria-expanded="${shut ? 'false' : 'true'}"><td colspan="6">
        <span class="mg-chev" aria-hidden="true"></span><span class="dot ${bad ? 'down' : warn ? 'warn' : up ? 'up' : ''}"></span><b>${esc(m0.group)}</b>${tagLbl ? ` <span class="tag">${esc(tagLbl)}</span>` : ''}
        <span class="mg-sum small"><span class="muted">${g.length} ${unit}${g.length > 1 ? 's' : ''}</span>${up ? ` · <span class="up-t">${up} up</span>` : ''}${warn ? ` · <span class="warn-t">${warn} warning</span>` : ''}${bad ? ` · <span class="bad">${bad} down</span>` : ''}${off ? ` · <span class="muted">${off} pending/off</span>` : ''}</span>
        ${shut && !fleet && hosts.length ? `<span class="mg-hosts muted small mono">${esc(hosts.slice(0, 4).join(' · '))}${hosts.length > 4 ? ' …' : ''}</span>` : ''}</td></tr>`;
      if (shut) continue;
      g.forEach((m) => {
        const cert = certDays(m);
        const hasSpark = m.type === 'ping' || m.type === 'tcp' || m.type === 'http' || m.type === 'https' || (m.type === 'fortinet' && m.kind === 'sla');
        const isPlat = m.type === 'unifi' || m.type === 'meraki' || m.type === 'fortinet' || m.type === 'snmphost' || m.type === 'agent';
        const viaTxt = m.type === 'unifi' ? 'via UniFi' : m.type === 'meraki' ? 'via Meraki' : m.type === 'agent' ? 'via Agent'
          : m.type === 'snmphost' ? (m.kind === 'vm' ? 'via Proxmox' : 'SNMP')
          : m.type === 'fortinet' ? (m.kind === 'gateway' ? 'SNMP' : 'via FortiGate') : '';
        const latCell = hasSpark
          ? `<canvas class="spark" id="msp-${esc(m.id)}"></canvas> <span class="small muted mono">${m.ms != null && m.st !== 'down' ? fmtMs(m.ms) + ' ms' : '–'}</span>`
          : `<span class="small muted mono">${esc(viaTxt)}</span>`;
        const errLine = m.st === 'down' && m.err ? `<div class="small bad">${esc(m.err)}</div>`
          : m.st === 'warn' && m.err ? `<div class="small warn-t">${esc(m.err)}</div>`
          : m.st === 'unreach' && m.parent ? `<div class="small muted">Depends on ${esc(m.parent)}, which is down</div>` : '';
        html += `<tr class="mon-row" data-mon="${esc(m.id)}" tabindex="0">
          <td><span class="badge ${MON_CLS[m.st] || ''}" title="${esc(m.st === 'unreach' && m.parent ? 'Depends on ' + m.parent + ', which is down' : m.err || '')}">${MON_NO[m.st] || esc(m.st)}</span>${m.maint ? `<span class="tag maint" title="${esc('Maintenance window: ' + m.maint + ' – no notifications')}">MAINT</span>` : ''}${m.ack && m.st !== 'up' ? `<span class="tag ack" title="${esc('Known issue' + (m.ack.note ? ': ' + m.ack.note : '') + ' – no new notifications')}">KNOWN</span>` : ''}</td>
          <td><span class="mon-name">${esc(m.name)}</span> <span class="tag mon-type">${esc(isPlat ? (m.model || m.type) : m.type.toUpperCase())}</span>${cert !== null && cert < 30 ? ` <span class="tag ${cert < 14 ? 'gone' : 'warn'}" title="Certificate expires">${cert < 0 ? 'cert. expired' : 'cert. ' + cert + ' d'}</span>` : ''}${errLine}</td>
          <td class="mono small">${m.url ? `<a href="${esc(safeHref(m.url))}"${m.src === 'agent' ? '' : ' target="_blank" rel="noopener noreferrer"'}>${esc(m.target)}</a>` : esc(m.target)}</td>
          <td class="nowrap">${latCell}</td>
          <td class="mon-up">${barsHtml(m.id)}</td>
          <td class="small muted nowrap" title="${m.since ? esc(new Date(m.since * 1000).toLocaleString('en-GB')) : ''}">${m.st === 'off' ? '' : fmtAgo(m.since)}</td></tr>`;
      });
    }
    const fb = $('mon-fold'), fok = $('mon-fold-ok');
    if (fb) { fb.hidden = sortedGroups.length < 2 || forced; fb.textContent = sortedGroups.every(([k]) => monFold.has(k)) ? 'Expand all' : 'Collapse all'; }
    if (fok) fok.hidden = forced || !hasHealthyGrp || !hasProblemGrp;
    tb.innerHTML = html;
    rows.forEach((m) => $('msp-' + m.id) && drawSpark($('msp-' + m.id), (m.hist || []).map((v) => (v == null ? 0 : v || 0.1)), MON_CLS[m.st] === 'down' ? 'down' : m.st === 'warn' ? 'warn' : 'up'));
  }
  function renderMonitor() {
    monQueue = [];
    clearInterval(monTimer);
    slProbe();
    if (subState.monitor === 'incidents') {
      renderIncidents();
      monTimer = setInterval(() => { if (view === 'monitor' && subState.monitor === 'incidents' && !document.hidden) renderIncidents(); else if (view !== 'monitor') clearInterval(monTimer); }, 30000);
      return;
    }
    incPoll();
    if (subState.monitor === 'starlink') {
      renderStarlink();
      monTimer = setInterval(() => { if (view === 'monitor' && subState.monitor === 'starlink' && !document.hidden) renderStarlink(); else if (view !== 'monitor') clearInterval(monTimer); }, 60000);
      return;
    }
    if (subState.monitor === 'map') topoAutoFit = true;
    loadMonitor();
    monTimer = setInterval(() => { if (view === 'monitor' && (subState.monitor === 'checks' || subState.monitor === 'map') && !document.hidden) loadMonitor(); else if (view !== 'monitor') clearInterval(monTimer); }, 20000);
  }

  // ---- Monitor → Incidents: statusendringer samlet til hendelser med rotårsak (incidents.php) ----
  let incRange = '30d', incFilter = 'all', incBusy = false, incData = null;
  const incOpen = new Set();   // hendelser som er foldet ut
  try { const r = localStorage.getItem('lp.incRange'); if (['24h', '7d', '30d', '90d'].includes(r)) incRange = r; } catch (e) { /* ignore */ }
  const durTxt = (s) => {
    s = Math.max(0, Math.round(s));
    if (s < 60) return s + ' s';
    if (s < 3600) return Math.round(s / 60) + ' min';
    if (s < 86400) { const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); return h + ' h' + (m ? ' ' + m + ' min' : ''); }
    const d = Math.floor(s / 86400), h = Math.round((s % 86400) / 3600); return d + ' d' + (h ? ' ' + h + ' h' : '');
  };
  const tFmt = (t, withDay = true) => new Date(t * 1000).toLocaleString('en-GB', withDay ? { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit' });
  const segSet = (id, attr, val) => $(id)?.querySelectorAll(`[data-${attr}]`).forEach((x) => x.classList.toggle('on', x.dataset[attr] === val));
  segSet('inc-range', 'r', incRange);
  $('inc-range')?.addEventListener('click', (e) => {
    const r = e.target.closest('[data-r]')?.dataset.r; if (!r || r === incRange) return;
    incRange = r; try { localStorage.setItem('lp.incRange', r); } catch (err) { /* ignore */ }
    segSet('inc-range', 'r', r); renderIncidents();
  });
  $('inc-filter')?.addEventListener('click', (e) => {
    const f = e.target.closest('[data-f]')?.dataset.f; if (!f) return;
    incFilter = f; segSet('inc-filter', 'f', f); if (incData) paintIncidents();
  });
  // Pågående hendelser: rød prikk i sidemenyen og et banner over Monitor-tabellen
  async function incPoll() {
    try {
      const d = await api({ a: 'mon_incidents', range: '24h' });
      const on = (d.incidents || []).filter((i) => i.ongoing && !i.maint && !i.ack);
      const dots = [$('rail-inc-dot'), $('bn-inc-dot')]; dots.forEach((x) => { if (x) x.hidden = !on.length; });
      const b = $('inc-banner');
      if (b) {
        b.hidden = !on.length;
        if (on.length) {
          const i = on[0];
          b.innerHTML = `<span class="dot down pulse"></span><b>${on.length > 1 ? on.length + ' ongoing incidents' : 'Ongoing incident'}:</b> ${esc(i.root.name)} down for ${esc(durTxt(i.dur))}${i.count > 1 ? ` – ${i.count} checks affected` : ''}<span class="inc-banner-go">Open incidents →</span>`;
        }
      }
    } catch (e) { /* banneret er bare et hint */ }
  }
  async function renderIncidents() {
    if (incBusy) return;
    incBusy = true;
    if (!incData) $('inc-list').innerHTML = '<div class="card"><div class="fw-skel"></div></div>';
    try {
      const d = await api({ a: 'mon_incidents', range: incRange });
      if (d.error) throw new Error(d.error);
      incData = d; paintIncidents();
      const on = (d.incidents || []).filter((i) => i.ongoing && !i.maint && !i.ack).length, dots = [$('rail-inc-dot'), $('bn-inc-dot')]; dots.forEach((x) => { if (x) x.hidden = !on; });
    } catch (e) { $('inc-list').innerHTML = errBox('Could not load incidents: ' + e.message); }
    finally { incBusy = false; }
  }
  function paintIncidents() {
    const d = incData, s = d.stats || {}, now = Date.now() / 1000;
    let list = (d.incidents || []).filter((i) => incFilter === 'maint' || !i.maint);
    if (incFilter === 'major') list = list.filter((i) => i.severity === 'major');
    const rl = { '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days', '90d': 'last 90 days' }[incRange];
    $('inc-sum').innerHTML = `${s.ongoing ? `<span class="ms-k down"><b>${s.ongoing}</b> ongoing</span>` : '<span class="ms-k up"><b>0</b> ongoing</span>'}${s.acked ? `<span class="ms-k"><b>${s.acked}</b> acknowledged</span>` : ''}<span class="ms-k"><b>${s.count}</b> incidents</span><span class="ms-k muted">${esc(rl)}</span>`;
    const tile = (lbl, val, sub, cls = '') => `<div class="inc-tile ${cls}"><span>${lbl}</span><b>${val}</b><small>${sub}</small></div>`;
    $('inc-kpis').innerHTML = `<div class="inc-tiles">
      ${tile('Incidents', s.count, `${s.major || 0} major${s.maint ? ` · ${s.maint} in maintenance` : ''}`, s.count ? '' : 'zero')}
      ${tile('Ongoing', s.ongoing || 0, s.ongoing ? 'right now' + (s.acked ? ` · ${s.acked} acknowledged` : '') : s.acked ? `${s.acked} acknowledged` : 'all clear', s.ongoing ? 'dn' : s.acked ? 'wn' : 'ok')}
      ${tile('Downtime', s.downtime ? durTxt(s.downtime) : '0', 'sum of all incidents', s.downtime > 3600 ? 'wn' : '')}
      ${tile('MTTR', s.mttr != null ? durTxt(s.mttr) : '–', 'median time to recover')}
      ${tile('Longest', s.longest != null ? durTxt(s.longest) : '–', 'resolved incidents')}</div>`;
    const maxG = Math.max(1, ...(s.groups || []).map((g) => g.down));
    $('inc-side').innerHTML = `<h3>Most unstable</h3>${(s.groups || []).length ? `<div class="inc-bars">${s.groups.map((g) => `<div class="inc-bar-row"><span class="ib-name" title="${esc(g.name)}">${esc(g.name)}</span><span class="ib-track"><i data-w="${(100 * g.down / maxG).toFixed(1)}"></i></span><span class="ib-val small">${g.n}× · ${esc(durTxt(g.down))}</span></div>`).join('')}</div>` : '<p class="muted small">Nothing has been down in this period.</p>'}
      ${(s.roots || []).length ? `<h3>Most common root cause</h3><ul class="inc-roots">${s.roots.slice(0, 4).map((r) => `<li><a href="#" data-mon="${esc(r.id)}">${esc(r.name)}</a><span class="muted small">${r.n}× · ${esc(durTxt(r.down))}</span></li>`).join('')}</ul>` : ''}`;
    // Stripe: hendelser per dag (per time for 24 h)
    const span = { '24h': 86400, '7d': 604800, '30d': 2592000, '90d': 7776000 }[incRange], step = incRange === '24h' ? 3600 : 86400;
    const start = incRange === '24h' ? Math.floor(now / 3600) * 3600 - 23 * 3600 : (() => { const x = new Date(); x.setHours(0, 0, 0, 0); return x.getTime() / 1000 - (span / 86400 - 1) * 86400; })();
    const nb = Math.round(span / step), cnt = new Array(nb).fill(0), dn = new Array(nb).fill(0);
    (d.incidents || []).filter((i) => !i.maint).forEach((i) => {
      const k = Math.floor((i.start - start) / step); if (k >= 0 && k < nb) { cnt[k]++; dn[k] += i.dur; }
    });
    const mx = Math.max(1, ...cnt);
    $('inc-strip').innerHTML = cnt.map((c, k) => `<span class="is-b${c ? (dn[k] > 3600 ? ' hi' : ' on') : ''}" data-h="${(c ? 18 + 82 * c / mx : 6).toFixed(0)}" title="${esc(new Date((start + k * step) * 1000).toLocaleString('en-GB', step === 3600 ? { weekday: 'short', hour: '2-digit', minute: '2-digit' } : { weekday: 'short', day: 'numeric', month: 'short' }))}: ${c} incident${c === 1 ? '' : 's'}${c ? ' · ' + durTxt(dn[k]) : ''}"></span>`).join('');
    $('inc-strip-meta').textContent = step === 3600 ? 'per hour, last 24 h' : `per day, ${rl}`;
    $('inc-list').innerHTML = list.length ? list.map(incCard).join('') : `<div class="card inc-empty"><span class="dot up"></span><div><b>No incidents</b><p class="muted small">Nothing went down ${esc(rl)}${incFilter === 'major' ? ' that took other checks with it' : ''}.</p></div></div>`;
    document.querySelectorAll('#v-monitor [data-w]').forEach((el) => { el.style.width = el.dataset.w + '%'; });
    document.querySelectorAll('#inc-strip [data-h]').forEach((el) => { el.style.height = el.dataset.h + '%'; });
  }
  function incCard(i) {
    const now = Date.now() / 1000, end = i.end || now, span = Math.max(60, end - i.start), open = incOpen.has(i.id) || (i.ongoing && !i.ack);
    const sev = i.maint ? ['mt', 'Maintenance'] : i.severity === 'major' ? ['dn', 'Major'] : ['wn', 'Minor'];
    const others = i.count - 1;
    const W = 640, rowH = 18, L = 0;
    const gantt = `<svg class="inc-gantt" viewBox="0 0 ${W} ${i.members.length * rowH + 4}" height="${i.members.length * rowH + 4}" preserveAspectRatio="none" aria-hidden="true">${i.members.map((m, k) => {
      const x0 = L + (W - L) * (m.down - i.start) / span, x1 = L + (W - L) * (((m.up || now) - i.start) / span);
      return `<rect class="ig-bg" x="0" y="${k * rowH + 3}" width="${W}" height="${rowH - 6}" rx="3"/><rect class="ig-${m.st === 'unreach' ? 'ur' : 'dn'}${m.up ? '' : ' live'}" x="${x0.toFixed(1)}" y="${k * rowH + 3}" width="${Math.max(3, x1 - x0).toFixed(1)}" height="${rowH - 6}" rx="3"/>`;
    }).join('')}</svg>`;
    const ackIds = i.members.filter((m) => !m.up).map((m) => m.id);
    const ackTxt = i.ack ? `Acknowledged ${esc(tFmt(i.ack.t))} until it is back up${i.ack.until ? ', at most to ' + esc(tFmt(i.ack.until, true)) : ''}` : '';
    const ackBox = !i.ongoing ? '' : i.ack
      ? `<div class="inc-ack on"><span class="inc-ack-i">✓</span><div><b>Known issue</b>${i.ack.note ? ` – ${esc(i.ack.note)}` : ''}<div class="small muted">${ackTxt}. No banner, red dot or new notifications.</div></div>${CFG.isAdmin ? `<button type="button" class="btn small ghost" data-unack="${esc(ackIds.join(','))}">Remove</button>` : ''}</div>`
      : CFG.isAdmin
        ? `<form class="inc-ack" data-ack="${esc(ackIds.join(','))}"><span class="muted small">Known and expected to last?</span><input name="note" maxlength="200" placeholder="Note, e.g. “Cabin is closed for the winter”"><select name="days"><option value="0">Until it is back up</option><option value="1">At most 1 day</option><option value="7">At most 1 week</option><option value="30">At most 30 days</option><option value="90">At most 90 days</option></select><button class="btn small">Acknowledge</button></form>`
        : `<div class="inc-ack"><span class="muted small">Known issue? <a href="admin.php">Log in as admin</a> to acknowledge it.</span></div>`;
    return `<article class="card inc-card${i.ongoing && !i.ack ? ' ongoing' : ''}${i.ack ? ' acked' : ''} sev-${sev[0]}" data-inc="${esc(i.id)}">
      <header class="inc-head" tabindex="0" role="button" aria-expanded="${open}">
        <span class="inc-sev ${i.ack ? 'ak' : sev[0]}">${i.ack ? '✓ Known issue' : i.ongoing ? '<span class="dot down pulse"></span> Ongoing' : sev[1]}</span>
        <div class="inc-title"><b>${esc(i.root.name)}</b> <span class="muted">${i.root.st === 'unreach' ? 'unreachable' : 'down'}</span>${others ? ` <span class="inc-took">took ${others} other check${others > 1 ? 's' : ''} with it</span>` : ''}
          <div class="small muted">${esc(tFmt(i.start))} → ${i.end ? esc(tFmt(i.end, new Date(i.end * 1000).toDateString() !== new Date(i.start * 1000).toDateString())) : 'now'} · ${i.groups.map((g) => `<span class="inc-grp">${esc(g)}</span>`).join(' ')}${i.reopened ? ` · <span class="wn">flapped ${i.reopened}×</span>` : ''}</div></div>
        <div class="inc-dur"><b>${esc(durTxt(i.dur))}</b><small>${i.ongoing ? 'so far' : 'downtime'}</small></div>
        <span class="inc-chev" aria-hidden="true"></span>
      </header>
      <div class="inc-body"${open ? '' : ' hidden'}>
        ${ackBox}
        <div class="inc-root"><span class="muted small">Root cause</span><div><a href="#" data-mon="${esc(i.root.id)}"><b>${esc(i.root.name)}</b></a> ${i.root.target ? `<span class="mono small muted">${esc(i.root.target)}</span>` : ''}<div class="small">${esc(i.root.msg || '')}</div>${i.root.deps ? `<div class="small muted">${i.root.deps} check${i.root.deps > 1 ? 's' : ''} depend on it and went down with it.</div>` : ''}</div></div>
        <div class="inc-tl">
          <div class="inc-tl-names">${i.members.map((m) => `<a href="#" data-mon="${esc(m.id)}" class="small${m.id === i.root.id ? ' root' : ''}" title="${esc(m.msg || '')}">${esc(m.name)}</a>`).join('')}</div>
          <div class="inc-tl-bars">${gantt}<div class="inc-axis small muted"><span>${esc(tFmt(i.start, false))}</span>${i.members.some((m) => m.st === 'unreach') ? '<span class="inc-key"><i class="k-dn"></i>down <i class="k-ur"></i>unreachable – depends on a check that was down</span>' : ''}<span>${i.end ? esc(tFmt(i.end, false)) : 'now'}</span></div></div>
        </div>
        ${i.ctx.length ? `<div class="inc-ctx"><h4>Network events at the same time</h4>${i.ctx.map((c) => `<div class="inc-ev small"><span class="mono muted">${esc(tFmt(c.t, false))}</span><span class="dot ${c.l === 'ok' ? 'up' : c.l === 'dn' ? 'down' : 'warn'}"></span><span><b>${esc(c.dev)}</b> ${esc(c.m)}</span></div>`).join('')}</div>` : ''}
        <details class="inc-log"><summary class="small">Timeline · ${i.log.length} event${i.log.length === 1 ? '' : 's'}</summary>${i.log.map((e) => `<div class="inc-ev small"><span class="mono muted">${esc(tFmt(e.t, false))}</span><span class="badge ${MON_CLS[e.st] || ''}">${esc(MON_NO[e.st] || e.st)}</span><span>${esc(e.name)} – ${esc(e.msg || '')}</span></div>`).join('')}</details>
      </div>
    </article>`;
  }
  $('inc-list')?.addEventListener('click', (e) => {
    const a = e.target.closest('[data-mon]');
    if (a) { e.preventDefault(); if (monDlg) { mdId = a.dataset.mon; $('md-body').innerHTML = '<div class="fw-skel"></div>'; if (!monDlg.open) monDlg.showModal(); loadMonDetail(); } return; }
    const h = e.target.closest('.inc-head');
    if (h) {
      const card = h.closest('[data-inc]'), id = card.dataset.inc, body = card.querySelector('.inc-body');
      if (incOpen.has(id)) incOpen.delete(id); else incOpen.add(id);
      body.hidden = !incOpen.has(id) && !card.classList.contains('ongoing'); h.setAttribute('aria-expanded', String(!body.hidden));
      return;
    }
    const un = e.target.closest('[data-unack]');
    if (un) incAck(un.dataset.unack.split(','), { clear: true }, un);
  });
  $('inc-list')?.addEventListener('submit', (e) => {
    const f = e.target.closest('form[data-ack]');
    if (!f) return;
    e.preventDefault();
    incAck(f.dataset.ack.split(','), { note: f.note.value, days: +f.days.value }, f.querySelector('button'));
  });
  async function incAck(ids, opts, btn) {
    if (btn) btn.disabled = true;
    try {
      const r = await api({ a: 'mon_ack' }, { method: 'POST', body: JSON.stringify({ ids, ...opts, csrf: CFG.csrf }) });
      if (r.error) throw new Error(r.error);
      toast(opts.clear ? 'Acknowledgement removed' : `Acknowledged – ${r.acked} check${r.acked === 1 ? '' : 's'}`, 'ok');
      incPoll(); await renderIncidents();
      if (monData.length) loadMonitor();
    } catch (e) { toast('Could not save: ' + e.message, 'err'); if (btn) btn.disabled = false; }
  }
  $('inc-list')?.addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('.inc-head')) { e.preventDefault(); e.target.click(); } });
  $('inc-side')?.addEventListener('click', (e) => { const a = e.target.closest('[data-mon]'); if (a && monDlg) { e.preventDefault(); mdId = a.dataset.mon; $('md-body').innerHTML = '<div class="fw-skel"></div>'; if (!monDlg.open) monDlg.showModal(); loadMonDetail(); } });

  // ---- Monitor → Starlink: ett fullt panel per parabol (samme som i FortiGate-detaljen) ----
  let slDevs = null, slRange = '24h', slBusy = false;
  const slMaps = {};   // himmelkart per enhet: { t, map } – hentes på nytt etter 10 min
  try { const r = localStorage.getItem('lp.slRange'); if (['1h', '6h', '24h', '7d'].includes(r)) slRange = r; } catch (e) { /* ignore */ }
  $('sl-range')?.querySelectorAll('[data-r]').forEach((x) => x.classList.toggle('on', x.dataset.r === slRange));
  $('sl-range')?.addEventListener('click', (e) => {
    const r = e.target.closest('[data-r]')?.dataset.r; if (!r || r === slRange) return;
    slRange = r; try { localStorage.setItem('lp.slRange', r); } catch (err) { /* ignore */ }
    $('sl-range').querySelectorAll('[data-r]').forEach((x) => x.classList.toggle('on', x.dataset.r === r));
    renderStarlink();
  });
  // Vis Starlink-fanen bare når minst én FortiGate har Starlink
  async function slProbe() {
    if (slDevs !== null) return;
    const cfgSl = CFG.starlink || (CFG.fgt?.devices || []).filter((x) => x && x.sl);
    if (cfgSl.length) {
      slDevs = cfgSl;
    } else {
      try { const d = await api({ a: 'fgt', scope: 'starlink' }); slDevs = (d.devices || []).filter((x) => x && x.starlink); }
      catch (e) { slDevs = null; return; }
    }
    const t = $('mon-tab-sl'); if (t) t.hidden = !slDevs.length;
    const rt = $('rail-starlink'); if (rt) rt.hidden = !slDevs.length;
    if (!slDevs.length && subState.monitor === 'starlink') setSub('monitor', 'checks');
  }
  async function renderStarlink() {
    if (slBusy) return;
    slBusy = true;
    const list = $('sl-list');
    try {
      if (slDevs === null) await slProbe();
      if (!slDevs.length) { list.innerHTML = '<div class="card"><p class="muted">No FortiGate has Starlink set up. Add it under Admin → FortiGate.</p></div>'; $('sl-sum').textContent = ''; return; }
      if (!list.children.length) list.innerHTML = slDevs.map((x) => `<div class="card sl-dev" data-sl="${esc(x.id)}"><div class="fw-skel"></div></div>`).join('');
      const res = await Promise.all(slDevs.map(async (x) => {
        const old = slMaps[x.id], needMap = !old || Date.now() - old.t > 600000;
        try { const d = await api({ a: 'fgt_detail', id: x.id, range: slRange, map: needMap ? 1 : 0 }); if (d.error) throw new Error(d.error); if (needMap) slMaps[x.id] = { t: Date.now(), map: d.skymap || null }; return d; }
        catch (e) { return { error: e.message, id: x.id, name: x.name }; }
      }));
      let up = 0, wn = 0, dn = 0;
      res.forEach((d, i) => {
        const id = slDevs[i].id, box = list.querySelector(`[data-sl="${CSS.escape(id)}"]`);
        if (!box) return;
        if (d.error) { box.innerHTML = errBox(`${esc(slDevs[i].name || id)}: could not fetch data – ${esc(d.error)}`); dn++; return; }
        const v = d.dev, sl = v.starlink;
        if (!sl) { box.innerHTML = `<p class="muted">${esc(v.name)}: no Starlink data.</p>`; return; }
        sl.level === 'ok' ? up++ : sl.level === 'wn' ? wn++ : dn++;
        const bw = box.clientWidth - 36, narrow = bw < 860;
        const slw = { w: narrow ? bw - 26 : bw - 12 - Math.min(460, Math.max(360, bw * 0.38)) - 26, h: 150 };
        const key = 'sl-' + id.replace(/[^a-z0-9]/gi, '');
        const slEvs = (d.events || []).filter((e) => /starlink/i.test(String(e.m || ''))).slice(0, 20);
        const evRows = [];
        if (sl.outage) {
          evRows.push({ t: Math.floor(Date.now() / 1000), l: 'dn', m: `Active outage: ${sl.outage.cause || 'unknown'}${sl.outage.dur ? ' (' + Math.round(sl.outage.dur) + ' s)' : ''}` });
        }
        slEvs.forEach((e) => evRows.push({ t: e.t, l: e.l || 'info', m: String(e.m || '').replace(/^Starlink:\s*/i, '') }));
        if (!evRows.length && d.hist?.starlink?.out && d.hist?.series?.t) {
          const ts = d.hist.series.t, outs = d.hist.starlink.out, step = d.hist.step || 60;
          let runStart = null, runLen = 0;
          for (let k = 0; k < outs.length; k++) {
            if (outs[k] === 1) { if (runStart === null) runStart = ts[k]; runLen += step; }
            else if (runStart !== null) { evRows.push({ t: runStart, l: 'dn', m: `Outage window (~${runLen >= 60 ? Math.round(runLen / 60) + ' min' : runLen + ' s'})` }); runStart = null; runLen = 0; }
          }
          if (runStart !== null) evRows.push({ t: runStart, l: 'dn', m: `Outage window (~${runLen >= 60 ? Math.round(runLen / 60) + ' min' : runLen + ' s'})` });
          evRows.reverse();
        }
        const evLvl = { ok: ['up', 'Recovered'], dn: ['down', 'Outage'], wn: ['warn', 'Alert'], info: ['', 'Info'] };
        const slEventsHtml = `<div class="sl-events">
          <div class="sl-ev-head"><h3>Recent Outages &amp; Events</h3><span class="muted small">${evRows.length ? `${evRows.length} in window` : 'No outages or alerts'}</span></div>
          ${evRows.length ? `<ul class="md-events">${evRows.slice(0, 12).map((e) => {
            const [cls, lbl] = evLvl[e.l] || ['', 'Event'];
            return `<li><span class="muted small nowrap mono">${esc(new Date(e.t * 1000).toLocaleString('en-GB', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }))}</span> <span class="badge ${cls}">${lbl}</span> <span class="small">${esc(e.m)}</span></li>`;
          }).join('')}</ul>` : '<p class="muted small">Connection has been clean with no recorded Starlink outages or alerts in this time range.</p>'}
        </div>`;
        box.innerHTML = `<div class="sl-dev-head"><span class="dot ${sl.level === 'ok' ? 'up' : sl.level === 'wn' ? 'warn' : 'down'}"></span>
            <h2>✦ Starlink <span class="muted">· ${esc(v.name)}${sl.if ? ' · ' + esc(sl.if) : ''}</span></h2>
            <span class="fd-pill ${sl.level === 'dn' ? 'dn' : 'ok'}">${esc(sl.ok ? sl.state : 'No contact')}</span>
            <button type="button" class="btn small ghost sl-open" data-fw="${esc(id)}">FortiGate details</button></div>`
          + slPanelHtml(sl, d.hist, slw, key, !!slMaps[id]?.map)
          + `<div class="sl-cal" id="${esc(key)}-cal" data-dev="${esc(id)}">${slCals[id]?.data ? slCalHtml(slCals[id].data) : '<div class="fw-skel"></div>'}</div>`
          + slEventsHtml;
        drawSkyFor($(key + '-sky'), $(key + '-sky-note'), slMaps[id]?.map || null, sl);
        slCalLoad(id, key);
      });
      $('sl-sum').innerHTML = `<span class="ms-k up"><b>${up}</b> online</span>${wn ? `<span class="ms-k warn"><b>${wn}</b> with warnings</span>` : ''}${dn ? `<span class="ms-k down"><b>${dn}</b> offline</span>` : ''}<span class="ms-k muted">Updated ${new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}</span>`;
    } finally { slBusy = false; }
  }
  // Starlink-kalender: én rad per dag, én rute per time – utfall, hindringer eller ping (fra timessammendraget, 30/90 dager)
  const slCals = {};   // per enhet: { t, days, data } – hentes på nytt etter 10 min
  let calMetric = 'out', calDays = 30;
  try { const m = localStorage.getItem('lp.slCalM'); if (['out', 'obs', 'ping'].includes(m)) calMetric = m; if (localStorage.getItem('lp.slCalD') === '90') calDays = 90; } catch (e) { /* ignore */ }
  async function slCalLoad(id, key, force = false) {
    const c = slCals[id];
    if (!force && c && c.days === calDays && Date.now() - c.t < 600000) { const el = $(key + '-cal'); if (el && c.data) el.innerHTML = slCalHtml(c.data); return; }
    try {
      const d = await api({ a: 'sl_calendar', id, days: calDays });
      if (d.error) throw new Error(d.error);
      slCals[id] = { t: Date.now(), days: calDays, data: d };
      const el = $(key + '-cal'); if (el) el.innerHTML = slCalHtml(d);
    } catch (e) { const el = $(key + '-cal'); if (el) el.innerHTML = errBox('Could not load the Starlink calendar: ' + e.message); }
  }
  const CAL = {
    out:  { lbl: 'Outages', unit: 'min out', val: (c) => (c ? c[1] : null), lv: [0, 1, 3, 10, 30], fmt: (v) => v + ' min' },
    obs:  { lbl: 'Obstruction', unit: '% obstructed', val: (c) => (c ? c[3] : null), lv: [0.5, 1, 2, 5, 10], fmt: (v) => v.toFixed(2) + ' %' },
    ping: { lbl: 'Ping', unit: 'ms average', val: (c) => (c ? c[2] : null), lv: [30, 40, 50, 70, 100], fmt: (v) => Math.round(v) + ' ms' },
  };
  const calLevel = (v, lv, isOut) => (v == null ? -1 : isOut ? (v <= lv[0] ? 0 : v <= lv[1] ? 1 : v <= lv[2] ? 2 : v <= lv[3] ? 3 : v <= lv[4] ? 4 : 5) : (v < lv[0] ? 0 : v < lv[1] ? 1 : v < lv[2] ? 2 : v < lv[3] ? 3 : v < lv[4] ? 4 : 5));
  function slCalHtml(d) {
    const M = CAL[calMetric], all = d.days || [];
    // Dager eldre enn første dag med data vises ikke (kalenderen vokser til 30/90 dager etter hvert)
    let last = all.length - 1; while (last > 0 && !all[last].n) last--;
    const days = all.slice(0, last + 1);
    const hasData = days.some((r) => r.n);
    const head = `<div class="cal-head"><div><b>Starlink calendar</b> <span class="muted small">· one square per hour, last ${days.length < (d.range || all.length) ? days.length + ' of ' + (d.range || all.length) : d.range || all.length} days${d.since ? ` (data from ${esc(new Date(d.since * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }))})` : ''}</span></div>
      <div class="cal-tools"><div class="seg mini" data-cal="m">${Object.entries(CAL).map(([k, x]) => `<button type="button" data-v="${k}" class="${k === calMetric ? 'on' : ''}">${x.lbl}</button>`).join('')}</div>
      <div class="seg mini" data-cal="d"><button type="button" data-v="30" class="${calDays === 30 ? 'on' : ''}">30 d</button><button type="button" data-v="90" class="${calDays === 90 ? 'on' : ''}">90 d</button></div></div></div>`;
    if (!hasData) return head + '<p class="muted small">No Starlink data yet. The calendar fills up as the FortiGate collector runs (history is kept for 90 days).</p>';
    const rows = days.map((r) => {
      const dt = new Date(r.d + 'T12:00:00');
      const cells = r.h.map((c, hr) => {
        const v = M.val(c), lvl = calLevel(v, M.lv, calMetric === 'out');
        const tip = c ? `${dt.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' })} ${String(hr).padStart(2, '0')}:00–${String(hr + 1).padStart(2, '0')}:00 · ${c[1]} min out of ${c[0]}${c[3] != null ? ` · ${c[3].toFixed(2)} % obstructed` : ''}${c[2] != null ? ` · ${Math.round(c[2])} ms` : ''}${c[4] ? ` · blocked ${c[4]} min` : ''}` : 'No data';
        return `<span class="cal-c q${lvl}" title="${esc(tip)}"></span>`;
      }).join('');
      const tot = calMetric === 'out' ? (r.bad ? `${r.bad} min` : '') : '';
      return `<div class="cal-r"><span class="cal-d${dt.getDay() === 0 || dt.getDay() === 6 ? ' we' : ''}">${esc(dt.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' }))}</span>${cells}<span class="cal-t small">${tot}</span></div>`;
    }).join('');
    // Døgnprofil: utfall per time summert over perioden, eller snitt hindring
    const prof = d.profile || [];
    const pv = prof.map((p) => (calMetric === 'out' ? p.bad : calMetric === 'obs' ? p.obs : null));
    let profHtml = '', insight = '';
    if (calMetric !== 'ping') {
      const mx = Math.max(0.0001, ...pv.map((x) => x || 0));
      profHtml = `<div class="cal-r cal-prof"><span class="cal-d muted">${calMetric === 'out' ? 'Sum' : 'Average'}</span>${pv.map((v, hr) => `<span class="cal-pb" title="${String(hr).padStart(2, '0')}:00 · ${v == null ? 'no data' : M.fmt(calMetric === 'out' ? v : v)}"><i data-h="${v ? Math.max(6, (100 * v) / mx).toFixed(0) : 0}"></i></span>`).join('')}<span class="cal-t"></span></div>`;
      const best = pv.reduce((b, v, hr) => ((v || 0) > (pv[b] || 0) ? hr : b), 0);
      const total = calMetric === 'out' ? pv.reduce((a, b) => a + (b || 0), 0) : 0;
      if (calMetric === 'out' && total && pv[best] / total >= 0.2) insight = `Most outages are between <b>${String(best).padStart(2, '0')}:00 and ${String((best + 1) % 24).padStart(2, '0')}:00</b> – ${pv[best]} of ${total} minutes (${Math.round((100 * pv[best]) / total)} %). A repeating pattern often means something blocks the view at that time, for example a tree or the sun's position.`;
      else if (calMetric === 'out') insight = total ? `${total} minutes without Starlink in the period, spread over the day.` : 'No outages in the period.';
      else if (calMetric === 'obs' && pv[best]) insight = `Highest obstruction around <b>${String(best).padStart(2, '0')}:00</b> (${pv[best].toFixed(2)} % on average).`;
    }
    const hours = `<div class="cal-r cal-hrs"><span class="cal-d"></span>${Array.from({ length: 24 }, (_, hr) => `<span>${hr % 3 === 0 ? String(hr).padStart(2, '0') : ''}</span>`).join('')}<span class="cal-t"></span></div>`;
    const leg = `<div class="cal-leg small muted"><span>${esc(M.unit)}:</span>${[0, 1, 2, 3, 4, 5].map((q) => `<span class="cal-c q${q}"></span><span>${q === 0 ? (calMetric === 'out' ? '0' : '<' + M.lv[0]) : q === 5 ? (calMetric === 'out' ? '>' : '≥') + M.lv[4] : (calMetric === 'out' ? '≤' : '<') + M.lv[q]}</span>`).join('')}<span class="cal-c q-1"></span><span>no data</span></div>`;
    return head + `<div class="cal-grid">${hours}${rows}${profHtml}</div>${leg}${insight ? `<p class="cal-ins small">${insight}</p>` : ''}`;
  }
  $('sl-list')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-cal] [data-v]');
    if (!b) return;
    const kind = b.closest('[data-cal]').dataset.cal, box = b.closest('.sl-cal');
    if (kind === 'm') { calMetric = b.dataset.v; try { localStorage.setItem('lp.slCalM', calMetric); } catch (err) { /* ignore */ } document.querySelectorAll('.sl-cal').forEach((el) => { const c = slCals[el.dataset.dev]; if (c?.data) { el.innerHTML = slCalHtml(c.data); calBars(el); } }); }
    else { calDays = +b.dataset.v; try { localStorage.setItem('lp.slCalD', String(calDays)); } catch (err) { /* ignore */ } document.querySelectorAll('.sl-cal').forEach((el) => slCalLoad(el.dataset.dev, el.id.replace(/-cal$/, ''), true)); }
  });
  const calBars = (root) => root.querySelectorAll('.cal-pb i[data-h]').forEach((el) => { el.style.height = el.dataset.h + '%'; });
  new MutationObserver(() => document.querySelectorAll('.sl-cal').forEach(calBars)).observe($('sl-list') || document.createElement('div'), { childList: true, subtree: true });
  $('sl-list')?.addEventListener('click', (e) => { const b = e.target.closest('.sl-open'); if (b) openFw(b.dataset.fw); });
  $('mon-filter')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-f]'); if (!b) return;
    monFilter = b.dataset.f;
    $('mon-filter').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
    paintMonitor();
  });
  $('mon-q')?.addEventListener('input', (e) => { monQ = e.target.value.trim(); paintMonitor(); });
  // Klapp en gruppe sammen/ut ved klikk (eller Enter/mellomrom) på overskriften
  const toggleGrp = (tr) => { const k = tr.dataset.grp; if (monFold.has(k)) monFold.delete(k); else monFold.add(k); saveFold(); paintMonitor(); };
  $('mon')?.addEventListener('click', (e) => { const tr = e.target.closest('tr.mon-grp'); if (tr && !e.target.closest('a')) toggleGrp(tr); });
  $('mon')?.addEventListener('keydown', (e) => { const tr = e.target.closest?.('tr.mon-grp'); if (tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); toggleGrp(tr); } });
  $('mon-fold')?.addEventListener('click', () => {
    const keys = [...document.querySelectorAll('#mon tr.mon-grp')].map((t) => t.dataset.grp), all = keys.every((k) => monFold.has(k));
    keys.forEach((k) => (all ? monFold.delete(k) : monFold.add(k))); saveFold(); paintMonitor();
  });
  window.addEventListener('themechange', () => { if (view === 'monitor') paintMonitor(); });

  function render() {
    if (view === 'links' || view === 'library') renderLinks();
    else if (view === 'monitor') renderMonitor();
    else if (view === 'fleet') renderFleet();
  }

  // -------------------------------------------------------------
  //  Kalkulatorer
  // -------------------------------------------------------------
  function runCalc(sub) {
    ({ vlsm: calcVlsm, agg: calcAgg, mask: calcMask, mac: calcMac, pw: () => { if (!pwList.length) genPw(); } })[sub]?.();
  }
  const kv = (items) => `<dl class="kv">${items.map(([k, v, cls = '']) => `<div class="${cls.includes('wide') ? 'wide' : ''}"><dt>${esc(k)}</dt><dd class="${cls.replace('wide', '')}">${v}</dd></div>`).join('')}</dl>`;

  // VLSM
  function calcVlsm() {
    const out = $('vlsm-out');
    const m = $('vlsm-net').value.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*\/\s*(\d{1,2})$/);
    const ip = m ? parseIp(m[1]) : null, p = m ? +m[2] : NaN;
    if (ip === null || !(p >= 0 && p <= 32)) { out.innerHTML = '<p class="small err-t">Enter the network as CIDR, e.g. 172.31.30.0/24</p>'; return; }
    const net = netOf(ip, p), bc = net + prefixSize(p) - 1;
    const first = p >= 31 ? net : net + 1, last = p >= 31 ? bc : bc - 1;
    const usable = p === 32 ? 1 : p === 31 ? 2 : prefixSize(p) - 2;
    let html = kv([
      ['Network address', `${intToIp(net)}/${p}`], ['Broadcast', intToIp(bc)],
      ['Mask', intToIp(maskNum(p))], ['Wildcard', intToIp((~maskNum(p)) >>> 0)],
      ['Usable addresses', `${intToIp(first)} – ${intToIp(last)}`], ['Number usable', usable.toLocaleString('en-GB')],
    ]);
    const split = parseInt($('vlsm-split').value, 10);
    if (split) {
      if (split <= p || split > 32) html += `<p class="small err-t mt">The split (/${split}) must be larger than /${p} and at most /32.</p>`;
      else {
        const n = 2 ** (split - p);
        if (n > 4096) html += `<p class="small warn-t mt">${n.toLocaleString('en-GB')} networks are too many to show (max 4,096).</p>`;
        else {
          const sz = prefixSize(split);
          let rows = '';
          for (let i = 0; i < n; i++) {
            const s = net + i * sz, e = s + sz - 1;
            rows += `<tr><td class="mono">${intToIp(s)}/${split}</td><td class="mono">${intToIp(split >= 31 ? s : s + 1)} – ${intToIp(split >= 31 ? e : e - 1)}</td><td class="mono">${intToIp(e)}</td></tr>`;
          }
          html += `<h3>${n} × /${split}</h3><div class="tablewrap"><table class="list compact"><thead><tr><th>Network</th><th>Usable addresses</th><th>Broadcast</th></tr></thead><tbody>${rows}</tbody></table></div>`;
        }
      }
    }
    out.innerHTML = html;
  }
  ['vlsm-net', 'vlsm-split'].forEach((id) => $(id).addEventListener('input', calcVlsm));

  // IP-oppslag og summering
  let aggResult = [];
  function parseNetLine(line) {
    let m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s*\/\s*(\d{1,2})\b/);
    if (m) { const ip = parseIp(m[1]), p = +m[2]; if (ip !== null && p <= 32) return { ip, p }; }
    m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})/);
    if (m) {
      const ip = parseIp(m[1]), mk = parseIp(m[2]), p = mk !== null ? maskToPrefix(mk) : null;
      if (ip !== null && p !== null && mk >>> 24 >= 128) return { ip, p };
    }
    m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
    if (m && parseIp(m[1]) !== null) return { ip: parseIp(m[1]), p: 32 };
    return null;
  }
  function rangeToCidrs(start, end) {
    const out = [];
    while (start <= end) {
      let p = 32;
      while (p > 0 && start % prefixSize(p - 1) === 0 && start + prefixSize(p - 1) - 1 <= end) p--;
      out.push(`${intToIp(start)}/${p}`);
      start += prefixSize(p);
    }
    return out;
  }
  function calcAgg() {
    const nets = [], notes = [];
    $('agg-in').value.split('\n').forEach((line) => {
      if (!line.trim()) return;
      const n = parseNetLine(line);
      if (!n) { notes.push('Skipped: ' + line.trim()); return; }
      const net = netOf(n.ip, n.p);
      if (net !== n.ip) notes.push(`${intToIp(n.ip)}/${n.p} has host bits set → ${intToIp(net)}/${n.p}`);
      nets.push({ start: net, end: net + prefixSize(n.p) - 1, p: n.p, label: `${intToIp(net)}/${n.p}` });
    });

    const ipStr = $('agg-ip').value.trim(), look = $('agg-lookup');
    if (!ipStr) look.innerHTML = '';
    else {
      const ip = parseIp(ipStr);
      if (ip === null) look.innerHTML = '<span class="err-t">Invalid IP</span>';
      else {
        const hits = [...new Map(nets.filter((n) => ip >= n.start && ip <= n.end).sort((a, b) => b.p - a.p).map((h) => [h.label, h])).values()];
        look.innerHTML = hits.length
          ? `<div class="ok-t">${icon('check')} Found in ${hits.length} networks (most specific first):</div>` + hits.map((h, i) => `<div class="mono">${i ? '' : '<strong>'}${esc(h.label)}${i ? '' : '</strong>'}</div>`).join('')
          : `<div class="err-t">${icon('x')} Not in any of the networks</div>`;
      }
    }

    const out = $('agg-out');
    if (!nets.length) { aggResult = []; out.innerHTML = notes.length ? `<p class="small muted">${notes.map(esc).join('<br>')}</p>` : ''; return; }
    const sorted = [...nets].sort((a, b) => a.start - b.start || b.end - a.end);
    const merged = [];
    sorted.forEach((n) => { const l = merged[merged.length - 1]; if (l && n.start <= l.end + 1) l.end = Math.max(l.end, n.end); else merged.push({ start: n.start, end: n.end }); });
    aggResult = merged.flatMap((r) => rangeToCidrs(r.start, r.end));
    const min = sorted[0].start, max = Math.max(...sorted.map((n) => n.end));
    let sp = 32; while (sp > 0 && netOf(min, sp) !== netOf(max, sp)) sp--;
    const covered = merged.reduce((s, r) => s + (r.end - r.start + 1), 0), sup = prefixSize(sp);
    out.innerHTML = `<div class="cols">
        <div><h3>Summarised (exact) · ${nets.length} → ${aggResult.length} <button type="button" class="small" id="agg-copy" data-label="Copied">${icon('copy')} Copy</button></h3><pre class="pre">${esc(aggResult.join('\n'))}</pre></div>
        <div><h3>Smallest common supernet</h3><pre class="pre">${intToIp(netOf(min, sp))}/${sp}</pre>
          <p class="small muted">Covers ${sup.toLocaleString('en-GB')} addresses, ${covered.toLocaleString('en-GB')} of them are in the list${sup > covered ? ` – <span class="warn-t">${(sup - covered).toLocaleString('en-GB')} extra</span>` : ' – exact match'}.</p></div>
      </div>${notes.length ? `<p class="small muted">${notes.map(esc).join('<br>')}</p>` : ''}`;
  }
  ['agg-in', 'agg-ip'].forEach((id) => $(id).addEventListener('input', calcAgg));
  $('agg-out').addEventListener('click', async (e) => { const b = e.target.closest('#agg-copy'); if (b) flashBtn(b, await copyText(aggResult.join('\n')), 'Copied ' + aggResult.length + ' networks'); });

  // Maske / wildcard / ACL
  function classify(num, pair) {
    if (num === 0) return pair ? { kind: 'wild', p: 32 } : { kind: 'mask', p: 0 };
    const m = maskToPrefix(num); if (m !== null) return { kind: 'mask', p: m };
    const w = maskToPrefix((~num) >>> 0); if (w !== null) return { kind: 'wild', p: w };
    return { kind: 'noncontig' };
  }
  function parseMaskLine(line) {
    let m;
    if ((m = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*\/\s*(\d{1,2})$/))) {
      const ip = parseIp(m[1]); if (ip === null || +m[2] > 32) return { error: 'Invalid' };
      return { ip, p: +m[2], wild: null };
    }
    if ((m = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})$/))) {
      const ip = parseIp(m[1]), s = parseIp(m[2]); if (ip === null || s === null) return { error: 'Invalid' };
      const c = classify(s, true);
      return c.kind === 'noncontig' ? { ip, p: null, wild: s } : { ip, p: c.p, wild: null };
    }
    if ((m = line.match(/^\/?(\d{1,2})$/))) return +m[1] > 32 ? { error: 'Invalid prefix' } : { ip: null, p: +m[1], wild: null };
    if ((m = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})$/))) {
      const v = parseIp(m[1]); if (v === null) return { error: 'Invalid' };
      const c = classify(v, false); if (c.kind === 'noncontig') return { error: 'Neither a valid mask nor a wildcard' };
      return { ip: null, p: c.p, wild: null };
    }
    return { error: 'Unknown format' };
  }
  function calcMask() {
    const lines = $('mask-in').value.split('\n').map((l) => l.trim()).filter(Boolean);
    if (!lines.length) { $('mask-out').innerHTML = ''; return; }
    const rows = lines.map((line) => {
      const r = parseMaskLine(line), td = (v) => `<td class="mono">${v}</td>`, nil = '<td class="muted">–</td>';
      if (r.error) return `<tr>${td(esc(line))}<td colspan="6" class="err-t">${esc(r.error)}</td></tr>`;
      if (r.wild !== null) {
        const bits = r.wild.toString(2).split('').filter((b) => b === '1').length;
        return `<tr>${td(esc(line))}${nil}${nil}${td(intToIp(r.wild))}${td(intToIp(r.ip) + ' ' + intToIp(r.wild))}${nil}<td>${(2 ** bits).toLocaleString('en-GB')} <span class="tag warn">non-contiguous</span></td></tr>`;
      }
      const mask = intToIp(maskNum(r.p)), wc = intToIp((~maskNum(r.p)) >>> 0), size = prefixSize(r.p).toLocaleString('en-GB');
      if (r.ip === null) return `<tr>${td(esc(line))}${td('/' + r.p)}${td(mask)}${td(wc)}${nil}${nil}<td>${size}</td></tr>`;
      const net = intToIp(netOf(r.ip, r.p));
      const acl = r.p === 32 ? `host ${net}` : r.p === 0 ? 'any' : `${net} ${wc}`;
      const norm = netOf(r.ip, r.p) !== r.ip ? ' <span class="tag warn">normalised</span>' : '';
      return `<tr>${td(esc(line))}<td class="mono">${net}/${r.p}${norm}</td>${td(mask)}${td(wc)}${td(acl)}${td(`set subnet ${net} ${mask}`)}<td>${size}</td></tr>`;
    }).join('');
    $('mask-out').innerHTML = `<div class="tablewrap"><table class="list compact"><thead><tr><th>Input</th><th>CIDR</th><th>Mask</th><th>Wildcard</th><th>Cisco ACL</th><th>FortiGate</th><th>Addresses</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }
  $('mask-in').addEventListener('input', calcMask);

  // MAC
  let macRows = [], ouiAvailable = null, macTimer = null;
  const ouiCache = {};
  function fmtMac(hex, f) {
    const pr = hex.toLowerCase().match(/../g);
    return f === 'colon-up' ? pr.join(':').toUpperCase() : f === 'hyphen' ? pr.join('-').toUpperCase()
      : f === 'cisco' ? hex.toLowerCase().match(/..../g).join('.') : f === 'bare' ? hex.toLowerCase() : pr.join(':');
  }
  function calcMac() {
    const text = $('mac-in').value, f = $('mac-fmt').value, out = $('mac-out');
    const re = /\b(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{12})\b/gi;
    const seen = new Set();
    macRows = [];
    for (const m of text.matchAll(re)) {
      const hex = m[0].replace(/[^0-9a-f]/gi, '').toUpperCase();
      if (seen.has(hex)) continue; seen.add(hex);
      const b0 = parseInt(hex.slice(0, 2), 16);
      macRows.push({ input: m[0], hex, oui: hex.slice(0, 6), out: fmtMac(hex, f), local: !!(b0 & 2), multi: !!(b0 & 1) });
    }
    if (!macRows.length) { out.innerHTML = text.trim() ? '<p class="small muted">No MAC addresses found.</p>' : ''; return; }
    const rows = macRows.map((r) => {
      const v = r.local ? '<span class="muted">Locally administered (random/virtual)</span>'
        : r.oui in ouiCache ? (ouiCache[r.oui] ? esc(ouiCache[r.oui]) : '<span class="muted">Unknown</span>')
        : ouiAvailable === false ? '<span class="muted">–</span>' : '<span class="muted">…</span>';
      const flags = (r.local ? '<span class="tag warn">local</span>' : '') + (r.multi ? '<span class="tag">multicast</span>' : '');
      return `<tr><td class="mono">${esc(r.input)}</td><td class="mono">${esc(r.out)}</td><td>${v}</td><td>${flags}</td></tr>`;
    }).join('');
    out.innerHTML = `<div class="tablewrap"><table class="list compact"><thead><tr><th>Input</th><th>Formatted</th><th>Vendor</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
      + (ouiAvailable === false ? '<p class="small muted">The vendor list (IEEE OUI) has not been downloaded. It is fetched during installation, or under Admin → Data.</p>' : '');
    const missing = [...new Set(macRows.filter((r) => !r.local && !(r.oui in ouiCache)).map((r) => r.oui))];
    if (missing.length && ouiAvailable !== false) {
      clearTimeout(macTimer);
      macTimer = setTimeout(async () => {
        try {
          const d = await api({ a: 'tools', action: 'oui', macs: missing.join(',') });
          ouiAvailable = !!d.available;
          if (d.available) missing.forEach((o) => { ouiCache[o] = (d.vendors || {})[o] || ''; });
        } catch { ouiAvailable = false; }
        calcMac();
      }, 350);
    }
  }
  $('mac-in').addEventListener('input', calcMac);
  $('mac-fmt').addEventListener('change', calcMac);
  $('mac-copy').addEventListener('click', async (e) => { if (macRows.length) flashBtn(e.currentTarget, await copyText(macRows.map((r) => r.out).join('\n')), 'Copied ' + macRows.length + ' MAC addresses'); });

  // Passord / PSK
  let pwList = [], pwHex = false;
  const SETS = { lower: 'abcdefghijklmnopqrstuvwxyz', upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', digits: '0123456789', symbols: '!@#$%^&*()-_=+[]{};:,.?/' };
  function randInt(n) {
    const lim = Math.floor(0x100000000 / n) * n, buf = new Uint32Array(1);
    do crypto.getRandomValues(buf); while (buf[0] >= lim);
    return buf[0] % n;
  }
  function genPw() {
    const len = +$('pw-len').value; $('pw-len-v').textContent = len;
    const noAmb = $('pw-noamb').checked;
    const groups = pwHex ? ['0123456789abcdef'] : Object.keys(SETS).filter((k) => $('pw-' + k).checked).map((k) => (noAmb ? SETS[k].replace(/[0O1lI]/g, '') : SETS[k]));
    if (!groups.length) { $('pw-info').innerHTML = '<span class="err-t">Choose at least one character set</span>'; $('pw-out').innerHTML = ''; pwList = []; return; }
    const all = groups.join('');
    pwList = Array.from({ length: 5 }, () => {
      let pw = '';
      for (let t = 0; t < 100; t++) {
        pw = Array.from({ length: len }, () => all[randInt(all.length)]).join('');
        if (len < groups.length || groups.every((g) => [...pw].some((c) => g.includes(c)))) break;
      }
      return pw;
    });
    const bits = Math.round(len * Math.log2(all.length));
    const [cls, word] = bits < 60 ? ['gone', 'Weak'] : bits < 80 ? ['warn', 'OK'] : ['new', bits < 128 ? 'Strong' : 'Very strong'];
    $('pw-info').innerHTML = `${pwHex ? 'Hex · ' : ''}${all.length} characters in the set · approx. ${bits} bit <span class="tag ${cls}">${word}</span>`;
    $('pw-out').innerHTML = pwList.map((p, i) => `<div class="pwrow"><code>${esc(p)}</code><button type="button" class="small" data-pwcopy="${i}" title="Copy">${icon('copy')}</button></div>`).join('');
  }
  ['pw-lower', 'pw-upper', 'pw-digits', 'pw-symbols', 'pw-noamb', 'pw-len'].forEach((id) => $(id).addEventListener('input', () => { pwHex = false; genPw(); }));
  $('pw-gen').addEventListener('click', genPw);
  document.querySelectorAll('[data-pw]').forEach((b) => b.addEventListener('click', () => {
    const set = (len, lo, up, di, sy) => { $('pw-len').value = len; $('pw-lower').checked = lo; $('pw-upper').checked = up; $('pw-digits').checked = di; $('pw-symbols').checked = sy; };
    pwHex = false;
    ({ psk: () => set(24, 1, 1, 1, 0), admin: () => set(32, 1, 1, 1, 1), pin: () => set(8, 0, 0, 1, 0), hex: () => { set(64, 0, 0, 0, 0); pwHex = true; } })[b.dataset.pw]();
    genPw();
  }));
  $('pw-out').addEventListener('click', async (e) => { const b = e.target.closest('[data-pwcopy]'); if (b) flashBtn(b, await copyText(pwList[+b.dataset.pwcopy] || ''), 'Password copied'); });

  // -------------------------------------------------------------
  //  Verktøy
  // -------------------------------------------------------------
  const onSubmit = (id, fn) => $(id).addEventListener('submit', async (e) => { e.preventDefault(); busy(e.target, true); try { await fn(); } finally { busy(e.target, false); } });

  // Portskanner – mål kan være CIDR, område eller enkelt-IP/domene
  function parseTargets(s) {
    s = s.trim();
    if (s.includes('/')) {
      const [a, b] = s.split('/'), ip = parseIp(a), p = parseInt(b, 10);
      if (ip === null || !(p >= 0 && p <= 32)) throw new Error('Invalid CIDR');
      const net = netOf(ip, p), bc = net + prefixSize(p) - 1, f = p >= 31 ? net : net + 1, l = p >= 31 ? bc : bc - 1;
      if (l - f > 2048) throw new Error('Network too large (max 2,048 addresses)');
      return Array.from({ length: l - f + 1 }, (_, i) => intToIp(f + i));
    }
    if (s.includes('-')) {
      const [a, b] = s.split('-').map((x) => x.trim()), st = parseIp(a);
      if (st !== null) {
        const en = b.includes('.') ? parseIp(b) : parseIp(a.split('.').slice(0, 3).join('.') + '.' + b);
        if (en === null || en < st) throw new Error('Invalid range');
        if (en - st > 2048) throw new Error('Range too large (max 2,048 addresses)');
        return Array.from({ length: en - st + 1 }, (_, i) => intToIp(st + i));
      }
    }
    return [s];
  }
  function parsePorts(s) {
    const set = new Set();
    s.split(',').forEach((part) => {
      const [a, b] = part.trim().split('-').map((x) => parseInt(x, 10));
      if (isNaN(a)) return;
      for (let p = Math.max(1, a); p <= Math.min(65535, isNaN(b) ? a : b); p++) set.add(p);
    });
    return [...set].sort((x, y) => x - y);
  }
  document.querySelectorAll('[data-preset]').forEach((b) => b.addEventListener('click', () => {
    $('scan-ports').value = b.dataset.preset === 'web' ? '80,443,8080,8443' : '53,88,135,389,445,636,3268';
    $('scan-form').requestSubmit();
  }));
  onSubmit('scan-form', async () => {
    const out = $('scan-out');
    let targets, ports;
    try {
      if (!$('scan-target').value.trim()) throw new Error('Enter a target');
      targets = parseTargets($('scan-target').value);
      ports = parsePorts($('scan-ports').value || '22,80,443');
      if (!ports.length) throw new Error('Invalid ports');
    } catch (e) { out.innerHTML = errBox(e.message); return; }
    if (targets.length * ports.length > 20000 && !confirm(`${(targets.length * ports.length).toLocaleString('en-GB')} connections can take several minutes. Continue?`)) return;
    const showClosed = ports.length <= 30;
    out.innerHTML = targets.map((t, i) => `<div class="scan-target"><h3>${esc(t)} <span class="sc" id="sc-${i}">…</span></h3><div class="chips" id="sr-${i}"></div></div>`).join('');
    const tasks = [];
    targets.forEach((t, i) => { for (let k = 0; k < ports.length; k += 50) tasks.push({ t, i, ports: ports.slice(k, k + 50) }); });
    scanStopped = false;
    $('scan-stop').hidden = false;
    const open = targets.map(() => 0), done = targets.map(() => 0);
    await Promise.all(Array.from({ length: Math.min(6, tasks.length) }, async () => {
      while (tasks.length && !scanStopped) {
        const task = tasks.shift();
        const box = $('sr-' + task.i);
        try {
          const d = await api({ a: 'tools', action: 'port_scan', target: task.t, ports: task.ports.join(',') });
          if (d.error) { box.insertAdjacentHTML('beforeend', `<span class="chip">${esc(d.error)}</span>`); continue; }
          let html = '';
          for (const p of Object.keys(d)) {
            if (d[p].status === 'open') { open[task.i]++; html += `<span class="chip open">${p} · ${d[p].ms} ms</span>`; }
            else if (showClosed) html += `<span class="chip">${p}</span>`;
          }
          box.insertAdjacentHTML('beforeend', html);
        } catch (e) { box.insertAdjacentHTML('beforeend', `<span class="chip">${esc(e.message)}</span>`); }
        done[task.i] += task.ports.length;
        $('sc-' + task.i).textContent = `${open[task.i]} open of ${done[task.i]}/${ports.length}`;
      }
    }));
    $('scan-stop').hidden = true;
    if (scanStopped) { out.insertAdjacentHTML('afterbegin', '<p class="small warn-t">The scan was stopped.</p>'); toast('Port scan stopped', 'warn'); }
  });
  let scanStopped = false;
  $('scan-stop').addEventListener('click', () => { scanStopped = true; });

  // Ping
  onSubmit('ping-form', async () => {
    const target = $('ping-target').value.trim(), count = $('ping-count').value, out = $('ping-out');
    if (!target) return;
    out.innerHTML = `<p class="small muted">Pinging ${esc(target)} …</p>`;
    try {
      const d = await api({ a: 'tools', action: 'ping', target, count });
      if (d.error) { out.innerHTML = errBox(d.error); return; }
      showPing(out, d, d.raw);
    } catch (e) { out.innerHTML = errBox(e.message); }
  });
  function showPing(out, d, raw) {
    const lc = d.loss === 0 ? 'ok-t' : d.loss < 100 ? 'warn-t' : 'err-t';
    out.innerHTML = kv([
      ['Packet loss', `${d.loss} % (${d.received}/${d.sent})`, lc],
      ['Min / avg / max', `${d.min ?? '–'} / ${d.avg ?? '–'} / ${d.max ?? '–'} ms`],
      ['Jitter', `${d.jitter} ms`],
    ]) + '<canvas class="ping-chart"></canvas><details><summary>Raw output</summary><pre class="pre mt"></pre></details>';
    out.querySelector('pre').textContent = raw || '';
    drawPing(out.querySelector('canvas'), d.seq || []);
  }
  function drawPing(c, seq) {
    if (!c || !seq.length) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = c.clientWidth * dpr; c.height = c.clientHeight * dpr;
    const ctx = c.getContext('2d'), max = Math.max(...seq.filter((v) => v !== null), 1), w = c.width / seq.length;
    seq.forEach((v, i) => {
      if (v === null) { ctx.fillStyle = css('--dn'); ctx.globalAlpha = 0.5; ctx.fillRect(i * w + 1, 0, Math.max(1, w - 2), c.height); ctx.globalAlpha = 1; return; }
      const h = Math.max(2 * dpr, (v / max) * (c.height - 4 * dpr));
      ctx.fillStyle = css('--blue'); ctx.fillRect(i * w + 1, c.height - h, Math.max(1, w - 2), h);
    });
  }

  // Ping og traceroute via agent: bestill, og spør til maskinen har svart (agent_diag.php)
  if ($('nt-form')) {
    const from = $('nt-from'), note = $('nt-note'), out = $('nt-out');
    let shown = '', timer = 0, seqNo = 0;
    const KIND = { ping: 'Ping', trace: 'Traceroute' };
    const keep = (v) => { try { if (v !== undefined) localStorage.setItem('lp.ntFrom', v); return localStorage.getItem('lp.ntFrom') || ''; } catch { return ''; } };
    const flag = (cc) => (/^[A-Z]{2}$/.test(cc || '') ? String.fromCodePoint(...[...cc].map((x) => 127397 + x.charCodeAt(0))) + ' ' : '');
    const best = (h) => (h.ms.length ? Math.min(...h.ms) : null);
    const msTxt = (v) => (v === null ? '–' : v < 1 ? '<1 ms' : `${v < 10 ? Math.round(v * 10) / 10 : Math.round(v)} ms`);

    async function loadFrom() {
      const d = await api({ a: 'diag' }).catch((e) => ({ error: e.message }));
      if (d.error) { note.innerHTML = d.error === 'Admin login required' ? 'You have been logged out. <a href="admin.php">Log in</a> and come back here.' : esc(d.error); return; }
      const want = new URLSearchParams(location.search).get('from') || from.value || keep();
      from.innerHTML = d.agents.length ? d.agents.map((a) => `<option value="${esc(a.id)}"${a.why ? ' disabled' : ''}>${esc(a.name)}${a.why ? ` – ${esc(a.why)}` : ''}</option>`).join('') : '<option value="">No agents yet</option>';
      const ok = d.agents.filter((a) => !a.why);
      from.value = ok.some((a) => a.id === want) ? want : ok[0]?.id || '';
      $('nt-run').disabled = !ok.length;
      if (!ok.length) note.textContent = d.agents.length ? 'No machine can run tests right now. The reason is shown in the list.' : 'Add an agent under Security → Agents first.';
      else load();
    }
    function trace(t) {
      // Mange tause ledd på slutten blir én linje
      const hops = t.trace.hops.slice(); let tail = 0;
      while (hops.length && !hops.at(-1).ip.length) { hops.pop(); tail++; }
      if (tail && tail < 3) { hops.push(...t.trace.hops.slice(-tail)); tail = 0; }
      const max = Math.max(1, ...t.trace.hops.map((h) => best(h) ?? 0)), last = t.trace.hops.at(-1);
      const end = t.busy ? '' : t.trace.reached ? `<p class="small"><b class="ok-t">Reached</b> in ${last.n} hop${last.n > 1 ? 's' : ''}${best(last) !== null ? `, ${msTxt(best(last))}` : ''}.</p>`
        : `<p class="small"><b class="warn-t">The destination did not answer.</b> ${last.note ? `${esc(last.note)}, says ${esc(last.ip[0] || 'an unknown address')}.` : 'The path may still work: many firewalls drop traceroute. Try ping as well.'}</p>`;
      return `${end}<ol class="nt-hops">${hops.map((h) => `<li${h.ip.length ? '' : ' class="q"'}><span class="nr">${h.n}</span><span class="ad"><span class="mono">${h.ip.length ? h.ip.map(esc).join('<br>') : 'no answer'}</span>${h.net || h.cc ? `<small class="muted">${flag(h.cc)}${esc(h.net || '')}</small>` : ''}${h.note ? `<small class="err-t">${esc(h.note)}</small>` : h.ip.length && h.lost ? `<small class="muted">${h.lost} without an answer</small>` : ''}</span><b>${h.ip.length ? msTxt(best(h)) : ''}</b><svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true"><rect width="${((best(h) ?? 0) * 100 / max).toFixed(1)}" height="4"/></svg></li>`).join('')}${tail ? `<li class="q"><span class="nr">${hops.length + 1}</span><span>no answer from here on (${tail} hops tried)</span></li>` : ''}</ol>`;
    }
    function show(t, d) {
      shown = t.id;
      const nm = from.selectedOptions[0]?.textContent || '';
      const head = `<h3>${KIND[t.kind]} to <span class="mono">${esc(t.target)}</span> <span class="muted small">from ${esc(nm)} · ${new Date(t.t * 1000).toLocaleString('nb-NO', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}</span></h3>`;
      const body = document.createElement('div');
      if (t.kind === 'ping' && t.ping) showPing(body, t.ping, t.raw);
      else if (t.kind === 'trace' && t.trace.hops.length) { body.innerHTML = trace(t) + '<details><summary>Raw output</summary><pre class="pre mt"></pre></details>'; body.querySelector('pre').textContent = t.raw; }
      else if (t.raw && !t.busy) body.innerHTML = errBox(t.raw);
      const open = out.querySelector('details')?.open;
      out.innerHTML = head; out.append(body);
      if (open && body.querySelector('details')) body.querySelector('details').open = true;
      if (t.kind === 'ping' && t.ping) drawPing(body.querySelector('canvas'), t.ping.seq || []);   // bredden er kjent først nå
      note.innerHTML = t.busy ? `<span class="dot wn pulse"></span> ${t.state === 'running' ? 'Running …' : d.live ? 'Sending the test …' : `Waiting for the machine to pick up the test. The first one takes up to ${d.win ? 'two minutes' : d.pull ? 'a minute and a half' : 'a minute'}; the next ones start right away.`}` : d.live ? 'Connected: the next test from this machine starts right away.' : '';
    }
    async function load(id) {
      clearTimeout(timer); const me = ++seqNo, ag = from.value; if (!ag) return;
      const d = await api({ a: 'diag', id: ag }).catch((e) => ({ error: e.message }));
      if (me !== seqNo) return;   // en annen maskin eller test er valgt i mellomtiden
      if (d.error) { note.textContent = d.error; if (id) timer = setTimeout(() => load(id), 4000); return; }
      const t = d.tests.find((x) => x.id === (id || shown)) || d.tests[0], busyT = d.tests.find((x) => x.busy);
      if (t) show(t, d); else { out.innerHTML = ''; note.textContent = ''; }
      $('nt-run').disabled = !!busyT;
      const old = d.tests.filter((x) => x.id !== t?.id && !x.busy);
      $('nt-old').innerHTML = old.length ? `<details class="nt-prev"${$('nt-old').querySelector('details')?.open ? ' open' : ''}><summary>Earlier tests (${old.length})</summary>${old.map((x) => `<button type="button" class="ghost" data-t="${x.id}"><span>${KIND[x.kind]} <span class="mono">${esc(x.target)}</span></span><small class="muted">${x.state === 'failed' ? 'failed' : x.ping ? `${x.ping.loss} % loss${x.ping.avg !== null ? `, ${msTxt(x.ping.avg)}` : ''}` : x.trace?.reached ? `${x.trace.hops.length} hops` : 'not reached'} · ${new Date(x.t * 1000).toLocaleString('nb-NO', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}</small></button>`).join('')}</details>` : '';
      if (busyT && !$('nt-form').closest('[hidden]') && !$('v-tools').hidden) timer = setTimeout(() => load(busyT.id), 1500);
    }
    $('nt-old').addEventListener('click', (e) => { const b = e.target.closest('[data-t]'); if (b) { load(b.dataset.t); out.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } });
    from.addEventListener('change', () => { keep(from.value); shown = ''; out.innerHTML = ''; $('nt-old').innerHTML = ''; load(); });
    $('nt-kind').addEventListener('change', () => { $('nt-count-l').hidden = $('nt-kind').value !== 'ping'; });
    onSubmit('nt-form', async () => {
      const r = await api({ a: 'diag' }, { method: 'POST', body: JSON.stringify({ id: from.value, kind: $('nt-kind').value, target: $('nt-target').value.trim(), count: +$('nt-count').value, csrf: CFG.csrf }) }).catch((e) => ({ error: e.message }));
      if (r.error) { note.textContent = ''; out.innerHTML = errBox(r.error); return; }
      keep(from.value); await load(r.test);
    });
    // Hent maskinene først når verktøyet åpnes
    let ready = false;
    new MutationObserver(() => open()).observe($('nt-form').closest('[data-pane]'), { attributes: true, attributeFilter: ['hidden'] });
    if ($('ping-agent-wrap')) new MutationObserver(() => open()).observe($('ping-agent-wrap'), { attributes: true, attributeFilter: ['hidden'] });
    new MutationObserver(() => open()).observe($('v-tools'), { attributes: true, attributeFilter: ['hidden'] });
    function open() { if ($('nt-form').closest('[hidden]')) return; if (!ready) { ready = true; loadFrom(); } else load(); }
    open();
  }

  // DNS – svaret vises som ren tekst (TXT-poster styres av andre)
  onSubmit('dns-form', async () => {
    const domain = $('dns-domain').value.trim(), out = $('dns-out');
    if (!domain) return;
    out.textContent = 'Looking up …';
    try {
      const d = await api({ a: 'tools', action: 'dns', domain, type: $('dns-type').value, server: $('dns-server').value.trim() });
      out.textContent = d.error ? 'Error: ' + d.error : d.output || 'No answer.';
    } catch (e) { out.textContent = 'Error: ' + e.message; }
  });

  // E-postsjekk
  const CK = { ok: ['check', 'ok-t'], warn: ['warn', 'warn-t'], error: ['x', 'err-t'], info: ['info', 'mut-t'] };
  onSubmit('mail-form', async () => {
    const domain = $('mail-domain').value.trim(), out = $('mail-out');
    if (!domain) return;
    out.innerHTML = `<p class="small muted">Checking ${esc(domain)} …</p>`;
    try {
      const d = await api({ a: 'tools', action: 'mail', domain, selectors: $('mail-sel').value.trim() });
      if (d.error) { out.innerHTML = errBox(d.error); return; }
      const n = { ok: 0, warn: 0, error: 0 };
      d.checks.forEach((c) => { if (c.level in n) n[c.level]++; });
      const pre = (arr) => arr.length ? arr.map((r) => `<pre class="pre">${esc(r)}</pre>`).join('') : '<p class="small muted">None</p>';
      let html = `<div><span class="tag new">${n.ok} OK</span><span class="tag warn">${n.warn} warnings</span><span class="tag gone">${n.error} errors</span></div>
        <div class="checks">${d.checks.map((c) => `<div class="ck"><span class="${CK[c.level][1]}">${icon(CK[c.level][0])}</span><span class="area">${esc(c.area)}</span><span>${esc(c.text)}</span></div>`).join('')}</div>`;
      html += '<h3>MX</h3>' + (d.mx.length ? `<div class="tablewrap"><table class="list compact"><tbody>${d.mx.map((m) => `<tr><td class="n">${esc(m.pri)}</td><td class="mono">${esc(m.target || '.')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">None</p>');
      html += `<h3>SPF${d.spf.lookups !== null ? ` <span class="sc">${d.spf.lookups} lookups</span>` : ''}</h3>` + pre(d.spf.records);
      if (d.spf.includes.length) html += `<p class="small muted">Followed: <span class="mono">${esc(d.spf.includes.join(', '))}</span></p>`;
      html += '<h3>DMARC</h3>' + pre(d.dmarc.records);
      html += '<h3>DKIM</h3>' + (d.dkim.length
        ? `<div class="tablewrap"><table class="list compact"><thead><tr><th>Selector</th><th>Key</th><th>Record</th></tr></thead><tbody>${d.dkim.map((k) => `<tr><td class="mono">${esc(k.selector)}</td><td class="nowrap">${esc(k.key || '?')}</td><td class="mono small">${esc(k.record)}</td></tr>`).join('')}</tbody></table></div>`
        : '<p class="small muted">No keys on the common selectors. The selector is in <code>s=</code> in the <code>DKIM-Signature</code> header of an e-mail from the domain.</p>');
      out.innerHTML = html;
    } catch (e) { out.innerHTML = errBox(e.message); }
  });

  // SSL – ett mål
  onSubmit('ssl-form', async () => {
    const target = $('ssl-target').value.trim(), out = $('ssl-out');
    if (!target) return;
    out.innerHTML = '<p class="small muted">Fetching certificate …</p>';
    try {
      const d = await api({ a: 'tools', action: 'ssl', target });
      if (d.error) { out.innerHTML = errBox(d.error); return; }
      const dl = d.days_left, dc = dl <= 0 ? 'err-t' : dl <= 30 ? 'warn-t' : 'ok-t';
      out.innerHTML = kv([
        ['Days left', String(dl), dc], ['Valid until', esc(d.valid_to)], ['Valid from', esc(d.valid_from)],
        ['Name matches', d.name_match ? 'Yes' : 'No', d.name_match ? 'ok-t' : 'err-t'],
        ['Subject (CN)', esc(d.subject || '–')], ['Issuer', esc(d.issuer) + (d.self_signed ? ' <span class="tag warn">self-signed</span>' : '')],
        ...(d.san?.length ? [[`SAN (${d.san.length})`, `<span class="mono small">${esc(d.san.slice(0, 40).join(', '))}${d.san.length > 40 ? ' …' : ''}</span>`, 'wide']] : []),
      ]);
    } catch (e) { out.innerHTML = errBox(e.message); }
  });

  // SSL-oversikt for alle https-lenker
  let sslItems = [];
  $('sslall-run').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const map = new Map();
    links.forEach((l) => {
      if (!/^https:\/\//i.test(String(l.url || '').trim())) return;
      let u; try { u = new URL(l.url.trim()); } catch { return; }
      const host = u.hostname.replace(/^\[|\]$/g, ''), port = u.port || '443', key = `${host}:${port}`;
      if (!map.has(key)) map.set(key, { host, port, key, links: [], r: null });
      map.get(key).links.push(l);
    });
    sslItems = [...map.values()];
    if (!sslItems.length) { $('sslall-out').innerHTML = '<p class="small muted">No https links.</p>'; return; }
    btn.disabled = true;
    renderSsl();
    const q = [...sslItems];
    await Promise.all(Array.from({ length: Math.min(4, q.length) }, async () => {
      while (q.length) {
        const it = q.shift();
        const v6 = it.host.includes(':');
        const target = it.port === '443' ? it.host : v6 ? `[${it.host}]:${it.port}` : `${it.host}:${it.port}`;
        try { it.r = await api({ a: 'tools', action: 'ssl', target }); } catch (err) { it.r = { error: err.message }; }
        renderSsl();
      }
    }));
    btn.disabled = false;
  });
  function renderSsl() {
    const rank = (x) => (!x.r ? 1e9 : x.r.error ? 1e8 : x.r.days_left);
    const done = sslItems.filter((x) => x.r), ok = done.filter((x) => !x.r.error);
    const exp = ok.filter((x) => x.r.days_left <= 0).length, soon = ok.filter((x) => x.r.days_left > 0 && x.r.days_left <= 30).length;
    $('sslall-sum').innerHTML = `${done.length}/${sslItems.length} checked · <span class="err-t">${exp} expired</span> · <span class="warn-t">${soon} ≤ 30 days</span> · <span class="ok-t">${ok.length - exp - soon} OK</span>${done.length - ok.length ? ` · ${done.length - ok.length} failed` : ''}`;
    const rows = [...sslItems].sort((a, b) => rank(a) - rank(b)).map((x) => {
      const used = x.links.slice(0, 2).map((l) => `${esc(l.client || L('links.group'))} – ${esc(l.title)}`).join('<br>') + (x.links.length > 2 ? `<br><span class="muted">+${x.links.length - 2}</span>` : '');
      if (!x.r) return `<tr><td><span class="badge">…</span></td><td class="mono">${esc(x.key)}</td><td class="small">${used}</td><td></td><td></td><td></td></tr>`;
      if (x.r.error) return `<tr><td><span class="badge">ERROR</span></td><td class="mono">${esc(x.key)}</td><td class="small">${used}</td><td></td><td class="small muted">${esc(x.r.error)}</td><td></td></tr>`;
      const d = x.r.days_left, c = d <= 0 ? 'down' : d <= 30 ? 'warn' : 'up';
      return `<tr><td><span class="badge ${c}">${d}</span></td><td class="mono">${esc(x.key)}</td><td class="small">${used}</td>
        <td>${x.r.name_match ? `<span class="ok-t" title="Navnet stemmer">${icon('check')}</span>` : `<span class="err-t" title="The name does not match">${icon('x')}</span>`}</td>
        <td class="small">${esc(x.r.issuer)}${x.r.self_signed ? ' <span class="tag warn">self-signed</span>' : ''}</td><td class="mono nowrap">${esc(x.r.valid_to)}</td></tr>`;
    }).join('');
    $('sslall-out').innerHTML = `<div class="tablewrap"><table class="list compact"><thead><tr><th>Days</th><th>Host</th><th>Used by</th><th>Name</th><th>Issuer</th><th>Expires</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  // -------------------------------------------------------------
  //  Config-diff (jsdiff ligger lokalt i vendor/)
  // -------------------------------------------------------------
  function prep(text, forti) {
    text = text.replace(/\r\n?/g, '\n');
    if (text && !text.endsWith('\n')) text += '\n';   // manglende siste linjeskift skal ikke gi falsk diff
    if (!forti) return text;
    return text
      .replace(/^#(config-version|conf_file_ver|buildno|global_vdom)=.*$/gim, '#$1=<ignorert>')
      .replace(/^(\s*set uuid )\S+/gim, '$1<uuid>')
      .replace(/(\sENC\s+)\S+/g, '$1<hemmelig>')
      .replace(/(set private-key ")[\s\S]*?(")/g, '$1<hemmelig>$2');
  }
  const lines = (v) => (v === '' ? [] : v.replace(/\n$/, '').split('\n'));
  function runDiff(quiet = false) {
    const out = $('diff-out'), sum = $('diff-sum'), A = $('diff-a').value, B = $('diff-b').value;
    if (!A && !B) { out.innerHTML = ''; sum.innerHTML = ''; return; }
    if (typeof Diff === 'undefined') { out.innerHTML = errBox('The diff library is missing (vendor/diff.min.js).'); return; }
    const forti = $('diff-forti').checked, fold = $('diff-fold').checked;
    const parts = Diff.diffLines(prep(A, forti), prep(B, forti), { ignoreWhitespace: $('diff-ws').checked });
    const rows = [];
    let ln = 1, rn = 1, add = 0, del = 0;
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i], ls = lines(p.value);
      if (!p.added && !p.removed) ls.forEach((t) => rows.push({ k: 's', l: t, r: t, a: ln++, b: rn++ }));
      else if (p.removed && parts[i + 1]?.added) {
        const ad = lines(parts[i + 1].value); del += ls.length; add += ad.length;
        for (let j = 0; j < Math.max(ls.length, ad.length); j++) rows.push({ k: 'm', l: ls[j], r: ad[j], a: j < ls.length ? ln++ : '', b: j < ad.length ? rn++ : '' });
        i++;
      } else if (p.removed) { del += ls.length; ls.forEach((t) => rows.push({ k: 'm', l: t, a: ln++, b: '' })); }
      else { add += ls.length; ls.forEach((t) => rows.push({ k: 'm', r: t, a: '', b: rn++ })); }
    }
    if (!add && !del) { sum.innerHTML = `<span class="ok-t">${icon('check')} No differences</span>`; out.innerHTML = ''; return; }
    sum.innerHTML = `<span class="ok-t">+${add}</span> <span class="err-t">−${del}</span> <span class="muted">lines</span>`;
    const cell = (n, h, c) => `<td class="ln">${n}</td><td class="${c}">${h}</td>`;
    const row = (r) => {
      if (r.k === 's') return `<tr>${cell(r.a, esc(r.l), '')}${cell(r.b, esc(r.r), '')}</tr>`;
      if (r.l === undefined) return `<tr>${cell('', '', 'nil')}${cell(r.b, esc(r.r), 'add')}</tr>`;
      if (r.r === undefined) return `<tr>${cell(r.a, esc(r.l), 'del')}${cell('', '', 'nil')}</tr>`;
      const w = Diff.diffWordsWithSpace(r.l, r.r);
      const left = w.filter((x) => !x.added).map((x) => (x.removed ? `<span class="hd">${esc(x.value)}</span>` : esc(x.value))).join('');
      const right = w.filter((x) => !x.removed).map((x) => (x.added ? `<span class="ha">${esc(x.value)}</span>` : esc(x.value))).join('');
      return `<tr>${cell(r.a, left, 'del')}${cell(r.b, right, 'add')}</tr>`;
    };
    let html = '<table class="difft"><colgroup><col class="ln"><col><col class="ln"><col></colgroup><tbody>';
    if (!fold) html += rows.map(row).join('');
    else {
      for (let i = 0; i < rows.length;) {
        if (rows[i].k !== 's') { html += row(rows[i++]); continue; }
        let j = i; while (j < rows.length && rows[j].k === 's') j++;
        const head = i === 0 ? 0 : 3, tail = j === rows.length ? 0 : 3;
        if (j - i > head + tail + 1) {
          for (let k = i; k < i + head; k++) html += row(rows[k]);
          html += `<tr class="fold"><td colspan="4">⋯ ${j - i - head - tail} unchanged lines ⋯</td></tr>`;
          for (let k = j - tail; k < j; k++) html += row(rows[k]);
        } else for (let k = i; k < j; k++) html += row(rows[k]);
        i = j;
      }
    }
    out.innerHTML = html + '</tbody></table>';
  }
  $('diff-run').addEventListener('click', () => runDiff());
  ['diff-ws', 'diff-forti', 'diff-fold'].forEach((id) => $(id).addEventListener('change', () => runDiff(true)));
  $('diff-swap').addEventListener('click', () => { [$('diff-a').value, $('diff-b').value] = [$('diff-b').value, $('diff-a').value]; runDiff(true); });
  $('diff-clear').addEventListener('click', () => { $('diff-a').value = ''; $('diff-b').value = ''; runDiff(true); });
  $('diff-patch').addEventListener('click', async (e) => {
    if (typeof Diff === 'undefined') return;
    const forti = $('diff-forti').checked;
    const patch = Diff.createTwoFilesPatch('before', 'after', prep($('diff-a').value, forti), prep($('diff-b').value, forti), '', '', { context: 3 });
    flashBtn(e.currentTarget, await copyText(patch), 'Unified diff copied');
  });

  // -------------------------------------------------------------
  //  Brannmurer: live data fra FortiGate via SNMPv3 (a=fgt)
  // -------------------------------------------------------------
  const nf = new Intl.NumberFormat('en-GB');
  function fmtBps(b) {
    if (b == null) return '–';
    const u = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s'];
    let i = 0; while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return `${b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)} ${u[i]}`;
  }
  function fmtUptime(s) {
    if (!s) return '–';
    const d = Math.floor(s / 86400), t = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? `${d} d ${t} h` : t ? `${t} h ${m} min` : `${m} min`;
  }
  // «v7.6.9,build3752,261124 (GA.M)» → «FortiOS 7.6.9 · build 3752»
  function fmtVer(v) {
    const m = /v?(\d+\.\d+\.\d+)(?:,build0*(\d+))?/.exec(v || '');
    return m ? `FortiOS ${m[1]}${m[2] ? ` · build ${m[2]}` : ''}` : (v || '');
  }
  // Serienummer FGT60FTK… → «FortiGate 60F»
  function fmtModel(serial) {
    const m = /^FG(?:T|R)?(\d{2,4}[A-Z]?)/.exec(serial || '') || /^(FGVM)/.exec(serial || '');
    return m ? (m[1] === 'FGVM' ? 'FortiGate-VM' : `FortiGate ${m[1]}`) : '';
  }
  const lvl = (v) => (v == null ? '' : v >= 85 ? 'dn' : v >= 65 ? 'wn' : 'ok');
  function ring(v, label, kind = 'cpu') {
    const p = v == null ? 0 : Math.max(0, Math.min(100, v));
    const g = 'rg' + ++gradSeq;
    return `<div class="ring r-${kind} ${lvl(v)}"><svg viewBox="0 0 100 100" aria-hidden="true">
        <defs><linearGradient id="${g}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" class="rg0"/><stop offset="1" class="rg1"/></linearGradient></defs>
        <circle class="ring-bg" cx="50" cy="50" r="42" pathLength="100"/>
        <circle class="ring-fg" cx="50" cy="50" r="42" pathLength="100" stroke="url(#${g})" stroke-dasharray="${p} 100" transform="rotate(-90 50 50)"/></svg>
      <span class="ring-in"><span class="ring-lbl">${esc(label)}</span><span class="ring-val">${v == null ? '–' : Math.round(p)}<small>%</small></span></span></div>`;
  }
  // Plassering fra data-y (prosent) etter at HTML er satt inn – CSP tillater ikke style="" i markupen
  function placeY(root) { root.querySelectorAll('[data-y]').forEach((e) => { e.style.top = e.dataset.y + '%'; }); }
  function spark(hist) {
    if (!hist || hist.length < 2) return `<div class="fw-spark empty">${esc(L('fgt.traffic'))} – collecting data …</div>`;
    const W = 420, H = 118, max = Math.max(1, ...hist.map((h) => Math.max(h[1], h[2]))) * 1.15;
    const pts = thin(hist, 48);
    const x = (i) => (i / (pts.length - 1)) * W, y = (v) => H - 2 - (v / max) * (H - 8);
    const xy = (k) => pts.map((h, i) => [x(i), y(h[k])]);
    const pIn = smoothPath(xy(1), H - 2), pOut = smoothPath(xy(2), H - 2);
    const last = hist[hist.length - 1], first = hist[0];
    const mins = Math.max(1, Math.round((last[0] - first[0]) / 60));
    const g1 = 'spg' + ++gradSeq, g2 = 'spg' + ++gradSeq;
    // Sluttverdier som piller ved enden av kurvene; høyden settes fra data-y etter innsetting (CSP)
    const yIn = (y(last[1]) / H) * 100, yOut = (y(last[2]) / H) * 100;
    const apart = Math.abs(yIn - yOut) < 34 ? (yIn <= yOut ? [-17, 17] : [17, -17]) : [0, 0];
    const tl = (t) => new Date(t * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => `<span>${esc(tl(first[0] + f * (last[0] - first[0])))}</span>`).join('');
    return `<div class="fw-spark" title="${esc(L('fgt.traffic'))} – last ${mins} min · peak ${fmtBps(max / 1.15)}">
        <div class="sp-plot"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">
          <defs><linearGradient id="${g1}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="sp-g0"/><stop offset="1" class="sp-g1"/></linearGradient>
            <linearGradient id="${g2}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="sp-o0"/><stop offset="1" class="sp-o1"/></linearGradient></defs>
          ${[0.25, 0.5, 0.75].map((f) => `<line class="sp-grid" x1="0" x2="${W}" y1="${(H * f).toFixed(1)}" y2="${(H * f).toFixed(1)}"/>`).join('')}
          <path class="sp-area" fill="url(#${g1})" d="${pIn}L${W},${H}L0,${H}Z"/><path class="sp-area2" fill="url(#${g2})" d="${pOut}L${W},${H}L0,${H}Z"/>
          <path class="sp-in" d="${pIn}"/><path class="sp-out" d="${pOut}"/></svg>
          <span class="sp-end e-in" data-y="${yIn.toFixed(1)}"></span><span class="sp-end e-out" data-y="${yOut.toFixed(1)}"></span>
          <span class="sp-pill p-in" data-y="${Math.max(10, Math.min(90, yIn + apart[0])).toFixed(1)}"><small>In</small>${fmtBps(last[1])}</span>
          <span class="sp-pill p-out" data-y="${Math.max(10, Math.min(90, yOut + apart[1])).toFixed(1)}"><small>Out</small>${fmtBps(last[2])}</span></div>
        <div class="sp-axis">${ticks}</div></div>`;
  }
  function fwCard(d) {
    if (!d.ok) {
      return `<header class="fw-top"><span class="dot down"></span><div class="fw-id"><b>${esc(d.name)}</b><span class="muted small mono">${esc(d.host)}</span></div><span class="tag gone">${esc(L('fgt.offline'))}</span></header>
        <p class="fw-err small">${esc(d.error || '')}</p>`;
    }
    const allSync = d.ha.every((m) => m.sync);
    const ha = d.ha_mode > 1 ? `<span class="fw-tag ${allSync ? 'ok' : 'wn'}" title="${esc(d.ha.map((m) => `${m.name}: ${m.sync ? 'in sync' : 'not in sync'} · CPU ${m.cpu} % · memory ${m.mem} %`).join('\n'))}">HA ${d.ha_mode === 2 ? 'A-A' : 'A-P'} · ${d.ha.length}${allSync ? '' : ' !'}</span>` : '';
    const model = fmtModel(d.serial);
    const tip = [d.sysname && `Hostname: ${d.sysname}`, d.serial && `Serial: ${d.serial}`, d.host].filter(Boolean).join('\n');
    const since = d.uptime ? new Date(Date.now() - d.uptime * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '';
    const slaOf = (n) => (d.sla || []).find((x) => x.if === n);
    // SD-WAN: beste latens blant medlemmene som er oppe
    const slaUp = (d.sla || []).filter((q) => q.up && q.lat != null);
    const sdwan = slaUp.length ? Math.round(Math.min(...slaUp.map((q) => q.lat))) + ' ms' : (d.sla || []).length ? 'down' : '–';
    const vpnTxt = d.vpn_total ? `<span class="dot ${d.vpn_down.length ? 'warn' : 'up'}"></span>${d.vpn_up}/${d.vpn_total} up` : '–';
    const mini = `<div class="fw-mini">
        <div title="${esc(d.vpn_down.length ? 'Down: ' + d.vpn_down.join(', ') : 'All tunnels up')}"><small>IPsec</small><b class="${d.vpn_down.length ? 'wn' : ''}">${vpnTxt}</b></div>
        <div><small>SD-WAN</small><b>${esc(sdwan)}</b></div>
        <div><small>${esc(L('fgt.sessions'))}</small><b>${d.sessions == null ? '–' : nf.format(d.sessions)}</b></div>
      </div>`;
    // Grensesnittene som en kompakt rad med brikker
    const ifs = d.ifs.map((i) => {
      const q = slaOf(i.name), isSl = d.starlink && d.starlink.if === i.name;
      return `<span class="fw-wan${i.up ? '' : ' down'}" title="${esc(q ? `SD-WAN «${q.check}»: ${q.up ? 'up' : 'DOWN'} · ${q.lat ?? '–'} ms · loss ${q.loss ?? '–'} %` : i.name)}">
          <span class="dot ${i.up ? 'up' : 'down'}"></span><b>${esc(i.name)}</b>${i.alias ? `<span class="muted">${esc(i.alias)}</span>` : ''}${isSl ? '<span class="sl-mini">✦</span>' : ''}
          <span class="w-in">↓ ${fmtBps(i.in)}</span><span class="w-out">↑ ${fmtBps(i.out)}</span>${q ? `<span class="if-sla ${slaLvl(q)}">${q.up ? (q.lat != null ? Math.round(q.lat) + ' ms' : 'up') : 'SLA down'}</span>` : ''}</span>`;
    }).join('');
    return `<header class="fw-top">
        <div class="fw-id" title="${esc(tip)}"><div class="fw-name"><b>${esc(model ? model + ' · ' + d.name : d.name)}</b><span class="fw-pill ok">Connected</span>${ha}</div>
          <span class="muted small">${esc([fmtVer(d.version), d.sysname].filter(Boolean).join(' · '))}</span></div>
        <span class="fw-upt" title="${since ? 'Up since ' + esc(since) : ''}">${icon('pulse')} ${esc(fmtUptime(d.uptime))}</span></header>
      <div class="fw-main2">
        <div class="fw-gauges"><div class="fw-rings">${ring(d.cpu, 'CPU', 'cpu')}${ring(d.mem, 'RAM', 'mem')}</div>${mini}</div>
        <div class="fw-traffic"><div class="fw-tl">WAN traffic</div>${spark(d.hist)}</div>
      </div>
      ${ifs ? `<div class="fw-wans">${ifs}</div>` : ''}
      ${fabStrip(d.fab)}
      ${d.starlink ? slStrip(d.starlink, d) : ''}`;
  }
  // FortiSwitch/FortiAP som FortiGate-en styrer: én kompakt rad på kortet
  function fabStrip(f) {
    if (!f || (!f.sw && !f.ap)) return '';
    const chip = (lbl, up, n, ico) => `<span class="fab-chip ${up < n ? 'dn' : ''}" title="${esc(`${lbl}: ${up} of ${n} online`)}">${icon(ico)}<b>${up}<small>/${n}</small></b> ${esc(lbl)}</span>`;
    return `<div class="fw-fab">${f.sw ? chip('FortiSwitch', f.sw_up, f.sw, 'switch') : ''}${f.ap ? chip('FortiAP', f.ap_up, f.ap, 'wifi') : ''}${f.ap ? `<span class="fab-chip muted" title="Wi-Fi clients on the FortiAPs">${nf.format(f.clients)} clients</span>` : ''}${f.err ? `<span class="fab-chip wn" title="${esc(f.err)}">stale</span>` : ''}</div>`;
  }
  const fmtPct = (v, dec = 1) => (v == null ? '–' : (Math.round(v * 10 ** dec) / 10 ** dec).toString() + ' %');
  const slaLvl = (q) => (!q.up ? 'dn' : (q.loss ?? 0) >= 2 || (q.lat ?? 0) > 150 ? 'wn' : 'ok');
  // Starlink-panel nederst på brannmurkortet: status, nøkkeltall, failover og et lite himmelkart
  function slStrip(sl, d) {
    if (!sl.ok) return `<div class="fw-sl lvl-dn"><div class="sl-main"><div class="sl-head"><b>Starlink telemetry</b><span class="sl-pill">No contact</span></div><span class="muted small sl-err">${esc(sl.error || '')}</span></div></div>`;
    const pill = sl.outage ? 'Outage' : sl.cob ? 'Obstructed' : 'Connected';
    const obsPct = sl.obs != null ? sl.obs * 100 : null;
    // Failover: de andre SD-WAN-medlemmene (f.eks. fiber eller 4G) og om de er oppe
    const other = (d?.sla || []).filter((q) => q.if !== sl.if);
    const fo = other.length ? other.slice(0, 2).map((q) => `<span class="sl-chip ${q.up ? '' : 'dn'}">${esc(q.if)} ${q.up ? (q.lat != null ? '· ' + Math.round(q.lat) + ' ms' : 'standby') : 'down'}</span>`).join('') : '<span class="sl-chip muted">none</span>';
    const hw = (sl.hw || '').replace(/^rev(\d)_.*$/i, 'rev $1');
    return `<div class="fw-sl lvl-${esc(sl.level)}" title="${esc(`Starlink ${sl.sw || ''}${sl.hw ? ' · ' + sl.hw : ''}`)}">
        <div class="sl-main">
          <div class="sl-head"><b>Starlink telemetry</b>${hw ? `<span class="muted small">(${esc(hw)})</span>` : ''}<span class="sl-pill">${esc(pill)}</span>${sl.outage ? `<span class="muted small">${esc(sl.outage.cause)}</span>` : ''}</div>
          <div class="sl-chips">
            <span class="sl-chip"><small>Ping</small> ${sl.lat != null ? Math.round(sl.lat) + ' ms' : '–'}</span>
            <span class="sl-chip ${obsPct != null && obsPct >= 1 ? 'wn' : ''}"><small>Obstructed</small> ${fmtPct(obsPct, obsPct != null && obsPct < 1 ? 2 : 1)}</span>
            <span class="sl-chip"><span class="c-in">↓ ${fmtBps(sl.down)}</span> <span class="c-out2">↑ ${fmtBps(sl.up)}</span></span>
            <span class="sl-chip ${sl.gps_ok === false ? 'wn' : ''}"><small>GPS</small> ${sl.gps_sats != null ? sl.gps_sats + ' sats' : '–'}</span>
            <span class="sl-chip sl-fo"><small>Failover</small></span>${fo}
          </div>
          ${(sl.alerts || []).length ? `<div class="sl-alerts">${sl.alerts.map((x) => `<span class="tag warn">${esc(x)}</span>`).join('')}</div>` : ''}
        </div>
        ${sl.map ? `<canvas class="sl-sky" width="200" height="200" data-sky="${esc(sl.map)}" data-n="${sl.map_n || 32}" data-theta="${+sl.map_theta || 80}" data-frame="${+sl.map_frame || 0}" data-az="${sl.az ?? ''}" title="${esc(`Sky map – clear sky ${sl.clear != null ? sl.clear + ' %' : '?'}. Red = obstructed. Click the card for details.`)}"></canvas>` : ''}
      </div>`;
  }
  // ---- UniFi: ett kort per kontroller, én rad per site ----
  const UF_KIND = { gateway: 'Gateway', switch: 'Switch', ap: 'AP', other: 'Device' };
  // Bare stjernemerkede sites/nettverk på forsiden – resten ligger i Fleet
  const pinSet = new Set(CFG.pins || []);
  const moreInFleet = (n, what) => (n ? `<a class="fl-more small" href="#fleet">+ ${n} more ${what}${n > 1 ? 's' : ''} in Fleet →</a>` : '');
  function ufCard(c0) {
    const c = { ...c0, sites: c0.sites.filter((s) => pinSet.has('uf:' + c0.id + ':' + s.id)) };
    const hiddenN = c0.sites.length - c.sites.length;
    const tot = c.sites.reduce((a, s) => a + s.devices, 0), on = c.sites.reduce((a, s) => a + s.online, 0);
    const down = c.sites.reduce((a, s) => a + s.down_n, 0), upd = c.sites.reduce((a, s) => a + s.updates, 0);
    const cl = c.sites.some((s) => s.clients != null) ? c.sites.reduce((a, s) => a + (s.clients || 0), 0) : null;
    let h = '';
    if (c.error) h += `<div class="uf-err">${c.fetched ? 'Not answering – showing data from ' + esc(fmtAgo(c.fetched)) + ' ago' : 'No contact'}: ${esc(c.error)}</div>`;
    else if (c.stale && c.fetched) h += `<div class="uf-err">Data is ${esc(fmtAgo(c.fetched))} old – is linkportal-unifi.timer running?</div>`;
    if (!c.fetched) return h || '<p class="muted small">Waiting for the first read …</p>';
    h += `<div class="uf-kpis">
        <div class="uf-k ${down ? 'bad' : 'ok'}"><b>${on}<small>/${tot}</small></b><span>devices online</span></div>
        <div class="uf-k ${down ? 'bad' : ''}"><b>${down}</b><span>offline</span></div>
        <div class="uf-k"><b>${cl == null ? '–' : cl}</b><span>clients</span></div>
        <div class="uf-k ${upd ? 'warn' : ''}"><b>${upd}</b><span>firmware updates</span></div></div>`;
    h += '<div class="uf-sites uf-fleet">' + c.sites.map((s) => {
      const pct = s.devices ? Math.round((s.online / s.devices) * 100) : 0;
      const kinds = Object.entries(s.kinds).filter(([, n]) => n).map(([k, n]) => `${n} ${UF_KIND[k] || k}${n > 1 && k !== 'switch' ? 's' : n > 1 ? 'es' : ''}`).join(' · ');
      const pctCls = s.down_n ? (pct < 80 ? 'dn' : 'wn') : 'ok';
      return `<button type="button" class="uf-site uf-row-v2${s.down_n ? ' bad' : ''}" data-ufsite="${esc(s.name)}" data-ufsite-id="${esc(s.id)}" title="${esc(kinds)} – click for history and devices">
          <div class="uf-r-top">
            <span class="uf-sn"><span class="dot ${s.down_n ? 'down' : s.devices ? 'up' : ''}"></span>${esc(s.name)}</span>
            <span class="uf-r-right"><span class="uf-pct mono ${pctCls}">${s.devices ? pct + '%' : '–'}</span><span class="uf-st ${s.down_n ? 'dn' : s.devices ? 'ok' : ''}">${s.down_n ? s.down_n + ' offline' : s.devices ? 'Healthy' : 'Empty'}</span></span>
          </div>
          <span class="uf-bar"><i class="${pctCls}" data-pct="${pct}"></i></span>
          <div class="uf-r-sub muted small">
            <span>${esc(kinds || 'No devices')}${s.clients != null ? ` · ${s.clients} clients` : ''}</span>
            ${s.updates ? `<span class="tag warn" title="Devices with a firmware update available">${s.updates} FW upd.</span>` : `<span class="mono">${s.online}/${s.devices} online</span>`}
          </div>
        </button>`
        + (s.down.length ? '<ul class="uf-down">' + s.down.map((d) => `<li><span class="tag gone">${esc(d.state)}</span> ${esc(d.name)} <span class="muted">${esc(d.model)}${d.ip ? ' · ' + esc(d.ip) : ''}</span></li>`).join('') + (s.down_n > s.down.length ? `<li class="muted">+ ${s.down_n - s.down.length} more</li>` : '') + '</ul>' : '');
    }).join('') + '</div>' + moreInFleet(hiddenN, 'site');
    return h;
  }
  let ufBusy = false;
  async function pollUnifi() {
    if (!CFG.unifi || ufBusy || document.hidden) return;
    ufBusy = true;
    try {
      const d = await api({ a: 'unifi' });
      lastUnifiCtrls = d.ctrls || [];
      for (const c of lastUnifiCtrls) {
        const el = document.querySelector(`.w-unifi[data-uc="${CSS.escape(c.id)}"]`);
        if (!el) continue;
        const down = c.sites.reduce((a, s) => a + s.down_n, 0);
        el.classList.remove('loading', 'st-ok', 'st-dn', 'st-wn');
        el.classList.add(c.error || (c.stale && c.fetched) ? 'st-wn' : down ? 'st-dn' : 'st-ok');
        el.querySelector('.uf-age').textContent = `${c.sites.length} site${c.sites.length === 1 ? '' : 's'}${c.fetched ? ' · ' + fmtAgo(c.fetched) + ' ago' : ''}`;
        el.querySelector('.uf-body').innerHTML = ufCard(c);
        el.querySelectorAll('.uf-bar i').forEach((i) => { i.style.width = i.dataset.pct + '%'; });
      }
      if (lastFgtDevs.length) renderVpnMap(lastFgtDevs);
    } catch (e) { /* prøver igjen ved neste runde */ } finally { ufBusy = false; }
  }
  if (CFG.unifi) {
    pollUnifi();
    setInterval(pollUnifi, CFG.unifi.interval * 1000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) pollUnifi(); });
    // Klikk på en site: detaljer med historikk
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-ufsite]');
      if (!b || document.body.classList.contains('dash-edit')) return;
      openUfSite(b.closest('[data-uc]').dataset.uc, b.dataset.ufsiteId, b.dataset.ufsite);
    });
  }

  // ---- UniFi-site: historikk og enheter ----
  const ufDlg = $('uf-dlg');
  let ufCur = null, ufRange = '24h';
  function openUfSite(ctrl, id, name) {
    ufCur = { ctrl, id, name };
    $('uf-range').hidden = false;
    $('uf-name').textContent = name;
    $('uf-sub').textContent = '';
    $('uf-body').innerHTML = '<div class="fw-skel"></div>';
    if (!ufDlg.open) ufDlg.showModal();
    loadUfSite();
  }
  async function loadUfSite() {
    if (!ufCur) return;
    let d;
    try { d = await api({ a: 'unifi_site', ctrl: ufCur.ctrl, site: ufCur.id, range: ufRange }); }
    catch (e) { $('uf-body').innerHTML = errBox('Could not fetch data: ' + e.message); return; }
    const h = d.hist, down = d.devices.filter((x) => x.up === false).length, upd = d.devices.filter((x) => x.upd).length;
    $('uf-name').textContent = d.site;
    $('uf-dot').className = 'dot ' + (down ? 'down' : 'up');
    $('uf-sub').textContent = `UniFi · ${d.ctrl}${d.fetched ? ' · read ' + fmtAgo(d.fetched) + ' ago' : ''}`;
    const bw = $('uf-body').clientWidth - 36, narrow = bw < 860;
    const cw = { w: bw - 26, h: 200 }, hw = { w: narrow ? bw - 26 : (bw - 12) / 2 - 26, h: 170 };
    const has = h.tot.some((v) => v != null);
    const peak = Math.max(0, ...h.clmax.filter((v) => v != null));
    const KIND = { gateway: 'Gateway', switch: 'Switch', ap: 'Access point', other: 'Device' };
    $('uf-body').innerHTML = `
      ${d.error ? `<div class="uf-err">${esc(d.error)}</div>` : ''}
      <div class="fd-kpis uf-kpis5">
        <div><span>Devices online</span><b class="${down ? 'dn' : 'ok'}">${d.devices.length - down} / ${d.devices.length}</b><small>${esc(Object.entries({ gateway: ['gateway', 'gateways'], switch: ['switch', 'switches'], ap: ['AP', 'APs'] }).map(([k, [one, many]]) => { const n = d.devices.filter((x) => x.kind === k).length; return n ? n + ' ' + (n === 1 ? one : many) : ''; }).filter(Boolean).join(' · ') || 'no devices')}</small></div>
        <div><span>Offline</span><b class="${down ? 'dn' : ''}">${down}</b><small>${down ? esc(d.devices.filter((x) => x.up === false).map((x) => x.name).slice(0, 3).join(', ')) : 'all good'}</small></div>
        <div><span>Clients now</span><b>${d.clients == null ? '–' : d.clients}</b><small>connected</small></div>
        <div><span>Most clients</span><b>${has && peak ? peak : '–'}</b><small>in the period</small></div>
        <div><span>Firmware updates</span><b class="${upd ? 'wn' : ''}">${upd}</b><small>${upd ? 'available' : 'up to date'}</small></div>
      </div>
      ${has ? `<div class="fd-charts">
        <div class="fd-wide">${lineChart('Clients', h.t, [{ name: 'Average', cls: 'c-in', v: h.cl }, { name: 'Peak', cls: 'c-s2', v: h.clmax }], 'n', { area: true, range: ufRange, ...cw })}</div>
        ${lineChart('Devices online', h.t, [{ name: 'Total', cls: 'c-s3', v: h.tot }, { name: 'Online', cls: 'c-s2', v: h.up }], 'n', { range: ufRange, ...hw })}
        ${lineChart('Devices offline', h.t, [{ name: 'Offline', cls: 'c-s5', v: h.down }], 'n', { area: true, range: ufRange, ...hw })}
      </div>` : '<p class="muted small">No history yet – a point is saved every 5 minutes.</p>'}
      <h3 class="fd-sec">Devices <a class="btn small ghost uf-mon" href="#" data-ufmon="${esc(d.site)}">Open in Monitor</a></h3>
      <table class="fd-table"><thead><tr><th>Name</th><th>Type</th><th>Model</th><th>IP</th><th>Status</th><th>Firmware</th></tr></thead><tbody>
      ${d.devices.map((x) => `<tr><td><b>${esc(x.name)}</b></td><td class="muted">${esc(KIND[x.kind] || x.kind)}</td><td class="mono small">${esc(x.model)}</td><td class="mono small">${esc(x.ip || '–')}</td>
        <td>${x.up === true ? '<span class="tag new">' + esc(x.state) + '</span>' : x.up === false ? '<span class="tag gone">' + esc(x.state) + '</span>' : '<span class="tag">' + esc(x.state) + '</span>'}</td>
        <td class="mono small">${esc(x.fw || '–')}${x.upd ? ' <span class="tag warn">update</span>' : ''}</td></tr>`).join('')}
      </tbody></table>`;
  }
  if (ufDlg) {
    $('uf-close').addEventListener('click', () => ufDlg.close());
    ufDlg.addEventListener('close', () => { ufCur = null; });
    ufDlg.addEventListener('click', (e) => { if (e.target === ufDlg) ufDlg.close(); });
    $('uf-range').addEventListener('click', (e) => {
      const r = e.target.closest('[data-r]')?.dataset.r;
      if (!r || r === ufRange) return;
      ufRange = r;
      $('uf-range').querySelectorAll('[data-r]').forEach((x) => x.classList.toggle('on', x.dataset.r === r));
      loadUfSite();
    });
    ufDlg.addEventListener('mousemove', chartHover);
    ufDlg.addEventListener('mouseleave', chartLeave);
    // «Open in Monitor»: lukk og filtrer Monitor på siten
    ufDlg.addEventListener('click', (e) => {
      const a = e.target.closest('[data-ufmon]');
      if (!a) return;
      e.preventDefault();
      ufDlg.close();
      setView('monitor');
      const q = $('mon-q');
      if (q) { q.value = a.dataset.ufmon; monQ = a.dataset.ufmon; }
      setTimeout(() => { if (monData.length) paintMonitor(); }, 50);
    });
  }

  // ---- Cisco Meraki: ett kort per konto, én rad per nettverk (med org-navn ved flere orgs) ----
  function mkCard(a) {
    const allNets = a.networks || [], nets = allNets.filter((n) => pinSet.has('mk:' + a.id + ':' + n.id)), hiddenN = allNets.length - nets.length;
    const tot = nets.reduce((s, n) => s + n.devices, 0), on = nets.reduce((s, n) => s + n.online, 0);
    const down = nets.reduce((s, n) => s + n.down_n, 0), alert = nets.reduce((s, n) => s + n.alerting, 0);
    let h = '';
    if (a.error) h += `<div class="uf-err">${a.fetched ? 'Not answering – showing data from ' + esc(fmtAgo(a.fetched)) + ' ago' : 'No contact'}: ${esc(a.error)}</div>`;
    else if (a.stale && a.fetched) h += `<div class="uf-err">Data is ${esc(fmtAgo(a.fetched))} old – is linkportal-meraki.timer running?</div>`;
    if (!a.fetched) return h || '<p class="muted small">Waiting for the first read …</p>';
    h += `<div class="uf-kpis">
        <div class="uf-k ${down ? 'bad' : 'ok'}"><b>${on}<small>/${tot}</small></b><span>devices online</span></div>
        <div class="uf-k ${down ? 'bad' : ''}"><b>${down}</b><span>offline</span></div>
        <div class="uf-k ${alert ? 'warn' : ''}"><b>${alert}</b><span>alerting</span></div>
        <div class="uf-k"><b>${a.orgs || 0}</b><span>org${a.orgs === 1 ? '' : 's'}</span></div></div>`;
    h += '<div class="uf-sites uf-fleet">' + nets.map((n) => {
      const pct = n.devices ? Math.round((n.online / n.devices) * 100) : 0;
      const kinds = Object.entries(n.kinds).filter(([, c]) => c).map(([k, c]) => `${c} ${UF_KIND[k] || k}${c > 1 && k !== 'switch' ? 's' : c > 1 ? 'es' : ''}`).join(' · ');
      const pctCls = n.down_n ? (pct < 80 ? 'dn' : 'wn') : n.alerting ? 'wn' : 'ok';
      const uls = (n.uplinks || []).map((u) => `<span class="tag ${u.status === 'failed' ? 'gone' : u.status === 'active' ? 'new' : ''}">${esc(u.if)} ${esc(u.status)}</span>`).join(' ');
      return `<button type="button" class="uf-site uf-row-v2${n.down_n ? ' bad' : ''}" data-mknet="${esc(n.id)}" data-mkname="${esc(n.name)}" title="${esc(kinds)} – click for devices and uplinks">
          <div class="uf-r-top">
            <span class="uf-sn"><span class="dot ${n.down_n ? 'down' : n.alerting ? 'warn' : n.devices ? 'up' : ''}"></span>${esc(n.name)}</span>
            <span class="uf-r-right"><span class="uf-pct mono ${pctCls}">${n.devices ? pct + '%' : '–'}</span><span class="uf-st ${n.down_n ? 'dn' : n.alerting ? 'wn' : n.devices ? 'ok' : ''}">${n.down_n ? n.down_n + ' offline' : n.alerting ? n.alerting + ' alerting' : n.devices ? 'Healthy' : 'Empty'}</span></span>
          </div>
          <span class="uf-bar"><i class="${pctCls}" data-pct="${pct}"></i></span>
          <div class="uf-r-sub muted small">
            <span>${esc(kinds || 'No devices')}${uls ? ' ' + uls : ''}</span>
            ${n.updates ? `<span class="tag warn" title="Firmware out of sync">${n.updates} FW</span>` : `<span class="mono">${n.online}/${n.devices} online</span>`}
          </div>
        </button>`
        + (n.down.length ? '<ul class="uf-down">' + n.down.map((d) => `<li><span class="tag ${d.state === 'Alerting' ? 'warn' : 'gone'}">${esc(d.state)}</span> ${esc(d.name)} <span class="muted">${esc(d.model)}${d.ip ? ' · ' + esc(d.ip) : ''}</span></li>`).join('') + '</ul>' : '');
    }).join('') + '</div>' + moreInFleet(hiddenN, 'network');
    return h;
  }
  let mkBusy = false;
  async function pollMeraki() {
    if (!CFG.meraki || mkBusy || document.hidden) return;
    mkBusy = true;
    try {
      const d = await api({ a: 'meraki' });
      for (const a of d.accts || []) {
        const el = document.querySelector(`.w-meraki[data-mk="${CSS.escape(a.id)}"]`);
        if (!el) continue;
        const down = (a.networks || []).reduce((s, n) => s + n.down_n, 0);
        const alert = (a.networks || []).reduce((s, n) => s + n.alerting, 0);
        el.classList.remove('loading', 'st-ok', 'st-dn', 'st-wn');
        el.classList.add(a.error || (a.stale && a.fetched) ? 'st-wn' : down ? 'st-dn' : alert ? 'st-wn' : 'st-ok');
        el.querySelector('.mk-age').textContent = `${(a.networks || []).length} network${(a.networks || []).length === 1 ? '' : 's'}${a.fetched ? ' · ' + fmtAgo(a.fetched) + ' ago' : ''}`;
        el.querySelector('.mk-body').innerHTML = mkCard(a);
        el.querySelectorAll('.uf-bar i').forEach((i) => { i.style.width = i.dataset.pct + '%'; });
      }
    } catch (e) { /* prøver igjen ved neste runde */ } finally { mkBusy = false; }
  }
  async function openMkNet(acct, netId, name) {
    if (!ufDlg) return;
    ufCur = null;
    $('uf-range').hidden = true;
    $('uf-name').textContent = name;
    $('uf-sub').textContent = '';
    $('uf-body').innerHTML = '<div class="fw-skel"></div>';
    if (!ufDlg.open) ufDlg.showModal();
    let d;
    try { d = await api({ a: 'meraki_net', acct, net: netId }); }
    catch (e) { $('uf-body').innerHTML = errBox('Could not fetch Meraki network: ' + e.message); return; }
    const on = d.devices.filter((x) => x.up === true).length;
    const down = d.devices.filter((x) => x.up === false).length;
    const alert = d.devices.filter((x) => x.raw_state === 'alerting').length;
    const upd = d.devices.filter((x) => x.upd).length;
    $('uf-name').textContent = d.network;
    $('uf-dot').className = 'dot ' + (down ? 'down' : alert ? 'warn' : on ? 'up' : '');
    $('uf-sub').textContent = `Meraki · ${d.org} (${d.acct})${d.fetched ? ' · read ' + fmtAgo(d.fetched) + ' ago' : ''}`;
    const KIND = { gateway: 'Gateway', switch: 'Switch', ap: 'Access point', other: 'Device' };
    $('uf-body').innerHTML = `
      ${d.error ? `<div class="uf-err">${esc(d.error)}</div>` : ''}
      <div class="fd-kpis">
        <div><span>Devices online</span><b class="${down || on < d.devices.length ? 'dn' : 'ok'}">${on} / ${d.devices.length}</b><small>${esc(d.org)}</small></div>
        <div><span>Offline</span><b class="${down ? 'dn' : ''}">${down}</b><small>${down ? esc(d.devices.filter((x) => x.up === false).map((x) => x.name).slice(0, 3).join(', ')) : 'all good'}</small></div>
        <div><span>Alerting</span><b class="${alert ? 'wn' : ''}">${alert}</b><small>${alert ? 'check dashboard' : 'none'}</small></div>
        <div><span>Firmware</span><b class="${upd ? 'wn' : ''}">${upd}</b><small>${upd ? 'out of sync' : 'up to date'}</small></div>
      </div>
      <h3 class="fd-sec">Devices <a class="btn small ghost uf-mon" href="#" data-ufmon="${esc(d.network)}">Open in Monitor</a></h3>
      <table class="fd-table"><thead><tr><th>Name</th><th>Type</th><th>Model / Serial</th><th>IP</th><th>Status</th><th>Firmware / Uplinks</th></tr></thead><tbody>
      ${d.devices.map((x) => `<tr><td><b>${esc(x.name)}</b></td><td class="muted">${esc(KIND[x.kind] || x.kind)}</td><td class="mono small">${esc(x.model)}<div class="muted">${esc(x.serial)}</div></td><td class="mono small">${esc(x.ip || '–')}${x.pub_ip && x.pub_ip !== x.ip ? '<div class="muted">' + esc(x.pub_ip) + '</div>' : ''}</td>
        <td>${x.raw_state === 'alerting' ? '<span class="tag warn">Alerting</span>' : x.up === true ? '<span class="tag new">' + esc(x.state) + '</span>' : x.up === false ? '<span class="tag gone">' + esc(x.state) + '</span>' : '<span class="tag">' + esc(x.state) + '</span>'}</td>
        <td class="mono small">${esc(x.fw || '–')}${x.upd ? ' <span class="tag warn">out of sync</span>' : ''}${(x.uplinks || []).length ? '<div>' + x.uplinks.map((u) => `<span class="tag ${u.status === 'failed' ? 'gone' : u.status === 'active' ? 'new' : ''}">${esc(u.if)}: ${esc(u.status)}${u.ip ? ' (' + esc(u.ip) + ')' : ''}</span>`).join(' ') + '</div>' : ''}</td></tr>`).join('')}
      </tbody></table>`;
  }
  if (CFG.meraki) {
    pollMeraki();
    setInterval(pollMeraki, CFG.meraki.interval * 1000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) pollMeraki(); });
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-mknet]');
      if (!b || document.body.classList.contains('dash-edit')) return;
      openMkNet(b.closest('[data-mk]').dataset.mk, b.dataset.mknet, b.dataset.mkname);
    });
  }

  function findUnifiSite(siteName, fwName) {
    const sites = [];
    (lastUnifiCtrls || []).forEach((c) => (c.sites || []).forEach((s) => sites.push(s)));
    if (!sites.length) return null;
    const sKey = (siteName || '').trim().toLowerCase();
    if (sKey) {
      const exact = sites.find((s) => (s.name || '').trim().toLowerCase() === sKey);
      if (exact) return exact;
    }
    const fKey = (fwName || '').trim().toLowerCase();
    if (fKey) {
      const match = sites.find((s) => {
        const sn = (s.name || '').trim().toLowerCase();
        return sn && (fKey === sn || fKey.includes(sn) || sn.includes(fKey));
      });
      if (match) return match;
    }
    return null;
  }

  function renderVpnMap(devs) {
    const card = $('w-vpn'), bodyEl = $('vpn-body'), sum = $('vpn-sum');
    const topPill = $('top-vpn-pill'), railPill = $('rail-vpn-pill'), railDot = $('rail-vpn-dot'), railTxt = $('rail-vpn-txt');
    const allHubs = (devs || []).filter((d) => d && d.ok && d.vpn && Object.keys(d.vpn).length > 0);
    if (!allHubs.length) {
      if (card) { const was = card.hidden; card.hidden = true; if (bodyEl) bodyEl.innerHTML = ''; if (!was) Dash.apply(); }
      if (topPill) topPill.hidden = true;
      if (railPill) railPill.hidden = true;
      return;
    }
    let total = 0, up = 0;
    allHubs.forEach((h) => Object.values(h.vpn).forEach((v) => { total++; if (v) up++; }));
    const down = total - up;
    if (topPill) {
      topPill.hidden = false;
      topPill.className = 'top-vpn-pill ' + (down ? 'warn' : 'ok');
      topPill.innerHTML = `<span class="dot ${down ? 'warn' : 'up'}"></span>${down ? `${down} VPN Down` : 'All VPNs Up'}`;
      topPill.title = `${up} of ${total} IPsec tunnels up`;
    }
    if (railPill && railDot && railTxt) {
      railPill.hidden = false;
      railDot.className = 'dot ' + (down ? 'warn' : 'up');
      railTxt.textContent = down ? `VPN · ${up}/${total} up (${down} down)` : `VPN · ${up}/${total} tunnels up`;
    }
    if (!card || !bodyEl) return;
    const wasHidden = card.hidden;
    card.hidden = false;

    // Filtrer på valgt site hvis aktivt (match på hub.site / hub.name, ellers peer-navn)
    let hubs = allHubs;
    let sitePeerFilter = '';
    if (activeSite) {
      const sq = activeSite.toLowerCase();
      const matchedHubs = allHubs.filter((h) => ((h.site || '').toLowerCase() === sq) || (h.name || '').toLowerCase().includes(sq));
      if (matchedHubs.length) hubs = matchedHubs;
      else sitePeerFilter = sq;
    }

    const peerMap = new Map();
    hubs.forEach((h) => {
      Object.entries(h.vpn).forEach(([peer, isUp]) => {
        const key = peer.toLowerCase();
        if (!peerMap.has(key)) peerMap.set(key, { name: peer, up: !!isUp, fw: h.id, hubs: [h.name] });
        else {
          const cur = peerMap.get(key);
          if (!isUp) cur.up = false;
          if (!cur.hubs.includes(h.name)) cur.hubs.push(h.name);
        }
      });
    });
    let peers = [...peerMap.values()].sort((a, b) => (a.up === b.up ? a.name.localeCompare(b.name) : (a.up ? 1 : -1)));
    if (sitePeerFilter) {
      const fp = peers.filter((p) => p.name.toLowerCase().includes(sitePeerFilter));
      if (fp.length) peers = fp;
    }

    let visTot = 0, visUp = 0;
    hubs.forEach((h) => Object.values(h.vpn).forEach((v) => { visTot++; if (v) visUp++; }));
    const visDown = visTot - visUp;
    if (sum) sum.textContent = `${visUp} / ${visTot} tunnel${visTot === 1 ? '' : 's'} up${activeSite && hubs.length < allHubs.length ? ' · ' + activeSite : ''}`;

    const hubCards = hubs.map((h) => {
      const hDown = h.vpn_down?.length > 0;
      const primaryWan = (h.ifs || [])[0];
      const sl = h.starlink;
      const wanLine = sl && sl.ok
        ? `Starlink ${sl.lat != null ? Math.round(sl.lat) + ' ms' : ''}${primaryWan ? ' + ' + primaryWan.name : ''}`
        : primaryWan ? `${primaryWan.alias || primaryWan.name}${primaryWan.in != null ? ' · ↓ ' + fmtBps(primaryWan.in) : ''}` : fmtModel(h.serial) || 'FortiGate';
      const slaBest = (h.sla || []).filter((q) => q.up && q.lat != null);
      const latTxt = slaBest.length ? Math.round(Math.min(...slaBest.map((q) => q.lat))) + ' ms SD-WAN' : '';
      const ufSite = findUnifiSite(h.site, h.name);
      const ufLine = ufSite
        ? `<div class="vc-unifi small">${icon('wifi')} ${ufSite.clients != null ? `${nf.format(ufSite.clients)} clients · ` : ''}${ufSite.online}/${ufSite.devices} UniFi${ufSite.down_n ? ` (${ufSite.down_n} off)` : ''}</div>`
        : '';
      const hubTag = h.site ? `${esc(h.site)} · HUB` : 'HUB';
      return `<button type="button" class="vpn-card is-hub ${hDown ? 'down' : 'up'}" data-fw="${esc(h.id)}">
        <div class="vc-top"><span class="vc-name">${icon(sl ? 'dish' : 'site')} ${esc(h.name)}</span><span class="vc-tag">${hubTag}</span><span class="dot ${hDown ? 'warn' : 'up'}"></span></div>
        <div class="vc-meta muted small">${esc(wanLine)}</div>
        ${ufLine}
        <div class="vc-foot mono small"><span>${h.vpn_up}/${h.vpn_total} tunnels</span>${latTxt ? `<span>${esc(latTxt)}</span>` : `<span>${nf.format(h.sessions || 0)} ses</span>`}</div>
      </button>`;
    }).join('');

    const peerCards = peers.map((p) => `<button type="button" class="vpn-card is-peer ${p.up ? 'up' : 'down'}" data-fw="${esc(p.fw)}">
          <div class="vc-top"><span class="vc-name">${icon('vpn')} ${esc(p.name)}</span><span class="vpn-pill ${p.up ? 'up' : 'down'}">${p.up ? 'UP' : 'DOWN'}</span></div>
          <div class="vc-meta muted small">${p.up ? 'Tunnel healthy' : 'Tunnel down'}</div>
          <div class="vc-foot mono small"><span>via ${esc(p.hubs.slice(0, 2).join(', '))}</span></div>
        </button>`).join('');

    const trunkCls = visDown ? 'down' : 'up';
    const trunkLbl = visDown ? `IPsec · ${visDown} down` : `IPsec · ${visUp}/${visTot} up`;
    bodyEl.innerHTML = `<div class="vpn-hero">
      <div class="vpn-hubs">${hubCards}</div>
      <div class="vpn-trunk ${trunkCls}"><span class="vpn-pill ${trunkCls}">${esc(trunkLbl)}</span></div>
      <div class="vpn-peers">${peerCards}</div>
    </div>`;
    if (wasHidden) Dash.apply(); else Dash.pack();
  }
  $('vpn-body')?.addEventListener('click', (e) => {
    const n = e.target.closest('[data-fw]');
    if (n && typeof openFw === 'function') openFw(n.dataset.fw);
  });
  $('vpn-body')?.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[data-fw]')) {
      e.preventDefault();
      if (typeof openFw === 'function') openFw(e.target.dataset.fw);
    }
  });

  // -------------------------------------------------------------
  //  Fleet: alt utstyr fra alle plattformer i én liste. ★ = vises på forsiden.
  // -------------------------------------------------------------
  const FL_KIND = { fortigate: 'FortiGate', unifi: 'UniFi', meraki: 'Meraki', synology: 'Synology', proxmox: 'Proxmox' };
  const FL_RANK = { dn: 0, wn: 1, unknown: 2, ok: 3 };
  let flRows = null, flKind = 'all', flSt = 'all', flQ = '', flTimer = null, flBusy = false;
  async function loadFleet() {
    if (flBusy) return;
    flBusy = true;
    try {
      const d = await api({ a: 'fleet' });
      if (d.error) throw new Error(d.error);
      flRows = d.rows || [];
      paintFleet();
      const dot = $('rail-fleet-dot'); if (dot) dot.hidden = !flRows.some((r) => r.level === 'dn');
    } catch (e) {
      if (!flRows) $('fl-body').innerHTML = `<tr><td colspan="7">${errBox('Could not load Fleet: ' + e.message)}</td></tr>`;
    } finally { flBusy = false; }
  }
  function renderFleet() {
    clearInterval(flTimer);
    loadFleet();
    flTimer = setInterval(() => { if (view === 'fleet' && !document.hidden) loadFleet(); else if (view !== 'fleet') clearInterval(flTimer); }, 30000);
  }
  const flMatch = (r) => {
    if (flKind === 'starlink' ? !r.sl : flKind !== 'all' && r.kind !== flKind) return false;
    if (flSt === 'issues' && r.level === 'ok') return false;
    if (flSt === 'pinned' && !r.pinned) return false;
    if (flQ) {
      const hay = [r.name, r.sub, r.group, r.host, FL_KIND[r.kind], ...r.issues.map((i) => i.t), r.sl ? 'starlink' : ''].join(' ').toLowerCase();
      if (!flQ.split(/\s+/).every((w) => hay.includes(w))) return false;
    }
    return true;
  };
  function paintFleet() {
    if (!flRows) return;
    // KPI-er per plattform (antall og hvor mange med problemer)
    const kinds = Object.keys(FL_KIND).filter((k) => flRows.some((r) => r.kind === k));
    const sl = flRows.filter((r) => r.sl);
    const tile = (key, label, list) => {
      const bad = list.filter((r) => r.level === 'dn').length, warn = list.filter((r) => r.level === 'wn').length;
      return `<button type="button" class="fl-kpi${(flKind === key) ? ' on' : ''}${bad ? ' dn' : warn ? ' wn' : ''}" data-k="${esc(key)}"><b>${list.length}</b><span>${esc(label)}</span><small>${bad ? bad + ' down' : warn ? warn + ' warning' : 'all OK'}</small></button>`;
    };
    $('fl-kpis').innerHTML = kinds.map((k) => tile(k, FL_KIND[k] + (k === 'unifi' ? ' sites' : k === 'meraki' ? ' networks' : ''), flRows.filter((r) => r.kind === k))).join('')
      + (sl.length ? tile('starlink', '✦ Starlink', sl.map((r) => ({ level: r.sl.level }))) : '')
      + `<div class="fl-kpi pin"><b>${flRows.filter((r) => r.pinned).length}</b><span>★ on Overview</span><small>of ${flRows.length}</small></div>`;
    document.querySelectorAll('#fl-kind [data-k]').forEach((b) => { b.hidden = b.dataset.k !== 'all' && !(b.dataset.k === 'starlink' ? sl.length : kinds.includes(b.dataset.k)); b.classList.toggle('on', b.dataset.k === flKind); });
    const rows = flRows.filter(flMatch).sort((a, b) => (FL_RANK[a.level] ?? 2) - (FL_RANK[b.level] ?? 2) || a.kind.localeCompare(b.kind) || a.group.localeCompare(b.group) || a.name.localeCompare(b.name));
    $('fl-count').textContent = `${rows.length} of ${flRows.length}`;
    const lvDot = { ok: 'up', wn: 'warn', dn: 'down', unknown: '' };
    $('fl-body').innerHTML = rows.length ? rows.slice(0, 1000).map((r) => {
      const main = r.issues.find((i) => i.l === 'dn') || r.issues.find((i) => i.l === 'wn') || r.issues[0];
      const more = r.issues.length - (main ? 1 : 0);
      const sec = r.sec ? `<span class="tag sev-${esc(r.sec.sev)}" title="${esc(r.sec.n + ' open security finding' + (r.sec.n > 1 ? 's' : '') + ' – worst: ' + r.sec.sev)}">${icon('shield')} ${r.sec.n}</span>` : '';
      return `<tr class="fl-row lv-${esc(r.level)}" data-pin-id="${esc(r.pin)}" tabindex="0">
        <td class="fl-star"><button type="button" class="fl-pin${r.pinned ? ' on' : ''}" data-pin="${esc(r.pin)}" aria-pressed="${r.pinned}" title="${r.pinned ? 'Shown on the Overview – click to remove' : 'Show on the Overview'}">★</button></td>
        <td><b class="fl-name">${esc(r.name)}</b>${r.sub ? `<div class="muted small">${esc(r.sub)}</div>` : ''}</td>
        <td><span class="tag fl-k-${esc(r.kind)}">${esc(FL_KIND[r.kind] || r.kind)}</span>${r.sl ? ` <span class="tag fl-sl lv-${esc(r.sl.level)}" title="${esc(r.sl.text)}">✦</span>` : ''}</td>
        <td class="small">${esc(r.group || '–')}${r.host ? `<div class="muted mono small">${esc(r.host)}</div>` : ''}</td>
        <td><span class="dot ${lvDot[r.level] || ''}"></span> ${main ? `<span class="small ${main.l === 'dn' ? 'bad' : main.l === 'wn' ? 'warn-t' : 'muted'}">${esc(main.t)}</span>${more > 0 ? ` <span class="muted small" title="${esc(r.issues.map((i) => i.t).join('\n'))}">+${more}</span>` : ''}` : `<span class="small muted">${r.level === 'unknown' ? 'No data yet' : 'OK'}</span>`} ${sec}</td>
        <td><span class="fl-m">${r.metrics.map((m) => `<span><small>${esc(m.l)}</small> ${esc(m.v)}</span>`).join('')}${r.sl ? `<span class="lv-${esc(r.sl.level)}">${esc(r.sl.text)}</span>` : ''}</span></td>
        <td class="r small muted">${esc(fmtAgo(r.ts))}</td></tr>`;
    }).join('') : '<tr><td colspan="7" class="muted small">Nothing matches the filter.</td></tr>';
  }
  function openFleetItem(r) {
    const o = r.open || {};
    if (o.t === 'fgt') openFw(o.id);
    else if (o.t === 'uf') openUfSite(o.ctrl, o.site, o.name);
    else if (o.t === 'mk') openMkNet(o.acct, o.net, o.name);
    else if (o.t === 'snmp') openSh(o.id);
  }
  $('fl-q')?.addEventListener('input', (e) => { flQ = e.target.value.trim().toLowerCase(); paintFleet(); });
  $('fl-kind')?.addEventListener('click', (e) => { const b = e.target.closest('[data-k]'); if (!b) return; flKind = b.dataset.k; paintFleet(); });
  $('fl-st')?.addEventListener('click', (e) => { const b = e.target.closest('[data-s]'); if (!b) return; flSt = b.dataset.s; segSet('fl-st', 's', flSt); paintFleet(); });
  $('fl-kpis')?.addEventListener('click', (e) => { const b = e.target.closest('[data-k]'); if (!b) return; flKind = flKind === b.dataset.k ? 'all' : b.dataset.k; paintFleet(); });
  $('fl-body')?.addEventListener('click', async (e) => {
    const pb = e.target.closest('[data-pin]');
    if (pb) {
      e.stopPropagation();
      const id = pb.dataset.pin, on = !pb.classList.contains('on');
      pb.disabled = true;
      try {
        const d = await api({ a: 'pin' }, { method: 'POST', body: JSON.stringify({ id, on }) });
        if (d.error) throw new Error(d.error);
        const r = flRows.find((x) => x.pin === id); if (r) r.pinned = d.pinned;
        if (d.pinned) pinSet.add(id); else pinSet.delete(id);
        pinDirty = true;
        paintFleet();
        toast(d.pinned ? 'Added to the Overview' : 'Removed from the Overview', 'ok', 1600);
      } catch (err) { toast(err.message, 'err'); pb.disabled = false; }
      return;
    }
    const tr = e.target.closest('tr[data-pin-id]');
    if (tr) { const r = flRows.find((x) => x.pin === tr.dataset.pinId); if (r) openFleetItem(r); }
  });
  $('fl-body')?.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.target.closest('button')) return;
    const tr = e.target.closest('tr[data-pin-id]');
    if (tr) { const r = flRows.find((x) => x.pin === tr.dataset.pinId); if (r) openFleetItem(r); }
  });

  // -------------------------------------------------------------
  //  Synology / Proxmox: kort på forsiden og detaljvindu (data fra linkportal-snmp.timer)
  // -------------------------------------------------------------
  const fmtBytes = (b) => { if (b == null) return '–'; const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0; let v = b; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; } return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i]; };
  const SH_LV = { ok: 'up', wn: 'warn', dn: 'down', unknown: '' };
  function volBars(vols) {
    return (vols || []).slice(0, 4).map((x) => { const p = x.size ? Math.round((100 * x.used) / x.size) : 0; return `<div class="sh-vol" title="${esc(`${x.name}: ${fmtBytes(x.used)} of ${fmtBytes(x.size)}`)}"><span class="mono small">${esc(x.name)}</span><span class="uf-bar"><i class="${p >= 95 ? 'dn' : p >= 90 ? 'wn' : 'ok'}" data-pct="${p}"></i></span><span class="small mono">${p} %</span></div>`; }).join('');
  }
  function shCard(v) {
    const typ = v.type === 'synology' ? 'Synology' : 'Proxmox VE';
    if (!v.ts) return `<header class="fw-top"><span class="dot"></span><div class="fw-id"><b>${esc(v.name)}</b><span class="muted small">${typ} · waiting for the first read (linkportal-snmp.timer)</span></div></header>`;
    if (!v.ok) return `<header class="fw-top"><span class="dot down"></span><div class="fw-id"><b>${esc(v.name)}</b><span class="muted small mono">${esc(v.host)}</span></div><span class="tag gone">No answer</span></header><p class="fw-err small">${esc(v.error || '')}</p>`;
    const pill = v.level === 'dn' ? '<span class="fw-pill dn">Problem</span>' : v.level === 'wn' ? '<span class="fw-pill wn">Attention</span>' : '<span class="fw-pill ok">Healthy</span>';
    const tot = (v.vols || []).reduce((a, x) => a + x.size, 0), used = (v.vols || []).reduce((a, x) => a + x.used, 0);
    const mini = [
      ['Storage', tot ? Math.round((100 * used) / tot) + ' %' : '–', tot ? fmtBytes(tot - used) + ' free' : ''],
      v.type === 'proxmox' ? ['VMs / CT', v.vm_n != null ? `${v.vm_run}/${v.vm_n}` : '–', v.vm_n != null ? 'running' : (v.api ? 'API pending' : 'add API token')] : ['Temp', v.temp != null ? v.temp + ' °C' : '–', 'system'],
      [v.type === 'proxmox' ? 'Updates' : 'Disks', v.type === 'proxmox' ? (v.updates != null && v.vm_n != null ? String(v.updates) : '–') : `${(v.disks || []).filter((d) => d.ok).length}/${(v.disks || []).length}`, v.type === 'proxmox' ? 'packages' : 'healthy'],
    ];
    const probs = (v.problems || []).slice(0, 4).map((p) => `<span class="fab-chip ${p.l === 'dn' ? 'dn' : 'wn'}">${esc(p.t)}</span>`).join('');
    return `<header class="fw-top">
        <div class="fw-id"><div class="fw-name"><b>${esc(v.name)}</b>${pill}</div><span class="muted small">${esc([v.model, v.version].filter(Boolean).join(' · ') || typ)}</span></div>
        <span class="fw-upt">${icon('pulse')} ${esc(fmtUptime(v.uptime))}</span></header>
      <div class="fw-main2 sh-main">
        <div class="fw-gauges"><div class="fw-rings">${ring(v.cpu, 'CPU', 'cpu')}${ring(v.mem, 'RAM', 'mem')}</div>
          <div class="fw-mini">${mini.map(([l, b, sm]) => `<div><small>${esc(l)}</small><b>${esc(b)}</b><span class="muted small">${esc(sm)}</span></div>`).join('')}</div></div>
        <div class="sh-vols">${volBars(v.vols) || '<span class="muted small">No volumes reported</span>'}</div>
      </div>
      ${probs ? `<div class="fw-fab">${probs}</div>` : ''}`;
  }
  let shBusy = false;
  async function pollSh() {
    if (!CFG.snmp || shBusy || document.hidden) return;
    shBusy = true;
    try {
      const d = await api({ a: 'snmphosts' });
      for (const v of d.hosts || []) {
        const el = document.querySelector(`.sh-card[data-sh="${CSS.escape(v.id)}"]`);
        if (!el) continue;
        el.classList.remove('loading', 'st-ok', 'st-wn', 'st-dn', 'st-down');
        el.classList.add(!v.ok && v.ts ? 'st-down' : 'st-' + (v.level === 'unknown' ? 'ok' : v.level));
        el.querySelector('.sh-body').innerHTML = shCard(v);
        el.querySelectorAll('.uf-bar i[data-pct]').forEach((i) => { i.style.width = i.dataset.pct + '%'; });
        placeY(el);
      }
    } catch (e) { /* prøver igjen */ } finally { shBusy = false; }
  }
  if (CFG.snmp) {
    pollSh();
    setInterval(pollSh, CFG.snmp.interval * 1000);
    document.querySelector('#groups')?.addEventListener('click', (e) => {
      const c = e.target.closest('.sh-card');
      if (c && !document.body.classList.contains('dash-edit') && !e.target.closest('a,button')) openSh(c.dataset.sh);
    });
  }
  const shDlg = $('sh-dlg');
  let shId = null, shRange = '24h', shTimer = null;
  function openSh(id) {
    if (!shDlg) return;
    shId = id;
    $('sh-name').textContent = '…'; $('sh-sub').textContent = ''; $('sh-body').innerHTML = '<div class="fw-skel"></div>';
    if (!shDlg.open) shDlg.showModal();
    loadSh();
    clearInterval(shTimer);
    shTimer = setInterval(() => { if (shDlg.open && !document.hidden) loadSh(); }, 60000);
  }
  async function loadSh() {
    let d;
    try { d = await api({ a: 'snmp_detail', id: shId, range: shRange }); if (d.error) throw new Error(d.error); }
    catch (e) { $('sh-body').innerHTML = errBox(e.message); return; }
    const v = d.host, s = d.hist.series;
    $('sh-name').textContent = v.name;
    $('sh-dot').className = 'dot ' + (SH_LV[v.ok ? v.level : 'dn'] || '');
    $('sh-sub').textContent = [v.model, v.version, v.sysname, v.serial, v.host].filter(Boolean).join(' · ');
    const bw = $('sh-body').clientWidth - 36, narrow = bw < 860;
    const hw = { w: narrow ? bw - 26 : (bw - 12) / 2 - 26, range: shRange };
    const avg = (a) => { const f = a.filter((x) => x != null); return f.length ? f.reduce((p, c) => p + c, 0) / f.length : null; };
    const availArr = s.ok.filter((o) => o != null), up = availArr.length ? (100 * availArr.filter((o) => o === 1).length) / availArr.length : null;
    const tot = (v.vols || []).reduce((a, x) => a + x.size, 0), used = (v.vols || []).reduce((a, x) => a + x.used, 0);
    const evIco = { ok: '✓', dn: '✕', wn: '!', info: 'i' };
    const tbl = (head, rows) => `<table class="fd-table"><thead><tr>${head.map((h) => `<th${h.startsWith('>') ? ' class="r"' : ''}>${esc(h.replace(/^>/, ''))}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
    const probs = (v.problems || []).length ? `<div class="fw-fab sh-probs">${v.problems.map((p) => `<span class="fab-chip ${p.l === 'dn' ? 'dn' : 'wn'}">${esc(p.t)}</span>`).join('')}</div>` : '';
    let extra = '';
    if (v.type === 'synology') {
      extra += `<section class="fd-card"><h3>Storage pools <span class="muted">– ${(v.raids || []).filter((r) => r.ok).length} of ${(v.raids || []).length} normal</span></h3>${(v.raids || []).length ? tbl(['Pool / volume', 'Status', '>Used', '>Free'], v.raids.map((r) => `<tr class="${r.ok ? '' : 'off'}"><td><span class="dot ${r.ok ? 'up' : r.st === 'degraded' || r.st === 'crashed' ? 'down' : 'warn'}"></span> <b>${esc(r.name)}</b></td><td>${esc(r.st)}</td><td class="r">${r.total ? Math.round((100 * (r.total - r.free)) / r.total) + ' %' : '–'}</td><td class="r">${fmtBytes(r.free)}</td></tr>`)) : '<p class="muted small">No RAID data over SNMP.</p>'}</section>`;
      extra += `<section class="fd-card"><h3>Disks <span class="muted">– ${(v.disks || []).filter((x) => x.ok).length} of ${(v.disks || []).length} healthy</span></h3>${(v.disks || []).length ? tbl(['Disk', 'Model', 'Status', '>Temp'], v.disks.map((x) => `<tr class="${x.ok ? '' : 'off'}"><td><span class="dot ${x.ok ? 'up' : 'down'}"></span> <b>${esc(x.id)}</b></td><td class="muted">${esc(x.model)}</td><td>${esc(x.st)}</td><td class="r">${x.temp != null ? x.temp + ' °C' : '–'}</td></tr>`)) : '<p class="muted small">No disk data over SNMP.</p>'}</section>`;
    }
    if (v.type === 'proxmox') {
      if (v.nodes) {
        extra += `<section class="fd-card"><h3>Nodes <span class="muted">– ${v.nodes.filter((n) => n.online).length} of ${v.nodes.length} online</span></h3>${tbl(['Node', '>CPU', '>RAM', 'ZFS', '>Updates'], v.nodes.map((n) => `<tr class="${n.online ? '' : 'off'}"><td><span class="dot ${n.online ? 'up' : 'down'}"></span> <b>${esc(n.name)}</b><div class="muted small mono">${esc(n.pve || '')}</div></td><td class="r">${n.cpu ?? '–'} %</td><td class="r">${n.mem ?? '–'} %</td><td class="small">${n.zfs.length ? n.zfs.map((z) => `<span class="tag ${z.health === 'ONLINE' ? 'new' : 'gone'}">${esc(z.name)} ${esc(z.health)}</span>`).join(' ') : '–'}</td><td class="r ${n.updates ? 'wn' : ''}">${n.updates ?? '–'}</td></tr>`))}</section>`;
        extra += `<section class="fd-card fd-wide2"><h3>VMs and containers <span class="muted">– ${v.vm_run} of ${v.vm_n} running</span></h3>${tbl(['ID', 'Name', 'Type', 'Node', 'Status', '>CPU', '>RAM', 'Uptime'], v.vms.map((x) => `<tr class="${x.status === 'running' ? '' : 'off'}"><td class="mono">${x.id}</td><td><b>${esc(x.name)}</b></td><td>${x.type === 'lxc' ? 'LXC' : 'VM'}</td><td class="muted">${esc(x.node)}</td><td><span class="dot ${x.status === 'running' ? 'up' : ''}"></span> ${esc(x.status)}</td><td class="r">${x.cpu != null ? x.cpu + ' %' : '–'}</td><td class="r">${x.mem != null ? x.mem + ' %' : '–'}</td><td class="small">${x.uptime ? esc(fmtUptime(x.uptime)) : '–'}</td></tr>`))}</section>`;
      } else extra += `<section class="fd-card fd-wide2"><h3>VMs and containers</h3><p class="muted small">${v.api ? 'Waiting for the Proxmox API (read every 5 minutes).' : 'SNMP only shows the host. Add a read-only API token (PVEAuditor) under Admin → Synology &amp; Proxmox to see VMs, containers, Proxmox VE version, pending updates and ZFS health.'}</p></section>`;
    }
    $('sh-body').innerHTML = `
      <div class="fd-kpis">
        <div><span>Availability</span><b class="${up != null && up < 99.5 ? 'wn' : ''}">${up == null ? '–' : up.toFixed(up >= 99.95 ? 0 : 2) + ' %'}</b><small>SNMP answers in the period</small>${kpiSpark(s.ok, 'c-up')}</div>
        <div><span>CPU</span><b>${v.cpu ?? '–'} %</b><small>avg ${fmtNum(avg(s.cpu), '%')}${v.load != null ? ' · load ' + v.load : ''}</small>${kpiSpark(s.cpu, 'c-in')}</div>
        <div><span>Memory</span><b>${v.mem ?? '–'} %</b><small>${v.mem_mb ? Math.round(v.mem_mb / 1024) + ' GB' : ''}</small>${kpiSpark(s.mem, 'c-out')}</div>
        <div><span>Storage</span><b>${tot ? Math.round((100 * used) / tot) + ' %' : '–'}</b><small>${tot ? fmtBytes(tot - used) + ' free of ' + fmtBytes(tot) : ''}</small></div>
        <div><span>Network</span><b>${fmtBps(v.in)}</b><small>in · out ${fmtBps(v.out)}</small>${kpiSpark(s.in, 'c-in')}</div>
        <div><span>Uptime</span><b>${fmtUptime(v.uptime)}</b><small>${v.temp != null ? v.temp + ' °C' : v.vm_n != null ? v.vm_run + ' of ' + v.vm_n + ' running' : ''}</small></div>
      </div>
      ${probs}
      ${!d.hist.samples ? '<p class="fd-note muted small">No history yet. The collector stores one point per minute (linkportal-snmp.timer).</p>' : ''}
      <div class="fd-charts">
        ${lineChart('CPU and memory', s.t, [{ name: 'CPU', cls: 'c-cpu', v: s.cpu }, { name: 'Memory', cls: 'c-mem', v: s.mem }], '%', { max: 100, ok: s.ok, ...hw })}
        ${lineChart('Network (physical interfaces)', s.t, [{ name: 'In', cls: 'c-in', v: s.in }, { name: 'Out', cls: 'c-out', v: s.out }], 'bps', { area: true, ok: s.ok, ...hw })}
        ${s.temp.some((x) => x != null) ? lineChart('Temperature (°C)', s.t, [{ name: 'System', cls: 'c-s2', v: s.temp }], 'n', { ok: s.ok, ...hw }) : ''}
        ${s.vr.some((x) => x != null) ? lineChart('VMs / containers running', s.t, [{ name: 'Running', cls: 'c-vpn', v: s.vr }], 'n', { ok: s.ok, ...hw }) : lineChart('Load (1 min)', s.t, [{ name: 'Load', cls: 'c-s3', v: s.load }], 'n', { ok: s.ok, ...hw })}
      </div>
      <div class="fd-grid">
        ${extra}
        <section class="fd-card"><h3>Volumes <span class="muted">– ${(v.vols || []).length}</span></h3>${(v.vols || []).length ? tbl(['Mount', '>Used', '>Size'], v.vols.map((x) => { const p = x.size ? Math.round((100 * x.used) / x.size) : 0; return `<tr><td class="mono">${esc(x.name)}</td><td class="r ${p >= 90 ? 'wn' : ''}">${p} %</td><td class="r">${fmtBytes(x.size)}</td></tr>`; })) : '<p class="muted small">No volumes reported.</p>'}</section>
        <section class="fd-card"><h3>Events <span class="muted">– ${d.events.length}</span></h3>${d.events.length ? `<ul class="fd-events">${d.events.map((e) => `<li class="ev-${esc(e.l)}"><span class="ev-ico">${evIco[e.l] || 'i'}</span><span class="ev-m">${esc(e.m)}</span><time>${esc(new Date(e.t * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))}</time></li>`).join('')}</ul>` : '<p class="muted small">No events in the period.</p>'}</section>
      </div>
      <p class="fd-foot muted small"><span class="dot ${v.ok ? 'up' : 'down'}"></span>Read ${esc(fmtAgo(v.ts))} ago over SNMP${v.api ? ' and the Proxmox API' : ''} · <a href="#monitor/checks" data-shmon="${esc(v.name)}">Open in Monitor</a></p>`;
  }
  if (shDlg) {
    $('sh-close').addEventListener('click', () => shDlg.close());
    shDlg.addEventListener('close', () => { clearInterval(shTimer); shId = null; });
    shDlg.addEventListener('click', (e) => {
      if (e.target === shDlg) { shDlg.close(); return; }
      const a = e.target.closest('[data-shmon]');
      if (a) { e.preventDefault(); shDlg.close(); setView('monitor'); const q = $('mon-q'); if (q) { q.value = a.dataset.shmon; monQ = a.dataset.shmon; } setTimeout(() => { if (monData.length) paintMonitor(); }, 50); }
    });
    $('sh-range').addEventListener('click', (e) => { const b = e.target.closest('[data-r]'); if (!b) return; shRange = b.dataset.r; segSet('sh-range', 'r', shRange); loadSh(); });
    shDlg.addEventListener('mousemove', chartHover);
    shDlg.addEventListener('mouseleave', chartLeave);
  }

  let fwBusy = false;
  async function pollFw() {
    if (!CFG.fgt || fwBusy || document.hidden) return;
    fwBusy = true;
    try {
      const d = await api({ a: 'fgt' });
      if (d.error) throw new Error(d.error);
      lastFgtDevs = d.devices || [];
      for (const dev of lastFgtDevs) {
        const el = document.querySelector(`.fw-card[data-fw="${CSS.escape(dev.id)}"]`);
        if (!el) continue;
        if (dev.site) el.dataset.site = dev.site;
        el.classList.remove('loading', 'st-ok', 'st-wn', 'st-dn', 'st-vpn', 'st-down');
        if (dev.ok) {
          el.classList.add('st-' + (lvl(Math.max(dev.cpu ?? 0, dev.mem ?? 0)) || 'ok'));
          if (dev.vpn_down?.length) el.classList.add('st-vpn');
        } else el.classList.add('st-down');
        el.querySelector('.fw-body').innerHTML = fwCard(dev);
        placeY(el);
        el.querySelectorAll('canvas.sl-sky').forEach(drawMiniSky);
      }
      renderVpnMap(lastFgtDevs);
      fwState = 'ok';
    } catch (e) {
      fwState = 'err';
      document.querySelectorAll('.fw-card.loading[data-fw]').forEach((el) => {
        el.classList.remove('loading');
        el.classList.add('st-down');
        const nm = el.querySelector('.fw-id b')?.textContent || el.dataset.fw || 'FortiGate';
        const b = el.querySelector('.fw-body');
        if (b) b.innerHTML = `<header class="fw-top"><span class="dot down"></span><div class="fw-id"><b>${esc(nm)}</b></div><span class="tag gone">Error</span></header><p class="fw-err small">${esc(e.message || 'Could not fetch FortiGate status')}</p>`;
      });
    } finally { fwBusy = false; updateLivePill(); }
  }
  if (CFG.fgt) {
    pollFw();
    setInterval(pollFw, CFG.fgt.interval * 1000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) pollFw(); });
  }

  // -------------------------------------------------------------
  //  Detaljvindu for brannmur: historikk (7 dager), grensesnitt, VPN, HA og hendelser
  // -------------------------------------------------------------
  const fwDlg = $('fw-dlg');
  let fdId = null, fdRange = '24h', fdTimer = null, fdIf = '', fdSky, fdSl = null;
  const fmtTime = (t, range) => {
    const d = new Date(t * 1000);
    if (range === '30d') return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
    return range === '7d' ? d.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
      : d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  };
  const fmtNum = (v, unit) => (v == null ? '–' : unit === 'bps' ? fmtBps(v) : unit === '%' ? `${Math.round(v)} %`
    : unit === 'ms' ? `${v < 10 ? (Math.round(v * 10) / 10).toString() : Math.round(v)} ms`
    : unit === 'pct' ? `${(Math.round(v * 100) / 100).toString()} %` : nf.format(Math.round(v)));

  // Linjegraf i SVG med akser, brudd ved manglende data og hover-verdier
  function lineChart(title, t, series, unit, opts = {}) {
    // Bredden i viewBox = faktisk bredde i piksler, så tekst og streker ikke strekkes
    const W = Math.max(280, Math.round(opts.w || 640)), H = opts.h || 170, L = unit === 'bps' ? 74 : 44, R = 8, T = 10, B = 22;
    const vals = series.flatMap((s) => s.v.filter((x) => x != null));
    let max = opts.max ?? Math.max(1, ...vals) * 1.08;
    if (opts.max == null) {   // «pent» steg: 1, 2, 2,5 eller 5 × 10^n, heltall for antall
      const raw = max / 4, p = Math.pow(10, Math.floor(Math.log10(raw))), f = raw / p;
      let step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
      if (unit === 'n') step = Math.max(1, Math.ceil(step));
      max = step * 4;
    }
    // Tette serier slås sammen til ca. ett punkt per tredje piksel (snitt per bøtte, null der alt mangler),
    // så kurvene blir rolige og hover/synk følger de samme punktene
    const maxPts = Math.max(60, Math.round((W - L - R) / 3));
    if (t.length > maxPts) {
      const step = t.length / maxPts, idx = Array.from({ length: maxPts }, (_, i) => [Math.floor(i * step), Math.max(Math.floor(i * step) + 1, Math.floor((i + 1) * step))]);
      const avg = (v) => idx.map(([a, b]) => { const f = v.slice(a, b).filter((z) => z != null); return f.length ? f.reduce((p, z) => p + z, 0) / f.length : null; });
      t = idx.map(([a]) => t[a]);
      series = series.map((s) => ({ ...s, v: avg(s.v) }));
      if (opts.ok) opts = { ...opts, ok: idx.map(([a, b]) => { const f = opts.ok.slice(a, b).filter((z) => z != null); return f.length ? Math.min(...f) : null; }) };
    }
    const n = t.length;
    const x = (i) => L + (n > 1 ? (i / (n - 1)) * (W - L - R) : 0);
    const y = (v) => T + (1 - v / max) * (H - T - B);
    // Myke kurver per sammenhengende del (brudd der data mangler), aldri under 0-linjen
    const segs = (v) => { const out = []; let cur = []; v.forEach((val, i) => { if (val == null) { if (cur.length) out.push(cur); cur = []; } else cur.push(i); }); if (cur.length) out.push(cur); return out; };
    const path = (v) => segs(v).map((sg) => smoothPath(sg.map((i) => [x(i), y(v[i])]), y(0))).join('');
    const area = (v) => segs(v).filter((sg) => sg.length > 1).map((sg) => smoothPath(sg.map((i) => [x(i), y(v[i])]), y(0)) + `L${x(sg[sg.length - 1]).toFixed(1)},${y(0)}L${x(sg[0]).toFixed(1)},${y(0)}Z`).join('');
    let grid = '';
    for (let k = 0; k <= 4; k++) { const v = (max * k) / 4, yy = y(v); grid += `<line class="ch-grid" x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}"/><text class="ch-y" x="${L - 6}" y="${yy + 3}">${esc(fmtNum(v, unit))}</text>`; }
    for (let k = 0; k < 5 && n > 1; k++) { const i = Math.round((k / 4) * (n - 1)); grid += `<text class="ch-x" x="${x(i)}" y="${H - 5}" text-anchor="${k === 0 ? 'start' : k === 4 ? 'end' : 'middle'}">${esc(fmtTime(t[i], opts.range || fdRange))}</text>`; }
    // Perioder uten svar (ok = 0) skraveres
    let gaps = '';
    if (opts.ok) { const hw = (W - L - R) / Math.max(1, n - 1) / 2; opts.ok.forEach((o, i) => { if (o === 0) { const a = Math.max(L, x(i) - hw), b = Math.min(W - R, x(i) + hw); gaps += `<rect class="ch-down" x="${a}" y="${T}" width="${Math.max(1, b - a)}" height="${H - T - B}"/>`; } }); }
    // Gradientfyll under første serie (fargen følger seriens klasse via currentColor)
    const gid = 'chg' + ++gradSeq;
    const defs = opts.area && series[0] ? `<defs><linearGradient id="${gid}" class="${series[0].cls}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="ch-g0"/><stop offset="1" class="ch-g1"/></linearGradient></defs>` : '';
    const lines = series.map((s, k) => `${k === 0 && opts.area ? `<path class="ch-area" fill="url(#${gid})" d="${area(s.v)}"/>` : ''}<path class="ch-line ${s.cls}" d="${path(s.v)}"/>`).join('');
    const dots = series.map((s, k) => `<circle class="ch-dot ${s.cls}" data-k="${k}" r="3.6" cx="0" cy="0" visibility="hidden"/>`).join('');
    const legend = series.map((s) => `<span class="ch-k ${s.cls}">${esc(s.name)}</span>`).join('');
    const data = esc(JSON.stringify({ t, s: series.map((s) => ({ n: s.name, c: s.cls, v: s.v })), unit, L, R, W, T, H, B, max }));
    return `<div class="chart"><div class="ch-head"><b>${esc(title)}</b><span class="ch-legend">${legend}</span></div>
      <div class="ch-wrap" data-chart="${data}"><svg viewBox="0 0 ${W} ${H}" class="ch-svg">${defs}${gaps}${grid}${lines}${vals.length ? '' : `<text class="ch-none" x="${L + (W - L - R) / 2}" y="${T + (H - T - B) / 2 + 4}">No data in this period</text>`}<line class="ch-cursor" x1="0" x2="0" y1="${T}" y2="${H - B}" visibility="hidden"/>${dots}</svg><div class="ch-tip" hidden></div></div></div>`;
  }
  // Hover: finn nærmeste punkt og vis verdiene
  fwDlg?.addEventListener('mousemove', chartHover);
  // Hover med synkronisert tidsmarkør: tidspunktet under musa vises i ALLE grafene i samme dialog,
  // med verdiene for nærmeste punkt i hver graf. Grafen du peker i får full tidsstempel, de andre bare verdiene.
  function chartData(w) {
    if (!w._d) w._d = JSON.parse(w.dataset.chart);
    return w._d;
  }
  function chartAt(w, i, full) {
    const d = chartData(w), n = d.t.length;
    const cx = d.L + (n > 1 ? (i / (n - 1)) * (d.W - d.L - d.R) : 0);
    const cur = w.querySelector('.ch-cursor'); cur.setAttribute('x1', cx); cur.setAttribute('x2', cx); cur.setAttribute('visibility', 'visible');
    // Punkt på hver serie der markøren står
    w.querySelectorAll('.ch-dot').forEach((c) => {
      const v = d.s[+c.dataset.k]?.v[i];
      if (v == null || d.max == null) { c.setAttribute('visibility', 'hidden'); return; }
      c.setAttribute('cx', cx); c.setAttribute('cy', d.T + (1 - v / d.max) * (d.H - d.T - d.B)); c.setAttribute('visibility', 'visible');
    });
    const tip = w.querySelector('.ch-tip');
    tip.classList.toggle('sync', !full);
    tip.innerHTML = (full ? `<b>${esc(new Date(d.t[i] * 1000).toLocaleString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))}</b>` : '')
      + d.s.map((x) => `<span class="ch-k ${x.c}">${esc(x.n)}: ${esc(fmtNum(x.v[i], d.unit))}</span>`).join('');
    tip.hidden = false;
    const r = w.getBoundingClientRect(), px = (cx / d.W) * r.width;
    // Til høyre for streken, eller til venstre når det ikke er plass
    tip.style.left = (px + 12 + tip.offsetWidth > r.width - 4 ? Math.max(4, px - 12 - tip.offsetWidth) : px + 12) + 'px';
  }
  function chartHide(w) { w.querySelector('.ch-tip').hidden = true; w.querySelector('.ch-cursor').setAttribute('visibility', 'hidden'); w.querySelectorAll('.ch-dot').forEach((c) => c.setAttribute('visibility', 'hidden')); }
  function chartHover(e) {
    const all = e.currentTarget.querySelectorAll('.ch-wrap');
    const w = e.target.closest('.ch-wrap');
    if (!w) { all.forEach(chartHide); return; }
    const d = chartData(w), r = w.getBoundingClientRect(), n = d.t.length;
    if (n < 2) return;
    const sx = ((e.clientX - r.left) / r.width) * d.W;
    const i = Math.max(0, Math.min(n - 1, Math.round(((sx - d.L) / (d.W - d.L - d.R)) * (n - 1))));
    const t = d.t[i];
    all.forEach((o) => {
      if (o === w) { chartAt(o, i, true); return; }
      const od = chartData(o), on = od.t.length;
      if (on < 2 || t < od.t[0] - (od.t[1] - od.t[0]) || t > od.t[on - 1] + (od.t[1] - od.t[0])) { chartHide(o); return; }
      // Nærmeste tidspunkt (tidene er sortert): binærsøk
      let lo = 0, hi = on - 1;
      while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (od.t[mid] <= t) lo = mid; else hi = mid; }
      chartAt(o, Math.abs(od.t[hi] - t) < Math.abs(od.t[lo] - t) ? hi : lo, false);
    });
  }
  function chartLeave(e) { e.currentTarget.querySelectorAll('.ch-wrap').forEach(chartHide); }
  fwDlg?.addEventListener('mouseleave', chartLeave);

  // Starlink-panelet: nøkkeltall, varsler, grafer til venstre og kloden med Rotation/Tilt til høyre.
  // Brukes i FortiGate-detaljen (key 'fd') og i Monitor → Starlink (key = enhetens id). Kloden: canvas #<key>-sky.
  function slPanelHtml(sl, h, slw, key, hasMap) {
    const s = h.series, hs = h.starlink;
    const slUp = hs ? (() => { const a = hs.ok.filter((o) => o != null); return a.length ? (100 * a.filter((o) => o === 1).length) / a.length : null; })() : null;
    return `
      ${sl.ok ? `<div class="fd-kpis fd-kpis-sl">
        <div class="${sl.level}"><span>Availability</span><b class="${sl.level === 'ok' ? '' : sl.level}">${slUp != null ? fmtPct(slUp, slUp >= 99.95 ? 0 : 2) : esc(sl.state)}</b><small>${esc(sl.state)} · up ${fmtUptime(sl.uptime)}</small>${hs ? kpiSpark(hs.ok, 'c-up') : ''}</div>
        <div><span>Starlink ping</span><b>${sl.lat != null ? Math.round(sl.lat) + ' ms' : '–'}</b><small>loss ${fmtPct(sl.drop != null ? sl.drop * 100 : null, 2)}</small>${hs ? kpiSpark(hs.lat, 'c-in') : ''}</div>
        <div><span>Obstructed</span><b class="${(sl.obs ?? 0) > 0.01 ? 'wn' : ''}">${fmtPct(sl.obs != null ? sl.obs * 100 : null, 2)}</b><small>${sl.cob ? 'right now' : sl.obs_int ? 'about every ' + Math.round(sl.obs_int / 60) + ' min' : 'of the sky'}</small>${hs ? kpiSpark(hs.obs, 'c-wn') : ''}</div>
        <div><span>Down / up</span><b>${fmtBps(sl.down)}</b><small>up ${fmtBps(sl.up)}</small>${hs ? kpiSpark(hs.down, 'c-in') : ''}</div>
        <div><span>GPS status</span><b class="${sl.gps_ok === false ? 'wn' : ''}">${sl.gps_ok === false ? 'Invalid' : 'Valid'}</b><small>${sl.gps_sats ?? '–'} satellites</small></div>
        <div><span>Dish</span><b class="sm mono">${esc((sl.sw || '–').split('.').slice(0, 3).join('.'))}</b><small>${esc(sl.hw || '')}${sl.eth ? ' · ' + sl.eth + ' Mbit/s' : ''}</small></div>
      </div>
      ${sl.alerts?.length || sl.outage ? `<div class="fd-alerts">${sl.outage ? `<span class="tag gone">Out: ${esc(sl.outage.cause)}${sl.outage.dur ? ' · ' + Math.round(sl.outage.dur) + ' s' : ''}</span>` : ''}${(sl.alerts || []).map((a) => `<span class="tag warn">${esc(a)}</span>`).join('')}</div>` : ''}
      ` : `<p class="fd-note small bad">Cannot reach the dish: ${esc(sl.error || '')}</p>`}
      <div class="fd-slgrid">
        <div class="fd-slcharts">
          ${hs ? lineChart('WAN & Starlink traffic', s.t, [{ name: 'Down', cls: 'c-in', v: hs.down }, { name: 'Up', cls: 'c-out', v: hs.up }], 'bps', { area: true, ok: hs.ok, ...slw }) : '<p class="muted small">No Starlink history in this period yet.</p>'}
          ${hs ? lineChart('Starlink ping (ms)', s.t, [{ name: 'Ping', cls: 'c-in', v: hs.lat }], 'ms', { area: true, ok: hs.ok, ...slw }) : ''}
          ${hs ? lineChart('Packet loss & obstruction (%)', s.t, [{ name: 'Loss', cls: 'c-out', v: hs.drop }, { name: 'Obstructed', cls: 'c-mem', v: hs.obs }], 'pct', { ok: hs.ok, ...slw }) : ''}
        </div>
        <div class="chart sky"><div class="ch-head"><b>Starlink sky map</b><span class="ch-legend"><span class="ch-k c-in">clear</span><span class="ch-k c-dn">obstructed</span><span class="ch-k c-up">dish</span></span></div>
          <canvas id="${esc(key)}-sky" class="sky-cv" width="560" height="560"></canvas><div id="${esc(key)}-sky-note" class="sky-note">${hasMap ? '' : 'Fetching sky map …'}</div></div>
      </div>
      ${wanTimelineHtml(h, sl)}`;
  }

  // WAN-failover: ett spor per SD-WAN-medlem (oppe / dårlig / nede, fra FortiGates helsesjekker) og hvilken
  // lenke som faktisk bar trafikken (andel per tidspunkt, fra trafikken på grensesnittene). Bytte = når en
  // annen lenke tar over mesteparten (≥ 60 %) av trafikken.
  function wanTimelineHtml(h, sl) {
    const t = h?.series?.t || [], sla = h?.sla || {}, ifs = h?.ifs || {}, step = h?.step || 60;
    const mem = [...new Set(Object.keys(sla).map((k) => k.split('|')[0]))];
    if (mem.length < 2 || t.length < 3) return '';
    const n = t.length, W = 1000, laneH = 16, gap = 6, areaH = 70, top = areaH + 16;
    const stOf = (m, i) => {
      const ks = Object.keys(sla).filter((k) => k.split('|')[0] === m);
      const dn = ks.map((k) => sla[k].dn[i]).filter((x) => x != null), loss = ks.map((k) => sla[k].loss[i]).filter((x) => x != null);
      if (!dn.length) return null;
      if (dn.every((x) => x === 1)) return 'dn';
      return dn.some((x) => x === 1) || (loss.length && Math.max(...loss) >= 5) ? 'wn' : 'up';
    };
    const tr = mem.map((m) => (ifs[m] ? ifs[m].in.map((v, i) => (v == null ? null : v + (ifs[m].out[i] || 0))) : null));
    const hasTr = tr.some((x) => x);
    // Andel per tidspunkt (stablet 100 %) og hvem som dominerte
    const share = [], dom = [];
    for (let i = 0; i < n; i++) {
      const v = mem.map((_, j) => (tr[j] ? tr[j][i] || 0 : 0)), sum = v.reduce((a, b) => a + b, 0);
      share.push(sum > 0 ? v.map((x) => x / sum) : null);
      const mi = sum > 0 ? v.indexOf(Math.max(...v)) : -1;
      dom.push(mi >= 0 && v[mi] / sum >= 0.6 ? mi : null);
    }
    let switches = 0, last = null; const swAt = [];
    dom.forEach((d, i) => { if (d == null) return; if (last != null && d !== last) { switches++; swAt.push(i); } last = d; });
    const x = (i) => (W * i) / n, cw = W / n;
    const fmt = (ts) => new Date(ts * 1000).toLocaleString('en-GB', { weekday: n * step > 172800 ? 'short' : undefined, hour: '2-digit', minute: '2-digit' });
    // Stablet område for trafikkandel
    let area = '';
    if (hasTr) {
      const base = new Array(n).fill(0);
      mem.forEach((m, j) => {
        const upper = [], lower = [];
        for (let i = 0; i < n; i++) {
          const s = share[i]; const b = base[i];
          const v = s ? s[j] : 0;
          lower.push([x(i) + cw / 2, areaH - b * areaH]); upper.push([x(i) + cw / 2, areaH - (b + v) * areaH]);
          base[i] = b + v;
        }
        const d = 'M' + upper.map((p) => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join('L') + 'L' + lower.reverse().map((p) => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join('L') + 'Z';
        area += `<path class="wt-area m${j % 4}" d="${d}"><title>${esc(m)}: share of WAN traffic</title></path>`;
      });
    }
    // Spor per medlem: slå sammen like tidspunkt til ett rektangel med forklaring
    let lanes = '';
    mem.forEach((m, j) => {
      const y = top + j * (laneH + gap);
      lanes += `<rect class="wt-bg" x="0" y="${y}" width="${W}" height="${laneH}" rx="3"/>`;
      let s0 = 0, cur = stOf(m, 0);
      const flush = (i) => {
        if (cur && cur !== 'up') {
          const lbl = cur === 'dn' ? 'down' : 'degraded (failing checks or ≥ 5 % loss)';
          lanes += `<rect class="wt-${cur}" x="${x(s0).toFixed(1)}" y="${y}" width="${Math.max(2, x(i) - x(s0)).toFixed(1)}" height="${laneH}" rx="2"><title>${esc(m)} ${lbl}: ${esc(fmt(t[s0]))}–${esc(fmt(t[Math.min(i, n - 1)] + step))} (${durTxt((i - s0) * step)})</title></rect>`;
        } else if (cur === 'up') lanes += `<rect class="wt-up" x="${x(s0).toFixed(1)}" y="${y}" width="${(x(i) - x(s0)).toFixed(1)}" height="${laneH}" rx="2"/>`;
      };
      for (let i = 1; i <= n; i++) { const st = i < n ? stOf(m, i) : '__end'; if (st !== cur) { flush(i); s0 = i; cur = st; } }
    });
    const marks = swAt.map((i) => `<line class="wt-sw" x1="${x(i).toFixed(1)}" x2="${x(i).toFixed(1)}" y1="0" y2="${top + mem.length * (laneH + gap)}"><title>Failover ${esc(fmt(t[i]))}: ${esc(mem[dom[i]])} took over</title></line>`).join('');
    const H = top + mem.length * (laneH + gap);
    const slIf = sl?.if || '';
    const tot = mem.map((_, j) => (tr[j] ? tr[j].reduce((a, b) => a + (b || 0), 0) : 0)), all = tot.reduce((a, b) => a + b, 0);
    const downMin = mem.map((m) => { let c = 0; for (let i = 0; i < n; i++) if (stOf(m, i) === 'dn') c++; return c * step; });
    const legend = mem.map((m, j) => `<span class="wt-k m${j % 4}"><i></i>${esc(m)}${m === slIf ? ' <span class="muted">(Starlink)</span>' : ''}${all ? ` <b>${Math.round((100 * tot[j]) / all)} %</b>` : ''}${downMin[j] ? ` <span class="bad">down ${durTxt(downMin[j])}</span>` : ''}</span>`).join('');
    return `<div class="wan-tl">
      <div class="wt-head"><b>WAN failover</b><span class="muted small">${switches ? `<b class="wn">${switches}</b> failover${switches > 1 ? 's' : ''}` : 'no failovers'} · ${hasTr ? 'share of traffic on top, link health below' : 'link health per SD-WAN member'}</span></div>
      <div class="wt-wrap"><div class="wt-names">${hasTr ? '<span class="wt-nm-area">Traffic</span>' : ''}${mem.map((m) => `<span>${esc(m)}</span>`).join('')}</div>
      <svg class="wt-svg${hasTr ? '' : ' no-tr'}" viewBox="0 ${hasTr ? 0 : top - 4} ${W} ${hasTr ? H : H - top + 4}" preserveAspectRatio="none" height="${hasTr ? H : H - top + 4}" role="img" aria-label="WAN failover timeline">${area}${lanes}${marks}</svg></div>
      <div class="wt-axis small muted"><span>${esc(fmt(t[0]))}</span><span>${esc(fmt(t[n - 1]))}</span></div>
      <div class="wt-legend small">${legend}<span class="wt-k st"><i class="up"></i>up <i class="wn"></i>degraded <i class="dn"></i>down</span></div>
    </div>`;
  }

  async function loadFwDetail() {
    if (!fdId) return;
    let d;
    try { d = await api({ a: 'fgt_detail', id: fdId, range: fdRange, map: fdSky === undefined ? 1 : 0 }); if (d.error) throw new Error(d.error); }
    catch (e) { $('fd-body').innerHTML = errBox('Could not fetch data: ' + e.message); return; }
    const v = d.dev, h = d.hist, s = h.series;
    $('fd-name').textContent = v.name;
    { const p = document.createElement('span'), slv = v.starlink; p.className = 'fd-pill ' + (v.ok ? 'ok' : 'dn');
      p.textContent = (v.ok ? 'Connected' : 'Not answering') + (slv && slv.ok ? ' · Starlink ' + (slv.outage ? 'outage' : 'online') : '');
      $('fd-name').appendChild(p); }
    $('fd-dot').className = 'dot ' + (v.ok ? 'up' : 'down');
    $('fd-sub').textContent = [fmtModel(v.serial), fmtVer(v.version), v.sysname, v.serial, v.host].filter(Boolean).join(' · ');
    const ifNames = Object.keys(h.ifs);
    if (fdIf && !h.ifs[fdIf]) fdIf = '';
    const trIn = fdIf ? h.ifs[fdIf].in : s.in, trOut = fdIf ? h.ifs[fdIf].out : s.out;
    const avg = (a) => { const f = a.filter((x) => x != null); return f.length ? f.reduce((p, c) => p + c, 0) / f.length : null; };
    const peak = (a) => { const f = a.filter((x) => x != null); return f.length ? Math.max(...f) : null; };
    const avail = s.ok.filter((o) => o != null); const up = avail.length ? (100 * avail.filter((o) => o === 1).length) / avail.length : null;
    const evIco = { ok: '✓', dn: '✕', wn: '!', info: 'i' };
    const allIfs = [...d.ifs].sort((a, b) => ((b.in || 0) + (b.out || 0)) - ((a.in || 0) + (a.out || 0)) || a.name.localeCompare(b.name));
    const vpn = Object.entries(d.vpn || {}).sort((a, b) => (a[1] === b[1] ? a[0].localeCompare(b[0]) : a[1] ? 1 : -1));
    const empty = !h.samples;
    const bw = $('fd-body').clientWidth - 36, narrow = bw < 860;
    const cw = { w: bw - 26, h: 210 }, hw = { w: narrow ? bw - 26 : (bw - 12) / 2 - 26 };
    const slw = { w: narrow ? bw - 26 : bw - 12 - Math.min(460, Math.max(360, bw * 0.38)) - 26, h: 150 };   // venstre kolonne ved siden av kloden
    const cls = ['c-s0', 'c-s1', 'c-s2', 'c-s3', 'c-s4', 'c-s5'];

    // SD-WAN-helsesjekker: nå-verdier + historikk per medlem
    const slaKeys = Object.keys(h.sla || {});
    const slaNow = v.sla || [];
    const slaSection = slaNow.length || slaKeys.length ? `
      <h3 class="fd-sec">SD-WAN health checks</h3>
      <div class="fd-charts">
        <div class="fd-wide">
          <table class="fd-table fd-sla"><thead><tr><th>Member</th><th>Health check</th><th>Status</th><th class="r">Latency</th><th class="r">Jitter</th><th class="r">Packet loss</th></tr></thead><tbody>
          ${slaNow.map((q) => `<tr><td><b>${esc(q.if)}</b>${v.starlink && v.starlink.if === q.if ? ' <span class="sl-mini">✦ Starlink</span>' : ''}</td><td class="muted">${esc(q.check)}</td><td>${q.up ? '<span class="tag new">up</span>' : '<span class="tag gone">down</span>'}</td>
            <td class="r ${slaLvl(q) === 'wn' && (q.lat ?? 0) > 150 ? 'wn' : ''}">${q.lat != null ? q.lat.toString() + ' ms' : '–'}</td><td class="r">${q.jit != null ? q.jit.toString() + ' ms' : '–'}</td>
            <td class="r ${(q.loss ?? 0) >= 2 ? 'wn' : ''}">${fmtPct(q.loss, 2)}</td></tr>`).join('')}
          </tbody></table>
        </div>
        ${slaKeys.length ? lineChart('Latency per WAN (ms)', s.t, slaKeys.map((k, i) => ({ name: k.split('|')[0], cls: cls[i % 6], v: h.sla[k].lat })), 'ms', { ok: s.ok, ...hw }) : ''}
        ${slaKeys.length ? lineChart('Packet loss per WAN (%)', s.t, slaKeys.map((k, i) => ({ name: k.split('|')[0], cls: cls[i % 6], v: h.sla[k].loss })), 'pct', { ok: s.ok, ...hw }) : ''}
      </div>` : '';

    // Starlink: status nå, historikk, varsler og himmelkart (samme panel som Monitor → Starlink)
    const slSection = v.starlink ? `<h3 class="fd-sec">✦ Starlink${v.starlink.if ? ` <span class="muted">– ${esc(v.starlink.if)}</span>` : ''}</h3>` + slPanelHtml(v.starlink, h, slw, 'fd', !!d.skymap) : '';

    $('fd-body').innerHTML = `
      <div class="fd-kpis">
        <div><span>Availability</span><b class="${up != null && up < 99.5 ? 'wn' : ''}">${up == null ? '–' : up.toFixed(up >= 99.95 ? 0 : 2) + ' %'}</b><small>in the period</small>${kpiSpark(s.ok, 'c-up')}</div>
        <div><span>Traffic in</span><b>${fmtBps(avg(trIn))}</b><small>avg · peak ${fmtBps(peak(trIn))}</small>${kpiSpark(trIn, 'c-in')}</div>
        <div><span>Traffic out</span><b>${fmtBps(avg(trOut))}</b><small>avg · peak ${fmtBps(peak(trOut))}</small>${kpiSpark(trOut, 'c-out')}</div>
        <div><span>CPU</span><b>${v.cpu ?? '–'} %</b><small>avg ${fmtNum(avg(s.cpu), '%')} · peak ${fmtNum(peak(s.cpu), '%')}</small>${kpiSpark(s.cpu, 'c-in')}</div>
        <div><span>Memory</span><b>${v.mem ?? '–'} %</b><small>${v.mem_mb ? Math.round(v.mem_mb / 1024) + ' GB' : ''}${v.disk != null ? ' · disk ' + v.disk + ' %' : ''}</small>${kpiSpark(s.mem, 'c-out')}</div>
        <div><span>Uptime</span><b>${fmtUptime(v.uptime)}</b><small>${v.ha_mode > 1 ? `HA ${v.ha_mode === 2 ? 'A-A' : 'A-P'} · ${v.ha.length} members` : 'standalone'}</small></div>
      </div>
      ${empty ? `<p class="fd-note muted small">No history yet. The collector stores one point per minute (linkportal-fgt.timer) – the charts fill up over time.</p>` : ''}
      <div class="fd-charts">
        <div class="fd-wide">
          <div class="fd-ifsel">${['', ...ifNames].map((n) => `<button type="button" data-if="${esc(n)}" class="${n === fdIf ? 'on' : ''}">${n ? esc(n) : 'Sum WAN'}</button>`).join('')}</div>
          ${lineChart('Traffic' + (fdIf ? ' – ' + fdIf : ''), s.t, [{ name: 'In', cls: 'c-in', v: trIn }, { name: 'Out', cls: 'c-out', v: trOut }], 'bps', { area: true, ok: s.ok, ...cw })}
        </div>
        ${lineChart('CPU and memory', s.t, [{ name: 'CPU', cls: 'c-cpu', v: s.cpu }, { name: 'Memory', cls: 'c-mem', v: s.mem }], '%', { max: 100, ok: s.ok, ...hw })}
        ${lineChart('Sessions', s.t, [{ name: 'Sessions', cls: 'c-ses', v: s.ses }], 'n', { area: true, ok: s.ok, ...hw })}
        ${s.vt.some((x) => x) ? lineChart('VPN tunnels up', s.t, [{ name: 'Up', cls: 'c-vpn', v: s.vu }, { name: 'Total', cls: 'c-tot', v: s.vt }], 'n', { ok: s.ok, ...hw }) : ''}
        ${lineChart('New sessions per second', s.t, [{ name: 'New/s', cls: 'c-sr', v: s.sr }], 'n', { ok: s.ok, ...hw })}
      </div>
      ${slSection}
      ${slaSection}
      ${fabSection(d.fabric, v.name)}
      <div class="fd-grid">
        <section class="fd-card">
          <h3>Events <span class="muted">– ${d.events.length}</span></h3>
          ${d.events.length ? `<ul class="fd-events">${d.events.map((e) => `<li class="ev-${esc(e.l)}"><span class="ev-ico">${evIco[e.l] || 'i'}</span><span class="ev-m">${esc(e.m)}</span><time>${esc(new Date(e.t * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))}</time></li>`).join('')}</ul>` : '<p class="muted small">No events in the period.</p>'}
        </section>
        <section class="fd-card">
          <h3>Interfaces <span class="muted">– ${allIfs.filter((i) => i.up).length} of ${allIfs.length} up</span></h3>
          <table class="fd-table"><thead><tr><th>Name</th><th>Speed</th><th class="r">In</th><th class="r">Out</th></tr></thead><tbody>
          ${allIfs.map((i) => `<tr class="${i.up ? '' : 'off'}"><td><span class="dot ${i.up ? 'up' : 'down'}"></span> <b>${esc(i.name)}</b>${i.alias ? ` <span class="muted">${esc(i.alias)}</span>` : ''}</td><td class="muted">${i.speed ? (i.speed >= 1000 ? i.speed / 1000 + ' Gbit/s' : i.speed + ' Mbit/s') : '–'}</td><td class="r c-in">${fmtBps(i.in)}</td><td class="r c-out">${fmtBps(i.out)}</td></tr>`).join('')}
          </tbody></table>
        </section>
        ${vpn.length ? `<section class="fd-card"><h3>IPsec tunnels <span class="muted">– ${v.vpn_up} of ${v.vpn_total} up</span></h3>
          <ul class="fd-vpn">${vpn.map(([n, u]) => `<li class="${u ? '' : 'down'}"><span class="dot ${u ? 'up' : 'down'}"></span>${esc(n)}<span class="muted">${u ? 'up' : 'down'}</span></li>`).join('')}</ul></section>` : ''}
        ${v.ha_mode > 1 ? `<section class="fd-card"><h3>HA cluster <span class="muted">– ${v.ha_mode === 2 ? 'active-active' : 'active-passive'}</span></h3>
          <table class="fd-table"><thead><tr><th>Member</th><th>Sync</th><th class="r">CPU</th><th class="r">Memory</th></tr></thead><tbody>
          ${v.ha.map((m) => `<tr><td><b>${esc(m.name)}</b></td><td>${m.sync ? '<span class="tag new">in sync</span>' : '<span class="tag gone">not in sync</span>'}</td><td class="r">${m.cpu} %</td><td class="r">${m.mem} %</td></tr>`).join('')}
          </tbody></table></section>` : ''}
      </div>
      <p class="fd-foot muted small"><span class="dot ${v.ok ? 'up' : 'down'}"></span>Last updated ${esc(new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' }))} · ${esc(fmtVer(v.version) || 'FortiOS')}${v.starlink?.hw ? ' · Starlink ' + esc(v.starlink.hw) : ''}</p>`;
    if (fdSky === undefined && d.dev.starlink) fdSky = d.skymap || null;
    fdSl = d.dev.starlink || null;
    drawSky();
  }
  // FortiSwitch og FortiAP i detaljvinduet
  function fabSection(f, fgName) {
    if (!f || (!(f.sw || []).length && !(f.ap || []).length)) return '';
    const fw = (v) => { const m = /v(\d+\.\d+\.\d+)(?:-build0*(\d+))?/.exec(v || ''); return m ? 'v' + m[1] + (m[2] ? ' b' + m[2] : '') : v || '–'; };
    const plat = (v) => (/^([A-Z0-9]+)-v\d/.exec(v || '') || [])[1] || '';
    const cpuMem = (x) => (x.cpu != null || x.mem != null ? `${x.cpu ?? '–'} % · ${x.mem ?? '–'} %` : '–');
    const sw = (f.sw || []).map((x) => {
      const ports = x.ports || [], pu = ports.filter((p) => p[1]).length, poe = ports.reduce((a, p) => a + (p[3] || 0), 0);
      const st = x.auth !== 2 ? '<span class="tag">not authorized</span>' : x.up ? '<span class="tag new">online</span>' : '<span class="tag gone">offline</span>';
      const grid = ports.length ? `<div class="fab-ports">${ports.map((p) => `<i class="${p[1] ? 'u' : ''}${p[3] ? ' poe' : ''}" title="${esc(`${p[0]}: ${p[1] ? 'up' + (p[2] ? ' · ' + p[2] : '') : 'down'}${p[3] ? ' · PoE ' + (p[3] / 1000).toFixed(1) + ' W' : ''}`)}"></i>`).join('')}</div>` : '';
      return `<tr class="${x.up || x.auth !== 2 ? '' : 'off'}"><td><span class="dot ${x.auth !== 2 ? '' : x.up ? 'up' : 'down'}"></span> <b>${esc(x.name || x.serial)}</b>${x.serial !== x.name || x.flag ? `<div class="muted small mono">${x.serial !== x.name ? esc(x.serial) : ''}${x.flag ? ' flag ' + esc(x.flag) : ''}</div>` : ''}</td>
        <td>${esc(plat(x.ver) || '–')}</td><td class="mono small">${esc(x.ip || '–')}</td><td class="mono small" title="${esc(x.ver)}">${esc(fw(x.ver))}</td>
        <td>${ports.length ? `<span class="small">${pu}/${ports.length} up${poe ? ' · PoE ' + (poe / 1000).toFixed(1) + ' W' : ''}</span>${grid}` : '<span class="muted small">–</span>'}</td><td class="r small">${cpuMem(x)}</td><td>${st}</td></tr>`;
    }).join('');
    const ap = (f.ap || []).map((x) => {
      const on = x.state === 'online' || x.state === 'upgrading';
      const st = on ? `<span class="tag new">${esc(x.state)}</span>` : !x.session ? '<span class="tag">not connected</span>' : `<span class="tag gone">${esc(x.state)}</span>`;
      return `<tr class="${on || !x.session ? '' : 'off'}"><td><span class="dot ${on ? 'up' : x.session ? 'down' : ''}"></span> <b>${esc(x.name || x.serial)}</b><div class="muted small mono">${esc(x.serial)}${x.loc ? ' · ' + esc(x.loc) : ''}</div></td>
        <td>${esc(x.model || '–')}</td><td class="mono small">${esc(x.ip || '–')}</td><td class="mono small" title="${esc(x.ver || '')}">${esc(fw(x.ver))}</td>
        <td class="r">${x.clients == null ? '–' : x.clients}</td><td class="small">${x.uptime ? esc(fmtUptime(x.uptime)) : '–'}</td><td class="r small">${cpuMem(x)}</td><td>${st}</td></tr>`;
    }).join('');
    const swOn = (f.sw || []).filter((x) => x.auth === 2 && x.up).length, swN = (f.sw || []).filter((x) => x.auth === 2).length;
    const apOn = (f.ap || []).filter((x) => x.state === 'online' || x.state === 'upgrading').length, apN = (f.ap || []).filter((x) => x.session).length;
    return `<h3 class="fd-sec">FortiSwitch &amp; FortiAP <span class="muted small">· read ${f.ts ? esc(fmtAgo(f.ts)) + ' ago' : '–'} over SNMP${f.err ? ' · ' + esc(f.err) : ''}</span> <a class="btn small ghost fab-mon" href="#" data-fabmon="${esc(fgName || '')}">Open in Monitor</a></h3>
      <div class="fd-grid fab-grid">
        ${sw ? `<section class="fd-card fd-wide2"><h3>FortiSwitch <span class="muted">– ${swOn} of ${swN} online</span></h3>
          <table class="fd-table fab-t"><thead><tr><th>Switch</th><th>Platform</th><th>IP</th><th>Firmware</th><th>Ports</th><th class="r">CPU · mem</th><th>Status</th></tr></thead><tbody>${sw}</tbody></table></section>` : ''}
        ${ap ? `<section class="fd-card fd-wide2"><h3>FortiAP <span class="muted">– ${apOn} of ${apN} online · ${(f.ap || []).reduce((a, x) => a + (x.clients || 0), 0)} clients</span></h3>
          <table class="fd-table fab-t"><thead><tr><th>Access point</th><th>Model</th><th>IP</th><th>Firmware</th><th class="r">Clients</th><th>Uptime</th><th class="r">CPU · mem</th><th>Status</th></tr></thead><tbody>${ap}</tbody></table></section>` : ''}
      </div>`;
  }
  // Himmelkart: SNR per celle sett ovenfra. -1 = ingen data, 0 = hindret, > 0 = fri sikt
  // ---- Jordkloden: Starlink-himmelkart som en glødende kule ----
  // Data: hindringskartet fra parabolen (polar projeksjon sett ovenfra: midten = rett opp, kanten = horisonten).
  // cell(r, c) gir −1 = ingen data, 0 = blokkert, > 0 = sett. Parabolens retning (az/el) tegnes som en grønn prikk.
  // Starlink-API-et oppgir ikke satellittposisjoner, så det tegnes ingen satellitter – bare rutenett og ekte data.
  const SKY_RINGS = [75, 60, 45, 30];
  // Starlink-appens oppslag i hindringskartet (Vz/Xz/Qz/Zz/Jz i appen): kartet går fra senit ut til maxTheta (standard 80°)
  // og utvides til 90°; i jordas retningssystem snus radene, i parabolens eget dreies alt etter parabolens asimut.
  // Gir punkter i skjermretning med nord opp: {x, y} i enhetsdisken, s = størrelse (cos av senitvinkelen), cls 0 klar, 2 blokkert, 3 ingen data.
  const skyPtCache = new Map();
  function skyPoints(o, count) {
    const key = count;
    let sph = skyPtCache.get(key);
    if (!sph) {   // Fibonacci-punkter på øvre halvkule (qz i appen)
      sph = new Float32Array(count * 3); const a2 = count * 2, g = Math.PI * (3 - Math.sqrt(5));
      for (let i = 0; i < count; i++) { const y = 1 - (i / (a2 - 1)) * 2, r = Math.sqrt(1 - y * y), t = g * i; sph[i * 3] = Math.cos(t) * r; sph[i * 3 + 1] = y; sph[i * 3 + 2] = Math.sin(t) * r; }
      sph[0] = 0.015; { const u = Math.hypot(sph[0], sph[1], sph[2]); sph[0] /= u; sph[1] /= u; sph[2] /= u; }
      skyPtCache.set(key, sph);
    }
    const th = (o.theta || 80), ut = o.frame === 2, rows = o.rows, cols = o.cols;
    const pr = Math.ceil(rows / 2 * (90 / th - 1)), pc = Math.ceil(cols / 2 * (90 / th - 1)), PR = rows + pr * 2, PC = cols + pc * 2;
    const ratio = (R, C) => {   // utvidet og (i jordas system) snudd rutenett → andel blokkert, NaN = ingen data
      if (R < 0 || C < 0 || R >= PR || C >= PC) return NaN;
      const r0 = (ut ? R : PR - 1 - R) - pr, c0 = C - pc;
      if (r0 < 0 || c0 < 0 || r0 >= rows || c0 >= cols) return NaN;
      const v = o.cell(r0, c0); if (v == null || v < 0) return NaN;
      const p = Math.min(1, v), f = p < 0.5 ? 8 * p ** 4 : -8 * (p - 1) ** 4 + 1;
      return 1 - f;
    };
    const rot = ((ut ? (o.az || 0) - 90 : -90) * Math.PI) / 180, cr = Math.cos(rot), sr = Math.sin(rot), dmax = th * Math.PI / 180;
    const out = [];
    for (let i = 0; i < count; i++) {
      const m = sph[i * 3], yy = sph[i * 3 + 1], w = sph[i * 3 + 2], N = Math.hypot(m, w), E = Math.atan2(N, yy);
      if (E > dmax) continue;
      const O = N > 1e-6 ? N : 1, L = m / O, I = w / O, M = E / dmax;
      const fx = (M * I * 0.5 + 0.5) * PC, fy = (M * L * 0.5 + 0.5) * PR, x0 = Math.floor(fx), y0 = Math.floor(fy);
      const x1 = Math.min(x0 + 1, PC - 1), y1 = Math.min(y0 + 1, PR - 1), ax = fx - x0, ay = fy - y0;
      const vs = [ratio(y0, x0), ratio(y0, x1), ratio(y1, x0), ratio(y1, x1)], ws = [(1 - ax) * (1 - ay), ax * (1 - ay), (1 - ax) * ay, ax * ay];
      let sum = 0, wsum = 0; for (let j = 0; j < 4; j++) if (!Number.isNaN(vs[j])) { sum += vs[j] * ws[j]; wsum += ws[j]; }
      const rt = wsum ? sum / wsum : NaN;
      out.push({ x: m * cr - w * sr, y: m * sr + w * cr, s: yy, r: rt, cls: Number.isNaN(rt) ? 3 : rt > 0.156 ? 2 : rt > 0 ? 1 : 0 });
    }
    // Svakt blokkerte punkter blir røde bare når de ligger inntil et blokkert punkt (som i appen)
    const cell = Math.ceil(2 / 80 * 1000) / 1000, red = new Set();
    for (const p of out) if (p.cls === 2) red.add(Math.floor(p.x / cell) + ',' + Math.floor(p.y / cell));
    for (const p of out) if (p.cls === 1) {
      const cx = Math.floor(p.x / cell), cy = Math.floor(p.y / cell); let hit = false;
      for (let a = -1; a <= 1 && !hit; a++) for (let b = -1; b <= 1; b++) if (red.has((cx + a) + ',' + (cy + b))) { hit = true; break; }
      p.cls = hit ? 2 : 0;
    }
    return out;
  }
  const DIRS = ['North', 'North-east', 'East', 'South-east', 'South', 'South-west', 'West', 'North-west'];
  function drawGlobe(cv, o) {
    const W = cv.width, small = !!o.small, k = W / 420, M = small ? 5 : 44 * k, R = W / 2 - M, c0 = W / 2, ctx = cv.getContext('2d');   // k: skala for tekst/streker
    const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    ctx.clearRect(0, 0, W, W);
    // Ytre glød
    const glow = ctx.createRadialGradient(c0, c0, R * 0.85, c0, c0, R * 1.18);
    glow.addColorStop(0, dark ? 'rgba(34,211,238,.28)' : 'rgba(8,145,178,.22)'); glow.addColorStop(1, 'rgba(34,211,238,0)');
    ctx.fillStyle = glow; ctx.beginPath(); ctx.arc(c0, c0, R * 1.18, 0, Math.PI * 2); ctx.fill();
    // Kula: lys oppe til venstre, mørk mot kanten
    ctx.save(); ctx.beginPath(); ctx.arc(c0, c0, R, 0, Math.PI * 2); ctx.clip();
    const body = ctx.createRadialGradient(c0 - R * 0.35, c0 - R * 0.42, R * 0.05, c0, c0, R * 1.02);
    if (dark) { body.addColorStop(0, '#1fa8a8'); body.addColorStop(0.4, '#0d6e82'); body.addColorStop(0.78, '#0a3a50'); body.addColorStop(1, '#061c2b'); }
    else { body.addColorStop(0, '#5eead4'); body.addColorStop(0.45, '#1aa3b8'); body.addColorStop(0.85, '#0e6d86'); body.addColorStop(1, '#0b4a60'); }
    ctx.fillStyle = body; ctx.fillRect(0, 0, W, W);
    // Glans
    const sheen = ctx.createRadialGradient(c0 - R * 0.45, c0 - R * 0.5, 0, c0 - R * 0.45, c0 - R * 0.5, R * 0.75);
    sheen.addColorStop(0, 'rgba(255,255,255,.10)'); sheen.addColorStop(1, 'rgba(255,255,255,0)');
    ctx.fillStyle = sheen; ctx.fillRect(0, 0, W, W);
    // Lengdegrader (ellipser gjennom polene) og breddegrader – gir kule-følelsen
    ctx.strokeStyle = 'rgba(165,243,252,.20)'; ctx.lineWidth = small ? 0.8 : 1.1 * k;
    [0.35, 0.7].forEach((f) => { ctx.beginPath(); ctx.ellipse(c0, c0, R * f, R, 0, 0, Math.PI * 2); ctx.stroke(); });
    [-0.5, 0, 0.5].forEach((f) => { ctx.beginPath(); ctx.ellipse(c0, c0 + R * f * 0.92, R * Math.sqrt(1 - f * f), R * 0.16 * Math.sqrt(1 - f * f), 0, 0, Math.PI * 2); ctx.stroke(); });
    // Gradringer for høyde (midten = 90°)
    ctx.setLineDash(small ? [2, 3] : [4 * k, 6 * k]); ctx.strokeStyle = 'rgba(207,250,254,.32)'; ctx.lineWidth = small ? 0.8 : 1.1 * k;
    SKY_RINGS.forEach((e) => { ctx.beginPath(); ctx.arc(c0, c0, R * Math.cos(e * Math.PI / 180), 0, Math.PI * 2); ctx.stroke(); });
    ctx.setLineDash([]);
    ctx.strokeStyle = 'rgba(207,250,254,.22)';
    ctx.beginPath(); ctx.moveTo(c0 - R, c0); ctx.lineTo(c0 + R, c0); ctx.moveTo(c0, c0 - R); ctx.lineTo(c0, c0 + R); ctx.stroke();
    // Kartet tegnes som på parabolens egen statusside (samme matematikk som Starlink-appen): 6500 punkter jevnt fordelt
    // over himmelhalvkula, sett ovenfra (ortografisk – ringene tettes mot kanten). Hvert punkt slår opp i hindringskartet:
    // grått = ingen data, hvitt = parabolen har sett satellitter der (sporene), rødt = blokkert.
    const cnt = small ? 1600 : 6500, pts = skyPoints(o, cnt);
    const scale = R, rDot = 4 * (R / 475) * Math.sqrt(6500 / cnt);   // som appen: 4 px ved radius 475
    const gray = new Path2D(), white = new Path2D(), red = new Path2D();
    const layer = document.createElement('canvas'); layer.width = W; layer.height = W;
    const lc = layer.getContext('2d'); lc.fillStyle = '#ff3b5c';
    let okN = 0, obsN = 0;
    const sect = Array.from({ length: 16 }, () => [0, 0, 0]);   // røde punkter per retning (16 sektorer): antall, sum x, sum y
    for (const p of pts) {
      const x = c0 + p.x * scale, y = c0 + p.y * scale, rr = rDot * p.s * (p.cls === 3 ? 0.7 : 1);
      if (p.cls === 3) { if (!small) { gray.moveTo(x + rr, y); gray.arc(x, y, rr, 0, Math.PI * 2); } continue; }
      if (p.cls === 2) {
        obsN++; red.moveTo(x + rr, y); red.arc(x, y, rr, 0, Math.PI * 2);
        lc.beginPath(); lc.arc(x, y, rr * 2.4, 0, Math.PI * 2); lc.fill();
        const s = Math.round(((Math.atan2(p.x, -p.y) * 180 / Math.PI + 360) % 360) / 22.5) % 16;
        sect[s][0]++; sect[s][1] += p.x; sect[s][2] += p.y;
        continue;
      }
      okN++; white.moveTo(x + rr, y); white.arc(x, y, rr, 0, Math.PI * 2);
    }
    ctx.fillStyle = 'rgba(207,250,254,.16)'; ctx.fill(gray);
    ctx.fillStyle = 'rgba(240,253,250,.9)'; ctx.fill(white);
    if (obsN) {
      ctx.save(); ctx.filter = `blur(${Math.max(2, Math.round(rDot * (small ? 1.2 : 2.2)))}px)`; ctx.globalAlpha = 0.75; ctx.drawImage(layer, 0, 0); ctx.restore();
      ctx.fillStyle = '#ff5a76'; ctx.fill(red);
    }
    // Mørk kant innerst (kule-skygge)
    const rim = ctx.createRadialGradient(c0, c0, R * 0.7, c0, c0, R);
    rim.addColorStop(0, 'rgba(2,6,23,0)'); rim.addColorStop(1, dark ? 'rgba(2,6,23,.45)' : 'rgba(2,6,23,.25)');
    ctx.fillStyle = rim; ctx.fillRect(0, 0, W, W);
    ctx.restore();
    // Kant
    ctx.strokeStyle = dark ? 'rgba(103,232,249,.85)' : 'rgba(8,145,178,.85)'; ctx.lineWidth = small ? 1.5 : 2.2 * k;
    ctx.beginPath(); ctx.arc(c0, c0, R, 0, Math.PI * 2); ctx.stroke();
    // Parabolens retning
    if (o.az != null && o.el != null && !small) {
      const rr = R * Math.cos(Math.max(0, Math.min(90, o.el)) * Math.PI / 180), a = (o.az * Math.PI) / 180;
      const px = c0 + rr * Math.sin(a), py = c0 - rr * Math.cos(a);
      ctx.shadowColor = 'rgba(52,211,153,.9)'; ctx.shadowBlur = 12 * k; ctx.fillStyle = '#34d399';
      ctx.beginPath(); ctx.arc(px, py, 5.5 * k, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
      ctx.strokeStyle = 'rgba(52,211,153,.6)'; ctx.lineWidth = 1.5 * k; ctx.beginPath(); ctx.arc(px, py, 10 * k, 0, Math.PI * 2); ctx.stroke();
    }
    const txt = dark ? '#e2e8f0' : '#0f172a';
    if (small) {
      ctx.fillStyle = 'rgba(240,253,250,.9)'; ctx.font = `700 ${Math.round(W / 10)}px system-ui`; ctx.textAlign = 'center'; ctx.textBaseline = 'top';
      ctx.fillText('N', c0, M + 3); ctx.textBaseline = 'alphabetic';
    } else {
      ctx.fillStyle = 'rgba(207,250,254,.8)'; ctx.font = `${Math.round(12 * k)}px system-ui`; ctx.textAlign = 'left';
      SKY_RINGS.forEach((e) => ctx.fillText(e + '°', c0 + 6 * k, c0 - R * Math.cos(e * Math.PI / 180) + 15 * k));
      ctx.fillStyle = txt; ctx.font = `600 ${Math.round(15 * k)}px system-ui`; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      ctx.fillText('N', c0, M / 2 + 2); ctx.fillText('S', c0, W - M / 2 - 2); ctx.fillText('E', W - M / 2 + 2, c0); ctx.fillText('W', M / 2 - 2, c0);
      ctx.textBaseline = 'alphabetic';
      // Merkelapp ved den største hindringen (retningen med flest blokkerte ruter, med naboretningene): retning, andel og høyde
      if (obsN) {
        let bi = 0, bv = -1;
        for (let i = 0; i < 16; i++) { const v = sect[i][0] + (sect[(i + 15) % 16][0] + sect[(i + 1) % 16][0]) * 0.5; if (v > bv) { bv = v; bi = i; } }
        const grp = [sect[(bi + 15) % 16], sect[bi], sect[(bi + 1) % 16]], gn = grp.reduce((a, g) => a + g[0], 0);
        const mx = grp.reduce((a, g) => a + g[1], 0) / gn, my = grp.reduce((a, g) => a + g[2], 0) / gn;
        const az = (Math.atan2(mx, -my) * 180 / Math.PI + 360) % 360, el = Math.round(Math.acos(Math.min(1, Math.hypot(mx, my))) * 180 / Math.PI);
        const pct = okN + obsN ? (100 * gn) / (okN + obsN) : 0;
        const label = `${DIRS[Math.round(az / 45) % 8]} obstruction`, sub = `${pct < 1 ? pct.toFixed(1) : Math.round(pct)} % · ${el}° elev`;
        const px = c0 + mx * R, py = c0 + my * R;
        ctx.font = `600 ${Math.round(13 * k)}px system-ui`;
        const lw = ctx.measureText(label).width; ctx.font = `${Math.round(12 * k)}px system-ui`;
        const bw = Math.max(lw, ctx.measureText(sub).width) + 22 * k, bh = 44 * k;
        let bx = px + (mx >= 0 ? 16 * k : -bw - 16 * k), by = py - bh - 12 * k;
        bx = Math.max(2, Math.min(W - bw - 2, bx)); by = Math.max(2, Math.min(W - bh - 2, by));
        ctx.strokeStyle = 'rgba(248,113,113,.8)'; ctx.lineWidth = 1.2 * k;
        ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(bx + (mx >= 0 ? 0 : bw), by + bh / 2); ctx.stroke();
        ctx.fillStyle = dark ? 'rgba(15,23,42,.92)' : 'rgba(255,255,255,.95)'; ctx.strokeStyle = 'rgba(248,113,113,.75)';
        ctx.beginPath(); ctx.roundRect(bx, by, bw, bh, 8 * k); ctx.fill(); ctx.stroke();
        ctx.textAlign = 'left'; ctx.fillStyle = '#f87171'; ctx.font = `600 ${Math.round(13 * k)}px system-ui`; ctx.fillText(label, bx + 11 * k, by + 19 * k);
        ctx.font = `${Math.round(12 * k)}px system-ui`; ctx.fillStyle = dark ? '#fca5a5' : '#b91c1c'; ctx.fillText(sub, bx + 11 * k, by + 35 * k);
      }
    }
    return { clear: okN + obsN ? Math.round((1000 * okN) / (okN + obsN)) / 10 : null, obstructed: obsN };
  }
  function drawMiniSky(cv) {
    const n = +cv.dataset.n || 32, s = cv.dataset.sky || '';
    drawGlobe(cv, { rows: n, cols: n, small: true, theta: +cv.dataset.theta || 80, frame: +cv.dataset.frame || 0, az: cv.dataset.az !== '' ? +cv.dataset.az : 0, cell: (r, k) => { const ch = s[r * n + k]; return ch === '.' || ch == null ? -1 : ch === '0' ? 0 : +ch / 9; } });
  }
  // Rotation og Tilt med Starlink-appens egne regler (Jk/ES/e0 i appen): parabolen er justert når den peker innenfor
  // en kjegle på 5° rundt målet. Ønsket høyde er høyst 70°; over 50° godtas også alt opp til 75° (90° for mobile).
  // Kilen på Rotation er toleransen i asimut ved denne høyden, kilen på Tilt er det godkjente høydeområdet.
  function alignEval(sl) {
    const a = sl.align || {}, D = Math.PI / 180, FO = 5;
    const m = sl.az ?? a.az, el = sl.el ?? a.el;
    if (m == null || el == null) return null;
    const d = a.del != null && a.del !== 0 ? Math.min(70, a.del) : 70, c = a.daz ?? 0, f = sl.mobile ? 90 : 75;
    const ES = (ta, ba, te, be) => Math.acos(Math.min(1, Math.cos(be * D) * Math.cos(te * D) * Math.cos((ba - ta) * D) + Math.sin(be * D) * Math.sin(te * D))) / D;
    const e0 = (t, e) => { const p = (Math.cos(FO * D) - Math.sin(e * D) * Math.sin(t * D)) / (Math.cos(t * D) * Math.cos(e * D)); if (p < -1) return 180; const r = Math.acos(p) / D; return Number.isNaN(r) ? 0 : r; };
    let E = (c - m) % 360; E = E < -180 ? E + 360 : E < 180 ? E : E - 360;
    const valid = a.att === 1 || a.att === 2, L = d >= 50;
    const C = Math.acos(Math.min(1, Math.sqrt(Math.cos(E * D) ** 2 * Math.cos(el * D) ** 2 + Math.sin(el * D) ** 2))) / D;
    const aligned = valid && (ES(c, m, d, el) < FO || (L && ES(c, m, f, el) < FO) || (L && el > d && el < f && Math.abs(E) < 90 && Math.abs(C) < FO));
    const tol = Math.max(e0(d, el), L ? e0(f, el) : 0, L && el < f && el > d ? e0(el, el) : 0);
    return { known: !!sl.align, valid, aligned, az: m, el, daz: c, del: d, tol: Math.min(tol, 180), lo: Math.max(0, Math.min(90, d - FO)), hi: Math.max(0, Math.min(90, (L ? f : d) + FO)), offAz: Math.abs(E) };
  }
  function alignGauges(sl) {
    const g = alignEval(sl);
    if (!g) return '';
    const P = (cx, cy, r, deg) => [cx + r * Math.sin(deg * Math.PI / 180), cy - r * Math.cos(deg * Math.PI / 180)].map((v) => v.toFixed(1)).join(',');
    let t = '';
    for (let d = 0; d < 360; d += 5) if (d % 90) t += `M${P(80, 80, 60, d)}L${P(80, 80, d % 15 ? 57 : 55, d)}`;
    const tw = Math.max(1.5, g.tol), big = tw * 2 > 180 ? 1 : 0;
    const rot = `<svg class="ag" viewBox="0 0 160 160" role="img" aria-label="Rotation ${Math.round(g.az)} degrees">
      <path class="ag-tick" d="${t}"/>
      ${g.known ? (tw >= 180 ? '<circle class="ag-want" cx="80" cy="80" r="56"/>' : `<path class="ag-want" d="M80,80L${P(80, 80, 56, g.daz - tw)}A56,56 0 ${big} 1 ${P(80, 80, 56, g.daz + tw)}Z"/>`) : ''}
      <rect class="ag-dish" x="72" y="70" width="16" height="20" rx="1.5" transform="rotate(${g.az.toFixed(1)} 80 80)"/>
      <path class="ag-now" d="M80,80L${P(80, 80, 54, g.az)}"/>
      <text class="ag-lbl" x="80" y="13">N</text><text class="ag-lbl" x="150" y="84">E</text><text class="ag-lbl" x="80" y="156">S</text><text class="ag-lbl" x="10" y="84">W</text></svg>`;
    const ox = 30, oy = 132, R = 112, Q = (r, e) => [ox + r * Math.cos(e * Math.PI / 180), oy - r * Math.sin(e * Math.PI / 180)].map((v) => v.toFixed(1)).join(',');
    t = '';
    for (let e = 0; e <= 90; e += 3) t += `M${Q(R, e)}L${Q(e % 15 ? R - 4 : R - 7, e)}`;
    const pa = (g.el - 90) * Math.PI / 180, p1 = [ox + 17 * Math.cos(pa), oy - 17 * Math.sin(pa)], p2 = [ox - 17 * Math.cos(pa), oy + 17 * Math.sin(pa)];
    const tilt = `<svg class="ag" viewBox="0 0 160 160" role="img" aria-label="Tilt ${Math.round(g.el)} degrees">
      <path class="ag-tick" d="${t}"/>
      ${g.known ? `<path class="ag-want" d="M${ox},${oy}L${Q(R - 10, g.hi)}A${R - 10},${R - 10} 0 0 1 ${Q(R - 10, g.lo)}Z"/>` : ''}
      <path class="ag-now" d="M${ox},${oy}L${Q(R - 12, g.el)}"/>
      <path class="ag-plate" d="M${p1.map((v) => v.toFixed(1)).join(',')}L${p2.map((v) => v.toFixed(1)).join(',')}"/>
      <text class="ag-lbl sm" x="${ox + 6}" y="${oy - R + 6}">90°</text><text class="ag-lbl sm" x="${ox + R - 2}" y="${oy + 14}">0°</text></svg>`;
    const dot = !g.known ? 'idle' : !g.valid ? 'idle' : g.aligned ? 'up' : 'warn';
    const state = !g.known ? '' : !g.valid ? ' <span class="muted">· still estimating</span>' : g.aligned ? ' <span class="up-t">· aligned</span>' : ' <span class="wn">· not aligned</span>';
    const card = (name, svg, val) => `<div class="ag-card"><div class="ag-head"><span>${name}</span><span class="dot ${dot}"></span></div>${svg}<div class="ag-val">${val}</div></div>`;
    return `<div class="sky-align">${card('Rotation', rot, `<b>${Math.round(g.az)}°</b>${g.known ? ` <span class="muted">· target ${Math.round(g.daz)}° ± ${Math.round(Math.min(g.tol, 180))}°</span>` : ''}`)}
      ${card('Tilt', tilt, `<b>${Math.round(g.el)}°</b>${g.known ? ` <span class="muted">· OK ${Math.round(g.lo)}–${Math.round(g.hi)}°</span>` : ''}`)}</div>${state ? `<p class="ag-state small">Alignment${state}</p>` : ''}`;
  }
  function drawSky() { drawSkyFor($('fd-sky'), $('fd-sky-note'), fdSky, fdSl); }
  function drawSkyFor(cv, note, sky, slv) {
    if (!cv) return;
    if (!sky) { if (note) note.textContent = 'The dish returned no sky map (may need newer/older firmware).'; cv.hidden = true; return; }
    const { rows, cols, snr } = sky, sl = slv || {};
    const res = drawGlobe(cv, { rows, cols, az: sl.az, el: sl.el, theta: sky.max_theta, frame: sky.frame, cell: (r, k) => snr[r * cols + k] });
    if (note) {
      const g = res.clear == null ? 0 : res.clear;
      note.innerHTML = `${alignGauges(sl)}<div class="sky-stats"><span>${sl.gps_sats != null ? `<b>${esc(String(sl.gps_sats))}</b> GPS satellites` : 'GPS –'}</span>
          <span>Azimuth <b>${sl.az != null ? Math.round(sl.az) + '°' : '–'}</b></span><span>Elevation <b>${sl.el != null ? Math.round(sl.el) + '°' : '–'}</b></span>
          <svg class="sky-gauge" viewBox="0 0 40 24" aria-hidden="true"><path class="sg-bg" d="M4,21 A16,16 0 0 1 36,21"/><path class="sg-fg" pathLength="100" stroke-dasharray="${g.toFixed(1)} 100" d="M4,21 A16,16 0 0 1 36,21"/></svg></div>
        <div class="sky-clear ${res.clear != null && res.clear < 95 ? 'wn' : ''}"><span class="dot ${res.clear != null && res.clear < 95 ? 'warn' : 'up'}"></span>Clear sky view: <b>${res.clear == null ? '–' : res.clear + ' %'}</b></div>
        <p class="muted small sky-help">Seen from above – the centre is straight up, the edge is the horizon. White dots = where the dish has tracked satellites, red = blocked, green dot = where the dish points.</p>`;
    }
  }
  function openFw(id) {
    fdId = id; fdIf = ''; fdSky = undefined;
    $('fd-body').innerHTML = '<div class="fw-skel"></div>';
    if (!fwDlg.open) fwDlg.showModal();
    loadFwDetail();
    clearInterval(fdTimer);
    fdTimer = setInterval(() => { if (fwDlg.open && !document.hidden) loadFwDetail(); }, 60000);
  }
  if (fwDlg) {
    $('groups').addEventListener('click', (e) => {
      const card = e.target.closest('.fw-card[data-fw]');
      if (!card || body.classList.contains('dash-edit') || e.target.closest('a,button,.w-ctl')) return;
      openFw(card.dataset.fw);
    });
    $('fd-close').addEventListener('click', () => fwDlg.close());
    fwDlg.addEventListener('close', () => { clearInterval(fdTimer); fdId = null; });
    fwDlg.addEventListener('click', (e) => { if (e.target === fwDlg) fwDlg.close(); });
    // «Open in Monitor» for FortiSwitch/FortiAP: lukk og filtrer Monitor på FortiGate-en
    fwDlg.addEventListener('click', (e) => {
      const a = e.target.closest('[data-fabmon]');
      if (!a) return;
      e.preventDefault();
      fwDlg.close();
      setView('monitor');
      const q = $('mon-q');
      if (q) { q.value = a.dataset.fabmon; monQ = a.dataset.fabmon; }
      setTimeout(() => { if (monData.length) paintMonitor(); }, 50);
    });
    $('fd-range').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-r]'); if (!b) return;
      fdRange = b.dataset.r;
      $('fd-range').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
      loadFwDetail();
    });
    $('fd-body').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-if]'); if (!b) return;
      fdIf = b.dataset.if; loadFwDetail();
    });
  }

  // -------------------------------------------------------------
  //  Monitor: detaljvindu med svartid og oppetid over tid
  // -------------------------------------------------------------
  const monDlg = $('mon-dlg');
  let mdId = null, mdRange = '24h', mdCur = null;
  function updateAckBtn(m) {
    const b = $('md-ack');
    if (!b) return;
    const down = m && ['down', 'unreach'].includes(m.st);
    b.hidden = !CFG.isAdmin || !m || !m.id || (!down && !m.ack);
    b.disabled = false;
    b.classList.toggle('is-muted', !!m?.ack);
    b.textContent = m?.ack ? 'Known issue · remove' : 'Acknowledge';
    b.title = m?.ack ? 'Acknowledged' + (m.ack.note ? ': ' + m.ack.note : '') + ' – click to remove' : 'Mark as a known issue until it is back up – no banner or new notifications';
  }
  function updateMuteBtn(m) {
    updateAckBtn(m);
    const b = $('md-mute');
    if (!b) return;
    if (!CFG.isAdmin || !m || !m.id) { b.hidden = true; return; }
    b.hidden = false;
    b.disabled = false;
    const muted = !!m.maint;
    b.classList.toggle('is-muted', muted);
    b.textContent = muted ? 'Muted · unmute' : 'Mute 1h';
    b.title = muted ? `Active maintenance: ${m.maint} – click to end early` : 'Create a 1-hour maintenance window for this check';
  }
  function openMon(id) {
    if (!monDlg) return;
    mdId = id;
    $('md-body').innerHTML = '<div class="fw-skel"></div>';
    if (!monDlg.open) monDlg.showModal();
    loadMonDetail();
  }
  async function loadMonDetail() {
    if (!mdId) return;
    try {
      const d = await api({ a: 'mon_hist', id: mdId, range: mdRange });
      const m = d.check || {}, h = d.hist || { t: [], ms: [], ok: [] };
      mdCur = m;
      $('md-name').textContent = m.name || '';
      $('md-sub').textContent = `${m.target || ''} · ${m.type ? m.type.toUpperCase() : ''} · every ${m.interval >= 60 ? m.interval / 60 + ' min' : m.interval + ' s'}`;
      $('md-dot').className = 'dot ' + (MON_CLS[m.st] || '');
      updateMuteBtn(m);
      const w = Math.max(320, ($('md-body').clientWidth || 760) - 40);
      const okBin = h.ok.map((v) => (v == null ? null : v < 0.5 ? 0 : 1));
      const avail = h.ok.map((v) => (v == null ? null : Math.round(v * 1000) / 10));
      const ev = (d.events || []).map((e) => `<li><span class="muted small nowrap">${esc(new Date(e.t * 1000).toLocaleString('en-GB', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }))}</span> <span class="badge ${MON_CLS[e.st] || ''}">${MON_NO[e.st] || esc(e.st)}</span> <span class="small">${esc(e.msg)}</span></li>`).join('');
      const cert = m.cert_end ? new Date(m.cert_end * 1000).toLocaleDateString('en-GB') : null;
      const msVals = (h.ms || []).filter((v) => v != null && Number.isFinite(Number(v))).map(Number);
      const msMin = msVals.length ? Math.min(...msVals) : null;
      const msAvg = msVals.length ? msVals.reduce((a, b) => a + b, 0) / msVals.length : null;
      const msMax = msVals.length ? Math.max(...msVals) : null;
      const statsBar = msVals.length > 1
        ? `<div class="md-stats"><div><span>Min</span><b>${fmtMs(msMin)} ms</b></div><div><span>Avg</span><b>${fmtMs(msAvg)} ms</b></div><div><span>Max</span><b>${fmtMs(msMax)} ms</b></div></div>`
        : '';
      const pSt = m.parent_st || 'unknown';
      const pCls = MON_CLS[pSt] || 'idle';
      const pLbl = MON_NO[pSt] || pSt;
      const parentPill = m.parent
        ? (m.parent_id
          ? `<button type="button" class="md-parent st-${esc(pCls)}" data-mon-jump="${esc(m.parent_id)}" title="Open parent check: ${esc(m.parent)}">${icon('topo')} <span>Parent: <b>${esc(m.parent)}</b></span><span class="md-p-st">${esc(pLbl)}</span></button>`
          : `<div class="md-parent st-${esc(pCls)}">${icon('topo')} <span>Parent: <b>${esc(m.parent)}</b></span></div>`)
        : '';
      $('md-body').innerHTML = `<div class="md-kpis">
          <div><span>Status</span><b class="${MON_CLS[m.st] || ''}">${MON_NO[m.st] || '–'}</b><small>${m.since ? 'since ' + esc(new Date(m.since * 1000).toLocaleString('en-GB', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })) : ''}</small></div>
          <div><span>Response now</span><b>${m.ms != null && m.st !== 'down' ? fmtMs(m.ms) + ' ms' : '–'}</b><small>${esc(m.err || '')}</small></div>
          <div><span>Uptime 24 h</span><b>${fmtUp(m.up24)}</b></div><div><span>Uptime 7 d</span><b>${fmtUp(m.up7)}</b></div>
          ${cert ? `<div><span>Certificate</span><b>${esc(cert)}</b><small>expires</small></div>` : ''}
        </div>
        ${h.t.length > 1 ? lineChart('Response time', h.t, [{ name: 'Response time', cls: 'c-in', v: h.ms }], 'ms', { area: true, ok: okBin, w, range: mdRange })
                         + statsBar
                         + lineChart('Availability', h.t, [{ name: 'Up', cls: 'c-cpu', v: avail }], '%', { max: 100, ok: okBin, w, h: 120, range: mdRange })
                         : '<p class="muted small">Not enough measurements in the period yet.</p>'}
        ${parentPill}
        <h3>Activity &amp; Events</h3>${ev ? `<ul class="md-events">${ev}</ul>` : '<p class="muted small">No changes recorded.</p>'}`;
    } catch (e) { $('md-body').innerHTML = `<p class="bad">${esc(e.message)}</p>`; }
  }
  if (monDlg) {
    $('mon').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-mon]');
      if (!tr || e.target.closest('a')) return;
      mdId = tr.dataset.mon;
      $('md-body').innerHTML = '<div class="fw-skel"></div>';
      if (!monDlg.open) monDlg.showModal();
      loadMonDetail();
    });
    $('md-body').addEventListener('click', (e) => {
      const jump = e.target.closest('[data-mon-jump]');
      if (!jump) return;
      mdId = jump.dataset.monJump;
      $('md-body').innerHTML = '<div class="fw-skel"></div>';
      loadMonDetail();
    });
    $('md-ack')?.addEventListener('click', async () => {
      if (!mdId || !CFG.isAdmin) return;
      const b = $('md-ack'), clear = !!mdCur?.ack;
      let note = '';
      if (!clear) { note = window.prompt('Known issue – optional note (it is cleared automatically when the check is back up):', '') ?? null; if (note === null) return; }
      b.disabled = true;
      try {
        const r = await api({ a: 'mon_ack' }, { method: 'POST', body: JSON.stringify({ ids: [mdId], clear, note, days: 0, csrf: CFG.csrf }) });
        if (r.error) throw new Error(r.error);
        toast(clear ? 'Acknowledgement removed' : 'Acknowledged until it is back up', 'ok');
        await Promise.all([loadMonDetail(), loadMonitor()]); incPoll();
      } catch (e) { toast('Could not save: ' + e.message, 'err'); b.disabled = false; }
    });
    $('md-mute')?.addEventListener('click', async () => {
      if (!mdId || !CFG.isAdmin) return;
      const b = $('md-mute');
      b.disabled = true;
      try {
        const unmute = !!(mdCur && mdCur.maint);
        const r = await api({ a: 'mon_mute' }, { method: 'POST', body: JSON.stringify({ id: mdId, unmute, minutes: 60, csrf: CFG.csrf }) });
        if (r.error) throw new Error(r.error);
        toast(r.muted ? 'Muted for 1 hour (maintenance window created)' : 'Maintenance window removed', 'ok');
        await Promise.all([loadMonDetail(), loadMonitor()]);
      } catch (e) {
        toast('Could not update maintenance: ' + e.message, 'err');
        b.disabled = false;
      }
    });
    $('mon').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('tr[data-mon]')) e.target.click(); });
    $('md-close').addEventListener('click', () => monDlg.close());
    monDlg.addEventListener('click', (e) => { if (e.target === monDlg) monDlg.close(); });
    monDlg.addEventListener('close', () => { mdId = null; mdCur = null; });
    $('md-range').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-r]'); if (!b) return;
      mdRange = b.dataset.r;
      $('md-range').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
      loadMonDetail();
    });
    monDlg.addEventListener('mousemove', chartHover);
    monDlg.addEventListener('mouseleave', chartLeave);
  }

  // -------------------------------------------------------------
  //  Oppstart
  // -------------------------------------------------------------
  const [hv, hs] = location.hash.replace(/^#/, '').split('/');
  setView(hv || 'links', hs);
  // Hurtigsøket: bytt visning, og fyll ut felt eller åpne detaljvinduet det ble bedt om
  function cmdGo(d) {
    setView(d.view, d.sub || undefined);
    // Verktøy med to utgaver på samme side: feltet må være synlig før det fylles ut
    if (d.fill && d.sub === 'ping') $('ping-mode')?.querySelector('[data-pm="portal"]')?.click();
    if (d.fill && d.sub === 'ssl') $('ssl-mode')?.querySelector('[data-sm="single"]')?.click();
    if (d.fill && $(d.fill[0])) $(d.fill[0]).value = d.fill[1];
    if (d.from && $('nt-from')) {
      try { localStorage.setItem('lp.ntFrom', d.from); } catch (e) { /* privat vindu */ }
      const f = $('nt-from');
      if ([...f.options].some((o) => o.value === d.from && !o.disabled) && f.value !== d.from) { f.value = d.from; f.dispatchEvent(new Event('change', { bubbles: true })); }
    }
    if (d.focus) $(d.focus)?.focus();
    if (d.open) openFleetItem({ open: d.open });
    if (d.mon) openMon(d.mon);
  }
  cmdHost = { go: cmdGo, links: () => links.length ? links : null, sites: () => siteList, site: setActiveSite, copy: copyText, state: (l) => (liveStatus && hasHost(l.url) ? linkState(l.id).replace('pending', '') : null) };
  Dash.applyFront();
  try { const d = JSON.parse(sessionStorage.getItem('lp.go') || 'null'); sessionStorage.removeItem('lp.go'); if (d) cmdGo(d); } catch (e) { /* ingenting å åpne */ }
  window.addEventListener('hashchange', () => { const [v2, s2] = location.hash.replace(/^#/, '').split('/'); setView(v2 || 'links', s2); });
  loadLinks();
}

// Admin: knapp som fyller inn et felt (f.eks. «Denne serveren» i DNS)
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-fill]');
  if (!b) return;
  const t = document.getElementById(b.dataset.fill);
  if (t) { t.value = b.dataset.value || ''; t.focus(); }
});
