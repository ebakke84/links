'use strict';
// Link Portal – Starlink-kartet (Monitor → Starlink map). Lastes av app.js først når fanen åpnes.
// Banedataene kommer fra portalen (api.php?a=satmap). Posisjonene regnes ut her, én gang i sekundet (SGP4, vendor/satellite.min.js),
// og tegningen glir mellom dem. Kartet tegnes selv fra vendor/worldmap.json, så ingenting hentes fra andre nettsteder.
window.SatMap = (function () {
  const RAD = Math.PI / 180, EARTH = 6371, MAXZ = 7.5;
  const $ = (id) => document.getElementById(id);
  const num = (x, d = 0) => x.toLocaleString('en-GB', { minimumFractionDigits: d, maximumFractionDigits: d });
  const hm = (ms) => new Date(ms).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  const DIRS = ['north', 'northeast', 'east', 'southeast', 'south', 'southwest', 'west', 'northwest'];
  const dir = (a) => DIRS[Math.round(a / 45) % 8];

  // Generasjonen står ikke i banedataene, men SpaceX bruker en egen nummerserie i navnet for hver
  const TYPES = [['v1', 'v1.0'], ['v15', 'v1.5'], ['v2m', 'v2 mini'], ['dtc', 'v2 mini, mobile phones'], ['v3', 'v3'], ['other', 'Unknown']].map(([id, name]) => ({ id, name, show: true, up: 0, all: 0, color: '#888' }));
  function typeOf(name) {
    const m = /^STARLINK-(\d+)/.exec(name), n = m ? +m[1] : 0;
    const id = /\[DTC\]/.test(name) || (n >= 11000 && n < 12000) ? 'dtc' : n >= 1000 && n < 3000 ? 'v1' : n >= 3000 && n < 7000 ? 'v15' : n >= 30000 && n < 40000 ? 'v2m' : n >= 40000 && n < 50000 ? 'v3' : 'other';
    return TYPES.find((t) => t.id === id);
  }

  let cfg, on = false, ready = false, sat = [], sel = null, over = [], place = null, here = null, etag = '', fetched = 0, serverErr = '';
  let calcAt = 0, timers = [], raf = 0, listAt = 0, trackAt = 0, track = [], ringR = 0;
  let best = null, next = null, nextAt = 0, follow = true;   // den høyeste nå, den som overtar, og om kartet skal følge den beste
  let names = { countries: [], cities: [] }, land = null, borders = null, col = {}, cv, ctx, W = 0, H = 0, view = { x: .53, y: .29, z: 4 }, dirty = true, auto = true, big = 1, back = null;

  // ---- Kartprojeksjon (Web Mercator, verden = 0..1 i begge retninger) ----
  const mx = (lon) => (lon + 180) / 360;
  const my = (lat) => { const s = Math.sin(Math.max(-85, Math.min(85, lat)) * RAD); return .5 - Math.log((1 + s) / (1 - s)) / (4 * Math.PI); };
  const size = () => 256 * Math.pow(2, view.z);
  const minZ = () => Math.log2(Math.max(W / 1.6, H, 256) / 256);
  function clampView() {
    view.z = Math.max(minZ(), Math.min(MAXZ, view.z));
    const h = H / size() / 2;
    view.y = h >= .5 ? .5 : Math.max(h, Math.min(1 - h, view.y));
    view.x = ((view.x % 1) + 1) % 1;
    dirty = true;
  }
  // Utsnittet der hele sirkelen akkurat får plass. Brukes til du selv flytter eller zoomer, også når kartet skifter størrelse (TV-modus).
  function fit() {
    if (!place || !W) return;
    const r = ringR / RAD, top = my(Math.min(84, place.lat + r)), bot = my(Math.max(-84, place.lat - r)), q = Math.sin(ringR) / Math.cos(place.lat * RAD);
    const wide = q < 1 ? Math.asin(q) / Math.PI : 1;
    view.z = Math.log2(Math.min(H * .95 / (bot - top), W * .95 / wide) / 256); view.x = mx(place.lon); view.y = (top + bot) / 2; auto = true; clampView();
  }
  function toScreen(x, y) { const s = size(); let dx = x - view.x; dx -= Math.round(dx); return [W / 2 + dx * s, H / 2 + (y - view.y) * s]; }
  function zoomAt(px, py, dz) {
    auto = false;
    const s0 = size(), wx = view.x + (px - W / 2) / s0, wy = view.y + (py - H / 2) / s0;
    view.z += dz; clampView();
    const s1 = size(); view.x = wx - (px - W / 2) / s1; view.y = wy - (py - H / 2) / s1; clampView();
  }

  function paths(d) {
    const line = (p, a, close) => {
      let x = a[0], y = a[1]; p.moveTo(mx(x / 100), my(y / 100));
      for (let i = 2; i < a.length; i += 2) { x += a[i]; y += a[i + 1]; p.lineTo(mx(x / 100), my(y / 100)); }
      if (close) p.closePath();
    };
    land = new Path2D(); d.land.forEach((a) => line(land, a, true));
    names = { countries: d.countries, cities: d.cities };
    borders = new Path2D(); d.borders.forEach((a) => line(borders, a, false));
  }
  function colors() {
    const s = getComputedStyle($('sm-map')), v = (n) => s.getPropertyValue(n).trim();
    col = { sea: v('--sm-sea'), land: v('--sm-land'), coast: v('--sm-coast'), border: v('--sm-border'), ring: v('--sm-ring'), city: v('--sm-city'), font: s.fontFamily, sel: v('--sm-sel'), place: v('--sm-place'), fg: v('--fg'), bg: v('--card-solid') };
    TYPES.forEach((t) => { t.color = v('--sm-' + t.id); });
    dirty = true;
  }
  // Selve kartet tegnes på et eget lerret, bare når det er flyttet. Satellittene tegnes oppå, i hvert bilde.
  function drawBack() {
    const r = cv.width / W, b = back.getContext('2d'), s = size();
    if (back.width !== cv.width || back.height !== cv.height) { back.width = cv.width; back.height = cv.height; }
    b.setTransform(1, 0, 0, 1, 0, 0); b.fillStyle = col.sea; b.fillRect(0, 0, back.width, back.height);
    const half = W / s / 2;
    for (let k = Math.floor(view.x - half) - 1; k <= Math.floor(view.x + half) + 1; k++) {   // én ekstra på hver side: Russland fortsetter forbi datolinjen
      b.setTransform(s * r, 0, 0, s * r, (W / 2 + (k - view.x) * s) * r, (H / 2 - view.y * s) * r);
      b.fillStyle = col.land; b.fill(land, 'evenodd');
      b.lineWidth = .8 / s; b.strokeStyle = col.border; b.stroke(borders);
      b.strokeStyle = col.coast; b.stroke(land);
    }
    b.setTransform(r, 0, 0, r, 0, 0); drawNames(b);
    dirty = false;
  }
  // Land og byer, de største først. Det som ville overlappet et navn som alt står der, hoppes over.
  const widths = new Map();
  function drawNames(b) {
    const used = [], z = view.z, free = (x, y, w, h) => { if (x < 2 || y < 2 || x + w > W - 2 || y + h > H - 2) return false; if (used.some((u) => x < u[0] + u[2] && x + w > u[0] && y < u[1] + u[3] && y + h > u[1])) return false; used.push([x - 6, y - 3, w + 12, h + 6]); return true; };
    const width = (f, t) => { const k = f + t; if (!widths.has(k)) widths.set(k, b.measureText(t).width); return widths.get(k); };
    const text = (t, x, y) => { b.strokeText(t, x, y); b.fillText(t, x, y); };
    b.textBaseline = 'middle'; b.lineJoin = 'round'; b.lineWidth = 3; b.strokeStyle = col.land; b.fillStyle = col.city;
    if (big === 1) used.push([0, 0, 56, 150]);   // zoomknappene
    if (z >= 2.6) {
      b.font = `600 ${13 * big}px ${col.font}`;
      for (const [n, lon, lat, area] of names.countries) {
        if (area * Math.pow(4, z) < 9000) break;
        const t = n.toUpperCase(), [x, y] = toScreen(mx(lon / 100), my(lat / 100)), w = width('c', t);
        if (free(x - w / 2, y - 8 * big, w, 16 * big)) { b.globalAlpha = .75; text(t, x - w / 2, y); b.globalAlpha = 1; }
      }
    }
    const min = z < 3 ? 1e9 : z < 3.7 ? 4000 : z < 4.4 ? 500 : z < 5.2 ? 300 : z < 6 ? 60 : 0;   // tusen innbyggere
    b.font = `500 ${13 * big}px ${col.font}`;
    for (const [n, lon, lat, pop] of names.cities) {
      if (pop < min) break;
      const [x, y] = toScreen(mx(lon / 100), my(lat / 100)); if (x < 0 || y < 0 || x > W || y > H) continue;
      const w = width('b', n);
      if (free(x - 4, y - 8 * big, w + 14, 16 * big)) { text(n, x + 9, y); } else if (free(x - w - 10, y - 8 * big, w + 14, 16 * big)) text(n, x - w - 9, y); else continue;
      b.beginPath(); b.arc(x, y, 3, 0, 7); b.fill();
    }
  }
  // Generasjonen under hver satellitt innen rekkevidde. Samme rekkefølge hver gang, så lappene ikke blinker når to er nær hverandre.
  function typeNames(dots, halo, taken) {
    const used = [...taken], [px, py] = toScreen(mx(place.lon), my(place.lat)), hit = (a, b) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
    ctx.font = `650 ${13 * big}px ${col.font}`; ctx.textBaseline = 'middle'; ctx.lineJoin = 'round'; ctx.lineWidth = 4; ctx.strokeStyle = col.sea;
    used.push([px - 10, py - 10, px + 10, py + 10]);
    dots.sort((a, b) => (a[3].id < b[3].id ? -1 : 1));
    for (const [x, y, c, s] of dots) {
      if (s === sel) continue;   // den valgte har allerede navn og type
      const t = s.type.id === 'dtc' ? 'v2 mini mobile' : s.type.name, w = ctx.measureText(t).width / 2, ty = y + halo + 10 * big, box = [x - w - 2, ty - 8 * big, x + w + 2, ty + 8 * big];
      if (used.some((u) => hit(u, box))) continue;
      used.push(box); ctx.strokeText(t, x - w, ty); ctx.fillStyle = c; ctx.fillText(t, x - w, ty);
    }
  }
  // Navnelapper på kartet: stedet og den valgte satellitten. De legges på hver sin side av hverandre, for den beste er ofte like ved.
  function placeLabel(t, x, y, color, dx, dy) {   // dx: -1 venstre, 0 midt under/over, 1 høyre
    ctx.font = `650 ${14 * big}px ${col.font}`;
    let s = t; if (ctx.measureText(s).width > W * .6) { while (s.length > 4 && ctx.measureText(s + '…').width > W * .6) s = s.slice(0, -1); s = s.trimEnd() + '…'; }
    const w = ctx.measureText(s).width; let lx = dx === 0 ? x - w / 2 : dx > 0 ? x + 18 * big : x - w - 18 * big;
    if (dx > 0 && lx + w > W - 6) lx = x - w - 18 * big; else if (dx < 0 && lx < 6) lx = x + 18 * big;
    lx = Math.max(6, Math.min(W - w - 6, lx)); const ly = Math.max(12, Math.min(H - 12, y + dy * big));
    return { s, x: lx, y: ly, color, box: [lx - 4, ly - 10 * big, lx + w + 4, ly + 10 * big] };
  }
  function labels() {
    const out = [], [px, py] = toScreen(mx(place.lon), my(place.lat)), inside = (x, y) => x > 0 && y > 0 && x < W && y < H;
    const [sx, sy] = sel && sel.b ? at(sel, frac()) : [-1e4, -1e4], up = sy <= py;
    if (inside(px, py)) out.push(placeLabel(place.name, px, py, col.place, 0, up || Math.hypot(sx - px, sy - py) > 90 * big ? 24 : -24));
    if (inside(sx, sy)) {
      const l = placeLabel(`${sel.name.replace(' [DTC]', '')} · ${sel.type.name}`, sx, sy, col.fg, sx >= px ? 1 : -1, up ? -16 : 18);
      // Ble den likevel liggende over stedet, flyttes den loddrett klar av det
      if (l.box[0] < px + 14 && l.box[2] > px - 14 && l.box[1] < py + 12 && l.box[3] > py - 12) { l.y = Math.max(12, Math.min(H - 12, py + (up ? -28 : 28) * big)); l.box[1] = l.y - 10 * big; l.box[3] = l.y + 10 * big; }
      out.push(l);
    }
    return out;
  }
  function drawLabels(list) {
    ctx.font = `650 ${14 * big}px ${col.font}`; ctx.textBaseline = 'middle'; ctx.lineJoin = 'round'; ctx.lineWidth = 4; ctx.strokeStyle = col.sea;
    for (const l of list) { ctx.strokeText(l.s, l.x, l.y); ctx.fillStyle = l.color; ctx.fillText(l.s, l.x, l.y); }
  }

  // ---- Regne ut hvor satellittene er ----
  function ground() {   // stedet på bakken i jordfaste koordinater (WGS84), km, og retningen rett opp
    const f = place.lat * RAD, l = place.lon * RAD, e2 = .00669437999, N = 6378.137 / Math.sqrt(1 - e2 * Math.sin(f) ** 2);
    return { x: N * Math.cos(f) * Math.cos(l), y: N * Math.cos(f) * Math.sin(l), z: N * (1 - e2) * Math.sin(f), sf: Math.sin(f), cf: Math.cos(f), sl: Math.sin(l), cl: Math.cos(l) };
  }
  function pos(rec, t, g) {
    const pv = satellite.propagate(rec, t);
    if (!pv || !pv.position || !isFinite(pv.position.x)) return null;
    const p = satellite.eciToEcf(pv.position, g), geo = satellite.eciToGeodetic(pv.position, g), v = pv.velocity, h = here;
    const dx = p.x - h.x, dy = p.y - h.y, dz = p.z - h.z, dist = Math.hypot(dx, dy, dz);
    const e = -h.sl * dx + h.cl * dy, n = -h.sf * h.cl * dx - h.sf * h.sl * dy + h.cf * dz, up = h.cf * h.cl * dx + h.cf * h.sl * dy + h.sf * dz;
    const lat = geo.latitude / RAD, lon = ((geo.longitude / RAD + 540) % 360) - 180;
    return { lat, lon, x: mx(lon), y: my(lat), km: geo.height, dist, speed: Math.hypot(v.x, v.y, v.z), el: Math.asin(up / dist) / RAD, az: (Math.atan2(e, n) / RAD + 360) % 360 };
  }
  const posAt = (rec, ms) => { const d = new Date(ms); return pos(rec, d, satellite.gstime(d)); };
  function calc(fresh) {
    if (!sat.length || !on) return;
    const now = Date.now(), t1 = new Date(now + 1000), g1 = satellite.gstime(t1);
    // Forrige runde regnet ut stedet for omtrent nå. Er det for lenge siden, regnes begge på nytt.
    const reuse = !fresh && calcAt && Math.abs(now - calcAt - 1000) < 150, t0 = new Date(now), g0 = satellite.gstime(t0);
    over = []; TYPES.forEach((t) => { t.up = 0; t.all = 0; });
    for (const s of sat) {
      s.a = reuse && s.b ? s.b : pos(s.rec, t0, g0); s.b = s.a && pos(s.rec, t1, g1);
      s.seen = !!s.b && s.a.el >= cfg.min; s.type.all++;
      if (s.seen) { s.type.up++; if (s.type.show) over.push(s); }
    }
    over.sort((a, b) => b.a.el - a.a.el); calcAt = now;
    // Beste = høyest på himmelen: kortest vei og minst i veien. Byttes først når en annen er en halv grad høyere, så den ikke vipper.
    const top = over[0] || null, was = best;
    if (!best || !over.includes(best) || (top && top.a.el > best.a.el + .5)) best = top;
    if (best !== was || now - nextAt > 5000) { nextAt = now; next = findNext(now); }
    if (follow && sel !== best) { sel = best; trackAt = 0; track = []; if (sel) sel.next = undefined; $('sm-card').hidden = !sel; listAt = 0; }
    paintTop(now); paintCard(now); paintList(now);
  }
  function findNext(now) {   // hvem som er høyest om litt, ti minutter fram. Bare de som er nær nok til å rekke hit
    const c = sat.filter((s) => s.type.show && s.a && s.b && s.a.dist < 5500);
    for (let t = now + 10000; t <= now + 600000; t += 10000) {
      const d = new Date(t), g = satellite.gstime(d); let hi = null, el = cfg.min, cur = -90;
      for (const s of c) { const p = pos(s.rec, d, g); if (!p) continue; if (s === best) cur = p.el; if (p.el >= el) { el = p.el; hi = s; } }
      if (hi !== best && (!hi || !best || el > cur + .5)) return { s: hi, t };
    }
    return null;
  }
  const short = (s) => esc(s.name.replace(' [DTC]', '')).replace('STARLINK-', '<i>STARLINK-</i>');   // på telefon vises bare nummeret
  function paintTop(now) {
    const all = TYPES.every((t) => t.show || !t.all), some = TYPES.reduce((x, t) => x + (t.show ? t.all : 0), 0);
    $('sm-count').innerHTML = `<b>${over.length}</b><small class="sm-of">of ${num(some)} ${all ? 'satellites' : 'of the selected types'}</small>`;
    $('sm-best').innerHTML = best ? `<b>${short(best)}</b><small>${Math.round(best.a.el)}° up, towards ${dir(best.a.az)} · ${num(best.a.dist)} km</small>` : '<b>None</b><small>No satellite is high enough right now</small>';
    const sec = next ? Math.max(0, Math.round((next.t - now) / 1000)) : 0, when = sec < 5 ? 'any moment' : sec < 90 ? `in about ${Math.round(sec / 10) * 10 || 10} s` : `in about ${Math.round(sec / 60)} min`;
    $('sm-next').innerHTML = !next ? '<b>–</b><small>No change the next 10 minutes</small>' : next.s ? `<b>${short(next.s)}</b><small>Takes over ${when}</small>` : `<b>None</b><small>Out of reach ${when}</small>`;
  }
  function setFollow(on, saveIt = true) {
    follow = on; $('sm-follow').setAttribute('aria-pressed', String(on)); $('sm-follow').classList.toggle('on', on);
    if (saveIt) save('lp.satfollow', on ? null : '0');
  }
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

  function setRing() {   // så nær må en satellitt i vanlig høyde være for å stå høyere enn minstevinkelen
    const h = sat.filter((s) => s.a && s.inc > Math.abs(place.lat) - 10).map((s) => s.a.km).sort((a, b) => a - b), e = cfg.min * RAD;
    ringR = Math.acos(EARTH * Math.cos(e) / (EARTH + (h.length ? h[h.length >> 1] : 550))) - e;
  }
  function drawRing() {
    const la = place.lat * RAD, lo = place.lon * RAD, [cx] = toScreen(mx(place.lon), 0), s = size();
    ctx.beginPath();
    for (let i = 0; i <= 90; i++) {
      const b = i * 4 * RAD, lat = Math.asin(Math.sin(la) * Math.cos(ringR) + Math.cos(la) * Math.sin(ringR) * Math.cos(b));
      let dl = Math.atan2(Math.sin(b) * Math.sin(ringR) * Math.cos(la), Math.cos(ringR) - Math.sin(la) * Math.sin(lat)) / (2 * Math.PI);
      dl -= Math.round(dl);
      const x = cx + dl * s, y = H / 2 + (my(lat / RAD) - view.y) * s;
      if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
    }
    ctx.setLineDash([6, 6]); ctx.strokeStyle = col.ring; ctx.lineWidth = 1.5; ctx.stroke(); ctx.setLineDash([]);
    const [x, y] = toScreen(mx(place.lon), my(place.lat));
    ctx.beginPath(); ctx.arc(x, y, 8 * big, 0, 7); ctx.fillStyle = col.place; ctx.fill(); ctx.lineWidth = 3; ctx.strokeStyle = col.fg; ctx.stroke();
  }
  function drawTrack() {
    if (!sel || !track.length) return;
    const s = size(), i0 = 20; let [x0] = toScreen(track[i0][0], 0), prev = track[i0][0];
    const xs = track.map(() => 0); xs[i0] = x0;
    for (const step of [1, -1]) { let x = x0; prev = track[i0][0]; for (let i = i0 + step; i >= 0 && i < track.length; i += step) { let d = track[i][0] - prev; d -= Math.round(d); x += d * s; xs[i] = x; prev = track[i][0]; } }
    ctx.strokeStyle = col.sel; ctx.lineWidth = 2;
    // Det den har fløyet er stiplet, veien videre er hel
    for (const [a, b, dash] of [[0, i0, [3, 5]], [i0, track.length - 1, []]]) {
      ctx.beginPath(); ctx.setLineDash(dash);
      for (let i = a; i <= b; i++) { const y = H / 2 + (track[i][1] - view.y) * s; if (i === a) ctx.moveTo(xs[i], y); else ctx.lineTo(xs[i], y); }
      ctx.stroke();
    }
    ctx.setLineDash([]);
  }
  function at(s, k) { let dx = s.b.x - s.a.x; dx -= Math.round(dx); return toScreen(s.a.x + dx * k, s.a.y + (s.b.y - s.a.y) * k); }
  const frac = () => Math.min((Date.now() - calcAt) / 1000, 1.5);
  function draw() {
    if (!on) return;
    raf = requestAnimationFrame(draw);
    if (!W || !land) return;
    if (dirty) drawBack();
    const r = cv.width / W;
    ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.drawImage(back, 0, 0); ctx.setTransform(r, 0, 0, r, 0, 0);
    drawRing(); drawTrack();
    if (!calcAt) return;
    if (best && best.b) {   // linjen fra stedet til den beste
      const [x0, y0] = toScreen(mx(place.lon), my(place.lat)), [x1, y1] = at(best, frac());
      ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.strokeStyle = col.place; ctx.lineWidth = 2.5; ctx.setLineDash([8, 6]); ctx.stroke(); ctx.setLineDash([]);
    }
    const k = frac(), dots = [], halo = (view.z < 3 ? 5 : view.z < 4.3 ? 9 : 12) * big, rad = (view.z < 3 ? 1 : view.z < 4.5 ? 1.6 : 2.3) * big;
    // Samme farge tegnes samlet, så tusenvis av punkter går lett
    for (const near of [false, true]) for (const t of TYPES) {
      if (!t.show) continue;
      ctx.beginPath();
      for (const s of sat) {
        if (s.type !== t || !s.b || s.seen !== near) continue;
        const [x, y] = at(s, k); if (x < -5 || y < -5 || x > W + 5 || y > H + 5) continue;
        const q = near ? halo : rad; ctx.moveTo(x + q, y); ctx.arc(x, y, q, 0, 7);
        if (near) dots.push([x, y, t.color, s]);
      }
      ctx.globalAlpha = near ? .32 : .6; ctx.fillStyle = t.color; ctx.fill(); ctx.globalAlpha = 1;
    }
    for (const [x, y, c] of dots) {   // innen rekkevidde: lys sone, mørk kant og en tydelig prikk
      ctx.beginPath(); ctx.arc(x, y, halo * .5, 0, 7); ctx.fillStyle = c; ctx.fill(); ctx.lineWidth = 1.5; ctx.strokeStyle = col.sea; ctx.stroke();
    }
    const names2 = labels();
    if (view.z >= 3.4) typeNames(dots, halo, names2.map((l) => l.box));
    ctx.globalAlpha = 1;
    if (sel && sel.b) {
      const [x, y] = at(sel, k);
      ctx.beginPath(); ctx.arc(x, y, 5 * big, 0, 7); ctx.fillStyle = sel.type.color; ctx.fill();
      ctx.beginPath(); ctx.arc(x, y, 11 * big, 0, 7); ctx.strokeStyle = col.fg; ctx.lineWidth = 3; ctx.stroke();
    }
    drawLabels(names2);
  }

  // ---- Valgt satellitt ----
  function nextChange(s, now) {   // neste gang den går over grensen, inn eller ut. 0 = ikke det neste døgnet
    const inside = s.seen, isIn = (t) => { const p = posAt(s.rec, t); return p ? p.el >= cfg.min : null; };
    for (let t = now + 20000; t < now + 86400000; t += 20000) {
      const v = isIn(t); if (v === null) return 0;
      if (v !== inside) { let a = t - 20000, b = t; while (b - a > 1000) { const m = (a + b) / 2; if (isIn(m) === inside) a = m; else b = m; } return b; }
    }
    return 0;
  }
  function choose(s) {
    setFollow(false); sel = s; trackAt = 0; track = []; if (s) s.next = undefined;   // et eget valg slår av følgingen
    $('sm-card').hidden = !s; listAt = 0; calc(true);
  }
  function paintCard(now) {
    const s = sel; if (!s) return;
    $('sm-name').textContent = s.name.replace(' [DTC]', '');
    if (!s.b) { $('sm-state').textContent = 'The orbit cannot be worked out. The satellite is probably on its way down.'; $('sm-facts').textContent = ''; return; }
    if (s.next === undefined || (s.next && s.next <= now) || s.was !== s.seen) { s.was = s.seen; s.next = nextChange(s, now); }
    const min = Math.max(1, Math.round((s.next - now) / 60000)), who = place.gps ? 'you' : place.name;
    $('sm-state').textContent = s.seen ? `Above ${who} now${s.next ? `, for about ${min} min more` : ''}`
      : s.next ? `Comes above ${who} at ${hm(s.next)}${min < 60 ? ` (in ${min} min)` : ''}` : `Does not come above ${who} the next 24 hours`;
    const a = s.a, h = (now - s.epoch) / 3600000;
    const rows = [['Type', s.type.name], ['On the sky', a.el > 0 ? `${Math.round(a.el)}° up, towards ${dir(a.az)}` : 'Below the horizon'], ['Distance', num(a.dist) + ' km'], ['Altitude', num(a.km) + ' km'], ['Speed', num(a.speed * 3600) + ' km/h'],
      ['Launched', s.year ? `${s.year}, launch no. ${s.launch}` : 'Unknown'], ['Inclination', num(s.inc, 1) + '°'], ['One orbit', num(s.period) + ' min'], ['NORAD ID', s.id], ['International ID', s.cospar || '–'], ['Orbital data from', h < 1 ? 'less than an hour ago' : h < 48 ? `${Math.round(h)} h ago` : `${Math.round(h / 24)} days ago`]];
    const dl = $('sm-facts');
    if (dl.children.length !== rows.length * 2) dl.innerHTML = rows.map(() => '<dt></dt><dd></dd>').join('');
    rows.forEach((r, i) => { dl.children[i * 2].textContent = r[0]; dl.children[i * 2 + 1].textContent = r[1]; });
    if (now - trackAt > 10000) {   // fem minutter bak og femten fram
      trackAt = now; track = [];
      for (let m = -5; m <= 15; m += .25) { const p = posAt(s.rec, now + m * 60000); if (!p) { track = []; break; } track.push([p.x, p.y]); }
    }
  }
  function paintList(now) {
    if (now - listAt < 2500) return; listAt = now;   // ikke hvert sekund, så radene ikke bytter plass under fingeren
    TYPES.forEach((t) => { const l = $('sm-t-' + t.id); l.hidden = !t.all; l.querySelector('output').textContent = t.up; l.title = num(t.all) + ' in orbit'; });
    const ol = $('sm-list');
    while (ol.children.length > over.length) ol.lastChild.remove();
    while (ol.children.length < over.length) ol.insertAdjacentHTML('beforeend', '<li><button type="button"><i class="sm-dot"></i><span></span><span></span></button></li>');
    over.forEach((s, i) => {
      const b = ol.children[i].firstChild; b.dataset.id = s.id; b.setAttribute('aria-pressed', String(s === sel));
      b.children[0].className = 'sm-dot ' + s.type.id; b.children[1].textContent = s.name.replace(' [DTC]', ''); b.children[2].textContent = `${Math.round(s.a.el)}° ${dir(s.a.az)}`;
    });
    $('sm-none').hidden = over.length > 0;
  }

  // ---- Sted: fra Admin, eller posisjonen til den som ser på (blir i nettleseren) ----
  const save = (k, v) => { try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) { /* privat vindu */ } };
  const load = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
  function setPlace(p, move = true) {
    place = p; here = ground(); best = null; next = null; if (sel) sel.next = undefined; listAt = 0;
    if (ready) calc(true);
    setRing(); if (move) fit();
  }
  function pickPlace(v, saveIt = true) {
    if (v === 'gps') {
      if (!window.isSecureContext || !navigator.geolocation) { note('Your position needs HTTPS and a browser that can share it.'); syncPlace(); return; }
      note('Finding your position …'); stopWatch();
      // Følger posisjonen så lenge kartet er åpent, for eksempel i bil. Kartutsnittet flyttes bare første gang.
      watch = navigator.geolocation.watchPosition((p) => {
        const la = p.coords.latitude, lo = p.coords.longitude, first = !place.gps;
        if (!first && Math.hypot(la - place.lat, (lo - place.lon) * Math.cos(la * RAD)) < .005) return;   // under en halv kilometer
        note(''); save('lp.satplace', 'gps'); setPlace({ name: 'My position', lat: la, lon: lo, gps: true }, first);
        syncPlace();
      },
        (e) => { if (place.gps && e.code !== 1) return; stopWatch(); if (place.gps) { setPlace(cfg.places[0]); } note(e.code === 1 ? 'The browser was not allowed to share your position.' : 'Could not find your position. Try again.'); if (e.code === 1) save('lp.satplace', null); syncPlace(); }, { timeout: 15000, maximumAge: 300000 });
      return;
    }
    stopWatch();
    const p = cfg.places[+v] || cfg.places[0]; note('');
    if (saveIt) save('lp.satplace', p.name);
    setPlace(p); syncPlace();
  }
  let watch = null;
  const stopWatch = () => { if (watch !== null) navigator.geolocation.clearWatch(watch); watch = null; };
  const syncPlace = () => { $('sm-place').value = place.gps ? 'gps' : String(Math.max(0, cfg.places.indexOf(place))); };
  const note = (t) => { $('sm-note').textContent = t; $('sm-note').hidden = !t; };
  function paintAge() {
    const el = $('sm-age'); if (!fetched) { el.textContent = ''; return; }
    const m = Math.max(0, Math.round((Date.now() / 1000 - fetched) / 60));
    el.textContent = `Orbital data fetched ${m < 1 ? 'just now' : m < 90 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`}.`;
    el.title = serverErr ? 'Last attempt failed: ' + serverErr : 'Fetched from CelesTrak by the portal about every three hours';
    el.classList.toggle('bad', m > 720);
  }

  // ---- Hente ----
  async function getSats() {
    try {
      const r = await fetch('api.php?a=satmap', { headers: { 'X-Portal': '1', ...(etag ? { 'If-None-Match': etag } : {}) }, credentials: 'same-origin', cache: 'no-store' });
      serverErr = decodeURIComponent(r.headers.get('X-Satmap-Error') || '');
      if (r.status === 304) { paintAge(); return; }
      const t = await r.text();
      if (!r.ok) { let m = `HTTP ${r.status}`; try { m = JSON.parse(t).error || m; } catch (e) { /* ikke JSON */ } throw new Error(m); }
      const lines = t.trim().split('\n'), f = lines[0].split(','), rows = [];
      for (let i = 1; i < lines.length; i++) {
        const v = lines[i].split(','), o = {}; f.forEach((k, j) => { o[k] = v[j]; });
        try {
          const rec = satellite.json2satrec(o); if (rec.error) continue;
          const c = /^(\d{4})-(\d+)/.exec(o.OBJECT_ID) || [];
          rows.push({ name: o.OBJECT_NAME, id: o.NORAD_CAT_ID, cospar: o.OBJECT_ID, year: c[1], launch: +c[2], type: typeOf(o.OBJECT_NAME), inc: +o.INCLINATION, period: 1440 / o.MEAN_MOTION, epoch: Date.parse(o.EPOCH + 'Z'), rec });
        } catch (e) { /* én ødelagt linje skal ikke stoppe resten */ }
      }
      if (!rows.length) throw new Error('The orbital data could not be read');
      etag = r.headers.get('ETag') || ''; fetched = +(r.headers.get('X-Satmap-Time') || 0);
      const id = sel?.id; sat = rows; best = null; next = null; if (id) sel = sat.find((s) => s.id === id) || null;
      ready = true; note(''); $('sm-side').hidden = false; calc(true); setRing(); if (auto) fit(); paintAge();
    } catch (e) { if (!sat.length) { $('sm-count').innerHTML = '<b>–</b><small>No satellites to show yet</small>'; note(e.message); } }
  }

  function resize() {
    const b = $('sm-map').getBoundingClientRect(), d = Math.min(2, window.devicePixelRatio || 1);
    if (!b.width) return;
    W = b.width; H = b.height; cv.width = Math.round(W * d); cv.height = Math.round(H * d); widths.clear();
    big = document.body.classList.contains('tv-mode') ? Math.max(1, Math.min(2, Math.min(W, H) / 620)) : 1;   // leses på avstand
    if (auto) fit(); else clampView();
  }
  function nearest(px, py) {
    let best = 20, hit = null; const k = frac();
    for (const s of sat) { if (!s.b || !(s.type.show || s === sel)) continue; const [x, y] = at(s, k), q = Math.hypot(x - px, y - py) - (s.seen ? 4 : 0); if (q < best) { best = q; hit = s; } }
    return hit;
  }
  function wire() {
    cv = $('sm-cv'); ctx = cv.getContext('2d'); back = document.createElement('canvas');
    const pts = new Map(); let moved = 0, pinch = 0;
    const loc = (e) => { const b = cv.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    cv.addEventListener('pointerdown', (e) => { cv.setPointerCapture(e.pointerId); pts.set(e.pointerId, loc(e)); if (pts.size === 1) moved = 0; else moved = 99; pinch = 0; });
    cv.addEventListener('pointermove', (e) => {
      const o = pts.get(e.pointerId); if (!o) return;
      const n = loc(e); pts.set(e.pointerId, n);
      const f = 1 / pts.size; view.x -= (n[0] - o[0]) * f / size(); view.y -= (n[1] - o[1]) * f / size(); moved += Math.hypot(n[0] - o[0], n[1] - o[1]); if (moved >= 8) auto = false; clampView();
      if (pts.size === 2) { const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (pinch) zoomAt((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, Math.log2(d / pinch)); pinch = d; }
    });
    const up = (e) => { if (!pts.delete(e.pointerId)) return; pinch = 0; if (e.type === 'pointerup' && !pts.size && moved < 8) choose(nearest(...loc(e))); };
    cv.addEventListener('pointerup', up); cv.addEventListener('pointercancel', up);
    cv.addEventListener('wheel', (e) => { e.preventDefault(); zoomAt(...loc(e), Math.max(-.6, Math.min(.6, -e.deltaY * (e.deltaMode ? .05 : .0025)))); }, { passive: false });
    cv.addEventListener('keydown', (e) => {
      const st = 60 / size(), m = { ArrowLeft: [-st, 0], ArrowRight: [st, 0], ArrowUp: [0, -st], ArrowDown: [0, st] }[e.key];
      if (m) { auto = false; view.x += m[0]; view.y += m[1]; clampView(); } else if (e.key === '+' || e.key === '=') zoomAt(W / 2, H / 2, .5); else if (e.key === '-') zoomAt(W / 2, H / 2, -.5); else if (e.key === 'Escape' && sel) choose(null); else return;
      e.preventDefault();
    });
    $('sm-in').addEventListener('click', () => zoomAt(W / 2, H / 2, .7)); $('sm-out').addEventListener('click', () => zoomAt(W / 2, H / 2, -.7));
    $('sm-home').addEventListener('click', () => fit());
    $('sm-close').addEventListener('click', () => choose(null));
    $('sm-follow').addEventListener('click', () => { setFollow(!follow); if (follow) calc(true); });
    $('sm-place').innerHTML = cfg.places.map((p, i) => `<option value="${i}">${esc(p.name)}</option>`).join('') + '<option value="gps">Use my position</option>';
    $('sm-place').addEventListener('change', (e) => pickPlace(e.target.value));
    $('sm-types').innerHTML = TYPES.map((t) => `<label id="sm-t-${t.id}" hidden><input type="checkbox" checked data-t="${t.id}"><i class="sm-dot ${t.id}"></i><span>${t.name}</span><output></output></label>`).join('');
    $('sm-types').addEventListener('change', (e) => { TYPES.find((t) => t.id === e.target.dataset.t).show = e.target.checked; listAt = 0; nextAt = 0; calc(true); });
    $('sm-list').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; choose(sat.find((s) => s.id === b.dataset.id) || null); if (window.innerWidth <= 960) $('sm-card').scrollIntoView({ block: 'nearest', behavior: 'smooth' }); });
    new ResizeObserver(resize).observe($('sm-map'));
    new MutationObserver(colors).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', colors);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) calc(true); });
  }

  async function show(c) {
    if (on) return; on = true;
    if (!cfg) {
      cfg = c; if (!cfg.places.length) cfg.places = [{ name: 'Oslo', lat: 59.91, lon: 10.75 }];
      wire(); colors(); setFollow(load('lp.satfollow') !== '0', false);
      const last = load('lp.satplace'); setPlace(cfg.places.find((p) => p.name === last) || cfg.places[0]); syncPlace();
      if (last === 'gps') pickPlace('gps');
      try { const r = await fetch(cfg.world); if (!r.ok) throw new Error(`HTTP ${r.status}`); paths(await r.json()); } catch (e) { note('The map could not be loaded: ' + e.message); }
    }
    resize(); if (!on) return;
    if (place.gps && watch === null) pickPlace('gps');   // tilbake til fanen: følg posisjonen igjen
    getSats(); calc(true); draw();
    timers = [setInterval(() => { if (!document.hidden) calc(); }, 1000), setInterval(getSats, 1800000), setInterval(paintAge, 60000)];
  }
  function hide() { if (!on) return; on = false; stopWatch(); cancelAnimationFrame(raf); timers.forEach(clearInterval); timers = []; }
  return { show, hide };
})();
