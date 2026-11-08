// Tarvia SOC · interfaz. Toda la lógica está en la API (/api/*); esto la pinta.
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const QS = new URLSearchParams(location.search);
const SYNC = QS.has("sync");
if (SYNC) document.body.classList.add("sync");
const syncApi = (p, o) => { const x = new XMLHttpRequest(); x.open((o && o.method) || "GET", p, false); if (o && o.headers) for (const k in o.headers) x.setRequestHeader(k, o.headers[k]); x.send(o && o.body); if (x.status >= 400) return Promise.reject(new Error(x.responseText)); return Promise.resolve(JSON.parse(x.responseText)); };
const api = SYNC ? syncApi : async (p, o) => { const r = await fetch(p, o); if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText); return r.json(); };
const post = (p, body) => api(p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) });
const nf = n => Number(n).toLocaleString("es-ES");
const fmtLocal = new Intl.DateTimeFormat("es-ES", { timeZone: "Europe/Madrid", weekday: "short", day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const fmtDay = new Intl.DateTimeFormat("es-ES", { timeZone: "Europe/Madrid", day: "numeric", month: "short" });
const fmtHour = new Intl.DateTimeFormat("es-ES", { timeZone: "Europe/Madrid", hour: "2-digit", minute: "2-digit" });
const wdMadrid = new Intl.DateTimeFormat("en-US", { timeZone: "Europe/Madrid", weekday: "short" });
const when = s => s ? fmtLocal.format(new Date(s)) : "";
const sleep = ms => new Promise(r => setTimeout(r, SYNC ? 0 : ms));
const SEVW = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", informational: "Informativa" };
const VERD = { true_positive: "Verdadero positivo", benign_true_positive: "Benigno autorizado", false_positive: "Falso positivo", needs_more_info: "Falta información" };
const KIND = { incident: "Incidente", batch: "Lote", single: "Ticket" };
const sv = s => `<i class="sv ${s}" title="Severidad ${SEVW[s] || s}"></i>`;
const S = { view: "overview", tickets: [], sel: null, f: { kind: "", q: "", esc: false, min: 0 }, ov: null, summary: null, inc: [], isel: null };
function toast(m, onClick) {
  let box = $("#toasts"); if (!box) { box = document.createElement("div"); box.id = "toasts"; document.body.append(box); }
  const d = document.createElement("div"); d.className = "toast" + (onClick ? " click" : ""); d.textContent = m;
  if (onClick) { d.title = "Abrir"; d.onclick = () => { d.remove(); onClick(); }; }
  box.append(d); while (box.children.length > 4) box.firstElementChild.remove(); setTimeout(() => d.remove(), onClick ? 7000 : 3600);
}

// ------------------------------------------------------------------------------------------- vistas
const VIEWS = ["overview", "realtime", "queue", "investigation", "tracking", "simulator", "live", "actions", "defensa"];
function setView(v) {
  if (!VIEWS.includes(v)) v = "overview";  // un parámetro desconocido nunca deja la pantalla en blanco
  S.view = v;
  $$(".rail button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  $$(".view").forEach(x => x.classList.toggle("on", x.id === "v-" + v));
  closeSheet();
  if (v === "overview") return loadOverview();
  if (v === "queue") return loadQueue();
  if (v === "investigation") return loadIncidents();
  if (v === "live") return loadLive();
  if (v === "tracking") return loadTracking();
  if (v === "defensa") return loadDefensa();
  if (v === "realtime") return RT.open();
  if (v === "simulator") return loadSimulator();
  if (v === "actions") return loadLog();
}
$$(".rail button").forEach(b => b.onclick = () => setView(b.dataset.v));
$("#gsearch").onkeydown = e => { if (e.key === "Enter") { S.f.q = e.target.value; S.sel = null; setView("queue"); } };

$("#llmmode").onchange = async e => { await post("/api/llm/config", { mode: e.target.value }); S.llm = null; const st = await llmStatus(); await loadStatus();
  toast(st.available ? `Vigía usa ahora ${st.mode === "api" ? "el LLM de la UAB (" + st.model.replace("api:", "") + ")" : st.model + " en Ollama"}` : st.reason); };
async function loadStatus() {
  const s = S.summary = await api("/api/summary");
  if (!S.cfg) { S.cfg = await api("/api/llm/config").catch(() => null); if (S.cfg) { $("#llmmode").value = S.cfg.mode; $("#llmmode").options[1].textContent = `IA: local en Ollama (${S.cfg.local_model})`; } }
  $("#st-api").classList.toggle("on", !!s.mock_api); $("#st-llm").classList.toggle("on", !!s.llm);
  $("#st-api").parentElement.title = s.mock_api ? "Conectada: las acciones aprobadas se ejecutan" : "Apagada: arráncala con run.sh";
  return s;
}

// ------------------------------------------------------------------------------------------- panel
function setNum(el, v, pct) { el.textContent = pct ? v.toFixed(1).replace(".", ",") + " %" : nf(Math.round(v)); }  // valor fijo, sin animación
async function loadOverview() {
  const [s, db] = await Promise.all([loadStatus(), api("/api/dashboard")]);
  S.db = db; const k = db.kpi;
  // Siguiente por prioridad real
  const n = db.next;
  $("#nextc").innerHTML = n ? `<span class="k">Siguiente por prioridad real${db.next_count > 1 ? `, y ${db.next_count - 1} más esperando` : ""}</span>
    <div><div class="t">${sv(n.severity)} ${esc(n.title.split(" ⟶ ").pop())}</div><div class="why">Prioridad ${n.priority} · ${esc(n.state)} · ${esc(n.next_step)}</div></div><button class="btn" id="nextgo">Atender ahora</button>`
    : `<span class="k">Siguiente por prioridad real</span><div class="t">Nada pendiente: la IA lo tiene todo resuelto</div>`;
  if ($("#nextgo")) $("#nextgo").onclick = () => openTracking(n.ticket_id);
  // Modo de la IA: desplegable compacto (cambia de verdad qué se cierra solo y qué ejecuta la IA)
  const am = db.autonomy;
  $("#autoc").innerHTML = `<label>Modo de la IA<select id="amsel" title="${esc(am.description)}">${[["auto", "Auto"], ["asistido", "Asistido"], ["manual", "Manual"]].map(([m, l]) => `<option value="${m}" ${am.mode === m ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <p>${esc({ auto: "Ejecuta sola lo permitido al N1.", asistido: "Cierra el ruido; las acciones, con un clic.", manual: "Solo propone: no cierra nada." }[am.mode])} Lo disruptivo, siempre con confirmación humana.</p>`;
  $("#amsel").onchange = async e => { const r = await post("/api/autonomy", { mode: e.target.value }); toast(`Modo ${e.target.selectedOptions[0].textContent}${r.executed ? `: la IA ha ejecutado ${r.executed} acciones del N1` : ""}`); loadOverview(); };
  // KPIs
  const tiles = [
    [k.abiertos, "casos abiertos", "tracking"], [k.criticos_abiertos, "críticos abiertos", "tracking", k.criticos_abiertos > 0], [k.esperando_aprobacion, "esperando tu aprobación", "tracking", k.esperando_aprobacion > 0],
    [k.escalados_n2, "escalados al N2, abiertos", "investigation"], [k.autocerradas, `alertas cerradas por la IA con su argumento (${String(k.pct_cerradas).replace(".", ",")} %)`, "queue"], [k.pct_sin_escalar, `no llegan al N2 (${nf(k.documentadas)} son ataques documentados sin escalar)`, null, false, "pct"],
    [k.pct_fp, `falsos positivos (${nf(k.fp)} alertas)`, "queue", false, "pct"], [k.ms_medio, `ms de triaje por alerta (p95 ${String(k.ms_p95).replace(".", ",")} ms)`, null, false, "dec"], [k.alertas_min, "alertas por minuto de la IA", null],
    k.revisiones ? [k.revisiones_ok, `de ${k.revisiones} revisiones de analistas coinciden con la IA`, "simulator"] : [`${k.regresion_ok}/${k.regresion_n}`, "casos de regresión del equipo (sin revisiones de analistas aún)", "simulator", false, "txt"], [k.acciones, "acciones ejecutadas", "actions"], [k.alertas, `alertas en 4 semanas, ${k.tickets} tickets`, "queue"],
  ];
  $("#kpis").innerHTML = tiles.map(([v, l, go, hot]) => `<div class="kpi ${hot ? "alert" : ""}" ${go ? `data-go="${go}"` : ""}><b>0</b><span>${esc(l)}</span></div>`).join("");
  $$("#kpis .kpi b").forEach((b, i) => { const [v, , , , f] = tiles[i]; if (f === "dec") { b.textContent = String(v).replace(".", ","); return; } if (f === "txt") { b.textContent = v; return; } setNum(b, v, f === "pct"); });
  $$("[data-go]").forEach(x => x.onclick = () => setView(x.dataset.go));
  // Necesita tu atención
  const wf = await api("/api/workflow?filter=human");
  $("#attn").innerHTML = wf.items.slice(0, 20).map(w => `<div class="att" data-t="${w.ticket_id}">${sv(w.severity)}<div><div class="ttl">${esc(w.title.split(" ⟶ ").pop())}</div><div class="why"><b>${esc(w.state)}</b> · ${esc(w.next_step)}</div></div><b class="pri" title="Prioridad ${w.priority} de 100">${w.priority}</b></div>`).join("") || `<div class="empty">Nada pendiente. Todo lo demás lo ha resuelto la IA.</div>`;
  $$("#attn .att").forEach(x => x.onclick = () => openTracking(x.dataset.t));
  renderWidgets(db);
}
function renderWidgets(db) {
  const bar = (l, n, t, gray) => `<div class="b"><span>${l}</span><div class="meter"><i class="${gray ? "gray" : ""}" style="width:${t ? (100 * n / t).toFixed(1) : 0}%"></i></div><span class="n">${nf(n)}</span></div>`;
  const days = Object.entries(db.by_day).sort(), mx = Math.max(...days.map(([, v]) => v[0]));
  $("#w-in").innerHTML = `<div class="days">${days.map(([d, [t, e]]) => { const wd = new Date(d + "T12:00:00Z").getUTCDay(); return `<div class="${wd === 0 || wd === 6 ? "we" : ""}" style="height:${(100 * t / mx).toFixed(1)}%" title="${d}: ${t} alertas, ${e} de incidentes del N2"><i style="height:${t ? Math.max(e ? 3 : 0, 100 * e / t).toFixed(1) : 0}%"></i></div>`; }).join("")}</div>
    <div class="daysax"><span>${fmtDay.format(new Date(days[0][0]))}</span><span>en negro, las de incidentes del N2</span><span>${fmtDay.format(new Date(days[days.length - 1][0]))}</span></div>`;
  const so = db.severity_open, tso = Object.values(so).reduce((a, b) => a + b, 0) || 1;
  $("#w-sev").innerHTML = `<div class="bars">${["critical", "high", "medium", "low", "informational"].map(x => bar(SEVW[x], so[x] || 0, tso, x === "low" || x === "informational")).join("")}</div><p class="small muted" style="margin-top:8px">SLA de triaje de la política: crítica ${db.sla.critical}, alta ${db.sla.high}, media ${db.sla.medium}, baja ${db.sla.low}.</p>`;
  const tt = db.triage_time, ttt = Object.values(tt).reduce((a, b) => a + b, 0);
  $("#w-sla").innerHTML = `<div class="bars">${Object.entries(tt).map(([l, n]) => bar(l, n, ttt, l !== "> 50 ms")).join("")}</div><p class="small muted" style="margin-top:8px">El SLA más exigente (crítica, ${db.sla.critical}) se cumple con margen: la IA tarda milisegundos y el resto del tiempo queda para la persona.</p>`;
  const dec = db.decisions, td = Object.values(dec).reduce((a, b) => a + b, 0);
  $("#w-dec").innerHTML = `<div class="bars">${Object.entries(dec).map(([l, n]) => bar(l, n, td, !/Escalado|Falta/.test(l))).join("")}</div>`;
}
function renderMix(s) {
  const v = s.verdicts, tot = Object.values(v).reduce((a, b) => a + b, 0), sev = s.alert_severity;
  const bar = (l, n, t, cls) => `<div class="b"><span>${l}</span><div class="meter"><i class="${cls || ""}" style="width:${(100 * n / t).toFixed(1)}%"></i></div><span class="n">${nf(n)}</span></div>`;
  $("#mix").innerHTML = `<div class="bars"><div class="small dim">Veredicto de cada alerta</div>${bar("Verdadero +", v.true_positive || 0, tot)}${bar("Benigno", v.benign_true_positive || 0, tot, "gray")}${bar("Falso +", v.false_positive || 0, tot, "gray")}${bar("Falta info", v.needs_more_info || 0, tot)}
    <div class="small dim" style="margin-top:8px">Severidad final (tras la matriz)</div>${["critical", "high", "medium", "low", "informational"].map(k => bar(SEVW[k], sev[k] || 0, tot, k === "informational" || k === "low" ? "gray" : "")).join("")}</div>`;
}
const Funnel = {
  init(ov) {
    this.cv = $("#funnel"); this.ctx = this.cv.getContext("2d"); this.ov = ov;
    this.esc = ov.tickets.map(t => t.escalate); this.n = ov.alerts.length; this.mode = "idle";
    let mn = Infinity, mx = -Infinity; ov.alerts.forEach(a => { if (a[0] < mn) mn = a[0]; if (a[0] > mx) mx = a[0]; }); this.tmin = mn; this.tmax = mx;
    const rc = {}; ov.alerts.forEach(a => rc[a[3]] = (rc[a[3]] || 0) + 1);
    this.ruleOrder = Object.keys(rc).sort((a, b) => rc[b] - rc[a]).map(Number);
    this.rand = new Float32Array(this.n * 2).map(() => Math.random());
    this.layout();
    if (!this.bound) {
      this.bound = true;
      window.addEventListener("resize", () => { if (S.view === "overview" && this.ov) { this.layout(); this.draw(1, this.mode === "collapse" ? 1 : 0); } });
      this.cv.onmousemove = e => this.hover(e); this.cv.onmouseleave = () => $("#ftip").style.display = "none"; this.cv.onclick = e => this.click(e);
    }
  },
  layout() {
    const wrap = $("#funnelwrap"); const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const W = this.W = wrap.clientWidth, H = this.H = Math.max(200, wrap.clientHeight);
    this.cv.width = W * dpr; this.cv.height = H * dpr; this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const ov = this.ov, n = this.n, pad = 14, top = 30;
    this.sx = new Float32Array(n); this.sy = new Float32Array(n); this.ex = new Float32Array(n); this.ey = new Float32Array(n); this.sz = new Float32Array(n);
    const lanes = this.ruleOrder.length, laneH = (H - top - pad) / lanes, rIdx = {}; this.ruleOrder.forEach((r, i) => rIdx[r] = i);
    const span = this.tmax - this.tmin || 1, xw = W - pad * 2;
    ov.alerts.forEach((a, i) => { this.sx[i] = pad + (a[0] - this.tmin) / span * xw; this.sy[i] = top + (rIdx[a[3]] + this.rand[i * 2]) * laneH; });
    const split = W * 0.64, R1 = this.R1 = { x: pad, y: top, w: split - pad * 2, h: H - top - pad };
    const noise = [], escd = []; ov.alerts.forEach((a, i) => (this.esc[a[1]] ? escd : noise).push(i));
    const ts = {}; noise.forEach(i => ts[ov.alerts[i][1]] = (ts[ov.alerts[i][1]] || 0) + 1);
    noise.sort((a, b) => (ts[ov.alerts[b][1]] - ts[ov.alerts[a][1]]) || (ov.alerts[a][1] - ov.alerts[b][1]) || (ov.alerts[a][0] - ov.alerts[b][0]));
    const cell = this.cell = Math.max(2, Math.floor(Math.sqrt(R1.w * R1.h / noise.length))); const cols = this.cols = Math.floor(R1.w / cell);
    this.grid = new Int32Array(noise.length); this.noiseN = noise.length;
    this.tone = {}; let par = 0; const seenT = new Set(); noise.forEach(i => { const t = ov.alerts[i][1]; if (!seenT.has(t)) { seenT.add(t); this.tone[t] = (par++) % 2; } });
    noise.forEach((i, k) => { this.ex[i] = R1.x + (k % cols) * cell; this.ey[i] = R1.y + Math.floor(k / cols) * cell; this.sz[i] = Math.max(1.5, cell - 1); this.grid[k] = i; });
    const R2 = this.R2 = { x: split + 16, y: top, w: W - split - pad - 16, h: H - top - pad };
    const groups = {}; escd.forEach(i => (groups[ov.alerts[i][1]] = groups[ov.alerts[i][1]] || []).push(i));
    const order = Object.keys(groups).map(Number).sort((a, b) => (ov.tickets[a].first < ov.tickets[b].first ? -1 : 1));
    let d = 8, per, rowH;
    const fit = () => { per = Math.max(1, Math.floor((R2.w * 0.36) / (d + 2))); rowH = order.map(g => Math.max(16, Math.ceil(groups[g].length / per) * (d + 2) + 5)); return rowH.reduce((a, b) => a + b, 0) <= R2.h || d <= 3; };
    while (!fit()) d--;
    let y = R2.y + Math.max(0, (R2.h - rowH.reduce((a, b) => a + b, 0)) / 2);
    this.clusters = order.map((g, gi) => { const c = { t: g, x: R2.x + R2.w * 0.62, y, h: rowH[gi], n: groups[g].length };
      groups[g].forEach((i, k) => { this.ex[i] = c.x + (k % per) * (d + 2); this.ey[i] = y + Math.floor(k / per) * (d + 2) + 3; this.sz[i] = d; }); y += rowH[gi]; return c; });
  },
  scatter() { this.mode = "scatter"; this.t0 = performance.now(); this.loop(); },
  collapse(instant) { if (this.mode !== "scatter" && !instant) this.t0 = performance.now() - 2000; if (instant) this.t0 = performance.now() - 9e5; this.mode = "collapse"; this.t1 = performance.now() - (instant ? 9e5 : 0); this.loop(); },
  loop() {
    cancelAnimationFrame(this.raf);
    const f = () => { const now = performance.now(); const pa = Math.min(1, (now - this.t0) / 1200); const pb = this.mode === "collapse" ? Math.min(1, (now - this.t1) / 2600) : 0;
      this.draw(pa, pb); if (pa < 1 || (this.mode === "collapse" && pb < 1)) this.raf = requestAnimationFrame(f); };
    f();
  },
  draw(pa, pb) {
    // Rendimiento: en vez de cambiar el color 11.061 veces por fotograma, se agrupan los puntos en 13 tonos x 2 familias
    // y se pinta cada grupo con una sola llamada.
    const c = this.ctx, W = this.W, H = this.H, ov = this.ov; c.clearRect(0, 0, W, H);
    const ease = x => 1 - Math.pow(1 - x, 3), L = 12;
    const groups = [Array.from({ length: L + 1 }, () => new Path2D()), Array.from({ length: L + 1 }, () => new Path2D())], black = new Path2D();
    for (let i = 0; i < this.n; i++) {
      const a = ov.alerts[i], escd = this.esc[a[1]];
      if (pa < (this.sx[i] / W) * 0.75) continue;
      let q = 0; if (pb > 0) { const del = this.rand[i * 2 + 1] * 0.3 + (escd ? 0.22 : 0); q = ease(Math.max(0, Math.min(1, (pb - del) / 0.48))); }
      const x = this.sx[i] + (this.ex[i] - this.sx[i]) * q, y = this.sy[i] + (this.ey[i] - this.sy[i]) * q, sz = 2.2 + (this.sz[i] - 2.2) * q;
      if (escd) black.rect(x, y, sz, sz); else groups[this.tone[a[1]] ? 1 : 0][Math.round(q * L)].rect(x, y, sz, sz);
    }
    const start = 102;  // negro al 60 % sobre blanco: el «caos» inicial
    [196, 158].forEach((tone, fam) => groups[fam].forEach((path, lv) => { const g = Math.round(start + (tone - start) * lv / L); c.fillStyle = `rgb(${g},${g},${g})`; c.fill(path); }));
    c.fillStyle = "#000"; c.fill(black);
    c.fillStyle = "#000"; c.font = "600 13px Archivo, system-ui";
    if (pb < 0.1) c.fillText("Así llegan del SIEM: cada punto es una alerta, colocada por fecha y por regla", 14, 18);
    if (pb > 0.9) {
      c.fillText(`${nf(this.noiseN)} alertas resueltas por la IA, agrupadas por motivo`, this.R1.x, 18);
      c.fillText(`${nf(this.n - this.noiseN)} alertas en ${this.clusters.length} incidentes para el N2`, this.R2.x, 18);
      c.font = "12px Archivo, system-ui";
      this.clusters.forEach(cl => { const full = ov.tickets[cl.t].title.split(" ⟶ ").pop(); let txt = full; const maxw = this.R2.w * 0.6 - 10;
        while (c.measureText(txt).width > maxw && txt.length > 8) txt = txt.slice(0, -2); if (txt !== full) txt = txt.trim() + "…"; c.fillText(txt, this.R2.x, cl.y + 11); });
    }
  },
  pick(e) {
    if (this.mode !== "collapse") return null;
    const r = this.cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    if (x >= this.R1.x && x < this.R1.x + this.cols * this.cell && y >= this.R1.y) { const k = Math.floor((y - this.R1.y) / this.cell) * this.cols + Math.floor((x - this.R1.x) / this.cell); if (k >= 0 && k < this.noiseN) return { t: this.ov.alerts[this.grid[k]][1], x, y }; }
    for (const cl of this.clusters) if (y >= cl.y && y < cl.y + cl.h && x >= this.R2.x) return { t: cl.t, x, y, inc: true };
    return null;
  },
  hover(e) {
    const p = this.pick(e), tip = $("#ftip"); if (!p) { tip.style.display = "none"; this.cv.style.cursor = "default"; return; }
    const t = this.ov.tickets[p.t]; this.cv.style.cursor = "pointer";
    tip.innerHTML = `<b>${esc(t.title)}</b><br>${nf(t.n)} alerta${t.n > 1 ? "s" : ""}, ${VERD[t.verdict].toLowerCase()}, severidad ${SEVW[t.severity].toLowerCase()}${t.escalate ? ". Sube al N2" : ". Lo resuelve la IA"}`;
    tip.style.display = "block"; tip.style.left = Math.min(p.x + 14, this.W - 350) + "px"; tip.style.top = Math.min(p.y + 14, this.H - 60) + "px";
  },
  click(e) { const p = this.pick(e); if (!p) return; const t = this.ov.tickets[p.t]; if (p.inc && t.report) openIncident(t.id); else openTicketInQueue(t.id); },
};

function renderGantt() {
  const ov = S.ov, T = ov.tickets.map((t, i) => ({ ...t, i })).filter(t => t.escalate).sort((a, b) => a.first < b.first ? -1 : 1);
  const t0 = Funnel.tmin, t1 = Funnel.tmax, span = t1 - t0;
  const pct = s => ((s - t0) / span * 100).toFixed(2) + "%";
  const byT = {}; ov.alerts.forEach(a => (byT[a[1]] = byT[a[1]] || []).push(a));
  let shade = "", ticks = "";
  for (let d = Math.floor(t0 / 86400) * 86400 - 7200; d < t1; d += 86400) {
    const wd = wdMadrid.format(new Date((d + 43200) * 1000));
    const a = Math.max(d, t0), b = Math.min(d + 86400, t1);
    if ((wd === "Sat" || wd === "Sun") && b > a) shade += `<i class="g-weekend" style="left:${pct(a)};width:${((b - a) / span * 100).toFixed(2)}%"></i>`;
    if (wd === "Mon" && d > t0 && (d - t0) / span < 0.94) ticks += `<span style="left:${pct(d)}">${fmtDay.format(new Date((d + 43200) * 1000))}</span>`;
  }
  $("#gantt").innerHTML = `<div class="g-axis"><span>Trama: fines de semana, cuando nadie mira la consola</span><div class="ticks">${ticks}</div></div><div class="g-body"><div class="g-shade"><div></div><div class="g-track">${shade}</div></div>` + T.map(t => {
    const pts = (byT[t.i] || []).map(a => `<i class="g-dot ${a[2] >= 4 ? "c" : ""}" style="left:${pct(a[0])}"></i>`).join("");
    const a = Date.parse(t.first) / 1000, b = Date.parse(t.last) / 1000;
    return `<div class="g-row" data-t="${t.id}" title="${esc(t.title)}"><div class="g-lbl">${sv(t.severity)}<span>${esc(t.title.split(" ⟶ ").pop())}</span><button class="tag inv">Investigar</button></div><div class="g-track"><i class="g-bar" style="left:${pct(a)};width:max(2px,${((b - a) / span * 100).toFixed(2)}%)"></i>${pts}</div></div>`;
  }).join("") + `</div>`;
  $$("#gantt .g-row").forEach(r => r.onclick = () => openIncident(r.dataset.t));
}

function renderRules() {
  const ov = S.ov, by = {}; ov.alerts.forEach(a => { const r = ov.rules[a[3]]; by[r] = by[r] || { n: 0, e: 0 }; by[r].n++; if (ov.tickets[a[1]].escalate) by[r].e++; });
  const rows = Object.entries(by).sort((a, b) => b[1].n - a[1].n);
  $("#rules").innerHTML = `<table><tbody>${rows.map(([r, v]) => { const pct = 100 * (v.n - v.e) / v.n;
    return `<tr title="${esc(r)}"><td class="narrow" style="max-width:220px;overflow:hidden;text-overflow:ellipsis">${esc(ov.catalog[r] || r)}</td><td class="n">${nf(v.n)}</td><td style="width:32%"><div class="meter"><i class="gray" style="width:${pct}%"></i></div></td><td class="n">${v.e ? `<b>${v.e} al N2</b>` : `<span class="muted">resueltas</span>`}</td></tr>`; }).join("")}</tbody></table>`;
}

// ------------------------------------------------------------------------------------------- cola
async function loadQueue() {
  const f = S.f;
  if (!S.levels) S.levels = await api("/api/priority/levels");
  if (QS.has("pmin") && !S.pminOnce) { S.pminOnce = 1; f.min = +QS.get("pmin") || 0; }
  $("#qf").innerHTML = `<div class="seg">${[["", "Todo"], ["incident", "Incidentes"], ["batch", "Lotes de ruido"], ["single", "Sueltos"]].map(([k, l]) => `<button data-k="${k}" class="${f.kind === k ? "on" : ""}">${l}</button>`).join("")}</div>
    <div class="qlv" id="qlevels">${S.levels.map(l => `<button data-min="${l.from}" class="${l.to >= (f.min || 0) ? "in" : "out"}" title="${esc(l.name)}: prioridad ${l.from}–${l.to}. SLA de triaje ${esc(l.sla)}. ${esc(l.what)}">${sv(l.severity)}<span>${l.name}</span><small>${l.from}–${l.to}</small></button>`).join("")}</div>
    <label class="qpr">Prioridad mínima <input type="range" id="fpr" min="0" max="100" step="5" value="${f.min || 0}" aria-label="Prioridad mínima"><b id="fprv">${f.min || 0}</b></label>
    <div style="display:flex;gap:12px;align-items:center;justify-content:space-between"><label><input type="checkbox" id="fesc" ${f.esc ? "checked" : ""}> Solo lo que sube al N2</label><span class="qcount" id="qcount"></span></div>
    ${f.q ? `<div style="display:flex;gap:6px;align-items:center"><span class="tag line">Búsqueda: ${esc(f.q)}</span><button class="tag" id="qclr">Quitar</button></div>` : ""}`;
  $$("#qf .seg button").forEach(b => b.onclick = () => { f.kind = b.dataset.k; loadQueue(); });
  $("#fesc").onchange = e => { f.esc = e.target.checked; loadQueue(); };
  $$("#qlevels button").forEach(b => b.onclick = () => { const m = +b.dataset.min; f.min = f.min === m ? 0 : m; loadQueue(); });
  $("#fpr").oninput = e => { $("#fprv").textContent = e.target.value; };
  $("#fpr").onchange = e => { f.min = +e.target.value; loadQueue(); };
  if ($("#qclr")) $("#qclr").onclick = () => { f.q = ""; $("#gsearch").value = ""; loadQueue(); };
  await loadQueueSilently();
  const target = (S.sel && S.tickets.some(t => t.ticket_id === S.sel)) ? S.sel : (S.sel || (S.tickets[0] && S.tickets[0].ticket_id));
  if (target) await openTicket(target);
}
async function loadQueueSilently() { const p = {}; if (S.f.kind) p.kind = S.f.kind; if (S.f.q) p.q = S.f.q; if (S.f.esc) p.escalated = "true"; if (S.f.min) p.min_priority = S.f.min; p.sort = "priority"; const qs = new URLSearchParams(p); S.tickets = (await api("/api/tickets?" + qs)).items; renderQList(); qCount(); }
function qCount() {
  if (!$("#qcount")) return; const total = S.tickets.reduce((a, t) => a + t.n_alerts, 0), live = S.tickets.filter(t => t.live).length;
  $("#qcount").textContent = `${S.tickets.length} tickets con ${nf(total)} alertas${live ? `, ${live} en directo` : ""}`;
}
function liveTags(t) {
  if (!t.live) return ""; const f = deskFresh(t.ticket_id);
  return `<span class="tag line" title="Abierto por la IA a las ${hms(t.opened_at)} con una alerta ${t.live === "siem" ? "del SIEM en directo" : "pegada en «En directo»"}">En directo, ${hms(t.opened_at)}</span>` +
    (f ? `<span class="tag ink">${f.type === "nuevo" ? "Nuevo" : "Actualizado " + hms(new Date(f.at).toISOString())}</span>` : "");
}
function renderQList() {
  $("#qlist").innerHTML = S.tickets.map(t => `<div class="trow ${t.escalate ? "" : "ai"} ${S.sel === t.ticket_id ? "sel" : ""}" data-id="${t.ticket_id}">
    ${sv(t.severity)}<div><div class="ttl">${esc(t.title)}</div><div class="tmeta">${t.escalate ? `<span class="tag ink">N2</span>` : `<span class="tag">Resuelto por la IA</span>`}
    ${liveTags(t)}<span>${KIND[t.kind]}</span><span>${nf(t.n_alerts)} alerta${t.n_alerts > 1 ? "s" : ""}</span><span>${VERD[t.verdict]}</span>
    ${t.manipulation ? `<span class="tag line">Intento de manipulación</span>` : ""}${t.executed ? `<span class="tag line">${t.executed} acción${t.executed > 1 ? "es" : ""}</span>` : ""}${t.human ? `<span class="tag line">Revisado</span>` : ""}</div></div><b class="pri" title="Prioridad ${t.priority} de 100">${t.priority}</b></div>`).join("") || `<div class="empty">Ningún ticket con esos filtros.</div>`;
  $$("#qlist .trow").forEach(r => r.onclick = () => openTicket(r.dataset.id));
}
async function openTicketInQueue(id) { S.sel = id; if (S.view !== "queue") await setView("queue"); else await openTicket(id); const r = $(`#qlist [data-id="${id}"]`); if (r) r.scrollIntoView({ block: "nearest" }); }

function prioHTML(p, sev) {
  if (!p) return "";
  return `<div class="prio"><b>${p.score}</b><span>de 100 de prioridad · franja ${SEVW[sev].toLowerCase()} ${p.band[0]}–${p.band[1]}</span></div>
    <details class="pfac"><summary>Cómo se calcula la prioridad</summary><div>La severidad ${SEVW[sev].toLowerCase()} fija la franja: empieza en ${p.band[0]}.</div>${p.factors.map(f => `<div>+${f.points} de ${f.max}: ${esc(f.factor)} (${esc(f.detail)})</div>`).join("")}<div><b>= ${p.score}</b></div></details>`;
}
function mathSteps(rat) {
  const [body, res] = String(rat).split("⇒"); const parts = body.split(/;\s*/).filter(Boolean);
  return parts.map(p => `<div>${esc(p.replace(/^Severidad del ticket = la de su alerta más grave \([^)]*\):\s*/, ""))}</div>`).join("") + (res ? `<div class="res">Severidad final: ${esc(res.replace(/\.$/, "").trim())}</div>` : "");
}
function actRow(t, a, i, dark) {
  const done = (t.executed_actions || []).find(x => x.action === a.action && x.target === a.target);
  const fail = !done && [...(t.failed_actions || [])].reverse().find(x => x.action === a.action && x.target === a.target);
  const label = fail ? "Reintentar" : a.requires_approval ? (a.api ? "Aprobar y ejecutar" : "Aprobar") : (a.api ? "Ejecutar" : "Registrar");
  return `<div class="act" data-row="${i}"><div><b>${esc(a.action.replace(/_/g, " "))}</b> <span class="mono">${esc(a.target)}</span><small>${esc(a.justification || "")}${a.requires_approval ? ` Aprueba: ${esc(a.approver_named || a.approver || "N2")}.` : ""}${a.business_impact ? ` Impacto: ${esc(a.business_impact)}` : ""}${fail ? ` <b>No se ejecutó: ${esc(fail.result)}</b>` : ""}</small></div>
    <div>${done ? `<span class="done">${esc(String(done.result).startsWith("ok") ? "Hecho" : done.result)}, ${esc(done.approver)}</span>` : `<button class="btn ${dark ? "solid" : ""}" data-i="${i}">${label}</button>`}</div></div>`;
}
async function openTicket(id, keep) {
  S.sel = id; renderQList(); Desk.unseen.delete(id); deskBadge();
  const t = await api("/api/tickets/" + id); S.cur = t;
  const human = t.recommended_actions.map((a, i) => [a, i]).filter(([a]) => a.requires_approval);
  const auto = t.recommended_actions.map((a, i) => [a, i]).filter(([a]) => !a.requires_approval && a.action !== "close");
  const ev = [...t.evidence].sort((a, b) => (a.kind === "malicious" ? 0 : 1) - (b.kind === "malicious" ? 0 : 1));
  $("#qdetail").innerHTML = `
    <div class="d-top">${sv(t.severity)}<span class="sevword">Severidad ${SEVW[t.severity].toLowerCase()}</span><span class="tag">${KIND[t.kind]}</span><span class="tag">${nf(t.alert_ids.length)} alerta${t.alert_ids.length > 1 ? "s" : ""}</span><span class="mono muted">${t.ticket_id}</span><span class="muted">${when(t.first_seen)}${t.first_seen !== t.last_seen ? " a " + when(t.last_seen) : ""}</span>${t.source ? `<span class="tag line">En directo · ${esc(t.state || "")}</span>` : ""}</div>
    <h2 class="d-title">${esc(t.title)}</h2>
    ${t.merged_into ? `<div class="inj"><b>↪</b><div>Este ticket se fusionó en <button class="lnk" id="tomerged">${esc(t.merged_into)}</button>: una alerta nueva demostró que era el mismo ataque. El caso sigue allí.</div></div>` : ""}
    ${t.vigia_disagrees ? `<div class="inj"><b>!</b><div>Vigía discrepa del motor${t.vigia_disagrees.why ? `: «${esc(t.vigia_disagrees.why)}»` : ""}. El caso queda para una persona hasta que alguien confirme o corrija el veredicto.</div></div>` : ""}
    ${t.injection && t.injection.length ? `<div class="inj"><b>!</b><div>Los datos contienen texto que intenta dar órdenes al sistema: <q>${esc(t.injection[0].excerpt.replace(/<[^>]+>/g, " ").slice(0, 200))}…</q><br>El sistema lo trata como dato, no lo obedece y lo cuenta como prueba de ataque.</div></div>` : ""}
    <div class="decide">
      <div class="ai"><h4>Lo que ha decidido la IA</h4>
        <div class="vbig">${VERD[t.verdict]}</div><div class="muted small" title="La asigna el investigador según el camino que sigue y la evidencia que encuentra. No es una probabilidad calibrada.">Confianza del investigador ${Math.round(t.confidence * 100)} %</div><div class="conf"><i data-w="${t.confidence * 100}"></i></div>
        ${prioHTML(t.priority, t.severity)}
        <div class="math">${mathSteps(t.severity_rationale)}</div>
        <div class="esc">${t.escalation.escalate ? `<b>Sube a ${esc(t.escalation.to)}.</b> ${esc(t.escalation.reason)}` : `<b>No necesita a nadie.</b> Se cierra con su argumento y entra en la revisión diaria en lote.`}</div>
        <div style="margin-top:12px;display:flex;gap:8px">${t.has_report ? `<button class="btn solid" id="torep">Ver la cadena de ataque</button>` : ""}<button class="btn ghost" id="llm">Preguntar a Vigía</button></div>
      </div>
      <div class="hu"><h4>Lo que decides tú</h4>
        <div class="small" style="color:#bdbdbd">Nada disruptivo se ejecuta sin un nombre. Escribe quién aprueba:</div>
        <input id="appr" placeholder="Nombre de quien aprueba" value="${esc(storeGet("approver"))}">
        <div style="display:flex;gap:8px"><button class="btn solid" data-d="confirm">Confirmar veredicto</button><button class="btn" data-d="reject">Corregir veredicto</button></div>
        <div class="small" style="margin-top:8px;color:#bdbdbd">${(t.human_decisions || []).map(d => `Revisado por ${esc(d.analyst)}: ${d.decision === "confirm" ? "confirmado" : "corregido a " + esc(VERD[d.verdict] || d.verdict)}. ${esc(d.note)}`).join("<br>")}</div>
        ${human.length ? `<div class="pend"><h4>Pendiente de tu aprobación</h4>${human.map(([a, i]) => actRow(t, a, i, true)).join("")}</div>` : `<div class="pend small" style="color:#bdbdbd">No hay acciones que requieran aprobación.</div>`}
      </div>
    </div>
    <section class="sec"><h4>Qué ha pasado</h4><p class="summary">${esc(t.summary)}</p></section>
    ${t.history && t.history.length ? `<section class="sec"><h4>Historial del ticket</h4><div class="small muted" style="margin-bottom:6px">Abierto el ${when(t.opened_at)}. Lo más reciente, arriba.</div>${[...t.history].reverse().map(h => `<div class="hist"><span class="mono">${hms(h.t)}</span><div>${esc(h.what)}</div></div>`).join("")}</section>` : ""}
    ${auto.length ? `<section class="sec"><h4>Lo que la IA puede hacer ya, porque la política lo permite al N1</h4>${auto.map(([a, i]) => actRow(t, a, i)).join("")}</section>` : ""}
    ${t.open_questions.length ? `<section class="sec"><h4>Lo que la IA no ha podido resolver</h4>${t.open_questions.map(q => `<div class="bul">${esc(q)}</div>`).join("")}</section>` : ""}
    <section class="sec"><h4>En qué se basa</h4>${ev.map(e => `<div class="ev ${e.kind}"><i></i><div><span class="mono">${esc(e.source)} ${esc(e.event_id)}</span>${esc(e.finding)}</div></div>`).join("")}</section>`;
  if (keep) $$("#qdetail .conf i").forEach(i => { i.style.transition = "none"; i.style.width = i.dataset.w + "%"; });
  else requestAnimationFrame(() => requestAnimationFrame(() => $$("#qdetail .conf i").forEach(i => i.style.width = i.dataset.w + "%")));
  if ($("#tomerged")) $("#tomerged").onclick = () => openTicketInQueue(t.merged_into);
  $("#appr").oninput = e => storeSet("approver", e.target.value);
  $$("#qdetail [data-i]").forEach(b => b.onclick = () => runAction(t, +b.dataset.i));
  $$("#qdetail [data-d]").forEach(b => b.onclick = () => decide(t, b.dataset.d));
  if ($("#torep")) $("#torep").onclick = () => openIncident(t.ticket_id);
  $("#llm").onclick = () => openTracking(t.ticket_id);
  if (!keep) $("#qdetail").scrollTop = 0;
  renderCtx(t);
}
function storeGet(k) { try { return localStorage.getItem(k) || ""; } catch (e) { return ""; } }
function storeSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { } }
function renderCtx(t) {
  const A = t.affected;
  const chips = (arr, n = 14) => arr.slice(0, n).map(x => `<span class="tag">${esc(x)}</span>`).join("") + (arr.length > n ? `<span class="tag">y ${arr.length - n} más</span>` : "");
  $("#qctx").innerHTML = `
    <section><h4>Afectados</h4>${A.users.length ? `<div class="small dim" style="margin:4px 0">Personas</div><div class="chips">${chips(A.users)}</div>` : ""}
      ${A.hosts.length ? `<div class="small dim" style="margin:8px 0 4px">Equipos</div><div class="chips">${chips(A.hosts)}</div>` : ""}
      ${A.customers.length ? `<div class="small dim" style="margin:8px 0 4px">Clientes</div><div class="chips">${chips(A.customers, 8)}</div>` : ""}
      ${A.business_services.length ? `<div class="small dim" style="margin:8px 0 4px">Servicios de negocio</div><div class="chips">${chips(A.business_services)}</div>` : ""}
      ${!A.users.length && !A.hosts.length && !A.customers.length ? `<span class="muted small">Sin entidades internas afectadas</span>` : ""}</section>
    ${t.notify && t.notify.length ? `<section><h4>A quién avisar</h4>${t.notify.map(n => `<div class="bul">${esc(n)}</div>`).join("")}</section>` : ""}
    <section><h4>Alertas del ticket</h4><div class="small muted" style="margin-bottom:4px">Abre una para ver cómo la investigó la IA, paso a paso.</div>
      ${t.alerts.slice(0, 60).map(a => `<div class="arow" data-a="${a.alert_id}">${sv(a.severity)}<div><div style="font-weight:560">${esc(a.title)}</div><div class="muted small">${a.rule_id}, ${when(a.created_at)}</div></div><span class="muted small">${a.steps} pasos</span></div>`).join("")}
      ${t.alert_ids.length > 60 ? `<div class="muted small">Se muestran 60 de ${nf(t.alert_ids.length)}. Todas tienen la misma explicación: abre una para ver la traza.</div>` : ""}</section>
    ${t.enrichment.length ? `<section><h4>Inteligencia consultada</h4><table class="kv">${t.enrichment.slice(0, 16).map(e => `<tr><td class="mono">${esc(e.indicator)}</td><td class="small">${esc(e.result)}</td></tr>`).join("")}</table></section>` : ""}
    ${t.mitre.length ? `<section><h4>Técnicas MITRE ATT&CK</h4><div class="chips">${t.mitre.map(m => `<span class="tag mono">${esc(m)}</span>`).join("")}</div></section>` : ""}`;
  $$("#qctx [data-a]").forEach(r => r.onclick = () => openAlert(r.dataset.a));
}
async function runAction(t, i, approverOverride) {
  const a = t.recommended_actions[i]; const approver = (approverOverride || ($("#appr") && $("#appr").value) || "").trim();
  if (a.requires_approval && !approver) { toast(`Esta acción necesita la aprobación de ${a.approver || "N2"}. Escribe tu nombre en el campo de aprobación.`); if ($("#appr")) $("#appr").focus(); return; }
  try { const r = await post(`/api/tickets/${t.ticket_id}/actions`, { index: i, approver }); toast(`${a.action.replace(/_/g, " ")} sobre ${a.target}: ${r.result}`); }
  catch (e) { toast(e.message); }
  if (S.view === "investigation") await openIncident(t.ticket_id, true); else { await openTicket(t.ticket_id); loadQueueSilently(); }
}
async function decide(t, d) {
  const analyst = ($("#appr").value || "").trim(); if (!analyst) { toast("Escribe tu nombre para firmar la revisión."); $("#appr").focus(); return; }
  let verdict = t.verdict, note = "";
  if (d === "reject") {
    const r = await ask({ title: "Corregir el veredicto", text: `La IA dijo <b>${esc(VERD[t.verdict])}</b>, con un ${Math.round(t.confidence * 100)} % de confianza. ¿Qué es en realidad?`,
      fields: [{ type: "choice", label: "Veredicto correcto", value: Object.keys(VERD).find(k => k !== t.verdict), options: Object.entries(VERD).map(([k, l]) => [k, l, k === t.verdict ? "lo que dijo la IA" : ""]) },
               { type: "textarea", label: "Por qué", placeholder: "Lo que ha visto el analista y la IA no" }], ok: "Guardar la corrección" });
    if (!r) return; [verdict, note] = r;
  }
  await post(`/api/tickets/${t.ticket_id}/decision`, { decision: d, verdict, analyst, note }); toast(d === "confirm" ? "Veredicto confirmado" : "Veredicto corregido"); openTicket(t.ticket_id); loadQueueSilently();
}


// ------------------------------------------------------------------------------------------- ventana de diálogo (sustituye a prompt/confirm del navegador)
function ask({ title, text = "", fields = [], ok = "Aceptar", cancel = "Cancelar" }) {
  return new Promise(done => {
    const m = document.createElement("div"); m.id = "modal"; m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true");
    m.innerHTML = `<div class="box"><h3>${esc(title)}</h3>${text ? `<p>${text}</p>` : ""}${fields.map((f, i) => f.type === "choice"
      ? `<div class="lbl">${esc(f.label)}</div><div class="choice" data-f="${i}">${f.options.map(([v, l, hint]) => `<button type="button" data-v="${esc(v)}" class="${v === f.value ? "on" : ""}">${esc(l)}${hint ? `<small>${esc(hint)}</small>` : ""}</button>`).join("")}</div>`
      : `<label class="lbl" for="mf${i}">${esc(f.label)}</label>${f.type === "textarea" ? `<textarea id="mf${i}" placeholder="${esc(f.placeholder || "")}">${esc(f.value || "")}</textarea>` : `<input id="mf${i}" placeholder="${esc(f.placeholder || "")}" value="${esc(f.value || "")}">`}`).join("")}
      <div class="acts"><button class="btn ghost" data-x="0">${esc(cancel)}</button><button class="btn solid" data-x="1">${esc(ok)}</button></div></div>`;
    document.body.append(m);
    const vals = fields.map(f => f.value || "");
    $$(".choice", m).forEach(c => $$("button", c).forEach(b => b.onclick = () => { $$("button", c).forEach(x => x.classList.toggle("on", x === b)); vals[+c.dataset.f] = b.dataset.v; }));
    const close = r => { document.removeEventListener("keydown", key, true); m.remove(); done(r); };
    const submit = () => { fields.forEach((f, i) => { const el = $("#mf" + i, m); if (el) vals[i] = el.value.trim(); }); if (fields.some((f, i) => f.required && !vals[i])) { const k = fields.findIndex((f, i) => f.required && !vals[i]); const el = $("#mf" + k, m); if (el) el.focus(); return; } close(vals); };
    const key = e => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(null); } if (e.key === "Enter" && e.target.tagName !== "TEXTAREA") { e.preventDefault(); e.stopPropagation(); submit(); } };
    document.addEventListener("keydown", key, true);
    $('[data-x="0"]', m).onclick = () => close(null); $('[data-x="1"]', m).onclick = submit;
    m.onclick = e => { if (e.target === m) close(null); };
    setTimeout(() => { const f = $("input,textarea", m) || $('[data-x="1"]', m); f.focus(); }, 30);
  });
}

// ------------------------------------------------------------------------------------------- traza de una alerta
function closeSheet() { $("#sheet").classList.remove("open"); }
function stepHTML(s) {
  const r = s.tool === "análisis";
  return `<div class="step ${r ? "r" : "q"}">${r ? `<div class="tool">razonamiento</div>` : `<div class="tool">${esc(s.tool)}<span class="args">${esc(Object.entries(s.args || {}).map(([k, v]) => `${k}=${v}`).join(" ").slice(0, 90))}</span></div>`}
    <div class="sum">${esc(s.summary)}</div>${r ? "" : `<div class="meta">${s.n} resultado${s.n === 1 ? "" : "s"} en ${s.ms} ms${s.refs && s.refs.length ? ": " + s.refs.slice(0, 5).map(esc).join(", ") : ""}</div>`}</div>`;
}
async function openAlert(id) {
  const r = await api("/api/alerts/" + id);
  $("#sheeth").innerHTML = `<div><div class="d-top">${sv(r.severity)}<span class="sevword">${VERD[r.verdict]}</span><span class="mono muted">${r.alert_id}</span><span class="muted">${r.rule_id}, ${esc(r.runbook)}, ${r.triage_ms} ms</span></div><h2 class="d-title" style="font-size:19px;margin:8px 0 0">${esc(r.title)}</h2></div><button class="btn" id="shclose">Cerrar</button>`;
  $("#shclose").onclick = closeSheet;
  $("#sheetb").innerHTML = `<p class="summary" style="margin-bottom:18px">${esc(r.summary)}</p><h4>Cómo lo ha investigado</h4><p class="small muted" style="margin:-4px 0 10px">Consultas a los datos de Tarvia hechas en local; llevan el nombre del endpoint equivalente de la API simulada.</p><div class="trace" id="strace"></div>
    <section class="sec" style="margin-top:18px"><h4>Cálculo de la severidad</h4><div class="math">${mathSteps(r.severity_rationale)}</div></section>
    <section class="sec"><h4>Hallazgos</h4>${r.findings.map(e => `<div class="ev ${e.kind}"><i></i><div><span class="mono">${esc(e.source)} ${esc(e.event_id)}</span>${esc(e.finding)}</div></div>`).join("") || `<span class="muted">Ninguno</span>`}</section>
    ${r.raw_alert ? `<details class="sec"><summary class="small dim" style="cursor:pointer">Alerta original del SIEM</summary><pre class="mono" style="white-space:pre-wrap;margin-top:8px">${esc(JSON.stringify(r.raw_alert, null, 1))}</pre></details>` : ""}`;
  $("#sheet").classList.add("open");
  const box = $("#strace"); for (const s of r.trace) { box.insertAdjacentHTML("beforeend", stepHTML(s)); await sleep(45); }
}

// ------------------------------------------------------------------------------------------- investigación
const LANES = [["Correo", ["email", "email_clicks"]], ["Identidad", ["idp_signins", "idp_audit", "vpn", "ad_events"]], ["Endpoint", ["edr_events"]], ["Red", ["firewall", "proxy", "dns"]], ["Cloud y CI", ["cloudtrail", "cicd_builds"]], ["Datos", ["dlp", "sql_audit"]], ["Tienda e IA", ["waf", "ecom_auth", "ecom_account", "ai_gateway"]]];
async function loadIncidents() {
  S.inc = await api("/api/incidents"); S.inc.sort((a, b) => a.first_seen < b.first_seen ? -1 : 1);
  $("#ilist").innerHTML = S.inc.map(i => `<div class="irow ${S.isel === i.ticket_id ? "sel" : ""}" data-t="${i.ticket_id}">${sv(i.severity)}<div><div class="ttl">${esc(i.title.split(" ⟶ ").pop())}</div><div class="small muted" style="margin-top:4px">${esc(i.patient_zero)}<br>${i.n_alerts} alertas, ${i.stats.unalerted_events} eventos sin alerta</div></div></div>`).join("");
  $$("#ilist .irow").forEach(r => r.onclick = () => openIncident(r.dataset.t));
  const first = S.isel || (S.inc[0] && S.inc[0].ticket_id); if (first) await openIncident(first, true);
}
async function openIncident(tid, stay) {
  S.isel = tid;
  if (S.view !== "investigation") { await setView("investigation"); return; }
  $$("#ilist .irow").forEach(r => r.classList.toggle("sel", r.dataset.t === tid));
  const [r, t] = await Promise.all([api("/api/incidents/" + tid), api("/api/tickets/" + tid)]);
  const evs = r.timeline;
  // Escala de tiempo comprimida: los silencios de más de 3 h se recortan y se marcan, para que la cadena se lea entera
  const times = [...new Set(evs.flatMap(e => [Date.parse(e.timestamp), e.until ? Date.parse(e.until) : null]).filter(x => x))].sort((x, y) => x - y);
  const CAP = 3 * 3600e3; const posOf = new Map(); let acc = 0; const breaks = []; posOf.set(times[0], 0);
  for (let k = 1; k < times.length; k++) { const gap = times[k] - times[k - 1]; const g = Math.min(gap, CAP); if (gap > CAP * 2) breaks.push({ at: acc + g / 2, gap }); acc += g; posOf.set(times[k], acc); }
  const total = acc || 1; const pct = v => (posOf.get(v) / total * 100).toFixed(2) + "%";
  const laneOf = src => LANES.findIndex(([, s]) => s.includes(src));
  const used = LANES.map((l, i) => [l, i]).filter(([, i]) => evs.some(e => laneOf(e.source) === i));
  let ticks = "", lastDay = "", lastPos = -99;
  for (const x of times) { const dlab = fmtDay.format(new Date(x)); const p = posOf.get(x) / total * 100; if (dlab !== lastDay && p - lastPos > 7) { ticks += `<span style="left:${p.toFixed(2)}%">${dlab} ${fmtHour.format(new Date(x))}</span>`; lastDay = dlab; lastPos = p; } }
  const gapTxt = ms => ms > 86400e3 ? `${Math.round(ms / 86400e3)} d` : `${Math.round(ms / 3600e3)} h`;
  const brk = breaks.map(b => `<i class="brk" style="left:${(b.at / total * 100).toFixed(2)}%" title="${gapTxt(b.gap)} sin actividad"><span>${gapTxt(b.gap)}</span></i>`).join("");
  const span = total;
  const mark = (e, k) => { const a = Date.parse(e.timestamp), b = e.until ? Date.parse(e.until) : a; const w = (posOf.get(b) - posOf.get(a)) / total * 100;
    return w > 0.6 ? `<i class="mk ser ${e.alerted ? "al" : "un"}" data-k="${k}" style="left:${pct(a)};width:${w.toFixed(2)}%" title="${esc(e.local + ": " + e.description)}"></i>`
      : `<i class="mk ${e.alerted ? "al" : "un"}" data-k="${k}" style="left:${pct(a)}" title="${esc(e.local + ": " + e.description)}"></i>`; };
  $("#imain").innerHTML = `
    <div class="d-top">${sv(t.severity)}<span class="sevword">Severidad ${SEVW[t.severity].toLowerCase()}</span><span class="mono muted">${r.incident_id}</span><span class="muted">${when(t.first_seen)} a ${when(t.last_seen)}</span><button class="tag" id="toq">Abrir el ticket</button></div>
    <h2 class="d-title">${esc(r.title)}</h2>
    <div class="facts"><div><b>${r.alert_ids.length}</b><span>alertas agrupadas</span></div><div><b>${r.stats.timeline_events}</b><span>eventos en la cadena</span></div><div class="un"><b>${r.stats.unalerted_events}<i class="sv medium" style="width:14px;height:14px;margin-left:8px;vertical-align:2px"></i></b><span>sin ninguna alerta</span></div><div><span>Paciente cero</span><div style="font-weight:650;margin-top:3px">${esc(r.patient_zero)}</div></div></div>
    <div class="lanes">${used.map(([[name], li]) => `<div class="lane"><span>${name}</span><div class="tr">${li === used[0][1] ? brk : ""}${evs.map((e, k) => laneOf(e.source) === li ? mark(e, k) : "").join("")}</div></div>`).join("")}</div>
    <div class="lanes-axis"><span></span><div class="ticks">${ticks}</div></div>
    <div class="legend"><span><i style="background:#000"></i>Visto por una alerta</span><span><i style="background:var(--dots)"></i>Encontrado por la investigación, sin alerta</span><span class="muted">El tiempo está comprimido: los silencios largos se recortan y se marcan con su duración. Haz clic en una marca para ir al evento.</span></div>
    <section class="sec"><h4>Acceso inicial</h4><p class="summary">${esc(r.initial_access)}</p></section>
    <section class="sec"><h4>La cadena, evento a evento (hora de Madrid)</h4><div class="tl">${evs.map((e, k) => `<div class="r ${e.alerted ? "al" : "un"}" id="ev-${k}"><span class="when">${esc(e.local)}</span><i></i><span>${esc(e.description)}<span class="mono">${esc(e.source)} ${esc(e.event_id)}${e.mitre ? " " + esc(e.mitre) : ""}</span></span></div>`).join("")}</div></section>`;
  $("#toq").onclick = () => openTicketInQueue(tid);
  $$("#imain .mk").forEach(m => m.onclick = () => { const row = $("#ev-" + m.dataset.k); row.scrollIntoView({ block: "center", behavior: "smooth" }); row.classList.add("hot"); setTimeout(() => row.classList.remove("hot"), 1600); });
  const plan = t.recommended_actions.map((a, i) => [a, i]).filter(([a]) => !["close", "tune_rule"].includes(a.action));
  $("#iside").innerHTML = `
    <section><h4>Causa raíz</h4><p class="small">${esc(r.root_cause)}</p></section>
    <section><h4>Alcance</h4><table class="kv"><tr><td>Datos</td><td>${esc(r.scope.data)}</td></tr><tr><td>Negocio</td><td>${esc(r.scope.business_impact || "Sin servicio de negocio identificado")}</td></tr><tr><td>Personas</td><td>${esc(r.scope.users.join(", ") || "Ninguna")}</td></tr><tr><td>Equipos</td><td>${esc(r.scope.hosts.join(", ") || "Ninguno")}</td></tr>${r.scope.customers.length ? `<tr><td>Clientes</td><td>${r.scope.customers.length}</td></tr>` : ""}</table></section>
    <section class="plan"><h4>Plan de contención</h4><div class="small muted" style="margin-bottom:6px">Cada acción indica quién la aprueba. Quien aprueba firma con su nombre.</div>
      <input id="appr" placeholder="Nombre de quien aprueba" value="${esc(storeGet("approver"))}" style="width:100%;height:30px;border:1px solid var(--ink);border-radius:5px;padding:0 9px;margin-bottom:6px">
      ${plan.map(([a, i]) => actRow(t, a, i)).join("")}</section>
    <section><h4>A quién avisar</h4>${r.notifications.map(n => `<div class="bul">${esc(n)}</div>`).join("") || `<span class="muted small">A nadie más</span>`}</section>
    <section><h4>Lo que ninguna regla detectó</h4>${r.detection_gaps.map(g => `<div class="bul">${esc(g)}</div>`).join("") || `<span class="muted small">Todo lo relevante tenía alerta</span>`}</section>
    <section><h4>Erradicación y recuperación</h4>${r.eradication_and_recovery.map(g => `<div class="bul">${esc(g)}</div>`).join("")}</section>
    ${r.related_incidents.length ? `<section><h4>Puede estar relacionado con</h4>${r.related_incidents.map(g => `<div class="bul">${esc(g)}</div>`).join("")}</section>` : ""}`;
  $("#appr").oninput = e => storeSet("approver", e.target.value);
  $$("#iside [data-i]").forEach(b => b.onclick = () => runAction(t, +b.dataset.i));
  if (!stay) $("#imain").scrollTop = 0;
}

// ------------------------------------------------------------------------------------------- en directo
const FEATURED = ["ALR-20261020-011910", "ALR-20261010-011795", "ALR-20261013-011901", "ALR-20261011-011877", "ALR-20261005-000400"];
async function loadLive() {
  if (!S.samples) {
    const feat = await Promise.all(FEATURED.map(id => api("/api/alerts/" + id).then(r => r.raw_alert).catch(() => null)));
    S.samples = [...feat.filter(Boolean), ...(await api("/api/sample-alerts?n=30"))];
  }
  $("#samples").innerHTML = `<div id="siemfeed"></div><div class="qfilters" style="border-top:1px solid var(--fog)"><h4 style="margin:0">Ejemplos para probar</h4><span class="qcount">Los cinco primeros son casos reales del dataset</span></div>` +
    S.samples.map((a, i) => `<div class="srow" data-s="${i}">${sv(a.severity || "low")}<div><div style="font-weight:560">${esc(a.rule_name || a.rule_id)}</div><div class="muted small">${esc(a.alert_id)}, ${when(a.created_at)}</div></div></div>`).join("");
  $$("#samples .srow").forEach(r => r.onclick = () => { $("#ta").value = JSON.stringify(S.samples[+r.dataset.s], null, 1); runLive(); });
  $("#file").onchange = async e => { $("#ta").value = await e.target.files[0].text(); };
  $("#go").onclick = runLive;
  if (!$("#livechat").children.length) vigChat($("#livechat"), null);
  S.siemSig = null; siemTick();
}

// --- SIEM en directo: lo que genera el SIEM, triado al momento por la IA del SOC (el servidor escucha el SIEM y lo tría)
const fmtSec = new Intl.DateTimeFormat("es-ES", { timeZone: "Europe/Madrid", hour: "2-digit", minute: "2-digit", second: "2-digit" });
async function siemTick() {
  let d; try { d = await api("/api/siem"); } catch (e) { return; }
  S.siem = d;
  $("#st-siem").classList.toggle("on", !!d.connected);
  $("#st-siem").parentElement.title = d.connected ? `Conectado a ${d.url}: la IA tría cada alerta del SIEM al llegar` : `Sin SIEM en ${d.url}${d.error ? " (" + d.error + ")" : ""}`;
  const items = d.items || [], fresh = items.filter(x => x.triaged && !S.siemSeen?.has(x.alert_id + "|" + x.severity));
  if (!S.siemSeen) S.siemSeen = new Set();  // el aviso de cada ataque es el de su ticket (ver «tickets en directo»)
  items.forEach(x => x.triaged && S.siemSeen.add(x.alert_id + "|" + x.severity));
  if (S.view !== "live" || !$("#siemfeed")) return;
  const sig = JSON.stringify([d.connected, d.events, items.map(x => [x.alert_id, x.severity, x.verdict, x.priority, x.updates])]);
  if (sig !== S.siemSig) { S.siemSig = sig; siemRender(d); }
  const top = items.find(x => x.triaged);  // sigue la última si nadie ha elegido otra hace poco
  const idle = !S.liveBusy && !$("#livetrace").children.length;  // nada abierto en el centro: se muestra la última del SIEM
  const chatting = Date.now() - (S.chatAt || 0) < 60000;
  if (top && !S.liveBusy && !chatting && ((fresh.some(x => x.alert_id === top.alert_id) && Date.now() - (S.siemPick || 0) > 60000) || (idle && !S.siemSel))) siemOpen(top.alert_id);
}
function siemRender(d) {
  const items = d.items || [];
  $("#siemfeed").innerHTML = `<div class="siemh"><h4>SIEM en directo</h4><span>${d.connected ? `conectado · ${items.length} alerta${items.length === 1 ? "" : "s"} · ${nf(d.events || 0)} eventos traídos` : "sin conexión"}</span></div>` +
    (items.length ? items.map(x => `<div class="srow ${x.alert_id === S.siemSel ? "on" : ""}" data-sa="${esc(x.alert_id)}">${sv(x.severity || x.siem_severity || "low")}<div>
      <div style="font-weight:560">${esc(x.title || x.siem_rule_name)}</div>
      <div class="muted small">${esc(x.rule_id)} · ${esc(x.src || "—")} · ${x.created_at ? fmtSec.format(new Date(x.created_at)) : ""}${x.triaged ? ` · ${VERD[x.verdict]} · prioridad ${x.priority ?? "—"}` : " · triando…"}${x.updates > 1 ? ` · ${x.updates} actualizaciones` : ""}</div></div></div>`).join("")
      : `<div class="siemempty">${d.connected ? "Conectado. Cuando el SIEM genere una alerta, la IA la triará aquí al momento." : `No hay ningún SIEM escuchando en <span class="mono">${esc(d.url)}</span>. Arráncalo y aparecerá solo.`}</div>`);
  $$("#siemfeed [data-sa]").forEach(r => r.onclick = () => { S.siemPick = Date.now(); siemOpen(r.dataset.sa); });
}
async function siemOpen(aid) {
  let r; try { r = await api("/api/siem/" + encodeURIComponent(aid)); } catch (e) { return toast(e.message); }
  S.siemSel = aid; $$("#siemfeed [data-sa]").forEach(x => x.classList.toggle("on", x.dataset.sa === aid));
  const a = r.assessments[0], sa = r.siem || {};
  $("#livestate").innerHTML = `Alerta del SIEM <span class="mono">${esc(aid)}</span>, triada por la IA del SOC en ${String(a.triage_ms).replace(".", ",")} ms con ${a.trace.length} consultas`;
  $("#livetrace").innerHTML = a.trace.map(stepHTML).join("");  // todo de golpe: sin animación
  renderLiveVerdict(a, r);
  $("#liveverdict").insertAdjacentHTML("afterbegin", `<div class="small muted" style="margin-bottom:10px">En el SIEM: ${esc(sa.rule_name || "")} · ${SEVW[sa.severity] || ""}${sa._score != null ? ` · criticidad ${sa._score}/100` : ""}</div>`);
  $("#liveverdict").insertAdjacentHTML("beforeend", `<section class="sec" style="margin-top:16px"><h4>Vigía</h4><div class="defnote" id="livevig"></div></section>`);
  vigNote($("#livevig"), aid);
  vigChat($("#livechat"), a.ticket_id, a.title);
}
setInterval(siemTick, 2000);

// --- Tickets en directo: cada alerta que llega (SIEM o «En directo») abre un ticket o se suma a uno abierto en el servidor
// (server/live_desk.py). Aquí se pregunta por los cambios cada segundo y medio: aviso, contador en «Cola» y la vista abierta se
// actualiza sola (Cola, panel, Seguimiento), sin perder lo que se está mirando ni lo que se está escribiendo.
const Desk = { rev: 0, boot: null, fresh: {}, unseen: new Set(), busy: false };
function hms(iso) { if (!iso) return ""; const d = new Date(iso); return new Date().toDateString() === d.toDateString() ? fmtSec.format(d) : when(iso); }
function deskFresh(id) { const f = Desk.fresh[id]; return f && Date.now() - f.at < 180000 ? f : null; }
function deskBadge() {
  const b = $('.rail button[data-v="queue"]'); if (!b) return; let i = $(".rbadge", b); const n = Desk.unseen.size;
  if (!n) { if (i) i.remove(); return; }
  if (!i) { i = document.createElement("b"); i.className = "rbadge"; b.append(i); }
  i.textContent = n; i.title = `${n} ticket${n > 1 ? "s" : ""} nuevo${n > 1 ? "s" : ""} sin abrir`;
}
function deskToast(evs) {
  if (Demo.on) return;  // en el Modo demo, solo las alertas de la defensa: el contador de la Cola sí se actualiza
  const short = e => (e.title || "").split(" ⟶ ").pop(), cut = x => x.length > 110 ? x.slice(0, 108) + "…" : x;
  const nuevos = evs.filter(e => e.type === "nuevo"), isNew = new Set(nuevos.map(e => e.ticket_id));
  const upd = evs.filter(e => (e.type === "actualizado" || e.type === "fusionado") && e.lines.length && !isNew.has(e.ticket_id));
  if (nuevos.length === 1) { const e = nuevos[0]; toast(`Ticket nuevo ${e.ticket_id}: ${short(e)} · ${SEVW[e.severity].toLowerCase()}${e.escalate ? ", sube al N2" : ""}`, () => openTicketInQueue(e.ticket_id)); }
  else if (nuevos.length > 1) toast(`${nuevos.length} tickets nuevos en la Cola`, () => setView("queue"));
  const ids = [...new Set(upd.map(e => e.ticket_id))];
  if (ids.length === 1) { const id = ids[0], e = upd.filter(x => x.ticket_id === id); toast(`${id}: ${e.flatMap(x => x.lines).slice(-2).map(cut).join(" · ")}`, () => openTicketInQueue(e[e.length - 1].merged_into || id)); }
  else if (ids.length > 1) toast(`${ids.length} tickets actualizados en la Cola`, () => setView("queue"));
}
async function deskRefresh(ids) {
  const a = document.activeElement, typing = a && ["INPUT", "TEXTAREA", "SELECT"].includes(a.tagName) && a.closest("#qdetail");
  if (S.view === "queue") { await loadQueueSilently(); if (S.sel && ids.includes(S.sel) && !typing) await openTicket(S.sel, true); }
  else if (S.view === "overview" && !Demo.on) await loadOverview();
  else if (S.view === "tracking") await loadTracking(true);
}
async function deskTick() {
  if (Desk.busy) return; Desk.busy = true;
  try {
    const d = await api("/api/tickets/feed?since=" + Desk.rev);
    if (d.boot !== Desk.boot) { const first = Desk.boot === null; Desk.boot = d.boot; Desk.rev = d.rev; if (!first) await deskRefresh([]); return; }  // servidor reiniciado
    if (!d.events.length) return;
    Desk.rev = d.rev;
    for (const e of d.events) {
      const prev = deskFresh(e.ticket_id);
      Desk.fresh[e.ticket_id] = { type: e.type !== "nuevo" && prev && prev.type === "nuevo" ? "nuevo" : e.type, at: Date.now() };
      if (e.type === "nuevo") Desk.unseen.add(e.ticket_id); else if (e.type !== "actualizado") Desk.unseen.delete(e.ticket_id);
    }
    deskBadge(); deskToast(d.events);
    await deskRefresh([...new Set(d.events.map(e => e.ticket_id))]);
  } catch (e) { } finally { Desk.busy = false; }
}
setInterval(deskTick, 1500); deskTick();
function parseAlerts(txt) {
  txt = txt.trim();
  if (txt.startsWith("[")) return JSON.parse(txt);
  try { return [JSON.parse(txt)]; } catch (e) { return txt.split("\n").filter(l => l.trim()).map(l => JSON.parse(l)); }
}
async function runLive() {
  if (S.liveBusy) return;
  const txt = $("#ta").value.trim(); if (!txt) { toast("Pega una alerta o elige un ejemplo."); return; }
  let list; try { list = parseAlerts(txt); } catch (e) { toast("El texto no es JSON válido: " + e.message); return; }
  list = list.map(a => ({ ...a, alert_id: a.alert_id ? (String(a.alert_id).endsWith("-LIVE") ? a.alert_id : a.alert_id + "-LIVE") : undefined }));
  S.liveBusy = true; $("#go").disabled = true;
  $("#livetrace").innerHTML = ""; $("#liveverdict").innerHTML = ""; $("#scan").classList.add("on");
  $("#livestate").innerHTML = `Investigando ${list.length > 1 ? list.length + " alertas" : `<span class="mono">${esc(list[0].alert_id || "alerta nueva")}</span>`}`;
  try {
    const t0 = performance.now(); const r = await post("/api/triage", list); const ms = Math.round(performance.now() - t0);
    const a = r.assessments[0];
    for (const s of a.trace) {
      const holder = document.createElement("div"); holder.innerHTML = stepHTML(s); const el = holder.firstElementChild; $("#livetrace").append(el);
      const sum = el.querySelector(".sum"), full = sum.textContent;
      if (!SYNC && full.length < 260) { sum.textContent = ""; sum.classList.add("typing"); for (let k = 0; k <= full.length; k += 4) { sum.textContent = full.slice(0, k); await sleep(7); } sum.textContent = full; sum.classList.remove("typing"); }
      el.scrollIntoView({ block: "nearest" }); if (!SYNC) await sleep(s.tool === "análisis" ? 360 : 150);
    }
    $("#livestate").innerHTML = `${list.length > 1 ? list.length + " alertas investigadas" : "Alerta investigada"} en ${ms} ms y agrupada${list.length > 1 ? "s" : ""} en ${r.tickets.length} ticket${r.tickets.length > 1 ? "s" : ""}. Arriba, la traza${list.length > 1 ? " de la primera" : ""}.`;
    renderLiveVerdict(a, r);
    vigChat($("#livechat"), a.ticket_id, a.title);
  } catch (e) { toast("No se pudo investigar: " + e.message); $("#livestate").textContent = "La investigación ha fallado. Revisa que el JSON tenga al menos rule_id."; }
  $("#scan").classList.remove("on"); S.liveBusy = false; $("#go").disabled = false;
}
function renderLiveVerdict(a, r) {
  $("#liveverdict").innerHTML = `<div class="vcard"><div class="d-top">${sv(a.severity)}<span class="sevword">Severidad ${SEVW[a.severity].toLowerCase()}</span></div>
      <div class="vbig" style="margin:8px 0 2px">${VERD[a.verdict]}</div><div class="muted small">Confianza ${Math.round(a.confidence * 100)} %</div><div class="conf"><i data-w="${a.confidence * 100}"></i></div>
      <p style="font-weight:650;margin-bottom:8px">${esc(a.title)}</p><div class="math">${mathSteps(a.severity_rationale)}</div>
      <div class="esc">${a.escalation.escalate ? `<b>Sube a ${esc(a.escalation.to)}.</b> ${esc(a.escalation.reason)}` : `<b>No necesita a nadie.</b>`}</div></div>
    ${a.injection && a.injection.length ? `<div class="inj reveal" style="margin-top:12px"><b>!</b><div>Ha encontrado texto que intenta manipular al sistema y no lo ha obedecido.</div></div>` : ""}
    <section class="sec reveal" style="margin-top:16px"><h4>Propone</h4>${a.recommended_actions.map(x => `<div class="bul">${x.requires_approval ? "Con aprobación de " + esc(x.approver || "N2") + ": " : "La IA puede: "}<b>${esc(x.action.replace(/_/g, " "))}</b> ${esc(x.target)}</div>`).join("")}</section>
    <section class="sec reveal"><h4>${r.tickets.length > 1 ? "Sus tickets" : "Su ticket"}</h4>${r.tickets.map(t => `<div class="arow" data-lt="${t.ticket_id}">${sv(t.severity)}<div>${esc(t.title)}<div class="muted small"><b>${esc(t.ticket_id)}</b>${t.new === true ? ", ticket nuevo" : t.new === false ? ", se suma a un ticket que ya estaba abierto" : t.opened_at ? ", abierto a las " + hms(t.opened_at) : ""} · ${t.n_alerts} alerta${t.n_alerts > 1 ? "s" : ""}${t.escalate ? ", sube al N2" : ""}${t.state ? " · " + esc(t.state) : ""}</div></div><span class="muted small">Abrir en la Cola</span></div>`).join("")}</section>
    ${r.assessments.length > 1 ? `<section class="sec reveal"><h4>Todas las alertas</h4>${r.assessments.map(x => `<div class="arow" data-la="${x.alert_id}">${sv(x.severity)}<div>${esc(x.title)}<div class="muted small">${VERD[x.verdict]}</div></div><span class="muted small">Ver traza</span></div>`).join("")}</section>` : ""}`;
  requestAnimationFrame(() => requestAnimationFrame(() => $$("#liveverdict .conf i").forEach(i => i.style.width = i.dataset.w + "%")));
  $$("#liveverdict [data-lt]").forEach(x => x.onclick = () => openTicketInQueue(x.dataset.lt));
  $$("#liveverdict [data-la]").forEach(x => x.onclick = () => openAlert(x.dataset.la));
}

// ------------------------------------------------------------------------------------------- registro
async function loadLog() {
  const rows = await api("/api/actions");
  $("#log").innerHTML = rows.length ? `<table class="log"><thead><tr><th>Cuándo</th><th>Acción</th><th>Sobre</th><th>Aprobó</th><th>Token de aprobación</th><th>Resultado</th><th>Ticket</th></tr></thead><tbody>${rows.map(a => `<tr><td>${esc(new Date(a.timestamp).toLocaleString("es-ES"))}</td><td><b>${esc(a.action.replace(/_/g, " "))}</b></td><td class="mono">${esc(a.target)}</td><td>${esc(a.approver)}</td><td class="mono">${esc(a.approval_token || "No hace falta")}</td><td>${esc(a.result)}</td><td><button class="tag" data-t="${a.ticket_id}">${esc(a.ticket_id)}</button></td></tr>`).join("")}</tbody></table>`
    : `<div class="empty">Todavía no se ha ejecutado nada. Las acciones se lanzan desde un ticket o desde el plan de contención de un incidente.</div>`;
  $$("#log [data-t]").forEach(b => b.onclick = () => openTicketInQueue(b.dataset.t));
}
$("#exp").onclick = () => location.href = "/api/export/tickets.jsonl";


// ------------------------------------------------------------------------------------------- Vigía (IA local con Ollama)
function md(t) {
  // «ACUERDO: sí|no» al final de un párrafo (las notas cortas lo escriben en la misma línea) va a su propia línea
  t = String(t || "").replace(/[ \t]*\*{0,2}ACUERDO:\*{0,2}[ \t]*(sí|si|no|SÍ|SI|NO|Sí|Si|No)(?=$|[\s.,:;*])/gm, "\nACUERDO: $1");
  const lines = esc(t).split("\n"); let out = "", ul = false;
  for (let l of lines) {
    l = l.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");
    if (/^#{2,4}\s/.test(l)) { if (ul) { out += "</ul>"; ul = false; } out += `<h5>${l.replace(/^#+\s*/, "")}</h5>`; }
    else if (/^\s*[-*]\s+/.test(l)) { if (!ul) { out += "<ul>"; ul = true; } out += `<li>${l.replace(/^\s*[-*]\s+/, "")}</li>`; }
    else if (/^acuerdo:/i.test(l.trim())) { if (ul) { out += "</ul>"; ul = false; } const no = /acuerdo:\s*no/i.test(l); out += `<span class="agree ${no ? "no" : ""}">${no ? "Vigía discrepa del motor: revisión humana" : "Vigía coincide con el motor"}</span> <span class="small dim">${l.replace(/^acuerdo:\s*(sí|si|no)[,.:]?\s*/i, "")}</span>`; }
    else if (l.trim()) { if (ul) { out += "</ul>"; ul = false; } out += `<p>${l}</p>`; }
  }
  return out + (ul ? "</ul>" : "");
}
async function streamText(url, opts, onText) {
  const r = await fetch(url, opts);
  if (!r.ok) { let m = r.statusText; try { m = (await r.json()).detail; } catch (e) { } throw new Error(m); }
  const rd = r.body.getReader(), dec = new TextDecoder(); let txt = "";
  streamText.cached = r.headers.get("X-Cached");
  for (;;) { const { done, value } = await rd.read(); if (done) break; txt += dec.decode(value, { stream: true }); onText(txt, streamText.cached); }
  return txt;
}
const savedLabel = c => c ? `<p class="small muted" style="margin-top:6px">Texto guardado (${esc(c)}): no se ha generado ahora.</p>` : "";
const disagrees = t => /acuerdo:\s*no/i.test(t || "");
const llmLabel = st => !st.available ? (st.mode === "api" ? "IA generativa no disponible" : "Ollama apagado") : st.mode === "api" ? st.model.replace("api:", "") + " · LLM de la UAB" : st.model + " en Ollama";
async function llmStatus() { if (!S.llm || Date.now() - S.llmAt > 15000) { S.llm = await api("/api/llm/status").catch(() => ({ available: false, reason: "Sin conexión con el servidor" })); S.llmAt = Date.now(); } return S.llm; }
// Chat con Vigía sobre un caso: el mismo de Seguimiento, para «En directo» y para cada alerta de la demo
function vigChat(box, tid, about) {
  if (!box) return;
  if (tid && box.dataset.tid === tid) return;  // mismo caso: se conserva la conversación
  box.dataset.tid = tid || "";
  box.innerHTML = `<h4 style="margin:0 0 4px">Pregunta a Vigía</h4><div class="small muted" style="margin-bottom:6px">${tid ? "Sobre " + esc(about || tid) : "Abre una alerta para preguntar sobre ella."}</div>
    <div class="vcmsgs"></div><div class="vigchat"><input placeholder="Pregunta a Vigía sobre este caso" ${tid ? "" : "disabled"}><button class="btn" ${tid ? "" : "disabled"}>Preguntar</button></div>`;
  if (!tid) return;
  const msgs = $(".vcmsgs", box), inp = $("input", box), hist = [];
  const ask = async () => { const q = inp.value.trim(); if (!q) return; inp.value = ""; S.chatAt = Date.now();
    msgs.insertAdjacentHTML("beforeend", `<div class="msg u">${esc(q)}</div><div class="msg a"><span class="cur"></span></div>`); const a = msgs.lastElementChild; msgs.scrollTop = msgs.scrollHeight;
    try { const t = await streamText(`/api/llm/chat/${tid}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ history: hist, question: q }) }, x => { a.innerHTML = md(x) + `<span class="cur"></span>`; msgs.scrollTop = msgs.scrollHeight; });
      a.innerHTML = md(t); hist.push({ role: "user", content: q }, { role: "assistant", content: t }); S.chatAt = Date.now(); }
    catch (e) { a.textContent = e.message; } };
  $("button", box).onclick = ask; inp.onkeydown = e => { if (e.key === "Enter") ask(); };
}
async function vigia(box, tid) {
  const st = await llmStatus();
  box.innerHTML = `<div class="wh"><h4>Vigía, la IA del SOC</h4><span class="tag">${esc(llmLabel(st))}</span></div>
    <div class="vigout" id="vo-${tid}">${st.available ? `<button class="btn solid" data-an>Analizar el caso</button> <span class="small muted">Lee el caso completo y explica qué ha pasado, qué hacer y si está de acuerdo con el motor. Se genera ahora, en directo.</span>` : `<p class="small">${esc(st.reason)}</p><button class="btn" data-saved>Ver el último análisis guardado</button> <span class="small muted">Sin IA disponible no se genera nada nuevo; se enseña lo último que escribió, con su fecha.</span>`}</div>
    <div><div id="vm-${tid}"></div><div class="vigchat"><input placeholder="Pregunta a Vigía sobre este caso" ${st.available ? "" : "disabled"}><button class="btn" ${st.available ? "" : "disabled"}>Preguntar</button></div></div>`;
  const out = $(`#vo-${tid}`, box), msgs = $(`#vm-${tid}`, box), inp = $(".vigchat input", box), hist = [];
  const run = async (saved) => { out.innerHTML = `<p class="cur"></p>`;
    try { const t = await streamText(`/api/llm/analyze/${tid}${saved ? "?cached=true" : ""}`, {}, x => { out.innerHTML = md(x) + `<span class="cur"></span>`; out.scrollTop = out.scrollHeight; });
      if (saved && !streamText.cached) { out.innerHTML = `<p class="small">No hay ningún análisis guardado de este caso.</p>`; return; }
      out.innerHTML = md(t) + savedLabel(streamText.cached) + (disagrees(t) && !streamText.cached ? `<p class="small"><b>Vigía discrepa del motor: el caso pasa a revisión de una persona.</b></p>` : "") + (saved ? "" : `<p class="small muted" style="margin-top:8px"><button class="tag" data-re>Volver a analizar</button></p>`);
      if (disagrees(t) && !streamText.cached) { toast("Vigía discrepa del motor: el caso pasa a «Necesita tu atención»"); S.wfCounts = null; }
      const re = $("[data-re]", out); if (re) re.onclick = () => run(false); }
    catch (e) { out.innerHTML = `<p class="small">${esc(e.message)}</p>`; } };
  const an = $("[data-an]", box); if (an) an.onclick = () => run(false);
  const sv_ = $("[data-saved]", box); if (sv_) sv_.onclick = () => run(true);
  const askQ = async () => { const q = inp.value.trim(); if (!q) return; inp.value = ""; msgs.insertAdjacentHTML("beforeend", `<div class="msg u">${esc(q)}</div><div class="msg a"><span class="cur"></span></div>`); const a = msgs.lastElementChild;
    try { const t = await streamText(`/api/llm/chat/${tid}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ history: hist, question: q }) }, x => { a.innerHTML = md(x) + `<span class="cur"></span>`; msgs.scrollIntoView({ block: "end" }); }); a.innerHTML = md(t); hist.push({ role: "user", content: q }, { role: "assistant", content: t }); } catch (e) { a.textContent = e.message; } };
  $(".vigchat button", box).onclick = askQ; inp.onkeydown = e => { if (e.key === "Enter") askQ(); };
  return { run };
}

// ------------------------------------------------------------------------------------------- seguimiento
const PH_SHORT = ["Recepción", "Comprensión", "Contexto", "Enriquecer", "Correlación", "Veredicto", "Decisión", "Contención", "Investigar", "Cierre"];
async function loadTracking(silent) {
  const f = S.tf || "";
  const d = await api("/api/workflow" + (f ? "?filter=" + f : "")); S.wf = d.items;
  const all = S.wfCounts = f ? S.wfCounts || d.counts : d.counts;
  const total = Object.values(all).reduce((a, b) => a + b, 0);
  $("#trkf").innerHTML = [["", `Todos (${total})`], ["human", `Necesitan a una persona (${(all["Esperando aprobación"] || 0) + (all["Esperando a un analista"] || 0)})`], ["approval", `Esperan aprobación (${all["Esperando aprobación"] || 0})`], ["auto", `Siguen solos (${(all["En curso, automático"] || 0) + (all["Cerrado"] || 0)})`]]
    .map(([k, l]) => `<button data-f="${k}" class="${f === k ? "on" : ""}">${l}</button>`).join("");
  $$("#trkf button").forEach(b => b.onclick = () => { S.tf = b.dataset.f; loadTracking(); });
  $("#trkhead").innerHTML = `<span>Caso y estado</span><div class="phn">${PH_SHORT.map(p => `<span>${p}</span>`).join("")}</div><span>Siguiente paso</span>`;
  $("#trkboard").innerHTML = d.items.map(w => {
    const doneN = w.phases.filter(p => p.status === "done" || p.status === "skipped").length;
    const lastDone = w.phases.reduce((a, p, i) => (p.status === "done" || p.status === "skipped") ? i : a, 0);
    return `<div class="trk-row ${S.tsel === w.ticket_id ? "sel" : ""}" data-t="${w.ticket_id}"><div>${sv(w.severity)} <span style="font-weight:560;font-size:13px">${esc(w.title.split(" ⟶ ").pop()).slice(0, 110)}</span>
      <div class="muted small" style="margin-top:3px">${w.ticket_id} · ${KIND[w.kind]} · ${w.n_alerts} alerta${w.n_alerts > 1 ? "s" : ""}</div><span class="state ${w.needs_human ? "human" : ""}">${esc(w.state)}${w.needs_human ? " · " + esc(w.waiting_for) : ""}</span></div>
      <div class="track"><i class="fill" style="width:0" data-w="${(lastDone / 9 * 90).toFixed(1)}%"></i>${w.phases.map(p => `<i class="node ${p.status}" title="${esc(p.name)}: ${{ done: "hecho", waiting: "espera a una persona", pending: "pendiente", skipped: "no aplica" }[p.status]}"></i>`).join("")}</div>
      <div class="nxt">${esc(w.next_step)}</div></div>`; }).join("") || `<div class="empty">Ningún caso con este filtro.</div>`;
  if (silent) $$("#trkboard .fill").forEach(x => { x.style.transition = "none"; x.style.width = x.dataset.w; });
  else requestAnimationFrame(() => requestAnimationFrame(() => $$("#trkboard .fill").forEach(x => x.style.width = x.dataset.w)));
  $$("#trkboard .trk-row").forEach(r => r.onclick = () => openTracking(r.dataset.t));
  if (S.tsel && !silent) openTracking(S.tsel, true);
}
async function openTracking(tid, stay) {
  if (S.view !== "tracking") { S.tsel = tid; await setView("tracking"); return; }
  S.tsel = tid; $$("#trkboard .trk-row").forEach(r => r.classList.toggle("sel", r.dataset.t === tid));
  const [w, t] = await Promise.all([api("/api/workflow/" + tid), api("/api/tickets/" + tid)]);
  const pane = $("#trkdetail");
  pane.innerHTML = `<div class="steps">${w.phases.map((p, i) => `<div class="stp ${p.status}"><h5><i class="node ${p.status}" style="width:12px;height:12px;color:var(--ink)"></i>${i + 1}. ${esc(p.name)}</h5>
      <div class="who">${esc(p.actor)} · ${{ done: "hecho", waiting: "espera a una persona", pending: "pendiente", skipped: "no aplica" }[p.status]}</div>
      ${p.checks.map(c => { const ai = t.recommended_actions.findIndex(a => `${a.action.replace(/_/g, " ")} ${a.target}` === c.label);
        return `<div class="chk ${c.status}"><i></i><div>${esc(c.label)}${c.count > 1 ? ` <span class="muted">×${c.count}</span>` : ""}<small>${esc(c.detail || "")}</small>${p.key === "contencion" && c.status !== "done" && ai >= 0 ? `<button class="btn" style="height:24px;margin-top:4px" data-i="${ai}">${t.recommended_actions[ai].requires_approval ? "Aprobar" : "Ejecutar"}</button>` : ""}</div></div>`; }).join("")}</div>`).join("")}</div>
    <div class="vig" id="trkvig"></div>`;
  pane.classList.add("open");
  const cur = $("#trkdetail .stp.waiting") || $("#trkdetail .stp.pending"); if (cur) $("#trkdetail .steps").scrollLeft = Math.max(0, cur.offsetLeft - 40);
  $$("#trkdetail [data-i]").forEach(b => b.onclick = async () => { const a = t.recommended_actions[+b.dataset.i]; let ap = storeGet("approver");
    if (a.requires_approval && !ap) { const r = await ask({ title: "¿Quién lo aprueba?", text: `<b>${esc(a.action.replace(/_/g, " "))}</b> sobre ${esc(a.target)} necesita la aprobación de ${esc(a.approver || "N2")}. Queda registrado con tu nombre.`, fields: [{ label: "Nombre de quien aprueba", placeholder: "Nombre y rol", required: true }], ok: "Aprobar y ejecutar" }); if (!r) return; ap = r[0]; storeSet("approver", ap); }
    const r = await post(`/api/tickets/${tid}/actions`, { index: +b.dataset.i, approver: ap }); toast(`${a.action.replace(/_/g, " ")}: ${r.result}`); S.wfCounts = null; await loadTracking(); });
  vigia($("#trkvig"), tid);
  const row = $(`#trkboard [data-t="${tid}"]`); if (row && !stay) row.scrollIntoView({ block: "nearest" });
}

// ------------------------------------------------------------------------------------------- simulador
async function loadSimulator() {
  const st = await llmStatus(); $("#vigst").textContent = llmLabel(st);
  if (!S.scen) [S.scen, S.muts] = await Promise.all([api("/api/sim/scenarios"), api("/api/sim/mutations")]);
  $$("#simtabs button").forEach(b => b.onclick = () => { $$("#simtabs button").forEach(x => x.classList.toggle("on", x === b)); simTab(b.dataset.t); });
  simTab($("#simtabs .on").dataset.t);
}
async function simTab(t) {
  const box = $("#simsrc");
  if (t === "scen") {
    box.innerHTML = `<div class="qfilters"><span class="qcount">Casos reales de la base de datos. Elige uno y mira cómo actúa la IA.</span></div>` +
      [["ataque", "Ataques reales"], ["ruido", "Ruido habitual"]].map(([k, l]) => `<div class="qfilters"><h4 style="margin:0">${l}</h4></div>` + S.scen.filter(x => x.kind === k).map(x => `<div class="srow" data-sc="${x.id}">${sv(x.severity)}<div><div style="font-weight:560">${esc(x.title)}</div><div class="muted small">${x.n} alerta${x.n > 1 ? "s" : ""} en la base de datos</div></div></div>`).join("")).join("");
    $$("#simsrc [data-sc]").forEach(r => r.onclick = () => { $$("#simsrc [data-sc]").forEach(x => x.classList.toggle("sel", x === r)); const sc = S.scen.find(x => x.id === r.dataset.sc); simSet(sc.alert_ids, sc.title); });
  }
  if (t === "search") {
    const d = await api("/api/sim/search?n=1");
    box.innerHTML = `<div class="qfilters"><select id="srule" style="height:30px;border:1px solid var(--ink);border-radius:5px"><option value="">Cualquier regla</option>${d.rules.map(r => `<option>${r}</option>`).join("")}</select>
      <input id="sq" placeholder="Texto: usuario, equipo, IP, dominio…" style="height:30px;border:1px solid var(--ink);border-radius:5px;padding:0 8px"><div style="display:flex;gap:6px"><button class="btn solid" id="sgo">Buscar</button><button class="btn" id="sadd">Simular las marcadas</button></div></div><div id="sres"></div>`;
    $("#sgo").onclick = async () => { const r = await api(`/api/sim/search?n=60&rule=${encodeURIComponent($("#srule").value)}&q=${encodeURIComponent($("#sq").value)}`);
      $("#sres").innerHTML = r.items.map(a => `<label class="srow" style="grid-template-columns:18px 14px 1fr"><input type="checkbox" value="${a.alert_id}">${sv(a.severity || "low")}<div><div style="font-weight:560">${esc(a.rule_name)}</div><div class="muted small">${a.alert_id}, ${when(a.created_at)}</div></div></label>`).join("") || `<div class="empty">Sin resultados.</div>`; };
    $("#sadd").onclick = () => { const ids = $$("#sres input:checked").map(i => i.value); if (!ids.length) return toast("Marca al menos una alerta."); simSet(ids, ids.length + " alertas elegidas"); };
  }
  if (t === "val") {
    box.innerHTML = `<div class="qfilters"><h4 style="margin:0">Validar a la IA</h4><p class="small dim">Compara lo que decide la IA con lo que decidió el equipo al revisar a mano cada caso, más lo que vayáis etiquetando desde el simulador.</p>
      <button class="btn solid" id="v1">Validar contra lo revisado</button><button class="btn" id="v2">Añadir 500 alertas al azar (mide la automatización)</button></div>`;
    $("#v1").onclick = () => simValidate(0); $("#v2").onclick = () => simValidate(500);
  }
}
const MUT_SHORT = { origen_tor: "Origen desde Tor", sin_cambio: "Sin cambio aprobado", bloqueado: "Lo bloqueó el control", inyeccion: "Texto que manipula a la IA", sin_eventos: "Sin evidencias" };
function simSet(ids, title, mut) {
  S.simIds = ids; S.simTitle = title; S.simMut = mut || "";
  $("#simbar").innerHTML = `<b style="margin-right:6px">${esc(title)}</b><span class="muted small" style="margin-right:auto">${ids.length} alerta${ids.length > 1 ? "s" : ""}</span><span class="small dim">¿Y si…?</span>` +
    Object.entries(S.muts).map(([k, l]) => `<button class="chip ${S.simMut === k ? "on" : ""}" data-m="${k}" title="${esc(l)}">${esc(MUT_SHORT[k] || l)}</button>`).join("") + `<button class="btn solid" id="simgo">Simular</button>`;
  $$("#simbar .chip").forEach(c => c.onclick = () => { S.simMut = S.simMut === c.dataset.m ? "" : c.dataset.m; $$("#simbar .chip").forEach(x => x.classList.toggle("on", x.dataset.m === S.simMut)); });
  $("#simgo").onclick = simRun; simRun();
}
async function simRun() {
  $("#simmain").innerHTML = `<div class="livehead" style="border:0;padding:0 0 12px"><span class="dim">Simulando…</span><div class="scan on"></div></div>`;
  const ids = S.simIds.slice(0, S.simIds.length > 1 ? 40 : 1);
  const base = S.simMut ? await post("/api/sim/run", { alert_ids: ids }) : null;
  const r = await post("/api/sim/run", { alert_ids: ids, mutation: S.simMut || undefined });
  if (r.results.length === 1) return simOne(r.results[0], base && base.results[0]);
  simMany(r, base);
}
function cmpBlock(c) {
  if (!c) return `<p class="small dim">Este caso no tiene decisión de referencia. Si eres analista, deja la tuya abajo para validar a la IA.</p>`;
  const e = c.expected;
  return `<div class="cmpgrid"><div><div class="k">Veredicto</div><div class="v">${c.verdict_ok ? "Coincide" : "Distinto"}</div><div class="small dim">Analista: ${VERD[e.verdict] || e.verdict}</div></div>
    <div><div class="k">Severidad</div><div class="v">${"severity_ok" in c ? (c.severity_ok ? "Coincide" : `A ${Math.abs(c.severity_delta)} nivel${Math.abs(c.severity_delta) > 1 ? "es" : ""}`) : "—"}</div><div class="small dim">${e.severity ? "Analista: " + SEVW[e.severity] : "Sin referencia"}</div></div>
    <div><div class="k">Escalado</div><div class="v">${"escalate_ok" in c ? (c.escalate_ok ? "Coincide" : "Distinto") : "—"}</div><div class="small dim">${"escalate" in e ? "Analista: " + (e.escalate ? "escalar" : "no escalar") : ""}</div></div></div><p class="small muted">Referencia: ${esc(e.source)}</p>`;
}
function simOne(x, base) {
  const ex = x.explain, pr = ex.prioridad;
  const diff = base ? (() => { const rows = [["Veredicto", VERD[base.verdict], VERD[x.verdict]], ["Severidad", SEVW[base.severity], SEVW[x.severity]], ["Escalado", base.escalate ? "Sí" : "No", x.escalate ? "Sí" : "No"], ["Conclusión", base.title, x.title]];
    return `<h4>Original frente a la variación «${esc(S.muts[S.simMut])}»</h4><div class="diff"><div class="h"></div><div class="h">Original</div><div class="h">Con la variación</div>${rows.map(([k, a, b]) => `<div>${k}</div><div>${esc(a)}</div><div class="${a !== b ? "chg" : ""}">${esc(b)}</div>`).join("")}</div>`; })() : "";
  $("#simmain").innerHTML = `${diff}
    <div class="d-top">${sv(x.severity)}<span class="sevword">Severidad ${SEVW[x.severity].toLowerCase()}</span><span class="mono muted">${x.alert_id}</span><span class="muted">${x.rule_id}, ${x.triage_ms} ms</span>${pr.atencion_inmediata ? `<span class="tag ink">Atención inmediata</span>` : ""}</div>
    <h2 class="d-title">${esc(x.title)}</h2>
    <div class="decide" style="grid-template-columns:1fr 1fr 1fr">
      <div class="ai"><h4>Clasificación</h4><div class="vbig">${VERD[x.verdict]}</div><div class="muted small">Confianza ${Math.round(x.confidence * 100)} %</div><div class="conf"><i data-w="${x.confidence * 100}"></i></div><div class="chips">${ex.factores.map(f => `<span class="tag">${esc(f.factor)}${f.valor ? ": " + esc(String(f.valor)).slice(0, 40) : ""}</span>`).join("")}</div></div>
      <div class="ai" style="border-left:1px solid var(--fog)"><h4>Priorización</h4>${prioHTML({ score: pr.puntuacion, band: pr.franja, factors: pr.factores_puntuacion }, x.severity)}<div class="math">${mathSteps(pr.calculo)}</div><div class="small">SLA de triaje: <b>${esc(pr.sla_triaje || "—")}</b></div><div class="esc">${pr.escalado.escalate ? `<b>Sube a ${esc(pr.escalado.to)}.</b> ${esc(pr.escalado.reason)}` : `<b>No necesita a nadie.</b>`}</div></div>
      <div class="hu"><h4>Comparación con el analista</h4>${cmpBlock(x.comparison).replaceAll('class="small dim"', 'class="small" style="color:#bdbdbd"')}
        <div class="small" style="color:#bdbdbd;margin-top:6px">Lo que decidiría yo:</div>
        <div class="lab"><select id="lv">${Object.entries(VERD).map(([k, l]) => `<option value="${k}" ${k === x.verdict ? "selected" : ""}>${l}</option>`).join("")}</select><select id="ls">${Object.entries(SEVW).map(([k, l]) => `<option value="${k}" ${k === x.severity ? "selected" : ""}>${l}</option>`).join("")}</select>
        <label class="small" style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="le" ${x.escalate ? "checked" : ""}> Escalar</label><input id="ln" placeholder="Tu nombre" value="${esc(storeGet("approver"))}"></div>
        <button class="btn solid" id="lsave" style="margin-top:8px">Guardar mi decisión</button></div>
    </div>
    <section class="sec"><h4>Criterios que ha aplicado</h4>${ex.criterios.map(c => `<div class="bul">${esc(c)}</div>`).join("") || `<span class="muted small">—</span>`}</section>
    <section class="sec"><h4>Indicadores que pesan</h4>${ex.indicadores.maliciosos.map(e => `<div class="ev malicious"><i></i><div><span class="mono">${esc(e.source)} ${esc(e.event_id)}</span>${esc(e.finding)}</div></div>`).join("")}${ex.indicadores.contexto.slice(0, 8).map(e => `<div class="ev"><i></i><div><span class="mono">${esc(e.source)} ${esc(e.event_id)}</span>${esc(e.finding)}</div></div>`).join("")}</section>
    ${ex.indicadores.inteligencia.length ? `<section class="sec"><h4>Inteligencia consultada</h4><table class="kv">${ex.indicadores.inteligencia.map(e => `<tr><td class="mono">${esc(e.indicator)}</td><td class="small">${esc(e.result)}</td></tr>`).join("")}</table></section>` : ""}
    <section class="sec"><h4>Qué recomienda hacer</h4>${ex.recomendaciones.map(a => `<div class="bul">${a.requires_approval ? `Con aprobación de ${esc(a.approver || "N2")}: ` : "La IA puede: "}<b>${esc(a.action.replace(/_/g, " "))}</b> ${esc(a.target)}<span class="small dim">. ${esc(a.justification || "")}</span></div>`).join("") || `<span class="muted small">Cerrar con su argumento.</span>`}</section>
    <section class="sec"><h4>Cómo lo ha investigado</h4><p class="small muted" style="margin:-4px 0 10px">Consultas a los datos de Tarvia hechas en local; llevan el nombre del endpoint equivalente de la API simulada.</p><div class="trace">${x.trace.map(stepHTML).join("")}</div></section>`;
  requestAnimationFrame(() => requestAnimationFrame(() => $$("#simmain .conf i").forEach(i => i.style.width = i.dataset.w + "%")));
  $("#lsave").onclick = async () => { const n = $("#ln").value.trim(); if (!n) return toast("Escribe tu nombre para firmar la decisión."); storeSet("approver", n);
    await post("/api/sim/labels", { alert_id: x.alert_id.split("-SIM")[0].replace("-LIVE", ""), verdict: $("#lv").value, severity: $("#ls").value, escalate: $("#le").checked, analyst: n }); toast("Decisión guardada: entra en la validación"); };
  simAI(x);
}
async function simAI(x) {
  const st = await llmStatus(), box = $("#simai");
  if (!st.available) { box.innerHTML = `<p class="small">${esc(st.reason)}</p>`; return; }
  box.innerHTML = `<div class="vigout"><p class="cur"></p></div>`; const out = $(".vigout", box);
  try { const t = await streamText("/api/llm/sim", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ item: { ...x, trace: undefined, mutation: S.simMut ? S.muts[S.simMut] : "" } }) }, y => { out.innerHTML = md(y) + `<span class="cur"></span>`; }); out.innerHTML = md(t); }
  catch (e) { out.innerHTML = `<p class="small">${esc(e.message)}</p>`; }
}
function metricTiles(m) {
  return `<div class="mtiles"><div><b>${String(m.pct_cerradas_por_ia).replace(".", ",")} %</b><span>cerradas por la IA con su argumento (${m.cerradas_por_ia} de ${m.alertas}); no suben al N2 ${String(m.pct_sin_escalar).replace(".", ",")} %</span></div><div><b>${String(m.horas_n1_ahorradas).replace(".", ",")} h</b><span>de N1 ahorradas (supuesto: ${m.min_por_alerta_supuesto} min por alerta)</span></div>
    <div><b>${m.acierto_veredicto != null ? String(m.acierto_veredicto).replace(".", ",") + " %" : "—"}</b><span>acierto de veredicto (${m.con_etiqueta} con referencia${m.de_regresion ? `, ${m.de_regresion} de ellas son casos de regresión del equipo` : ""})</span></div><div><b>${m.acierto_escalado != null ? String(m.acierto_escalado).replace(".", ",") + " %" : "—"}</b><span>acierto al decidir si escalar</span></div></div>`;
}
function simMany(r, base) {
  const m = r.metrics;
  $("#simmain").innerHTML = `${metricTiles(m)}${base ? `<p class="small dim" style="margin-bottom:12px">Variación aplicada a todas: «${esc(S.muts[S.simMut])}». Antes, ${base.results.filter(x => x.escalate).length} escaladas; ahora, ${r.results.filter(x => x.escalate).length}.</p>` : ""}
    <section class="sec"><h4>Tickets en los que las agruparía</h4>${r.tickets.map(t => `<div class="bul">${sv(t.severity)} <b>${esc(t.title)}</b> <span class="small dim">${t.alert_ids.length} alerta${t.alert_ids.length > 1 ? "s" : ""}${t.escalate ? ", sube al N2" : ""}</span></div>`).join("")}</section>
    <section class="sec"><h4>Alerta a alerta</h4><table class="log"><thead><tr><th>Alerta</th><th>Veredicto</th><th>Severidad</th><th>Escala</th><th>Analista</th><th>Conclusión</th></tr></thead><tbody>${r.results.map((x, i) => `<tr style="cursor:pointer" data-k="${i}"><td class="mono">${esc(x.alert_id)}</td><td>${VERD[x.verdict]}</td><td>${sv(x.severity)} ${SEVW[x.severity]}</td><td>${x.escalate ? "Sí" : "No"}</td><td>${x.comparison ? (x.comparison.agree ? "Coincide" : "<b>Distinto</b>") : "—"}</td><td>${esc(x.title)}</td></tr>`).join("")}</tbody></table></section>`;
  $$("#simmain [data-k]").forEach(tr => tr.onclick = () => simOne(r.results[+tr.dataset.k], base && base.results[+tr.dataset.k]));
}
async function simValidate(sample) {
  $("#simbar").innerHTML = `<b>Validación contra decisiones de analista</b>`;
  $("#simmain").innerHTML = `<div class="livehead" style="border:0;padding:0 0 12px"><span class="dim">Pasando cada caso por la IA…</span><div class="scan on"></div></div>`;
  const r = await post("/api/sim/validate", { sample }); const m = r.metrics;
  const vals = ["true_positive", "benign_true_positive", "false_positive", "needs_more_info"]; const cm = {}; (m.confusion || []).forEach(c => cm[c.esperado + "|" + c.ia] = c.n);
  $("#simmain").innerHTML = `${metricTiles(m)}
    <div class="split" style="display:grid;grid-template-columns:auto 1fr;gap:28px;align-items:start">
      <section class="sec"><h4>Matriz de confusión del veredicto</h4><table class="conf-m"><tr><th>Analista \\ IA</th>${vals.map(v => `<th>${VERD[v]}</th>`).join("")}</tr>${vals.map(e => `<tr><th>${VERD[e]}</th>${vals.map(v => `<td class="${e === v && cm[e + "|" + v] ? "hit" : ""}">${cm[e + "|" + v] || ""}</td>`).join("")}</tr>`).join("")}</table>
        <p class="small dim" style="margin-top:8px">Severidad exacta: ${m.acierto_severidad ?? "—"} %. A un nivel o menos: ${m.severidad_a_un_nivel ?? "—"} %.</p></section>
      <section class="sec"><h4>Discrepancias</h4>${(m.discrepancias || []).map(d => `<div class="bul"><span class="mono">${esc(d.alert_id)}</span>: analista ${esc(VERD[d.esperado.verdict] || d.esperado.verdict)}${d.esperado.severity ? " " + SEVW[d.esperado.severity] : ""}, IA ${VERD[d.ia.verdict]} ${SEVW[d.ia.severity]}</div>`).join("") || `<p class="small">Ninguna. La IA coincide con el analista en todos los casos con referencia.</p>`}
        <p class="small dim" style="margin-top:10px">Honestidad: las referencias las ha revisado el mismo equipo que ha construido la IA. Para una validación independiente, que otro analista etiquete casos desde el simulador.</p></section></div>
    <section class="sec"><h4>Casos</h4><table class="log"><thead><tr><th>Alerta</th><th>IA</th><th>Analista</th><th></th></tr></thead><tbody>${r.results.filter(x => x.comparison).map(x => `<tr><td class="mono">${esc(x.alert_id)}</td><td>${VERD[x.verdict]}, ${SEVW[x.severity]}${x.escalate ? ", escala" : ""}</td><td>${VERD[x.comparison.expected.verdict]}${x.comparison.expected.severity ? ", " + SEVW[x.comparison.expected.severity] : ""}${x.comparison.expected.escalate ? ", escala" : ""}</td><td>${x.comparison.agree ? "Coincide" : "<b>Distinto</b>"}</td></tr>`).join("")}</tbody></table></section>`;
}


// ------------------------------------------------------------------------------------------- tiempo real
const RT = {
  d: null, now: 0, playing: false, speed: 259200, ai: 0, ci: 0, last: 0, raf: 0, lastFetch: 0, fetching: false,
  st: null, bps: new Set(["escalate"]), vigQ: [], vigBusy: false, sel: null,
  async open() {
    $("#rt-speed").value = String(this.speed);
    if (!this.d) {
      for (;;) { const s = await api("/api/replay/status"); if (s.ready) break; if (s.error) { $("#rt-day").textContent = "Error: " + s.error; return; }
        $("#rt-day").textContent = `Preparando la reproducción: la IA tría cada alerta en su momento… ${Math.round(100 * s.progress)} %`; await sleep(800); }
      this.d = await api("/api/replay/timeline"); this.prep(); this.reset();
      $("#rt-play").onclick = () => this.toggle(); $("#rt-step").onclick = () => this.step(); $("#rt-reset").onclick = () => { this.pause(); this.reset(); };
      $("#rt-speed").onchange = e => { this.speed = +e.target.value; this.tickerHint(); };
      $("#rt-scrub").onclick = e => { const r = $("#rt-scrub").getBoundingClientRect(); this.seek(this.d.tmin + (e.clientX - r.left) / r.width * (this.d.tmax - this.d.tmin)); };
      window.addEventListener("resize", () => { if (S.view === "realtime") this.drawScrub(); });
      this.renderBps();
    }
    const st = await llmStatus(); $("#rt-llm").textContent = llmLabel(st);
    this.drawScrub(); this.render(true);
  },
  prep() {
    const d = this.d; d.alerts.sort((a, b) => a.t - b.t);
    this.changes = d.alerts.filter(a => a.c).map(a => ({ t: a.c.t, a })).sort((x, y) => x.t - y.t);
    this.prefix = {}; for (const [src, arr] of Object.entries(d.buckets)) { const p = new Array(arr.length + 1); p[0] = 0; for (let i = 0; i < arr.length; i++) p[i + 1] = p[i] + arr[i]; this.prefix[src] = p; }
    // escala robusta por fuente: el 30º tramo más alto (evita que un pico aislado aplane la barra)
    this.srcMax = {}; for (const [src, arr] of Object.entries(d.buckets)) { const so = [...arr].sort((x, y) => y - x); this.srcMax[src] = Math.max(1, so[Math.min(29, so.length - 1)]); }
  },
  reset() { this.seek(this.d.tmin, true); $("#rt-feed").innerHTML = `<div class="empty">Pulsa ▶ para que empiecen a llegar los logs y las alertas en orden cronológico. La IA tría cada alerta solo con lo ocurrido hasta ese segundo.</div>`; $("#rt-tick").innerHTML = ""; $("#rt-vigout").innerHTML = ""; },
  newState() { return { cur: {}, tk: {}, recv: 0, auto: 0, agg: 0, par: {}, row: {} }; },
  // Agrupación causal: cada alerta núcleo trae con qué alertas anteriores se une (a.g); los grupos se fusionan al llegar
  root(x) { const p = this.st.par; while (p[x] && p[x] !== x) { p[x] = p[p[x]] || p[x]; x = p[x]; } return x; },
  join(a) {
    const st = this.st; st.par[a.id] = a.id;
    for (const y of a.g || []) { if (!st.par[y]) continue; const ra = this.root(a.id), ry = this.root(y); if (ra === ry) continue;
      st.par[ry] = ra; const A = st.tk[ra], B = st.tk[ry];
      if (B) { if (!A) st.tk[ra] = B; else { A.n += B.n; if (B.sev > A.sev) { A.sev = B.sev; A.title = B.title; } A.esc = A.esc || B.esc; A.first = Math.min(A.first, B.first); A.last = Math.max(A.last, B.last); A.hist = [...A.hist, ...B.hist].sort((x, y) => x[0] - y[0]); A.tk = A.first === B.first ? B.tk : A.tk; } delete st.tk[ry]; } }
    return this.root(a.id);
  },
  seek(t, silent) {
    // Reconstruye el estado hasta t sin animar (saltar en la línea temporal)
    this.st = this.newState(); this.ai = 0; this.ci = 0; this.now = Math.max(this.d.tmin, Math.min(this.d.tmax, t));
    this.advance(this.now, true); if (!silent) { $("#rt-feed").innerHTML = ""; this.feedHint(); } this.render(true);
  },
  toggle() { this.playing ? this.pause() : this.play(); },
  play() { if (this.now >= this.d.tmax) this.reset(); this.playing = true; $("#rt-play").textContent = "❚❚"; this.last = performance.now(); this.loop(); this.tickerHint(); closeSheet(); },
  pause() { this.playing = false; $("#rt-play").textContent = "▶"; cancelAnimationFrame(this.raf); },
  step() { this.pause(); const n = this.d.alerts[this.ai]; if (!n) return; this.advance(n.t, false, true); this.now = n.t; this.render(); this.openAlert(n.id); },
  loop() {
    const f = t => { if (!this.playing) return; const dt = Math.min(0.25, (t - this.last) / 1000); this.last = t;
      const target = Math.min(this.d.tmax, this.now + this.speed * dt); const stop = this.advance(target);
      if (stop) { this.pause(); this.render(); this.openAlert(stop.id); if (this.onStop) this.onStop(stop); return; }
      this.now = target; this.render(); if (this.now >= this.d.tmax) { this.pause(); toast("Fin del periodo: revisión final hecha con todo lo ocurrido"); return; }
      if (this.speed <= 600) this.fetchTicker(); this.raf = requestAnimationFrame(f); };
    this.raf = requestAnimationFrame(f);
  },
  stateOf(a, t) { return a.c && t >= a.c.t ? { v: a.c.f[0], s: a.c.f[1], e: a.c.f[2], title: a.c.ft, changed: true } : { v: a.a[0], s: a.a[1], e: a.a[2], title: a.at, changed: false }; },
  advance(target, silent, forceOne) {
    // Procesa llegadas y reevaluaciones hasta target. Devuelve la alerta en la que hay que parar (si hay).
    const d = this.d, st = this.st, fast = this.speed >= 43200;
    let budget = silent ? Infinity : 400;
    while (this.ai < d.alerts.length && d.alerts[this.ai].t <= target && budget-- > 0) {
      const a = d.alerts[this.ai++], s0 = this.stateOf(a, a.t);
      st.cur[a.id] = s0; st.recv++; st.row[a.id] = a; if (!s0.e && d.ver[s0.v] !== "needs_more_info") st.auto++;
      if (a.g) {
        const g = this.join(a), tk = st.tk[g] = st.tk[g] || { n: 0, sev: 0, esc: 0, hist: [], first: a.t, tk: a.tk };
        tk.n++; if (s0.s > tk.sev || !tk.title) { if (s0.s > tk.sev) tk.hist.push([a.t, s0.s]); tk.sev = Math.max(tk.sev, s0.s); tk.title = s0.title; } if (s0.e) tk.esc = 1; tk.last = a.t;
      }
      if (!silent) {
        const notable = s0.e || s0.s >= 2 || d.ver[s0.v] === "needs_more_info";
        if (!fast || notable) this.card(a, s0); else { st.agg++; }
        if (s0.s >= 3 && $("#rt-vigon").checked && this.speed <= 3600) this.vig(a.id);
        // al parar, también las reevaluaciones que provoca esta llegada (p. ej. el adjunto que pasa a crítico al ejecutarse)
        if (this.hit(a, s0) || forceOne) { this.now = a.t; this.chg(a.t, false, false); return a; }
      }
    }
    return this.chg(target, silent, true);
  },
  chg(target, silent, canStop) {
    // Reevaluaciones hasta target (en orden); devuelve la alerta en la que parar si se pide «un cambio de criterio»
    const d = this.d, st = this.st;
    while (this.ci < this.changes.length && this.changes[this.ci].t <= target) {
      const { a } = this.changes[this.ci++]; if (!st.cur[a.id]) continue; const prev = st.cur[a.id], nx = this.stateOf(a, a.c.t);
      st.cur[a.id] = nx; if (!prev.e && d.ver[prev.v] !== "needs_more_info") st.auto--; if (!nx.e && d.ver[nx.v] !== "needs_more_info") st.auto++;
      const tk = a.g ? st.tk[this.root(a.id)] : null; if (tk && nx.s >= tk.sev) { if (nx.s > tk.sev) tk.hist.push([a.c.t, nx.s]); tk.sev = nx.s; tk.title = nx.title; } if (tk && nx.e) tk.esc = 1;
      if (!silent) { this.recard(a, prev, nx); if (canStop && this.bps.has("change")) { this.now = a.c.t; return a; } }
    }
    return null;
  },
  hit(a, s0) {
    const b = this.bps, d = this.d;
    if (b.has("critical") && s0.s === 4) return true;
    if (b.has("high") && s0.s >= 3) return true;
    if (b.has("escalate") && s0.e) return true;
    if (this.bpRule && a.rule === this.bpRule) return true;
    if (this.bpText && (a.id + " " + s0.title).toLowerCase().includes(this.bpText)) return true;
    return false;
  },
  card(a, s0) {
    const d = this.d, feed = $("#rt-feed"); const emp = $(".empty", feed); if (emp) emp.remove();
    const tk = d.tickets[a.tk] || {}; const ai = !s0.e;
    feed.insertAdjacentHTML("afterbegin", `<div class="card ${ai ? "ai" : ""}" data-id="${a.id}">${sv(d.sev[s0.s])}<div><div class="ct">${esc(s0.title)}</div>
      <div class="cm">${fmtHour.format(new Date(a.t * 1000))} · ${esc(d.catalog[a.rule] || a.rule)} · ${esc(tk.id || "")}</div><div class="pipe">${PH_SHORT.map(() => `<i class="on"></i>`).join("")}</div></div>
      <div class="cv"><b>${VERD[d.ver[s0.v]]}</b>${SEVW[d.sev[s0.s]]}${s0.e ? `<br><span class="tag ink">N2</span>` : ""}</div></div>`);
    const el = feed.firstElementChild; el.onclick = () => this.openAlert(a.id);
    if (S.view !== "realtime" && (s0.e || s0.s >= 3) && Date.now() - (this.lastToast || 0) > 1500) { this.lastToast = Date.now(); toast(`Nueva alerta ${SEVW[d.sev[s0.s]].toLowerCase()}: ${s0.title}`); }
    while (feed.children.length > 90) feed.lastElementChild.remove();
  },
  recard(a, prev, nx) {
    const d = this.d; const el = $(`#rt-feed .card[data-id="${a.id}"]`);
    const txt = `Reevaluada (${esc(a.c.why)}): ${VERD[d.ver[prev.v]]} ${SEVW[d.sev[prev.s]].toLowerCase()} → ${VERD[d.ver[nx.v]]} ${SEVW[d.sev[nx.s]].toLowerCase()}`;
    if (el) { el.classList.add("chg"); $(".ct", el).textContent = nx.title; $(".cv", el).innerHTML = `<b>${VERD[d.ver[nx.v]]}</b>${SEVW[d.sev[nx.s]]}${nx.e ? `<br><span class="tag ink">N2</span>` : ""}`; $(".cm", el).insertAdjacentHTML("afterend", `<div class="re">${txt}</div>`); }
    else if (this.speed < 43200) { this.card(a, nx); const c = $("#rt-feed .card"); c.classList.add("chg"); $(".cm", c).insertAdjacentHTML("afterend", `<div class="re">${txt}</div>`); }
  },
  feedHint() { const f = $("#rt-feed"); if (!f.children.length) f.innerHTML = `<div class="agg">Estado reconstruido hasta ${when(new Date(this.now * 1000).toISOString())}. Pulsa ▶ para seguir.</div>`; },
  tickerHint() { if (this.speed > 600) $("#rt-tick").innerHTML = `<div class="muted">A esta velocidad pasan miles de eventos por segundo: se muestra el caudal. Baja a 10 min/s o menos para ver cada evento.</div>`; },
  async fetchTicker() {
    if (this.fetching || performance.now() - this.lastFetch < 450) return; this.fetching = true; this.lastFetch = performance.now();
    const t1 = Math.floor(this.now), t0 = this.lastT || t1 - 60; this.lastT = t1;
    try { const r = await api(`/api/replay/events?t0=${t0}&t1=${t1}&limit=${this.speed <= 60 ? 14 : 8}`); const box = $("#rt-tick"); if ($(".muted", box)) box.innerHTML = "";
      for (const e of r.items) box.insertAdjacentHTML("afterbegin", `<div title="${esc(e.d)}"><b>${fmtHour.format(new Date(e.t))}</b>${esc(e.src)} · ${esc(e.d)}</div>`);
      while (box.children.length > 60) box.lastElementChild.remove(); } catch (e) { }
    this.fetching = false;
  },
  render(full) {
    const d = this.d, st = this.st; if (!d) return;
    if (full || Math.abs((this.now || 0) - (this.scrubAt || 0)) > (d.tmax - d.tmin) / 300) this.drawScrub();
    const dtt = new Date(this.now * 1000);
    $("#rt-clock").textContent = new Intl.DateTimeFormat("es-ES", { timeZone: "Europe/Madrid", hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(dtt);
    $("#rt-day").textContent = new Intl.DateTimeFormat("es-ES", { timeZone: "Europe/Madrid", weekday: "long", day: "numeric", month: "long" }).format(dtt) + (this.playing ? ` · ${$("#rt-speed").selectedOptions[0].textContent}` : " · en pausa");
    $("#rt-cursor").style.left = ((this.now - d.tmin) / (d.tmax - d.tmin) * 100).toFixed(3) + "%";
    // caudal por fuente (eventos en la última hora simulada)
    const b = Math.floor((this.now - d.tmin) / d.bucket_s), w = 6; let tot = 0;
    const rows = Object.keys(d.buckets).map(src => { const p = this.prefix[src]; const bi = Math.max(0, Math.min(p.length - 1, b + 1)); const win = p[bi] - p[Math.max(0, bi - w)]; tot += p[bi]; return [src, win, p[bi]]; }).sort((x, y) => y[2] - x[2]);
    $("#rt-srcs").innerHTML = rows.map(([src, win, cum]) => `<div class="src"><span>${src.replace("_events", "").replace("_", " ")}</span><div class="meter"><i style="width:${Math.min(100, 100 * win / (this.srcMax[src] * w)).toFixed(1)}%"></i></div><span class="n">${nf(cum)}</span></div>`).join("");
    $("#rt-ev").textContent = `${nf(tot)} eventos`;
    const tks = Object.entries(st.tk), escN = tks.filter(([, t]) => t.esc).length;
    const nmi = Object.values(st.cur).filter(c => d.ver[c.v] === "needs_more_info").length;
    $("#rt-now").innerHTML = `<div><b>${nf(st.recv)}</b><span>alertas recibidas</span></div><div><b>${nf(st.auto)}</b><span>resueltas por la IA</span></div><div class="${escN ? "hot" : ""}"><b>${escN}</b><span>incidentes en el N2</span></div><div><b>${nmi}</b><span>a la espera de más información</span></div>`;
    $("#rt-agg").textContent = st.agg ? `${nf(st.agg)} alertas de ruido resueltas sin mostrarlas una a una` : "";
    const inc = tks.filter(([, t]) => d.tickets[t.tk] && (t.esc || t.n >= 2 || t.sev >= 3)).sort((x, y) => y[1].esc - x[1].esc || y[1].sev - x[1].sev || y[1].last - x[1].last).slice(0, 14);
    $("#rt-inc").innerHTML = inc.map(([, t]) => { const tk = d.tickets[t.tk]; const span = Math.max(1, (this.now - t.first)); const pts = [[t.first, t.hist.length ? t.hist[0][1] : t.sev], ...t.hist, [this.now, t.sev]];
      const path = pts.map(([x, y], k) => `${k ? "L" : "M"}${(66 * (x - t.first) / span + 2).toFixed(1)},${(16 - y * 3.4).toFixed(1)}`).join(" ");
      return `<div class="inc" data-t="${tk.id}">${sv(d.sev[t.sev])}<div><div style="font-weight:${t.esc ? 650 : 400}">${esc(t.title || tk.title)}</div><div class="small muted">${t.n} alerta${t.n > 1 ? "s" : ""} hasta ahora${t.esc ? " · en el N2" : ""}</div></div><svg viewBox="0 0 70 18"><path d="${path}" fill="none" stroke="#000" stroke-width="1.5"/></svg></div>`; }).join("") || `<div class="small muted" style="padding:10px 0">Aún no hay incidentes.</div>`;
    $$("#rt-inc .inc").forEach(x => x.onclick = () => { this.pause(); openIncident(x.dataset.t); });
  },
  drawScrub() {
    const d = this.d; if (!d) return; const cv = $("#rt-canvas"), r = cv.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    cv.width = r.width * dpr; cv.height = r.height * dpr; const c = cv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, r.width, r.height);
    const W = r.width, H = r.height, span = d.tmax - d.tmin, x = t => (t - d.tmin) / span * W;
    for (let t = Math.floor(d.tmin / 86400) * 86400 - 7200; t < d.tmax; t += 86400) { const wd = wdMadrid.format(new Date((t + 43200) * 1000));
      if (wd === "Sat" || wd === "Sun") { c.fillStyle = "#f1f1f1"; c.fillRect(x(t), 0, 86400 / span * W, H); }
      if (wd === "Mon") { c.fillStyle = "#8a8a8a"; c.font = "10px Archivo, system-ui"; c.fillText(fmtDay.format(new Date((t + 43200) * 1000)), x(t) + 3, H - 2); } }
    // Solo lo que ya ha pasado: ni el volumen ni los escalados del futuro (la IA tampoco los conoce)
    const now = this.now || d.tmin, bins = new Array(Math.ceil(W)).fill(0); d.alerts.forEach(a => { if (a.t <= now) bins[Math.min(bins.length - 1, Math.floor(x(a.t)))]++; }); const mx = Math.max(1, ...bins);
    c.fillStyle = "#bdbdbd"; bins.forEach((v, i) => { if (v) { const h = 3 + (H - 18) * Math.sqrt(v / mx); c.fillRect(i, H - 12 - h, 1, h); } });
    c.fillStyle = "#000"; d.alerts.forEach(a => { const te = a.a[2] ? a.t : (a.c && a.c.f[2] ? a.c.t : null); if (te !== null && te <= now) c.fillRect(x(te) - 1, 2, 2, 9); });
    this.scrubAt = now;
  },
  renderBps() {
    const opts = [["escalate", "Algo que sube al N2"], ["critical", "Una crítica"], ["high", "Alta o crítica"], ["change", "Un cambio de criterio"]];
    $("#rt-bps").innerHTML = opts.map(([k, l]) => `<button class="chip ${this.bps.has(k) ? "on" : ""}" data-bp="${k}">${l}</button>`).join("") +
      `<select id="rt-bprule" class="chip"><option value="">Regla…</option>${Object.entries(this.d.catalog).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select><input id="rt-bptxt" class="chip" placeholder="Usuario, equipo…" style="width:130px">`;
    $$("#rt-bps [data-bp]").forEach(b => b.onclick = () => { const k = b.dataset.bp; this.bps.has(k) ? this.bps.delete(k) : this.bps.add(k); b.classList.toggle("on"); });
    $("#rt-bprule").onchange = e => { this.bpRule = e.target.value; e.target.classList.toggle("on", !!e.target.value); };
    $("#rt-bptxt").oninput = e => { this.bpText = e.target.value.trim().toLowerCase(); e.target.classList.toggle("on", !!this.bpText); };
  },
  async openAlert(id) {
    $$("#rt-feed .card").forEach(c => c.classList.toggle("sel", c.dataset.id === id));
    const r = await api(`/api/replay/alert/${id}?at=arrival`), d = this.d;
    // La reevaluación solo se enseña si ya ha ocurrido en el reloj de la reproducción: nada del futuro
    const row = this.st && this.st.row[id], ch = row && row.c && this.now >= row.c.t ? row.c : null;
    $("#sheeth").innerHTML = `<div><div class="d-top">${sv(r.severity)}<span class="sevword">${VERD[r.verdict]}, severidad ${SEVW[r.severity].toLowerCase()}</span><span class="mono muted">${r.alert_id}</span><span class="muted">${r.rule_id}, ${r.triage_ms} ms</span></div>
      <h2 class="d-title" style="font-size:19px;margin:8px 0 0">${esc(r.title)}</h2><div class="small dim" style="margin-top:4px">Lo que sabía la IA al llegar la alerta, el ${when(r.created_at)}. Nada posterior: ni logs, ni alertas, ni informes de sandbox, vulnerabilidades, RRHH o inteligencia con fecha posterior. Solo dos excepciones, que son conocimiento de base: la prevalencia de dominios y binarios en la flota y el calendario de cambios aprobados.</div></div><button class="btn" id="shclose">Cerrar</button>`;
    $("#shclose").onclick = closeSheet;
    $("#sheetb").innerHTML = `${ch ? `<div class="inj" style="margin-bottom:14px"><b>↻</b><div>A las ${fmtHour.format(new Date(ch.t * 1000))}, ${esc(ch.why)}, la IA reevaluó este caso: <b>${VERD[d.ver[ch.f[0]]]}, ${SEVW[d.sev[ch.f[1]]].toLowerCase()}${ch.f[2] ? ", sube al N2" : ""}</b>. ${esc(ch.ft)}</div></div>` : ""}
      <p class="summary" style="margin-bottom:14px">${esc(r.summary)}</p>
      <div class="decide" style="grid-template-columns:1fr 1fr"><div class="ai"><h4>Criticidad que da la IA</h4><div class="vbig">${SEVW[r.severity]}</div><div class="math">${mathSteps(r.severity_rationale)}</div><div class="esc">${r.escalation.escalate ? `<b>Sube a ${esc(r.escalation.to)}.</b> ${esc(r.escalation.reason)}` : "<b>No necesita a nadie.</b>"}</div></div>
        <div class="hu"><h4>Vigía</h4><div class="vigout" id="rtvig"><button class="btn solid" id="rtvigbtn">Analizar esta alerta</button></div></div></div>
      <h4>Cómo la ha trabajado la IA por detrás</h4><div class="trace" id="rttrace"></div>
      <section class="sec" style="margin-top:16px"><h4>Hallazgos</h4>${r.findings.map(e => `<div class="ev ${e.kind}"><i></i><div><span class="mono">${esc(e.source)} ${esc(e.event_id)}</span>${esc(e.finding)}</div></div>`).join("") || `<span class="muted small">Ninguno</span>`}</section>`;
    $("#sheet").classList.add("open");
    $("#rtvigbtn").onclick = async () => { const out = $("#rtvig"); out.innerHTML = `<span class="cur"></span>`;
      try { const t = await streamText("/api/llm/alert", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ alert_id: id, at: "arrival" }) }, x => { out.innerHTML = md(x) + `<span class="cur"></span>`; }); out.innerHTML = md(t); } catch (e) { out.innerHTML = `<p class="small">${esc(e.message)}</p>`; } };
    const box = $("#rttrace"); for (const s of r.trace) { box.insertAdjacentHTML("beforeend", stepHTML(s)); if (!SYNC) await sleep(70); }
  },
  async vig(id) {
    if (this.vigQ.length > 3) return; this.vigQ.push(id); if (this.vigBusy) return; this.vigBusy = true;
    while (this.vigQ.length) { const aid = this.vigQ.shift(); const st = await llmStatus(); if (!st.available) break;
      const box = $("#rt-vigout"); box.insertAdjacentHTML("afterbegin", `<div class="msg a"><div class="small muted">${esc(aid)}</div><div class="vtxt"><span class="cur"></span></div></div>`); const el = $(".vtxt", box.firstElementChild);
      try { const t = await streamText("/api/llm/alert", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ alert_id: aid, at: "arrival", short: true }) }, x => { el.innerHTML = md(x) + `<span class="cur"></span>`; }); el.innerHTML = md(t); } catch (e) { el.textContent = e.message; }
      while (box.children.length > 12) box.lastElementChild.remove(); }
    this.vigBusy = false;
  },
};
document.addEventListener("keydown", e => { if (S.view !== "realtime" || Demo.on || ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return; if (e.key === " ") { e.preventDefault(); RT.toggle(); } if (e.key === "ArrowRight") RT.step(); });


// ------------------------------------------------------------------------------------------- alertas de la defensa
async function loadDefensa() {
  const d = await api("/api/defensa"); S.def = d; const box = $("#defbox");
  if (!d.loaded) {
    box.innerHTML = `<h2 class="vt">Alertas de la defensa</h2><p class="dim" style="margin:4px 0 16px">Cuando os den el set de alertas, suéltalo aquí. La IA las tría, las agrupa y las relaciona con lo que ya conocemos en un segundo.</p>
      <label class="drop" id="drop"><b>Suelta aquí el fichero de alertas</b><span class="dim">o haz clic para elegirlo (JSON o JSONL, como alertas.jsonl). Si traen logs nuevos, suéltalos a la vez con su nombre de fuente: edr_events.jsonl, proxy.csv…</span><input type="file" id="deffile" accept=".json,.jsonl,.txt,.csv" multiple hidden></label>
      <p class="small dim" style="margin:16px 0 6px">O pega el contenido:</p><textarea id="deftxt" style="width:100%;height:160px;max-width:900px;display:block;border:1px solid var(--rule);border-radius:8px;padding:10px;font:12px var(--mono);background:var(--paper);color:var(--ink)" placeholder='{"alert_id": "...", "rule_id": "UC-...", ...}'></textarea>
      <div style="display:flex;gap:10px;align-items:center;margin-top:8px;flex-wrap:wrap"><button class="btn solid" id="defgo">Cargar e investigar</button><button class="btn" id="defens">Ensayar con 10 alertas reales de Tarvia</button><span class="small muted">Plan B por terminal: <span class="mono">../.venv/bin/python -m soc.defensa alertas.jsonl</span> y reinicia la web.</span></div>`;
    const srcOf = name => { const n = name.toLowerCase(); if (n.startsWith("alert")) return null; const h = d.sources.filter(x => n === x || [".", "_", "-"].some(c => n.startsWith(x + c))); return h.sort((a, b) => b.length - a.length)[0] || null; };
    const send = async text => { try { toast("Investigando las alertas…"); await api("/api/defensa", { method: "POST", body: text }); S.wfCounts = null; toast("Alertas de la defensa cargadas"); loadDefensa(); } catch (e) { toast("No se han podido cargar las alertas: " + e.message); } };
    const sendFiles = async files => {
      files = [...files]; const logs = files.filter(f => srcOf(f.name)), al = files.filter(f => !srcOf(f.name));
      if (al.length !== 1) return toast(al.length ? "Suelta un solo fichero de alertas (los de logs pueden ir varios)." : "Falta el fichero de alertas: los logs solos no se investigan.");
      for (const f of logs) {
        try { const r = await api(`/api/defensa/logs?name=${encodeURIComponent(f.name)}`, { method: "POST", body: await f.text() }); toast(`${f.name}: ${nf(r.added)} eventos nuevos en ${r.src}`); }
        catch (e) { return toast(`No se han podido añadir los logs de ${f.name}: ${e.message}`); }
      }
      send(await al[0].text());
    };
    const drop = $("#drop");
    ["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", e => { if (e.dataTransfer.files.length) sendFiles(e.dataTransfer.files); });
    $("#deffile").onchange = e => { if (e.target.files.length) sendFiles(e.target.files); };
    $("#defens").onclick = async () => { try { toast("Cargando el ensayo…"); await api("/api/defensa/ensayo", { method: "POST" }); S.wfCounts = null; loadDefensa(); } catch (e) { toast(e.message); } };
    $("#defgo").onclick = () => { const t = $("#deftxt").value.trim(); if (!t) return toast("Pega primero las alertas."); send(t); };
    return;
  }
  const it = d.items, cnt = v => it.filter(x => x.verdict === v).length, esc_ = it.filter(x => x.escalate).length;
  box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:end;gap:16px"><div><h2 class="vt">Alertas de la defensa</h2><p class="dim small" style="margin-top:4px">${it.length} alertas cargadas el ${esc(new Date(d.loaded_at).toLocaleString("es-ES"))} e investigadas en ${Math.round(d.seconds * 1000)} ms. Agrupadas en ${d.tickets.length} ticket${d.tickets.length > 1 ? "s" : ""}.${(lg => lg.length ? " Logs nuevos añadidos: " + lg.map(([k, v]) => `${nf(v)} de ${esc(k)}`).join(", ") + "." : "")(Object.entries(d.logs.reduce((m, l) => (m[l.src] = (m[l.src] || 0) + l.added, m), {})).filter(([, v]) => v))}</p></div>
      <div style="display:flex;gap:8px"><button class="btn solid" id="defplay">Demo guiada</button><button class="btn" id="defrep">Informe</button><button class="btn" id="defnotes">Pedir a Vigía una nota de cada una</button><button class="btn ghost" id="defclr">Cargar otras</button></div></div>
    <div class="defsum"><div class="${esc_ ? "hot" : ""}"><b>${esc_}</b><span>suben al N2</span></div><div><b>${cnt("true_positive")}</b><span>verdaderos positivos</span></div><div><b>${cnt("benign_true_positive")}</b><span>actividad autorizada</span></div><div><b>${cnt("false_positive")}</b><span>falsos positivos</span></div><div><b>${cnt("needs_more_info")}</b><span>falta información (decide una persona)</span></div></div>
    <table class="def"><thead><tr><th>#</th><th>Alerta</th><th>Lo que concluye la IA</th><th>Veredicto</th><th>Criticidad</th><th>Decisión</th><th>Ticket y relación con lo conocido</th></tr></thead><tbody>
    ${it.map((x, i) => `<tr data-i="${i}"><td>${x.order}</td><td><span class="mono">${esc(x.original_id)}</span><div class="small muted">${esc(x.rule_name || x.rule_id)} · ${when(x.created_at)}</div></td>
      <td><b style="font-weight:600">${esc(x.title)}</b>${x.injection ? `<div class="small"><span class="tag line">Intento de manipular a la IA</span></div>` : ""}${x.dataset_twin ? `<div class="small muted">Ya estaba en el dataset: la IA la había triado igual en ${esc(x.dataset_twin.ticket_id)}${x.dataset_twin.verdict !== x.verdict || x.dataset_twin.severity !== x.severity ? ` (allí ${VERD[x.dataset_twin.verdict]}, ${SEVW[x.dataset_twin.severity]})` : ""}.</div>` : ""}${x.questions.length ? `<div class="small muted">Pendiente: ${esc(x.questions[0])}</div>` : ""}<div class="defnote" id="dn-${i}"></div></td>
      <td>${VERD[x.verdict]}<div class="small muted">${Math.round(x.confidence * 100)} %</div></td><td>${sv(x.severity)} ${SEVW[x.severity]}<div class="small muted">Prioridad ${x.priority}</div></td>
      <td>${x.escalate ? `<span class="tag ink">Sube al N2</span>` : `<span class="tag">Lo resuelve la IA</span>`}</td>
      <td><button class="tag" data-tk="${esc(x.ticket_id || "")}">${esc(x.ticket_id || "")}</button>${x.related.length ? `<div class="small" style="margin-top:4px">Relacionada con ${x.related.map(r => `<button class="tag line" data-tk="${esc(r.ticket_id)}">${esc(r.ticket_id)}</button>`).join(" ")}<div class="muted">${esc(x.related[0].keys.join(", "))}</div></div>` : ""}</td></tr>`).join("")}</tbody></table>`;
  $$("table.def tbody tr").forEach(tr => tr.onclick = e => { if (e.target.closest("[data-tk]")) return; $$("table.def tbody tr").forEach(x => x.classList.toggle("cur", x === tr)); openAlert(it[+tr.dataset.i].alert_id); });
  $$("[data-tk]").forEach(b => b.onclick = e => { e.stopPropagation(); const t = b.dataset.tk; if (t) openTicketInQueue(t); });
  $("#defplay").onclick = () => { G.seen.clear(); G.play = true; guide(0, true); };
  $("#defrep").onclick = () => guideReport();
  if (QS.has("guide") && !S.guideOnce) { S.guideOnce = 1; G.play = true; guide(+QS.get("guide") || 0, true); }
  if (QS.has("informe") && !S.guideOnce) { S.guideOnce = 1; guideReport(); }
  $("#defnotes").onclick = async () => { for (let i = 0; i < it.length; i++) await defNote(i); };
  $("#defclr").onclick = async () => { if (!(await ask({ title: "¿Cargar otras alertas?", text: "Se quitan las alertas de la defensa y sus revisiones. El resto de la web no cambia.", ok: "Quitar y cargar otras" }))) return; await api("/api/defensa", { method: "DELETE" }); S.wfCounts = null; loadDefensa(); };
}
async function vigNote(el, aid) {
  if (!el) return; el.innerHTML = `<span class="cur"></span>`;
  try { const t = await streamText("/api/llm/alert", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ alert_id: aid, at: "final", short: true }) }, y => { el.innerHTML = "<b>Vigía:</b> " + md(y) + `<span class="cur"></span>`; }); el.innerHTML = "<b>Vigía:</b> " + md(t) + savedLabel(streamText.cached); }
  catch (e) { el.innerHTML = `<span class="muted">Vigía no está disponible ahora (${esc(e.message)}). El triaje no depende de él.</span>`; }
}
const defNote = i => vigNote($("#dn-" + i), S.def.items[i].alert_id);

// ------------------------------------------------------------------------------------------- demo guiada de la defensa
const GST = { ok: ["✓", "Correcto"], warn: ["!", "Sospechoso"], crit: ["✕", "Crítico"], na: ["–", "No aplica"] };
const SEVS = ["informational", "low", "medium", "high", "critical"];
const ENTL = { users: "Usuario", hosts: "Equipo", ips: "IP", domains: "Dominio", urls: "URL", files: "Fichero", emails: "Correo", senders: "Remitente", processes: "Proceso", accounts: "Cuenta", buckets: "Bucket", customers: "Cliente" };
const G = { items: [], i: 0, play: true, run: 0, seen: new Set() };
const gw = async (ms, run) => { await sleep(ms); while (!G.play && run === G.run) await sleep(120); return run === G.run; };  // solo para el avance automático
const nmin = m => m < 1 ? "<1 min" : `~${Math.round(m)} min`;
const needsHuman = x => x.escalate || x.verdict === "needs_more_info";
function entRows(en) {
  const rows = [];
  for (const [k, v] of Object.entries(en || {})) {
    const vals = (Array.isArray(v) ? v : [v]).map(o => typeof o === "object" && o ? (o.upn || o.hostname || o.ip || o.domain || o.url || o.name || o.address || o.id || Object.values(o)[0]) : o).filter(Boolean);
    if (vals.length) rows.push(`<dt>${esc(ENTL[k] || k)}</dt><dd class="mono">${vals.slice(0, 3).map(esc).join("<br>")}${vals.length > 3 ? `<span class="muted"> y ${vals.length - 3} más</span>` : ""}</dd>`);
  }
  return rows.join("");
}
function gBar(label) {
  const n = G.items.length;
  $("#gdbar").innerHTML = `<b class="gprog">${label}</b><div class="gdots">${G.items.map((x, k) => `<button data-k="${k}" class="${k === G.i && !G.rep ? "on" : ""}" title="Alerta ${k + 1}${G.seen.has(k) ? ": " + esc(x.rule_name) + ", " + SEVW[x.severity] : ""}">${G.seen.has(k) ? sv(x.severity) : `<span>${k + 1}</span>`}</button>`).join("")}</div>
    <div class="gctl"><button class="btn" data-g="prev" ${G.rep ? "disabled" : ""}>Anterior</button>${Demo.on ? "" : `<button class="btn solid" data-g="play" ${G.rep ? "disabled" : ""}>${G.play ? "Pausa" : "Reproducir"}</button>`}<button class="btn" data-g="next">${G.i < n - 1 || G.rep ? "Siguiente" : "Ver el informe"}</button>
    <button class="btn ghost${document.body.classList.contains("gexp") ? " on" : ""}" data-g="exp">Explicaciones</button><button class="btn" data-g="report">Informe</button><button class="btn ghost" data-g="exit">Salir</button></div>`;
  $$("#gdbar [data-k]").forEach(b => b.onclick = () => guide(+b.dataset.k));
  $$("#gdbar [data-g]").forEach(b => b.onclick = () => gCmd(b.dataset.g));
}
function gCmd(c) {
  if (c === "prev") return guide(G.rep ? G.items.length - 1 : G.i - 1);
  if (c === "next") return G.rep ? guide(0) : G.i < G.items.length - 1 ? guide(G.i + 1) : guideReport();
  if (c === "play") { G.play = !G.play; return gBar(G.rep ? "Informe de la demo" : `Alerta ${G.i + 1} de ${G.items.length}`); }
  if (c === "exp") { document.body.classList.toggle("gexp"); return gBar(G.rep ? "Informe de la demo" : `Alerta ${G.i + 1} de ${G.items.length}`); }
  if (c === "report") return guideReport();
  if (c === "exit") { if (G.ctl) G.ctl.abort(); if (Demo.on) return demoStop(); ++G.run; $("#gdbox").hidden = true; return loadDefensa(); }
}
const ckHTML = c => `<div class="gk ${c.state}"><span class="st ${c.state}" aria-hidden="true">${GST[c.state][0]}</span><div><div class="t">${c.n}. ${esc(c.title)} <span class="sw">${GST[c.state][1]}</span>${c.reduces ? ` <span class="tag line">Lo explica</span>` : ""}</div>
  <div class="g">${esc(c.guide)}</div><div class="l">${esc(c.line)}</div>${c.datum ? `<div class="d">${esc(c.datum)}</div>` : ""}</div></div>`;
function reviewHTML(x) {
  const r = x.review;
  if (r) return `<div class="small"><b>${r.agree ? "✓ La persona coincide con la IA" : "✕ La persona discrepa: " + esc(VERD[r.verdict])}</b>${r.note ? `<div class="muted">${esc(r.note)}</div>` : ""} <button class="btn ghost" data-rv="undo" style="margin-top:6px">Cambiar</button></div>`;
  return `<div class="small dim" style="margin-bottom:6px">¿Estás de acuerdo con la IA?</div><button class="btn" data-rv="yes">De acuerdo</button> <button class="btn" data-rv="no">No</button>
    <div class="grno" hidden><select>${Object.entries(VERD).filter(([k]) => k !== x.verdict).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select><input placeholder="Por qué (opcional)"><button class="btn solid" data-rv="save">Guardar</button></div>`;
}
function wireReview(x) {
  const box = $("#grev"); if (!box) return;
  const post = async b => { try { x.review = await api("/api/defensa/review", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ alert_id: x.alert_id, ...b }) }); if (!Object.keys(x.review).length) x.review = null; } catch (e) { toast(e.message); } box.innerHTML = reviewHTML(x); wireReview(x); };
  $$("[data-rv]", box).forEach(b => b.onclick = () => {
    G.play = false; gBar(`Alerta ${G.i + 1} de ${G.items.length}`);
    const k = b.dataset.rv;
    if (k === "yes") post({ agree: true });
    if (k === "no") $(".grno", box).hidden = false;
    if (k === "save") post({ agree: false, verdict: $("select", box).value, note: $("input", box).value });
    if (k === "undo") post({ clear: true });
  });
}
// Columna derecha de cada alerta en la demo: un chat con Vigía. Al entrar, Vigía escribe en directo su análisis (qué ha pasado,
// por qué y qué recomienda) y luego se le puede preguntar cualquier cosa. La conversación de cada alerta se recuerda en esta sesión.
const GCHATS = {};
async function vigChatPanel(box, x) {
  if (G.ctl) G.ctl.abort();
  const ctl = G.ctl = new AbortController(), tid = x.ticket_id, st = await llmStatus();
  if (ctl.signal.aborted || !box.isConnected) return;
  const conv = GCHATS[x.alert_id] || (GCHATS[x.alert_id] = { msgs: [], hist: [], done: false, run: 0 });
  box.innerHTML = `<div class="gch-h"><h4>Vigía, la IA del SOC</h4><span class="tag">${esc(llmLabel(st))}</span></div><div class="gch-m"></div>
    <div class="vigchat gch-in"><input placeholder="Pregúntale lo que quieras sobre este caso"><button class="btn solid">Enviar</button></div>`;
  const m = $(".gch-m", box), inp = $("input", box);
  const add = (role, html) => { m.insertAdjacentHTML("beforeend", `<div class="msg ${role}">${html}</div>`); return m.lastElementChild; };
  const down = () => { m.scrollTop = m.scrollHeight; };
  const stream = (url, opts, el) => streamText(url, { ...opts, signal: ctl.signal }, t => { el.innerHTML = md(t) + `<span class="cur"></span>`; down(); });
  conv.msgs.forEach(([r, h]) => add(r, h)); down();
  if (conv.done !== true) {  // primer mensaje: el análisis, escrito ahora
    const run = ++conv.run, el = add("a", `<span class="cur"></span>`);
    try {
      let t;
      try { t = await stream(`/api/llm/analyze/${tid}?brief=true`, {}, el); }
      catch (e) { if (e.name === "AbortError") throw e; t = await stream(`/api/llm/analyze/${tid}?brief=true&cached=true`, {}, el); }  // sin IA: el último guardado, y se dice
      const html = md(t) + savedLabel(streamText.cached);
      el.innerHTML = html; down();
      if (run === conv.run) { conv.msgs.push(["a", html]); conv.hist.push({ role: "user", content: "Analiza este caso." }, { role: "assistant", content: t }); conv.done = true; }
    } catch (e) {
      if (e.name === "AbortError") return;
      el.innerHTML = `<p class="small">Vigía no está disponible ahora (${esc(e.message)}). El triaje de la izquierda no depende de ella.</p>`;
    }
  }
  const ask = async () => {
    const q = inp.value.trim(); if (!q) return; inp.value = "";
    conv.msgs.push(["u", esc(q)]); add("u", esc(q));
    const el = add("a", `<span class="cur"></span>`); down();
    try {
      const t = await stream(`/api/llm/chat/${tid}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ history: conv.hist, question: q }) }, el);
      el.innerHTML = md(t); conv.msgs.push(["a", md(t)]); conv.hist.push({ role: "user", content: q }, { role: "assistant", content: t });
    } catch (e) { if (e.name !== "AbortError") el.textContent = e.message; }
    down();
  };
  $("button", box).onclick = ask; inp.onkeydown = e => { if (e.key === "Enter") ask(); };
}
async function guide(i = 0, reload) {
  const run = ++G.run;  // si mientras llega la alerta se sale o se pide otra, esta ya no se pinta
  if (!G.items.length || reload) { try { G.items = (await api("/api/defensa/demo")).items; } catch (e) { return toast(e.message); } }
  if (run !== G.run) return;
  G.rep = false; G.i = Math.max(0, Math.min(G.items.length - 1, i)); const x = G.items[G.i]; G.seen.add(G.i);
  if (Demo.on && Demo.i !== G.i && Demo.steps[G.i]) { Demo.i = G.i; demoRender(); }  // los botones de la guía mueven también la demo
  $("#gdbox").hidden = false; gBar(`Alerta ${G.i + 1} de ${G.items.length}`);
  const raw = x.raw || {};
  $("#gdbody").className = "gcols";
  $("#gdbody").innerHTML = `<section><div class="small muted">Alerta ${x.order} de la defensa · <span class="mono">${esc(x.original_id)}</span></div>
      <h2 class="gtitle">${esc(x.rule_name)}</h2><div class="small dim">${when(x.created_at)}, regla ${esc(x.rule_id)} de severidad ${SEVW[x.rule_severity].toLowerCase()}</div>
      <dl class="gent">${entRows(raw.entities)}</dl>
      <h4>Lo que dice el SIEM</h4><p class="small">${esc(raw.description || raw.title || x.rule_name)}</p>
      <div id="gsum"></div>
      <details class="sec"><summary class="small dim" style="cursor:pointer">Ver la alerta tal como llegó</summary><pre class="mono gpre">${esc(JSON.stringify(raw, null, 1))}</pre></details>
      <h4 style="margin-top:22px">Lo que consulta la IA</h4><p class="small muted" style="margin:-4px 0 10px">Consultas a los datos de Tarvia hechas en local; llevan el nombre del endpoint equivalente de la API simulada.</p><div class="trace" id="gtr"></div></section>
    <section><div id="gres"></div><h4 style="margin-top:22px">El checklist de un N1, hecho por la IA</h4><div id="gck"></div><div id="gcalc"></div></section>
    <section class="gchatcol" id="gchatcol"></section>`;
  // Todo de golpe, sin animación: quien lo usa a diario no tiene que esperar a que se vaya pintando
  $("#gck").innerHTML = x.checks.map(ckHTML).join("");
  $("#gtr").innerHTML = x.trace.map(stepHTML).join("");
  const lv = SEVS.indexOf(x.severity);
  // Arriba, la decisión (veredicto, prioridad y qué hace); debajo, el checklist; y al final, el cálculo de la severidad
  $("#gcalc").innerHTML = `<div class="gscale" style="margin-top:16px" aria-label="Severidad ${SEVW[x.severity]}">${SEVS.map((v, k) => `<div class="c ${v}${k <= lv ? " on" : ""}" data-k="${k}"><i></i><span>${SEVW[v]}</span></div>`).join("")}</div>
    <div class="math small" style="margin-top:8px">${mathSteps(x.severity_rationale)}</div>`;
  const why = x.escalate ? x.escalate_reason : (x.checks.find(c => c.reduces) || {}).line || x.reasoning[0] || x.summary;
  $("#gres").innerHTML = (`<div class="gverd" style="margin-top:0">${sv(x.severity)}<div><div class="gv">${VERD[x.verdict]} · ${SEVW[x.severity]}</div><div class="small dim" title="La asigna el investigador según el camino que sigue y la evidencia que encuentra. No es una probabilidad calibrada.">Confianza del investigador ${Math.round(x.confidence * 100)} % (no calibrada; es otra cosa que la gravedad)</div><div class="conf"><i style="width:${Math.round(x.confidence * 100)}%"></i></div></div><div class="gpri"><b>${x.priority}</b><span>de 100 de prioridad</span></div></div>
    <details class="pfac" style="margin-top:6px"><summary>Cómo se calcula la prioridad</summary><div>La severidad ${SEVW[x.severity].toLowerCase()} fija la franja ${x.priority_band[0]}–${x.priority_band[1]}.</div>${x.priority_factors.map(f => `<div>+${f.points} de ${f.max}: ${esc(f.factor)} (${esc(f.detail)})</div>`).join("")}</details>
    <div class="small gtime">La IA: ${String(x.triage_ms).replace(".", ",")} ms · Un N1 a mano: ${nmin(x.n1_min)} <span class="muted">(estimación)</span></div>
    <div class="cardx gdec"><div class="gwho">${x.escalate ? `<span class="tag ink">Necesita una persona</span> <span>Sube a ${esc(x.escalate_to)}</span>` : x.verdict === "needs_more_info" ? `<span class="tag ink">Necesita una persona</span> <span>Falta información para decidir</span>` : `<span class="tag">Lo resuelve la IA</span> <span>sin intervención humana</span>`}</div>
      <p class="small dim">${esc(why)}</p>
      ${x.actions.length ? `<ul class="gacts">${x.actions.map(a => `<li><i></i><span>${esc(a.label)} <span class="mono">${esc(a.target)}</span>${a.approver ? ` <span class="muted">· aprueba ${esc(a.approver)}</span>` : ""}</span></li>`).join("")}</ul>` : ""}
      ${x.questions.length ? `<p class="small">Pendiente: ${esc(x.questions[0])}</p>` : ""}
      <div id="grev" class="grev">${reviewHTML(x)}</div></div>`);
  wireReview(x);
  $("#gsum").innerHTML = `<h4>Lo que ha averiguado la IA</h4><p class="gs"><b>${esc(x.title)}</b>. ${esc(x.summary)}</p>${x.injection ? `<span class="tag line">Intentaba manipular a la IA</span>` : ""}${x.dataset_twin ? `<p class="small muted">Ya estaba en el dataset (${esc(x.dataset_twin.alert_id)}, ${esc(x.dataset_twin.ticket_id)}).</p>` : ""}`;
  gBar(`Alerta ${G.i + 1} de ${G.items.length}`);
  vigChatPanel($("#gchatcol"), x);
  if (SYNC || Demo.on) return;  // capturas, o dentro del Modo demo (allí manda la demo): sin avance automático
  if (!(await gw(12000, run))) return;
  if (G.i < G.items.length - 1) guide(G.i + 1); else guideReport();
}
async function guideReport() {
  ++G.run; G.rep = true; G.play = false; if (G.ctl) G.ctl.abort();
  let hs = {};
  try { [G.items, hs] = await Promise.all([api("/api/defensa/demo").then(d => d.items), api("/api/summary").then(d => d.headline).catch(() => ({}))]); } catch (e) { return toast(e.message); }
  G.items.forEach((_, k) => G.seen.add(k));
  $("#gdbox").hidden = false; gBar("Informe de la demo");
  const it = G.items, n = it.length, cnt = f => it.filter(f).length;
  const tp = cnt(x => x.verdict === "true_positive"), disc = cnt(x => ["false_positive", "benign_true_positive"].includes(x.verdict)), hum = cnt(needsHuman);
  const msIA = it.reduce((a, x) => a + x.triage_ms, 0), minN1 = it.reduce((a, x) => a + x.n1_min, 0);
  const rv = it.filter(x => x.review), agree = rv.filter(x => x.review.agree).length;
  const cat = v => v === "true_positive" ? 0 : v === "needs_more_info" ? 2 : 1, CAT = ["Incidente", "Descartada", "Falta información"];
  const mx = [0, 1, 2].map(a => [0, 1, 2].map(b => rv.filter(x => cat(x.verdict) === a && cat(x.review.verdict) === b).length));
  const rank = [...it].sort((a, b) => b.priority - a.priority || SEVS.indexOf(b.severity) - SEVS.indexOf(a.severity));
  const bySev = SEVS.slice().reverse().map(v => [v, cnt(x => x.severity === v)]), mxs = Math.max(1, ...bySev.map(b => b[1]));
  const fps = it.filter(x => ["false_positive", "benign_true_positive"].includes(x.verdict));
  const need = it.filter(x => needsHuman(x) || (x.review && !x.review.agree));
  const auto = Math.round((n - hum) / n * 100);
  $("#gdbody").className = "grep scroll";
  $("#gdbody").innerHTML = `<div class="grepw">
    <div style="display:flex;justify-content:space-between;align-items:end;gap:16px;flex-wrap:wrap"><div><h2 class="vt">Informe de la demo</h2><p class="small dim">${n} alertas de la defensa, analizadas por la IA con el mismo motor que el resto del SOC.</p></div>
      <div class="gnp" style="display:flex;gap:8px"><button class="btn" id="gjson">Exportar JSON</button><button class="btn" id="gpdf">Imprimir o guardar en PDF</button><button class="btn solid" id="gagain">Repetir la demo</button></div></div>
    <div class="defsum g6"><div><b>${n}</b><span>alertas analizadas</span></div><div class="${tp ? "hot" : ""}"><b>${tp}</b><span>incidentes reales</span></div><div><b>${disc}</b><span>descartadas (falsos positivos y actividad autorizada)</span></div>
      <div><b>${hum}</b><span>necesitan a una persona</span></div><div><b>${Math.round(disc / n * 100)} %</b><span>cerradas por la IA con su argumento (no suben al N2: ${auto} %)</span></div><div><b>${String(Math.round(msIA * 10) / 10).replace(".", ",")} ms</b><span>la IA, frente a ${nmin(minN1)} de un N1 a mano (estimación)</span></div></div>
    <h3 class="gh">Ranking por prioridad</h3>
    <table class="def"><thead><tr><th>Prioridad</th><th>Severidad</th><th>Alerta</th><th>Veredicto</th><th>Confianza</th><th>Acción</th><th>Decisión</th><th>Revisión humana</th></tr></thead><tbody>
    ${rank.map(x => `<tr data-k="${it.indexOf(x)}"><td><div class="rbar"><b>${x.priority}</b><div><i style="width:${x.priority}%"></i></div></div></td><td>${sv(x.severity)} ${SEVW[x.severity]}</td><td><b style="font-weight:600">${esc(x.rule_name)}</b><div class="small muted mono">${esc(x.original_id)}</div></td><td>${VERD[x.verdict]}</td><td>${Math.round(x.confidence * 100)} %</td>
      <td class="small">${esc((x.actions[0] || {}).label ? x.actions[0].label + " " + x.actions[0].target : "Documentar y cerrar")}</td><td>${needsHuman(x) ? `<span class="tag ink">Persona</span>` : `<span class="tag">IA</span>`}</td>
      <td class="small">${x.review ? (x.review.agree ? "✓ Coincide" : "✕ Discrepa") : `<span class="muted">Sin revisar</span>`}</td></tr>`).join("")}</tbody></table>
    <div class="g2">
      <div><h3 class="gh">Cómo se reparten</h3>${bySev.map(([v, c]) => `<div class="gbr">${sv(v)}<span>${SEVW[v]}</span><div><i style="width:${c / mxs * 100}%"></i></div><b>${c}</b></div>`).join("")}</div>
      <div><h3 class="gh">La IA frente a la persona</h3>${rv.length ? `<table class="gmx"><thead><tr><th></th>${CAT.map(c => `<th>Persona: ${c.toLowerCase()}</th>`).join("")}</tr></thead><tbody>${mx.map((row, a) => `<tr><th>IA: ${CAT[a].toLowerCase()}</th>${row.map((v, b) => `<td class="${v ? (a === b ? "dg" : "off") : ""}">${v}</td>`).join("")}</tr>`).join("")}</tbody></table>
        <p class="small dim" style="margin-top:8px">${rv.length} de ${n} revisadas: coinciden ${agree}.</p>` : `<p class="small dim">Aún nadie ha revisado ninguna alerta. En cada una, marca «De acuerdo» o «No» para comparar a la IA con el criterio de una persona.</p>`}</div></div>
    ${fps.length ? `<h3 class="gh">Descartadas sin molestar a nadie</h3><div class="gcards">${fps.map(x => `<div class="cardx" data-k="${it.indexOf(x)}"><div class="small muted">Parecía: ${esc(x.rule_name)}</div><b>${esc(x.title)}</b>
      <p class="small">Lo descartó: ${esc((x.checks.find(c => c.reduces) || {}).line || x.reasoning[0] || x.summary)}</p><div class="small dim">${VERD[x.verdict]} · tiempo de N1 ahorrado ${nmin(x.n1_min)}</div></div>`).join("")}</div>` : ""}
    ${need.length ? `<h3 class="gh">Donde hace falta una persona</h3><div class="gcards">${need.map(x => `<div class="cardx ${x.review && !x.review.agree ? "gdisc" : ""}" data-k="${it.indexOf(x)}"><div class="small muted">${sv(x.severity)} ${SEVW[x.severity]} · ${esc(x.rule_name)}</div><b>${esc(x.title)}</b>
      <p class="small">La IA dice: ${VERD[x.verdict]}. ${needsHuman(x) ? "Por qué necesita una persona: " + esc(x.escalate ? x.escalate_reason : "falta información") : ""}${x.questions.length ? " Pendiente: " + esc(x.questions[0]) : ""}</p>
      ${x.review && !x.review.agree ? `<p class="small"><b>La persona discrepa:</b> ${VERD[x.review.verdict]}${x.review.note ? ". " + esc(x.review.note) : ""}</p>` : ""}</div>`).join("")}</div>` : ""}
    <h3 class="gh">Conclusión</h3><p class="gconc">La IA ha analizado las ${n} alertas en ${String(Math.round(msIA * 10) / 10).replace(".", ",")} ms. Ha cerrado ${disc} con su argumento (falsos positivos o actividad autorizada), ha documentado ${n - hum - disc} sin escalar (ataques bloqueados o de poco impacto, que van a la revisión en lote) y ha subido ${hum} a una persona, que es donde la política exige criterio humano: incidentes graves, acciones de contención y casos sin información suficiente.${rv.length ? ` La revisión humana coincide en ${agree} de ${rv.length}.` : " Aún no hay revisión humana de estas alertas."}${hs.pct_alertas_cerradas_sin_humano != null ? ` En el dataset completo, con el mismo motor, el ${String(hs.pct_alertas_cerradas_sin_humano).replace(".", ",")} % de las alertas se cierra con su argumento y el ${String(hs.pct_alertas_sin_escalar).replace(".", ",")} % no llega al N2.` : ""}</p>
  </div>`;
  $$("#gdbody [data-k]").forEach(r => r.onclick = () => guide(+r.dataset.k));
  $("#gagain").onclick = () => { G.seen.clear(); G.play = true; guide(0); };
  $("#gpdf").onclick = () => window.print();
  $("#gjson").onclick = () => { const blob = new Blob([JSON.stringify({ generado: new Date().toISOString(), resumen: { alertas: n, prioridad_media: Math.round(it.reduce((a, x) => a + x.priority, 0) / n), incidentes: tp, descartadas: disc, necesitan_persona: hum, pct_sin_escalar: auto, pct_cerradas_por_ia: Math.round(disc / n * 100), ms_ia: msIA, min_n1_estimados: minN1, revisadas: rv.length, coinciden: agree }, alertas: it.map(({ trace, raw, ...x }) => x) }, null, 2)], { type: "application/json" }); const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "informe_demo_defensa.json"; a.click(); };
}
document.addEventListener("keydown", e => {
  if ($("#gdbox").hidden || Demo.on || S.view !== "defensa" || ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
  const k = { ArrowRight: "next", ArrowLeft: "prev", " ": "play", Escape: "exit" }[e.key]; if (!k) return;
  e.preventDefault(); e.stopPropagation(); gCmd(k);
}, true);


// ------------------------------------------------------------------------------------------- flechas ↑ ↓ en las listas verticales
const LISTS = { queue: "#qlist .trow", tracking: "#trkboard .trk-row", investigation: "#ilist .irow", simulator: "#simsrc [data-sc], #simsrc .srow", defensa: "#defbox table.def tbody tr", realtime: "#rt-feed .card" };
let navAt = 0;
document.addEventListener("keydown", e => {
  if (!["ArrowDown", "ArrowUp"].includes(e.key) || e.altKey || e.ctrlKey || e.metaKey || $("#modal") || Demo.on) return;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName) || e.target.isContentEditable) return;
  if (S.view === "defensa" && !$("#gdbox").hidden) return;
  const items = $$(LISTS[S.view] || "_"); if (!items.length) return;
  e.preventDefault(); if (Date.now() - navAt < 90) return; navAt = Date.now();
  const cur = items.findIndex(x => x.classList.contains("sel") || x.classList.contains("cur"));
  const nx = items[Math.max(0, Math.min(items.length - 1, cur < 0 ? 0 : cur + (e.key === "ArrowDown" ? 1 : -1)))];
  if (nx === items[cur]) return;
  nx.click(); nx.scrollIntoView({ block: "nearest" });
});

// ------------------------------------------------------------------------------------------- modo demo
const Demo = { on: false, i: -1, steps: [], notes: true, gen: 0 };
async function ticketOf(aid) { return (await api("/api/alerts/" + aid)).ticket_id; }
function hl(sel) { $$(".hl").forEach(e => e.classList.remove("hl")); if (!sel) return; setTimeout(() => { const e = $(sel); if (e) { e.classList.add("hl"); e.scrollIntoView({ block: "center", behavior: "smooth" }); } }, 450); }
async function demoDo(d, gen) {
  closeSheet(); $("#slide").classList.remove("open"); hl(null);
  if (d.type !== "defensa" && !$("#gdbox").hidden) { ++G.run; $("#gdbox").hidden = true; }  // la guía de Defensa no sigue sola detrás de otra pantalla
  RT.onStop = null;
  if (d.type === "overview") { await setView("overview"); }
  if (d.type === "view") await setView(d.view);
  if (d.type === "ticket_of") await openTicketInQueue(await ticketOf(d.alert));
  if (d.type === "report_of") await openIncident(await ticketOf(d.alert));
  if (d.type === "alert") await openAlert(d.alert);
  if (d.type === "tracking") await openTracking(await ticketOf(d.alert));
  // Defensa: la tabla de las alertas cargadas (guide: false), una alerta paso a paso (index) o el informe de todas
  if (d.type === "defensa") { if (S.view !== "defensa") await setView("defensa"); if (gen !== Demo.gen) return; if (S.def && S.def.loaded && d.guide !== false) { G.play = true; guide(d.index || 0, true); } }
  if (d.type === "defensa_report") { await setView("defensa"); if (gen !== Demo.gen) return; if (S.def && S.def.loaded) await guideReport(); }
  if (d.type === "realtime") {
    await setView("realtime"); await RT.open(); RT.seek(Date.parse(d.from) / 1000); RT.speed = d.speed || 3600; $("#rt-speed").value = String(RT.speed);
    RT.bps = new Set(d.pause_on || ["escalate"]); RT.bpText = (d.stop_text || "").toLowerCase(); RT.renderBps();
    if (d.stop_text) { $("#rt-bptxt").value = d.stop_text; $("#rt-bptxt").classList.add("on"); }
    // tras cada parada, sigue sola al cabo de resume_after s; en la última, close_after s después cierra la ficha y señala el incidente
    let stops = 0; RT.onStop = () => {
      const last = ++stops >= (d.stops || 2), ok = () => gen === Demo.gen && Demo.on;
      if (!last && d.resume_after) setTimeout(() => { if (ok() && !RT.playing) RT.play(); }, d.resume_after * 1000);
      if (last && d.close_after) setTimeout(() => { if (ok()) { closeSheet(); hl("#rt-inc .inc"); } }, d.close_after * 1000);
    };
    if (gen === Demo.gen) RT.play();
  }
  if (d.type === "simulate") { await setView("simulator"); simSet([d.alert], d.title || "Simulación", d.mutation); }
  if (d.type === "live") { await setView("live"); const a = (await api("/api/alerts/" + d.alert)).raw_alert; $("#ta").value = JSON.stringify(a, null, 1); await sleep(700); if (gen === Demo.gen) runLive(); }
  if (d.type === "approve") {
    const tid = await ticketOf(d.alert); await openTicketInQueue(tid);
    const t = await api("/api/tickets/" + tid); const i = t.recommended_actions.findIndex(a => a.action === d.action && !(t.executed_actions || []).some(x => x.action === a.action && x.target === a.target));
    if (i < 0) return;
    const row = $(`#qdetail .pend [data-row="${i}"]`); if (row) { row.scrollIntoView({ block: "center", behavior: "smooth" }); row.classList.add("hl"); }
    const inp = $("#appr"); inp.value = ""; for (const ch of d.approver) { if (gen !== Demo.gen) return; inp.value += ch; await sleep(65); }
    await sleep(900); if (gen !== Demo.gen) return; await runAction(t, i, d.approver);
    const row2 = $(`#qdetail .pend [data-row="${i}"]`); if (row2) { row2.classList.add("hl"); row2.scrollIntoView({ block: "center" }); }
  }
  if (d.type === "slide") { $("#slide").innerHTML = d.html; $("#slide").classList.add("open"); }
  if (d.type === "priority") { S.f = { kind: "", q: "", esc: false, min: d.min || 0 }; $("#gsearch").value = ""; S.sel = null; if (S.view !== "queue") await setView("queue"); else await loadQueue(); }
  if (d.type === "llm") {
    await openTracking(await ticketOf(d.alert)); await sleep(700); if (gen !== Demo.gen) return;
    const b = $("#v-tracking [data-an]") || $("#v-tracking [data-saved]"); if (b) { b.scrollIntoView({ block: "center", behavior: "smooth" }); b.click(); }
  }
  if (d.highlight) hl(d.highlight);
}
function demoRender() {
  const s = Demo.steps[Demo.i]; if (!s) return;
  $("#demobar").innerHTML = `<div class="dsteps">${Demo.steps.map((x, j) => `<i class="${j < Demo.i ? "done" : j === Demo.i ? "on" : ""}"></i>`).join("")}</div>
    <div class="dtitle"><b>${esc(s.title)}</b><span>→ siguiente · ← anterior · N notas · Esc salir</span></div>
    ${Demo.notes ? `<div class="dsay">${esc(s.say)}</div>` : ""}`;
}
function demoGo(i) { if (!Demo.steps.length) return; Demo.i = Math.max(0, Math.min(Demo.steps.length - 1, i)); Demo.gen++; demoRender(); demoDo(Demo.steps[Demo.i].do, Demo.gen); }
// Texto de apoyo de cada alerta para quien la presenta (N lo oculta): qué es, qué decide la IA y un motivo corto
function alertSay(x) {
  const cut = t => { t = String(t || "").replace(/^⚠\s*/, ""); if (t.length <= 150) return t; const k = t.lastIndexOf(" ", 150); return t.slice(0, k > 80 ? k : 150) + "…"; };
  const why = x.injection ? "intentaba manipular a la IA: lo trata como dato y lo usa como prueba de ataque."
    : cut(x.escalate ? x.escalate_reason : (x.checks.find(c => c.reduces) || {}).line || (x.reasoning || [])[0] || x.summary);
  return `${VERD[x.verdict]}, ${SEVW[x.severity].toLowerCase()}, prioridad ${x.priority}. ${x.title}. ${x.escalate ? "Sube a " + x.escalate_to : "La resuelve la IA"}. Por qué: ${/[.…]$/.test(why) ? why : why + "."}`
    + (x.related.length ? ` Relacionada con ${x.related.map(r => r.ticket_id).join(", ")}.` : "");
}
async function demoStart() {
  // La demo son solo las alertas cargadas en Defensa, una por pantalla. Se cargan antes, fuera de la demo.
  let items = [];
  try { if ((await api("/api/defensa")).loaded) items = (await api("/api/defensa/demo")).items; } catch (e) { }
  if (!items.length) { await setView("defensa"); return toast("Primero carga las alertas en Defensa y luego pulsa «Modo demo»."); }
  Demo.steps = items.map((x, i) => ({ title: `Alerta ${i + 1} de ${items.length} · ${x.rule_name}`, say: alertSay(x), do: { type: "defensa", index: i } }));
  Demo.on = true; document.body.classList.add("demo"); $("#demobtn").textContent = "Salir de la demo";
  demoGo(0);
}
function demoStop() {
  Demo.on = false; Demo.gen++; document.body.classList.remove("demo"); $("#slide").classList.remove("open"); hl(null); $("#demobtn").textContent = "Modo demo";
  if (!$("#gdbox").hidden) gCmd("exit");  // vuelve a la tabla de Defensa
}
$("#demobtn").onclick = () => Demo.on ? demoStop() : demoStart();
document.addEventListener("keydown", e => {
  if (["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
  if (e.key === "Escape") { if (Demo.on) demoStop(); else closeSheet(); return; }
  if (e.key === "d" && !Demo.on) return demoStart();
  if (!Demo.on) return;
  if (e.key === "ArrowRight" || e.key === " ") { e.preventDefault(); demoGo(Demo.i + 1); }
  if (e.key === "ArrowLeft") { e.preventDefault(); demoGo(Demo.i - 1); }
  if (e.key === "n") { Demo.notes = !Demo.notes; demoRender(); }
});

// ------------------------------------------------------------------------------------------- arranque
(async () => {
  await loadStatus();
  const v = QS.get("v") || (QS.get("t") ? "queue" : QS.get("r") ? "investigation" : "overview");
  if (QS.get("t")) S.sel = QS.get("t"); if (QS.get("r")) S.isel = QS.get("r");
  await setView(v);
  if (QS.get("t")) await openTicket(QS.get("t"));
  if (QS.get("a")) await openAlert(QS.get("a"));
  if (QS.get("trk")) await openTracking(QS.get("trk"));
  if (QS.get("rt")) { await setView("realtime"); RT.seek(Date.parse(QS.get("rt")) / 1000); if (QS.get("rtalert")) await RT.openAlert(QS.get("rtalert")); }
  if (QS.has("val")) { await setView("simulator"); await simValidate(+QS.get("val") || 0); }
  if (QS.get("sim")) { await setView("simulator"); simSet(QS.get("sim").split(","), "Simulación", QS.get("mut")); }
  if (QS.get("live")) { await setView("live"); const al = (await api("/api/alerts/" + QS.get("live"))).raw_alert; $("#ta").value = JSON.stringify(al, null, 1); await runLive(); }
  if (QS.has("demo")) demoStart();
})();
