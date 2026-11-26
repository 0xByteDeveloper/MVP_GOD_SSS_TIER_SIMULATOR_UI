// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — web/app.js
//  IDA tarzı WebGUI: sol fonksiyon listesi, merkez sekmeler, sağ panel
//  (başlangıç/sim ağacı/modlar), altta debug konsolu. Vanilla JS — derleme yok.
// ============================================================================
"use strict";

const $ = (id) => document.getElementById(id);
const API = (path, opts) => fetch(path, opts).then(r => r.json());

// ---- oturum durumu ----
let session = {
  loaded: false, exe: "", is64: true, imageBase: 0, entryVa: 0,
  funcs: [], funcTotal: 0, funcPage: 0, funcQuery: "",
  srcFilter: {},                  // kaynak -> açık mı
  selectedVa: 0, selectedName: "",
  lastSim: null, conSeq: 0, ultraPending: null,
};

// ============================================================================
// yardımcılar
// ============================================================================
function hex(v, w = 12) {
  let s = v.toString(16).toUpperCase();
  while (s.length < w) s = "0" + s;
  return "0x" + s;
}
function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function logLine(txt, cls) {
  const con = $("console");
  const d = document.createElement("div");
  d.className = "conline " + (cls || "");
  d.textContent = txt;
  con.appendChild(d);
  while (con.children.length > 1500) con.removeChild(con.firstChild);
  con.scrollTop = con.scrollHeight;
}
function busy(on, msg) {
  const b = $("busy");
  if (on) { b.textContent = msg || "çalışıyor..."; b.classList.add("show"); }
  else b.classList.remove("show");
}

// ============================================================================
// exe aç / analiz
// ============================================================================
async function openExe() {
  const exe = $("exePath").value.trim();
  if (!exe) { logLine("exe yolu boş — ör: pe/01_hello.exe", "err"); return; }
  busy(true, "analiz ediliyor: " + exe);
  logLine("[UI] /api/open → " + exe);
  try {
    let j = await API(`/api/open?exe=${encodeURIComponent(exe)}&pdb=${encodeURIComponent($("pdbPath").value.trim())}`);
    if (j.err) { logLine("HATA: " + j.err, "err"); return; }
    session.loaded = true;
    session.exe = j.exe; session.is64 = j.is64;
    session.imageBase = j.imageBase; session.entryVa = j.entryVa;
    session.funcPage = 0; session.funcQuery = "";

    // çipler
    const chips = [];
    chips.push(`<span class="chip">arch <b>${j.is64 ? "x64" : "x86"}</b></span>`);
    chips.push(`<span class="chip">base <b>${hex(j.imageBase)}</b></span>`);
    chips.push(`<span class="chip">EP <b>${hex(j.entryVa)}</b></span>`);
    chips.push(`<span class="chip">fonksiyon <b>${j.functions}</b></span>`);
    chips.push(`<span class="chip">string <b>${j.strings}</b></span>`);
    chips.push(`<span class="chip">modül <b>${j.modules}</b></span>`);
    chips.push(`<span class="chip ${j.pdbLoaded ? "pdb" : "nopdb"}">${j.pdbLoaded ? "PDB" : "PDB'siz"} <b>${j.pdbLoaded ? "OK" : "pdbless+COFF"}</b></span>`);
    if (j.hasTls) chips.push(`<span class="chip">TLS <b>VAR (${(j.tlsCallbacks || []).length} cb)</b></span>`);
    $("chips").innerHTML = chips.join("");

    logLine("[UI] analiz: " + (j.pdbStatus || ""));

    // sol panel
    renderSrcFilter(j.bySource || []);
    await loadFuncs();
    // sağ panel
    renderStartPanel(j);
    // merkez
    await Promise.all([loadSections(), loadModules()]);
    await showDisasm(session.entryVa, true);
    await loadInfo();
    selectFunction(session.entryVa);
  } catch (e) {
    logLine("ağ hatası: " + e, "err");
  } finally { busy(false); }
}

function renderSrcFilter(bySource) {
  const sf = $("funcSourceFilter");
  sf.innerHTML = "";
  session.srcFilter = {};
  for (const s of bySource) {
    session.srcFilter[s.source] = true;
    const el = document.createElement("span");
    el.className = "src on";
    el.textContent = `${s.source}:${s.count}`;
    el.onclick = () => {
      session.srcFilter[s.source] = !session.srcFilter[s.source];
      el.classList.toggle("on");
      loadFuncs();
    };
    sf.appendChild(el);
  }
}

async function loadFuncs() {
  if (!session.loaded) return;
  const off = session.funcPage * 400;
  const j = await API(`/api/funcs?o=${off}&n=400&q=${encodeURIComponent(session.funcQuery)}`);
  session.funcs = j.items || [];
  session.funcTotal = j.total;
  renderFuncs();
}

function passSrc(f) {
  const on = session.srcFilter;
  const any = Object.values(on).some(v => v);
  if (!any) return true;
  return !!on[f.source];
}

function renderFuncs() {
  const list = $("funcList");
  list.innerHTML = "";
  let shown = 0;
  for (const f of session.funcs) {
    if (!passSrc(f)) continue;
    shown++;
    const row = document.createElement("div");
    row.className = "fnrow" + (f.va === session.selectedVa ? " sel" : "");
    row.innerHTML =
      `<span class="addr">${hex(f.va)}</span>` +
      `<span class="nm">${esc(f.name)}</span>` +
      `<span class="badge ${esc(f.cls)}">${esc(f.cls)}</span>`;
    row.onclick = () => selectFunction(f.va);
    row.ondblclick = () => showDisasm(f.va, true);
    list.appendChild(row);
  }
  const pages = Math.max(1, Math.ceil(session.funcTotal / 400));
  $("funcPage").textContent = `${session.funcPage + 1}/${pages}`;
  $("funcCount").textContent = `(${session.funcTotal})`;
}

function selectFunction(va) {
  session.selectedVa = va;
  const f = session.funcs.find(x => x.va === va);
  if (f) session.selectedName = f.name;
  renderFuncs();
  showDisasm(va, true);      // başlık da seçili fonksiyonu göstersin
  loadDecompile(va);
}

// ============================================================================
// disassembly
// ============================================================================
async function showDisasm(va, resetHead) {
  if (!session.loaded) return;
  const j = await API(`/api/disasm?addr=0x${va.toString(16)}`);
  if (j.err || !j.ok) { logLine("disasm hatası: " + (j.err || "boş"), "err"); return; }
  const pane = $("disasm");
  pane.innerHTML = "";
  if (resetHead !== false)
    $("disasmHead").innerHTML =
      `fonksiyon: <b>${esc(j.func)}</b> &nbsp; ${esc(j.proto || "")} &nbsp;` +
      `aralık: ${hex(j.start)} +${j.size} &nbsp; komut: ${j.count} &nbsp; blok: ${(j.blocks || []).length}`;
  for (const in_ of j.insns || []) {
    const row = document.createElement("div");
    let cls = "disrow";
    if (in_.isJcc || in_.isJmp) cls += " branch";
    if (in_.isCall) cls += " callinsn";
    if (in_.isRet) cls += " retr";
    if (in_.va === va) cls += " cur";
    row.className = cls;
    row.innerHTML =
      `<span class="a">${hex(in_.va)}</span>` +
      `<span class="b">${esc(in_.bytes)}</span>` +
      `<span class="m">${esc(in_.mnem)}</span>` +
      `<span class="o">${esc(in_.ops)}${in_.target && (in_.isCall || in_.isJcc || in_.isJmp) ?
          ` <span class="ptr">(${esc(shortName(in_.target))})</span>` : ""}</span>` +
      (in_.comment ? `<span class="c">${esc(in_.comment)}</span>` : "");
    row.onclick = () => {
      if (in_.target && (in_.isCall || in_.isJmp || in_.isJcc)) showDisasm(in_.target);
    };
    pane.appendChild(row);
  }
  switchTab("disasm");
}

function shortName(va) {
  const f = session.funcs.find(x => x.va === va);
  if (f) return f.name;
  return "sub_" + va.toString(16).toUpperCase().padStart(8, "0");
}

// ============================================================================
// decompiler
// ============================================================================
async function loadDecompile(va) {
  const j = await API(`/api/decompile?addr=0x${va.toString(16)}`);
  $("decomp").textContent = j.code || j.err || "// üretilemedi";
}

// ============================================================================
// strings / sections / modules
// ============================================================================
async function loadStrings() {
  const q = $("strSearch").value.trim();
  const j = await API(`/api/strings?n=400&q=${encodeURIComponent(q)}`);
  let h = `<table class="dt"><tr><th>VA</th><th>Etiket</th><th>Metin</th></tr>`;
  for (const s of j.items || [])
    h += `<tr><td class="a">${hex(s.va)}</td><td class="nm">${esc(s.label)}</td><td class="str">${esc(s.text)}</td></tr>`;
  h += `</table>`;
  $("strings").innerHTML = h;
  $("strCount").textContent = `(${j.total})`;
}
async function loadSections() {
  const j = await API("/api/sections");
  let h = `<table class="dt"><tr><th>Bölüm</th><th>VA</th><th>VirtualSize</th><th>RawSize</th><th>RWX</th></tr>`;
  for (const s of j.items || [])
    h += `<tr><td class="nm">${esc(s.name)}</td><td class="a">${hex(s.va)}</td>` +
         `<td class="a">0x${(s.vsize || 0).toString(16).toUpperCase()}</td>` +
         `<td class="a">0x${(s.rawsize || 0).toString(16).toUpperCase()}</td>` +
         `<td class="nm">${s.exec ? "X" : "-"}${s.write ? "W" : "-"}${s.read ? "R" : "-"}</td></tr>`;
  h += `</table>`;
  $("sections").innerHTML = h;
}
async function loadModules() {
  const j = await API("/api/modules");
  let h = `<table class="dt"><tr><th>Modül (DLL)</th><th>İçe aktarılan</th><th>Fonksiyonlar</th></tr>`;
  for (const m of j.items || []) {
    const fns = (m.funcs || []).slice(0, 24).map(esc).join(", ") +
                ((m.funcs || []).length > 24 ? ` … (+${m.funcs.length - 24})` : "");
    h += `<tr><td class="nm">${esc(m.dll)}</td><td class="a">${m.count}</td><td>${fns}</td></tr>`;
  }
  h += `</table>`;
  $("modules").innerHTML = h;
}
async function loadInfo() {
  const j = await API("/api/info");
  if (j.err) { $("info").textContent = j.err; return; }
  const o = session.openJ || {};
  let h = `<h3>PE Kimliği</h3><table>
    <tr><td class="k">dosya</td><td>${esc(j.exe)}</td></tr>
    <tr><td class="k">mimari</td><td>${esc(j.arch)}</td></tr>
    <tr><td class="k">ImageBase</td><td>${hex(j.imageBase)}</td></tr>
    <tr><td class="k">ImageSize</td><td>0x${(j.imageSize || 0).toString(16).toUpperCase()}</td></tr>
    <tr><td class="k">Giriş Noktası</td><td>${hex(j.entryVa)}</td></tr>
    <tr><td class="k">TLS</td><td>${j.hasTls ? "VAR" : "yok"}</td></tr>
    <tr><td class="k">fonksiyon/string/modül</td><td>${j.functions} / ${j.strings} / ${j.modules}</td></tr>
  </table>`;
  h += `<h3>PDB</h3><div>${esc(j.pdbStatus || "")}</div>`;
  const pl = o.pdbless;
  if (pl) {
    h += `<h3>PDBless Tespit Katmanları (PDBScope motoru)</h3><table>
      <tr><td class="k">aday / kabul</td><td>${pl.candidates} / ${pl.accepted}</td></tr>
      <tr><td class="k">CERTAIN / HIGH / MEDIUM</td><td>${pl.certain} / ${pl.high} / ${pl.medium}</td></tr>
      <tr><td class="k">.pdata (x64 kesin)</td><td>${pl.pdataFuncs}</td></tr>
      <tr><td class="k">COFF sembolleri</td><td>${pl.coffFuncs}</td></tr>
      <tr><td class="k">çağrı hedefleri</td><td>${pl.callTargets}</td></tr>
      <tr><td class="k">RTTI sınıf / vftable</td><td>${pl.rttiClasses} / ${pl.vftables}</td></tr>
    </table>`;
  }
  $("info").innerHTML = h;
}
async function loadTrace() {
  const j = await API("/api/trace?head=200");
  if (j.err) { $("trace").textContent = j.err; return; }
  let h = `// toplam iz satırı: ${j.totalLines} (ilk ${j.shown}) — dosya: kanit/trace_last.jsonl\n`;
  for (const L of j.lines || []) h += (typeof L === "string" ? L : JSON.stringify(L)) + "\n";
  $("trace").textContent = h;
}

// ============================================================================
// sağ panel: başlangıç / ağaç
// ============================================================================
function renderStartPanel(j) {
  session.openJ = j;
  let h = `<table>`;
  h += `<tr><td class="k">Giriş (EP)</td><td>${hex(j.entryVa)}</td></tr>`;
  h += `<tr><td class="k">ImageBase</td><td>${hex(j.imageBase)}</td></tr>`;
  h += `<tr><td class="k">Mimari</td><td>${j.is64 ? "x64 (PE32+)" : "x86 (PE32)"}</td></tr>`;
  h += `<tr><td class="k">Bölüm</td><td>${j.sections}</td></tr>`;
  h += `</table>`;
  h += `<div style="margin-top:6px">
    <button onclick="simAt('${j.entryVa}')" style="width:100%">▶ EP'den TAM SİMÜLE</button></div>`;
  $("startInfo").innerHTML = h;

  const tls = j.tlsCallbacks || [];
  $("tlsList").innerHTML = tls.length
    ? tls.map(c => `<div class="tlscb">${hex(c)}</div>`).join("") +
      `<div class="side-block small">K7: TLS callback'ler EP'den ÖNCE koşar (DLL_PROCESS_ATTACH)</div>`
    : "TLS dizini yok";

  const bs = j.bySource || [];
  $("srcStats").innerHTML = bs.length
    ? bs.map(b => `<div><span class="k">${esc(b.source)}</span> → ${b.count}</div>`).join("")
    : "—";
}

function renderSimTree(j) {
  session.lastSim = j;
  $("treeMode").textContent = "(" + (j.mode || "?") + ")";
  let h = "";
  for (const ph of j.phases || []) {
    h += `<div class="tphase ${ph.ok ? "" : "bad"}">
      <span class="pn">${esc(ph.name)}</span>
      <span class="pd">${esc(ph.detail)}</span></div>`;
  }
  $("simTree").innerHTML = h || "koşu yok";

  let st = "";
  if (j.stopReason) st += `dur: <b>${esc(j.stopReason)}</b> ${esc(j.stopDetail || "")}<br>`;
  st += `komut: ${j.instructions} | API: ${j.apiCalls} (bilinmeyen ${j.apiUnknown})<br>`;
  st += `dal: ${j.branches} (alınan ${j.branchesTaken}) | benzersiz adres: ${j.distinctAddrs}<br>`;
  st += `thread: ${j.threadsCreated} açıldı / ${j.threadsExited} kapandı<br>`;
  st += `handle: ${j.handlesLive} canlı | VMM bölge: ${j.vmmRegions} | dosya: ${j.filesOpened} | soket: ${j.sockets}<br>`;
  if (j.tlsCallbacksTotal) st += `TLS: ${j.tlsCallbacksAttachRun}/${j.tlsCallbacksTotal} ATTACH + ${j.tlsCallbacksDetachRun} DETACH<br>`;
  if (typeof j.exitCode !== "undefined") st += `çıkış kodu: ${j.exitCode}<br>`;
  if (j.tracePath) st += `iz: ${esc(j.tracePath)}${j.traceBytes ? " (" + j.traceBytes + " bayt)" : ""}<br>`;
  $("simStatus").innerHTML = st;

  if (j.console) {
    for (const L of String(j.console).split("\n")) if (L.trim()) logLine("[prog] " + L);
  }
}

// ============================================================================
// simülasyon çalıştır
// ============================================================================
function currentMode() {
  const r = document.querySelector('input[name="simmode"]:checked');
  return r ? r.value : "full";
}

async function runSim(opts) {
  if (!session.loaded) { logLine("önce exe aç", "err"); return null; }
  const mode = opts.mode || currentMode();
  const body = {
    mode,
    addr: opts.addr ?? (mode === "func" ? session.selectedVa : 0),
    arg1: parseU($("fa1").value), arg2: parseU($("fa2").value),
    arg3: parseU($("fa3").value), arg4: parseU($("fa4").value),
    allowNet: $("ulNet").checked, allowFile: $("ulFile").checked,
    confirm: !!opts.confirm,
    trace: $("simTraceChk").checked,
    maxIns: parseU($("simMaxIns").value, 400000),
    budget: parseU($("simBudget").value, 12),
    alphabet: "WASDT",
    // GOD MODE ayarları
    godStatesPerAddr: parseU($("godStates").value, 24) || 24,
    godRecvClasses: $("godRecvChk").checked,
    // MEGA KOŞU ayarları (v4) — tur/tur fixpoint devirt
    rounds: parseU($("megaRounds").value, 5) || 5,
    // DLL koşu düzeni (v4) — x1: exe, dll'lerde?
    dllMode: parseInt($("dllMode").value || "0", 10),
    dllExport: $("dllExport").value.trim(),
  };
  if (mode === "mega") body.budget = parseU($("megaBudget").value, 8) || 8;
  Object.assign(body, opts.extra || {});
  logLine(`[UI] /api/simulate → mode=${mode}${body.addr ? " addr=" + hex(body.addr) : ""}${body.confirm ? " CONFIRM" : ""}`);
  busy(true, mode === "god"
    ? "GOD MODE koşuyor (durum latisi + tüm yollar + devirt)… bu, birden çok tam K0-K10 koşusudur…"
    : mode === "mega"
    ? "MEGA KOŞU koşuyor (tur tur fixpoint devirt — olasılık zinciri)…"
    : `simülasyon çalışıyor (${mode})...`);
  try {
    const j = await API("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (j.err) { logLine("HATA: " + j.err, "err"); return null; }
    if (mode === "god") {
      renderGod(j);            // kendi ağacını kendisi kurar
    } else if (mode === "mega") {
      renderMega(j);
    } else {
      renderSimTree(j);
      if (mode === "explore") renderExplore(j);
    }
    switchSide(mode === "god" || mode === "mega" ? "god" : "tree");
    return j;
  } catch (e) {
    logLine("ağ hatası: " + e, "err");
    return null;
  } finally { busy(false); }
}

// ============================================================================
// MEGA KOŞU (v4) — xGOD_SSS_TIER_MVP_HARDCOREMEGA sonuç görünümü:
//   [X1] tur tablosu (yeni durum/hedef/kenar tur tur — öğrenme eğrisi)
//   [X4] fixpoint durumu
//   [X5] devirt pseudo-C (call rax → H_DamageGoblin(vm_ctx))
//   [X6] zincir anlatısı (EP → hesap girişi → karakter → damage)
// ============================================================================
function renderMega(j) {
  session.lastGod = j;
  $("godBadge").textContent = `(${j.paths} yol / ${j.rounds} tur${j.fixpoint ? " FIX" : ""})`;

  // ---- sol panel: tur tur öğrenme ----
  let h = `<div class="tphase"><span class="pn">MEGA KOŞU${j.fixpoint ? " — FIXPOINT (öğrenme doydu)" : ""}</span>
    <span class="pd">tur ${j.rounds} | yol ${j.paths} | kapsam ${j.unionCoverage}/${j.staticCodeAddrs} (${j.coveragePct}%) | dal çift ${j.branchBothPct}%</span></div>`;
  h += `<div class="tphase"><span class="pn">DEVİRT</span>
    <span class="pd">çözülen ${j.resolvedSites}/${j.indirectSites} = ${j.indirectResolvedPct}% | kenar ${j.indirectEdges} | latis ${j.totalStates} durum</span></div>`;
  for (const r of (j.rounds || []))
    h += `<div class="tphase"><span class="pn">tur ${r.round}</span>
      <span class="pd">yol ${r.paths} | yeni durum ${r.newStates} | hedef ${r.newTargets} | kapsam ${r.coveragePct}%</span></div>`;
  $("simTree").innerHTML = h;

  // ---- sağ panel: devirt + zincir ----
  let g = `<div class="godline">mimari: ${esc(j.arch || "?")} | girdi sınıfları: ${(j.inputClasses || []).slice(0, 10).join(", ")}${(j.inputClasses || []).length > 10 ? " …" : ""}</div>`;
  if (j.pseudoC && j.pseudoC.indexOf("switch") >= 0) {
    g += `<div class="panel-title" style="margin-top:6px">DEVİRT PSEUDO-C</div>`;
    g += `<pre class="pseudoc">${esc(j.pseudoC)}</pre>`;
  }
  if ((j.chain || []).length) {
    g += `<div class="panel-title" style="margin-top:6px">ZİNCİR (doğal yol — WinMain hikâyesi)</div>`;
    for (const c of j.chain.slice(0, 26))
      g += `<div class="godline${c.kind === "indirect" ? " hot" : c.kind === "entry" ? "" : ""}">[${c.kind}] ${esc(c.text)}</div>`;
  }
  const ds = j.dispatchers || [];
  if (ds.length) {
    g += `<div class="panel-title" style="margin-top:6px">DISPATCHER (anahtar → hedef)</div>`;
    for (const d of ds.slice(0, 8)) {
      g += `<div class="tphase"><span class="pn">${hex(d.site)}</span>
        <span class="pd">hedef ${d.targets} | durum ${d.distinctStates} | anahtar: ${d.keyReg || "?"}</span></div>`;
      for (const k of (d.keyToTarget || []).slice(0, 6))
        g += `<div class="keyrow">${esc(k)}</div>`;
    }
  }
  g += `<div class="godline" style="margin-top:4px">${j.fixpoint ? "SABİT NOKTA: tur " + j.fixpointRound + "'da yeni bilgi kalmadı — öğrenme doydu" : "bütçe tükendi (sabit nokta yok — daha fazla tur açabilir)"}</div>`;
  $("godStatesBox").innerHTML = g;
  $("simStatus").innerHTML = `<pre style="white-space:pre-wrap">${esc(j.report || "")}</pre>`;
}

// ============================================================================
// API MONITOR V2 (v4): açmadan sıralı API tespiti — IAT öngörüsü + koşu
// gözlemi + eşleşme (ölü importlar)
// ============================================================================
async function loadApiMonitor() {
  if (!session.loaded) { logLine("önce exe aç", "err"); return; }
  const body = {
    budget: parseU($("simBudget").value, 3) || 3,
    maxIns: parseU($("simMaxIns").value, 200000) || 200000,
    dllMode: parseInt($("dllMode").value || "0", 10),
    dllExport: $("dllExport").value.trim(),
  };
  logLine("[UI] /api/apimonitor → sıralı API tespiti (koşu)");
  busy(true, "API MONITOR koşuyor (sıralı tespit)…");
  try {
    const j = await API("/api/apimonitor", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (j.err) { logLine("HATA: " + j.err, "err"); return; }
    let h = `<div class="godline">[${j.arch}] öngörü (IAT): ${j.predictedTotal} API | koşu: ${j.timelineTotal} olay / ${j.observedUniqueTotal} benzersiz | eşleşme ${j.observedPct}%</div>`;
    h += `<div class="panel-title" style="margin-top:6px">SIRALI ZAMAN ÇİZELGESİ (koşu sayesinde)</div>`;
    for (const e of (j.timeline || []).slice(0, 60))
      h += `<div class="godline">#${e.seq} [insn ${e.insn}] ${hex(e.caller)} → ${esc(e.api)}${e.note ? " | " + esc(e.note) : ""}</div>`;
    if ((j.unobserved || []).length) {
      h += `<div class="panel-title" style="margin-top:6px">KOŞUDA HİÇ ÇAĞRILMAYAN (ölü import)</div>`;
      for (const u of j.unobserved.slice(0, 12)) h += `<div class="godline warn">— ${esc(u)}</div>`;
    }
    $("apiMonBox").innerHTML = h;
    switchSide("apimon");
  } catch (e) {
    logLine("ağ hatası: " + e, "err");
  } finally { busy(false); }
}

function renderExplore(j) {
  let h = `<div class="tphase"><span class="pn">TÜM OLASILIKLAR</span>
    <span class="pd">yol: ${j.paths} | dal noktası: ${j.branchSites} | birleşik kapsam: ${j.unionCoverage}</span></div>`;
  for (const p of j.pathList || [])
    h += `<div class="tphase"><span class="pn">yol #${p.index}</span>
      <span class="pd">kaplama ${p.coverage} | komut ${p.instructions} | dal ${p.branches} | çıkış ${p.exitCode} | ${esc(p.stopReason)}</span></div>`;
  $("simTree").innerHTML = h;
  $("simStatus").innerHTML = `<pre style="white-space:pre-wrap">${esc(j.report || "")}</pre>`;
}

// ============================================================================
// GOD MODE — SSS TIER — MVP KOŞU: sonuç görünümü
//   [G1] durum latisi özeti  [G2] dispatcher tablosu (devirt key→handler)
//   [G4] yakınsama eğrisi     [G5] Trace-Analyst (API graf + sıcak yollar)
// ============================================================================
function renderGod(j) {
  session.lastGod = j;
  $("godBadge").textContent = `(${j.paths} yol)`;

  // ---- sol panel: sim ağacına GOD özeti ----
  let h = `<div class="tphase"><span class="pn">GOD MODE</span>
    <span class="pd">yol ${j.paths} | kapsam ${j.unionCoverage}/${j.staticCodeAddrs} (${j.coveragePct}%) | dal ${j.branchSites} (çift ${j.branchSitesBoth} = ${j.branchBothPct}%)</span></div>`;
  h += `<div class="tphase"><span class="pn">DURUM LATİSİ</span>
    <span class="pd">${j.addrsWithStates} adres × ${j.totalStates} durum | çok-durumlu: ${j.addrsMultiState}</span></div>`;
  h += `<div class="tphase"><span class="pn">DOLAYSIZ DAL</span>
    <span class="pd">${j.indirectSites} nokta → ${j.indirectEdges} kenar (API köprüsü hariç)</span></div>`;
  for (const p of (j.pathList || []).slice(0, 10))
    h += `<div class="tphase"><span class="pn">yol #${p.index}</span>
      <span class="pd">kaplama ${p.coverage} | komut ${p.instructions} | çıkış ${p.exitCode} | ${esc(p.stopReason)}</span></div>`;
  $("simTree").innerHTML = h;

  // ---- sağ GOD paneli: latis + dispatcher + analyst ----
  let g = `<div class="godline">girdi sınıfları: ${(j.inputClasses || []).join(", ")}</div>`;
  // yakınsama eğrisi (metin grafı)
  const conv = j.convergence || [];
  if (conv.length) {
    const mx = Math.max(...conv, 1);
    g += `<div class="panel-title" style="margin-top:6px">Yakınsama (yol → kapsam)</div>`;
    g += `<div class="convbar">` + conv.slice(0, 24).map((c, i) =>
      `<span class="cbar" title="yol ${i}: ${c}" style="height:${Math.max(4, Math.round(c / mx * 56))}px"></span>`
    ).join("") + `</div>`;
  }
  // dispatcher tablosu
  const ds = j.dispatchers || [];
  if (ds.length) {
    g += `<div class="panel-title" style="margin-top:6px">DEVİRT KORİDORU — dispatcher adayları</div>`;
    for (const d of ds.slice(0, 10)) {
      g += `<div class="tphase"><span class="pn">0x${(d.site >>> 0).toString(16).toUpperCase()}</span>
        <span class="pd">hedef ${d.targets} | durum ${d.distinctStates} | anahtar: ${d.keyReg || "?"}</span></div>`;
      for (const k of (d.keyToTarget || []).slice(0, 5))
        g += `<div class="keyrow">${esc(k)}</div>`;
    }
  } else {
    g += `<div class="godline">dispatcher adayı yok (dolaysız dallar tek-hedefli — korpus basit)</div>`;
  }
  // Trace-Analyst
  const an = j.analyst || {};
  if (an.ok) {
    g += `<div class="panel-title" style="margin-top:6px">TRACE-ANALYST (ana yol)</div>`;
    g += `<div class="godline">komut ${an.totalInsns} | dal ${an.totalBranches} (alınan ${an.branchesTaken}) | API ${an.totalApi}${an.stopReason ? " | duruş " + esc(an.stopReason) : ""}</div>`;
    for (const e of (an.apiEdges || []).slice(0, 6))
      g += `<div class="godline">${hex(e.caller)} → ${esc(e.api)} ×${e.count} [insn ${e.firstInsn}..${e.lastInsn}]</div>`;
    for (const p of (an.hotPaths || []).slice(0, 5)) {
      const ch = (p.chain || []).map(c => hex(c)).join("→");
      g += `<div class="godline">×${p.count} ${ch}</div>`;
    }
    if ((an.anomalies || []).length)
      g += (an.anomalies || []).slice(0, 4).map(a => `<div class="godline warn">⚠ ${esc(a)}</div>`).join("");
  }
  g += `<div class="godline" style="margin-top:4px">iz: ${esc(j.tracePath || "")} (${j.traceBytes || 0} bayt) | durum: ${esc(j.statesPath || "")}</div>`;
  g += `<div style="margin-top:6px"><button class="primary" onclick="drillStates()">⚛ DURUM LATİSİ DETAYI</button></div>`;
  $("godStatesBox").innerHTML = g;
  logLine(`[GOD] bitti: ${j.paths} yol | kapsam ${j.coveragePct}% | latis ${j.totalStates} durum | dolaysız ${j.indirectEdges} kenar | dispatcher ${ds.length}`, "warn");
}

// durum latisi drill-down: en çok durumlu adresler + tıkla → kayıtlar
async function drillStates(addr) {
  const url = addr != null
    ? `/api/god/states?addr=${addr}&limit=8`
    : `/api/god/states`;
  const j = await API(url);
  if (j.err) { logLine("GOD: " + j.err, "err"); return; }
  let h = `toplam ${j.total} adres latisi`;
  const top = j.top || [];
  if (addr != null) {
    const rows = j.rows || [];
    const label = typeof addr === "string" ? addr : hex(addr);
    h = `adres ${label} — ${rows.length} durum`;
    h += rows.map(r => {
      const regs = Object.entries(r.regs || {})
        .filter(([k]) => ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp"].includes(k))
        .map(([k, v]) => `${k}=${String(v).replace("0x", "").slice(-8)}`)
        .join(" ");
      return `<div class="godline">yol${r.path} #${r.n}: ${regs} | fl=${(r.eflags || "").slice(-6)} | [rsp]=${(r.stack || ["?"])[0]}</div>`;
    }).join("");
    $("godStatesBox").innerHTML = `<div class="panel-title">DURUM LATİSİ <span class="count">(${rows.length})</span></div>` + h;
  } else {
    h += top.map(t =>
      `<div class="godline click" onclick="drillStates('${t.addr}')">${t.addr} — ${t.states} durum ▸</div>`
    ).join("");
    $("godStatesBox").innerHTML = `<div class="panel-title">DURUM LATİSİ <span class="count">(${j.total})</span></div>` + h;
  }
  switchSide("god");
}
window.drillStates = drillStates;

// API kapsama kataloğu paneli
async function loadApiCatalog() {
  const j = await API("/api/apicatalog");
  if (j.err) { logLine("katalog: " + j.err, "err"); return; }
  let h = `<div class="godline">import ${j.importedTotal} API / ${j.dllCount} dll | kapsam ${j.coveragePct}%</div>`;
  h += `<div class="godline">SIM ${j.simLayer} | STOK ${j.stockShim} | DUVAR ${j.wall} | BİLİNMİYOR ${j.unknown} | katalog ${j.catalogEntries} girişli</div>`;
  const rows = (j.rows || []).filter(r => r.status === "BILINMIYOR").slice(0, 14);
  if (rows.length) {
    h += `<div class="panel-title" style="margin-top:4px">eksikler (önce bunlar)</div>`;
    h += rows.map(r => `<div class="godline warn">${esc(r.dll)}!${esc(r.func)}</div>`).join("");
  } else h += `<div class="godline">eksik yok — tüm importlar karşılanıyor</div>`;
  $("apiCatBox").innerHTML = h;
  logLine(`[KATALOG] kapsam ${j.coveragePct}% — SIM ${j.simLayer} / STOK ${j.stockShim} / DUVAR ${j.wall} / eksik ${j.unknown}`);
  switchSide("god");
}
window.loadApiCatalog = loadApiCatalog;

async function simAt(va) {
  await runSim({ mode: "full", addr: va, extra: {} });
  return false;
}

// ULTRA akışı: dry-run → onay → uygula
async function ultraDry() {
  const j = await runSim({ mode: "ultra", confirm: false });
  if (!j) return;
  const effs = j.effects || [];
  const box = $("ultraEffects");
  box.innerHTML = effs.length
    ? effs.map(e => `<div class="eff${e.executed ? " exec" : ""}">[${e.category}] ${esc(e.op)} — ${esc(e.detail)}${e.executed ? " ✔UYGULANDI" : " (dry-run)"}</div>`).join("")
    : `<div class="eff">etki listesi boş (dosya/ağ gerçek seçili mi?)</div>`;
  session.ultraPending = effs.length > 0;
  $("btnUltraConfirm").disabled = !session.ultraPending;
  logLine(`[ULTRA] dry-run: ${effs.length} etki listelendi — uygulamak için onayla`, "warn");
}

async function ultraConfirm() {
  if (!session.ultraPending) return;
  logLine("[ULTRA] ONAYLANDI — yıkıcı etkiler gerçekten uygulanıyor", "err");
  const j = await runSim({ mode: "ultra", confirm: true });
  if (!j) return;
  const effs = j.effects || [];
  const box = $("ultraEffects");
  box.innerHTML = effs.map(e =>
    `<div class="eff${e.executed ? " exec" : ""}">[${e.category}] ${esc(e.op)} — ${esc(e.detail)}${e.executed ? " ✔UYGULANDI" : " (dry-run)"}</div>`).join("");
  session.ultraPending = false;
  $("btnUltraConfirm").disabled = true;
}

// ============================================================================
// sekmeler / panel / konsol
// ============================================================================
function switchTab(name) {
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tabpage").forEach(p => p.classList.toggle("active", p.id === "tab-" + name));
}
function switchSide(name) {
  document.querySelectorAll("#sidetabs button").forEach(b => b.classList.toggle("active", b.dataset.side === name));
  document.querySelectorAll(".sidepage").forEach(p => p.classList.toggle("active", p.id === "side-" + name));
}

async function pollConsole() {
  if (!$("conAuto").checked) return;
  try {
    const j = await API(`/api/console?since=${session.conSeq}`);
    for (const L of j.lines || []) logLine(L);
    session.conSeq = j.total || session.conSeq;
  } catch (e) { /* sessiz */ }
}

function parseU(s, dflt = 0) {
  if (typeof s !== "string" || !s.trim()) return dflt;
  // "0x..." → hex; yalnız rakam → IDA tarzı HEX kabul et
  if (/^0x/i.test(s)) return parseInt(s, 16) || 0;
  if (/^\d+$/.test(s)) return parseInt(s, 16) || 0;
  return parseInt(s, 10) || dflt;
}

// ============================================================================
// olay bağlama
// ============================================================================
window.addEventListener("DOMContentLoaded", () => {
  $("btnOpen").onclick = openExe;
  $("exePath").addEventListener("keydown", e => { if (e.key === "Enter") openExe(); });
  $("pdbPath").addEventListener("keydown", e => { if (e.key === "Enter") openExe(); });

  document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => {
    switchTab(b.dataset.tab);
    if (b.dataset.tab === "strings") loadStrings();
    if (b.dataset.tab === "trace") loadTrace();
  });
  document.querySelectorAll("#sidetabs button").forEach(b => b.onclick = () => switchSide(b.dataset.side));

  $("funcSearch").addEventListener("input", () => {
    session.funcQuery = $("funcSearch").value.trim();
    session.funcPage = 0;
    loadFuncs();
  });
  $("strSearch").addEventListener("input", loadStrings);
  $("funcPrev").onclick = () => { if (session.funcPage > 0) { session.funcPage--; loadFuncs(); } };
  $("funcNext").onclick = () => {
    if ((session.funcPage + 1) * 400 < session.funcTotal) { session.funcPage++; loadFuncs(); }
  };

  $("btnGoto").onclick = async () => {
    const v = $("gotoAddr").value.trim();
    if (!v) return;
    let va = parseU(v, 0);
    if (!va) {
      // isim araması
      const j = await API(`/api/funcs?n=5&q=${encodeURIComponent(v)}`);
      if (j.items && j.items.length) va = j.items[0].va;
    }
    if (!va) { logLine("adres/ad bulunamadı: " + v, "warn"); return; }
    showDisasm(va, true);
    selectFunction(va);
  };
  $("gotoAddr").addEventListener("keydown", e => { if (e.key === "Enter") $("btnGoto").click(); });

  $("btnRun").onclick = () => {
    const mode = currentMode();
    if (mode === "ultra") ultraDry();
    else runSim({});
  };
  $("btnUltraDry").onclick = ultraDry;
  $("btnUltraConfirm").onclick = ultraConfirm;
  if ($("btnGodStates")) $("btnGodStates").onclick = () => drillStates(null);
  if ($("btnApiCatalog")) $("btnApiCatalog").onclick = loadApiCatalog;
  if ($("btnApiMon")) $("btnApiMon").onclick = loadApiMonitor;

  $("btnConClear").onclick = () => { $("console").innerHTML = ""; };
  $("btnLoadTrace").onclick = loadTrace;

  // Ctrl+G → goto kutusuna odak
  document.addEventListener("keydown", e => {
    if (e.ctrlKey && (e.key === "g" || e.key === "G")) {
      e.preventDefault();
      $("gotoAddr").focus();
      $("gotoAddr").select();
    }
  });

  setInterval(pollConsole, 1200);
  logLine("[UI] MVP_GOD_SSS_TIER_SIMULATOR_UI hazır — exe yolunu girip 'Aç / Analiz Et'");
  logLine("[UI] modlar: Tam (K0-K10) | ULTRA (gerçek etki) | Sadece Fonksiyon | Tüm Olasılıklar");
  logLine("[UI] GOD MOD — SSS TIER — MVP KOŞU: durum latisi + devirt koridoru + girdi sınıfları + Trace-Analyst", "warn");
});

// inline onclick için
window.simAt = simAt;
