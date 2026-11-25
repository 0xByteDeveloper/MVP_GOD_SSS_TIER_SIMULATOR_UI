// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — web/app.js  (v2)
//  IDA tarzı WebGUI: sol fonksiyon listesi + Imports (IAT) grubu, merkez
//  sekmeler (tam-modül disassembly dahil), sağ panel (başlangıç/sim ağacı/
//  modlar), altta debug konsolu. Vanilla JS — derleme yok.
//
//  v2 eklemeleri:
//    - canlı arama (yazdıkça yenilenir; isim + hex adres eşleşir)
//    - imp:Dll!Fn girdileri ayrı "Imports (IAT)" grubunda
//    - Tam Modül disassembly (i4MGUI tarzı): bölümler, çapa, sonsuz kaydırma
//    - Ctrl+G git diyaloğu (adres / RVA / sembol + canlı önizleme)
//    - simülasyon sonuçlarının kaydı/listesi/görüntülenmesi (sonuclar/)
// ============================================================================
"use strict";

const $ = (id) => document.getElementById(id);
const API = (path, opts) => fetch(path, opts).then(r => r.json());

// ---- oturum durumu ----
let session = {
  loaded: false, exe: "", is64: true, imageBase: 0, entryVa: 0,
  funcs: [], imports: [], funcTotal: 0, funcPage: 0, funcQuery: "",
  srcFilter: {},                  // kaynak -> açık mı
  importsOpen: true,
  selectedVa: 0, selectedName: "",
  lastSim: null, conSeq: 0, ultraPending: null,
  // v2: tam-modül disassembly durumu
  full: {
    on: false, sec: "", gen: 0,
    firstVa: 0, lastVa: 0, lastSz: 0,
    total: 0, shown: 0, truncated: false,
    doneAfter: true, doneBefore: true, fetching: false,
  },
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
// IDA tarzı sayı çözümleme: 0x → hex; düz rakamlar da HEX sayılır
function parseU(s, dflt = 0) {
  if (typeof s !== "string" || !s.trim()) return dflt;
  if (/^0x/i.test(s)) return parseInt(s, 16) || 0;
  if (/^\d+$/.test(s)) return parseInt(s, 16) || 0;   // IDA: düz sayı = hex
  return parseInt(s, 10) || dflt;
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
    adoptSession(j, true);
  } catch (e) {
    logLine("ağ hatası: " + e, "err");
  } finally { busy(false); }
}

// /api/open (veya oturum bilgisi) yanıtını UI'ya uygula
async function adoptSession(j, reset) {
  session.loaded = true;
  session.exe = j.exe; session.is64 = j.is64;
  session.imageBase = j.imageBase; session.entryVa = j.entryVa;
  session.funcPage = 0; session.funcQuery = "";
  session.full.on = false;
  $("dsFull").checked = false;

  // çipler
  const chips = [];
  chips.push(`<span class="chip">arch <b>${j.is64 ? "x64" : "x86"}</b></span>`);
  chips.push(`<span class="chip">base <b>${hex(j.imageBase)}</b></span>`);
  chips.push(`<span class="chip">EP <b>${hex(j.entryVa)}</b></span>`);
  if (typeof j.functions !== "undefined") chips.push(`<span class="chip">fonksiyon <b>${j.functions}</b></span>`);
  if (typeof j.strings !== "undefined") chips.push(`<span class="chip">string <b>${j.strings}</b></span>`);
  if (typeof j.modules !== "undefined") chips.push(`<span class="chip">modül <b>${j.modules}</b></span>`);
  chips.push(`<span class="chip ${j.pdbLoaded ? "pdb" : "nopdb"}">${j.pdbLoaded ? "PDB" : "PDB'siz"} <b>${j.pdbLoaded ? "OK" : "pdbless+COFF"}</b></span>`);
  if (j.hasTls) chips.push(`<span class="chip">TLS <b>VAR (${(j.tlsCallbacks || []).length} cb)</b></span>`);
  $("chips").innerHTML = chips.join("");

  logLine("[UI] analiz: " + (j.pdbStatus || ""));
  if (j.pdbStatus && j.pdbStatus.indexOf("REDD") !== -1)
    logLine("[UI] UYARI: " + j.pdbStatus, "warn");

  // sol panel
  renderSrcFilter(j.bySource || []);
  await loadFuncs();
  // sağ panel
  renderStartPanel(j);
  // merkez
  await Promise.all([loadSections(), loadModules()]);
  await showDisasm(session.entryVa, true);
  await loadInfo();
  selectFunction(session.entryVa, { noDisasm: true });
  $("btnSaveResult").disabled = true;
  $("btnSimSave").disabled = true;
  session.lastSim = null;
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

// ============================================================================
// fonksiyon listesi + imports (v2: canlı arama, q = isim VEYA hex adres)
// ============================================================================
async function loadFuncs() {
  if (!session.loaded) return;
  const off = session.funcPage * 400;
  const j = await API(`/api/funcs?o=${off}&n=400&q=${encodeURIComponent(session.funcQuery)}`);
  session.funcs = j.items || [];
  session.imports = j.imports || [];
  session.funcTotal = j.total;
  renderFuncs();
  renderImports();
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

// v2: Imports (IAT) grubu — fonksiyon listesinden AYRI
function renderImports() {
  const list = $("importsList");
  $("impCount").textContent = `(${session.imports.length})`;
  list.style.display = session.importsOpen ? "" : "none";
  $("impArrow").textContent = session.importsOpen ? "▾" : "▸";
  if (!session.imports.length) {
    list.innerHTML = `<div class="empty">${session.funcQuery ? "filtreye eşleşen import yok" : "import thunk yok"}</div>`;
    return;
  }
  list.innerHTML = "";
  for (const f of session.imports) {
    const row = document.createElement("div");
    row.className = "fnrow imp";
    row.innerHTML =
      `<span class="addr">${hex(f.va)}</span>` +
      `<span class="nm">${esc(f.name.replace("imp:", ""))}</span>` +
      `<span class="badge IMPORT">IMPORT</span>`;
    row.onclick = () => selectFunction(f.va);
    row.ondblclick = () => showDisasm(f.va, true);
    list.appendChild(row);
  }
}

function selectFunction(va, opts) {
  session.selectedVa = va;
  const f = session.funcs.find(x => x.va === va);
  const im = session.imports.find(x => x.va === va);
  if (f) session.selectedName = f.name;
  else if (im) session.selectedName = im.name;
  renderFuncs();
  renderImports();
  if (!opts || !opts.noDisasm) {
    if (session.full.on) fullShow(va, true);
    else showDisasm(va, true);
  }
  loadDecompile(va);
}

// ============================================================================
// disassembly — fonksiyon görünümü
// ============================================================================
async function showDisasm(va, resetHead) {
  if (!session.loaded) return;
  const j = await API(`/api/disasm?addr=0x${va.toString(16)}`);
  if (j.err || !j.ok) { logLine("disasm hatası: " + (j.err || "boş") + " — görünüm korundu", "err"); return; }
  const pane = $("disasm");
  pane.innerHTML = "";
  if (resetHead !== false)
    $("disasmHead").innerHTML =
      `fonksiyon: <b>${esc(j.func)}</b> &nbsp; ${esc(j.proto || "")} &nbsp;` +
      `aralık: ${hex(j.start)} +${j.size} &nbsp; komut: ${j.count} &nbsp; blok: ${(j.blocks || []).length}`;
  for (const in_ of j.insns || []) {
    pane.appendChild(dsRow(in_, va));
  }
  switchTab("disasm");
}

// tek disassembly satırı (fonksiyon + tam-modül görünümü ortak)
function dsRow(in_, curVa) {
  const row = document.createElement("div");
  let cls = "disrow";
  if (in_.isJcc || in_.isJmp) cls += " branch";
  if (in_.isCall) cls += " callinsn";
  if (in_.isRet) cls += " retr";
  if (in_.va === curVa) cls += " cur";
  row.className = cls;
  row.dataset.va = "0x" + in_.va.toString(16);
  row.innerHTML =
    `<span class="a">${hex(in_.va)}</span>` +
    `<span class="b">${esc(in_.bytes)}</span>` +
    `<span class="m">${esc(in_.mnem)}</span>` +
    `<span class="o">${esc(in_.ops)}${in_.target && (in_.isCall || in_.isJcc || in_.isJmp) ?
        ` <span class="ptr">(${esc(shortName(in_.target))})</span>` : ""}</span>` +
    (in_.comment ? `<span class="c">${esc(in_.comment)}</span>` : "");
  row.onclick = () => {
    if (in_.target && (in_.isCall || in_.isJmp || in_.isJcc)) {
      if (session.full.on) fullShow(in_.target, true);
      else showDisasm(in_.target);
    }
  };
  return row;
}

// ============================================================================
// v2: TAM MODÜL disassembly — bölümler, çapa, sonsuz kaydırma
// ============================================================================
async function fullShow(anchor, reset) {
  if (!session.loaded) return;
  if (!anchor) anchor = session.selectedVa || session.entryVa;
  const F = session.full;
  const secQ = F.sec ? `&sec=${encodeURIComponent(F.sec)}` : "";
  const j = await API(`/api/disasmfull?addr=0x${anchor.toString(16)}&n=300&dir=after${secQ}`);
  if (j.err) { logLine("tam modül hatası: " + j.err, "err"); return; }
  if (!j.ok || !(j.rows || []).length) {
    // boş pencere koruması: geçersiz çapa MEVCUT görünümü silmez, uyarı basar
    logLine(`tam modül: 0x${anchor.toString(16).toUpperCase()} çevresinde komut yok — görünüm korundu`, "warn");
    return;
  }
  F.on = true;
  F.sec = j.sec; F.gen = j.gen;
  F.total = j.total; F.truncated = j.truncated;
  F.doneAfter = j.doneAfter; F.doneBefore = j.doneBefore;
  const pane = $("disasm");
  if (reset) {
    pane.innerHTML = "";
    F.shown = 0;
    F.lastFn = "0";
    F.firstVa = 0;
  }
  appendDsRows(j.rows, false);
  if (reset) pane.scrollTop = 0;          // sıçrama: üste hizala
  renderDsSections(j.sections || []);
  updateDsHead();
  switchTab("disasm");
}

// satırları ekle (prepend=true → üste); fnStart değişince ayraç bas
function appendDsRows(rows, prepend) {
  const pane = $("disasm");
  const F = session.full;
  if (!rows || !rows.length) return;
  if (prepend) {
    // önceki ilk satırın fnStart'ı: ayracı doğru basmak için
    const firstChild = pane.querySelector(".disrow");
    let prevFn = firstChild ? (firstChild.dataset.fn || "0") : "0";
    const frag = document.createDocumentFragment();
    let lastFn = prevFn;
    for (const r of rows) {
      const fn = "0x" + r.fnStart.toString(16);
      if (fn !== lastFn) { frag.appendChild(fnSep(r)); lastFn = fn; }
      const el = dsRow(r, 0);
      el.dataset.fn = fn;
      frag.appendChild(el);
    }
    // kaydırma konumunu koru: eklenen yükseklik kadar kaydır
    const before = pane.scrollHeight;
    pane.prepend(frag);
    const delta = pane.scrollHeight - before;
    pane.scrollTop += delta;
    F.firstVa = rows[0].va;
    F.shown += rows.length;
  } else {
    let lastFn = F.lastFn || "0";
    const firstNew = rows[0];
    // (opsiyonel) çakışma temizliği: sunucu addr>=çapa döndürür — örtüşme yok
    for (const r of rows) {
      const fn = "0x" + r.fnStart.toString(16);
      if (fn !== lastFn) { pane.appendChild(fnSep(r)); lastFn = fn; }
      const el = dsRow(r, 0);
      el.dataset.fn = fn;
      pane.appendChild(el);
    }
    F.lastFn = lastFn;
    const last = rows[rows.length - 1];
    F.lastVa = last.va; F.lastSz = last.size;
    if (!F.firstVa) F.firstVa = rows[0].va;
    F.shown += rows.length;
  }
  // DOM bütçesi: 6000 satır — fazlaysa öbür uçtan kırp
  trimDsRows();
}

// fonksiyon ayracı: ; ==== sub_XXXX ====  (i4MGUI tarzı)
// fnStart=0 → satır hiçbir fonksiyonun içinde değil (dolgu/veri bölgesi)
function fnSep(r) {
  const d = document.createElement("div");
  d.className = "fnsep";
  if (!r.fnStart) {
    d.textContent = "; ---------------- (fonksiyon dışı: dolgu / veri) ----------------";
    d.dataset.fn = "0";
    return d;
  }
  const nm = r.fnName || ("sub_" + r.fnStart.toString(16).toUpperCase().padStart(8, "0"));
  d.textContent = `; ================ ${nm}${r.fnSize ? ` (+${r.fnSize})` : ""} ================`;
  d.dataset.va = "0x" + r.fnStart.toString(16);
  d.dataset.fn = "0x" + r.fnStart.toString(16);
  return d;
}

function trimDsRows() {
  const pane = $("disasm");
  const F = session.full;
  while (pane.children.length > 6000) {
    // hangi uçtan? kaydırma yönüne göre: en alta ekliyorsak baştan kırp
    if (F.lastDir === "before") {
      const c = pane.lastElementChild;
      if (!c) break;
      if (c.classList.contains("disrow")) {
        const cVa = c.dataset.va;
        pane.removeChild(c);
        // yeni son VA'yı takip et
        let nc = pane.lastElementChild;
        while (nc && !nc.classList.contains("disrow")) { nc = nc.previousElementSibling; }
        if (nc) { F.lastVa = parseU(nc.dataset.va); F.lastSz = 1; }
        void cVa;
      } else pane.removeChild(c);
    } else {
      const c = pane.firstElementChild;
      if (!c) break;
      pane.removeChild(c);
      if (c.classList.contains("disrow")) {
        let nc = pane.firstElementChild;
        while (nc && !nc.classList.contains("disrow")) { nc = nc.nextElementSibling; }
        if (nc) F.firstVa = parseU(nc.dataset.va);
      }
    }
    F.shown = Math.max(0, F.shown - 1);
  }
}

// sonsuz kaydırma: alta/üste yaklaşınca yeni pencere çek
let dsFetching = false;
async function dsFetchMore(dir) {
  const F = session.full;
  if (!F.on || dsFetching) return;
  if (dir === "after" && F.doneAfter) return;
  if (dir === "before" && F.doneBefore) return;
  dsFetching = true;
  F.lastDir = dir;
  try {
    const anchor = dir === "after" ? F.lastVa + F.lastSz : F.firstVa;
    if (!anchor || anchor < session.imageBase) { dsFetching = false; return; }
    const secQ = F.sec ? `&sec=${encodeURIComponent(F.sec)}` : "";
    const j = await API(`/api/disasmfull?addr=0x${anchor.toString(16)}&n=200&dir=${dir}${secQ}`);
    if (j.ok && (j.rows || []).length) {
      if (dir === "after") {
        // örtüşme temizliği (adres aynı gelirse): yalnız > lastVa olanlar
        const rows = j.rows.filter(r => r.va >= F.lastVa + F.lastSz || r.va < F.firstVa && dir === "before");
        appendDsRows(dir === "before" ? j.rows : (j.rows.length && j.rows[0].va === anchor ? j.rows.slice(1) : j.rows), dir === "before");
        void rows;
        F.doneAfter = j.doneAfter;
      } else {
        appendDsRows(j.rows, true);
        F.doneBefore = j.doneBefore;
      }
      updateDsHead();
    } else if (dir === "after") F.doneAfter = true;
    else if (dir === "before") F.doneBefore = true;
  } finally { dsFetching = false; }
}

// bölüm seçici (yalnız exec)
function renderDsSections(sections) {
  const sel = $("dsSec");
  const cur = sel.value;
  const opts = sections.map(s =>
    `<option value="${esc(s.name)}">${esc(s.name)} — ${hex(s.va)} (+0x${(s.vsize || 0).toString(16).toUpperCase()})</option>`);
  sel.innerHTML = opts.join("");
  if (cur && sections.some(s => s.name === cur)) sel.value = cur;
}

function updateDsHead() {
  const F = session.full;
  if (!F.on) return;
  $("disasmHead").innerHTML =
    `<b>TAM MODÜL</b> · bölüm <b>${esc(F.sec)}</b> · komut ${F.shown}/${F.total}` +
    (F.truncated ? ` <span class="warn">⚠ tavan (1MB/200K)</span>` : "") +
    ` · seçim: <b>${esc(session.selectedName || hex(session.selectedVa))}</b>`;
}

// kaydırma konumu: en üstteki satırın adresi (throttle'lu, ikili arama)
let dsPosT = 0;
function onDsScroll() {
  const pane = $("disasm");
  const F = session.full;
  const now = Date.now();
  if (now - dsPosT < 120) return;
  dsPosT = now;
  // sonsuz kaydırma tetikleyicileri
  if (pane.scrollTop + pane.clientHeight > pane.scrollHeight - 250) dsFetchMore("after");
  if (pane.scrollTop < 250) dsFetchMore("before");
  if (!F.on) return;
  // konum etiketi: offsetTop'a göre ikili arama
  const kids = pane.children;
  if (!kids.length) return;
  let lo = 0, hi = kids.length;
  const st = pane.scrollTop + 4;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (kids[mid].offsetTop < st) lo = mid + 1;
    else hi = mid;
  }
  const el = kids[Math.max(0, lo - 1)];
  if (el && el.dataset.va) $("dsPos").textContent = "↕ " + el.dataset.va.toUpperCase();
}

function toggleFull(on) {
  const F = session.full;
  if (on) { F.on = true; fullShow(session.selectedVa || session.entryVa, true); }
  else {
    F.on = false;
    $("dsPos").textContent = "";
    showDisasm(session.selectedVa || session.entryVa, true);
  }
}

// ============================================================================
// Ctrl+G — git diyaloğu (adres / RVA / sembol, canlı önizleme)
// ============================================================================
function openGoto() {
  $("gotoModal").classList.add("show");
  const inp = $("gotoInput");
  inp.value = "";
  $("gotoPreview").innerHTML = `<span class="gp dim">yazdıkça çözümlenir — Enter ile git</span>`;
  inp.focus();
}
function closeGoto() { $("gotoModal").classList.remove("show"); }

// lokal çözüm: hex adres / RVA / isim → {va, desc}
function resolveGotoLocal(v) {
  v = (v || "").trim();
  if (!v) return null;
  // hex adres? (0x... veya tümü hex karakter)
  if (/^(0x)?[0-9a-f]+$/i.test(v)) {
    let num = parseInt(v.replace(/^0x/i, ""), 16);
    if (!num) return null;
    let va = num;
    // RVA ise base'e ekle (ImageBase'in altındaysa ve makul bir RVA'ysa)
    if (num < session.imageBase) va = session.imageBase + num;
    const f = session.funcs.find(x => x.va === va);
    const im = session.imports.find(x => x.va === va);
    const nm = f ? f.name : (im ? im.name : shortName(va));
    return { va, desc: `${hex(va)} → ${nm}${num < session.imageBase ? ` (RVA ${v.toUpperCase()} + base)` : ""}` };
  }
  // isim: lokal listede ara (büyük-küçük duyarsız içerir)
  const lv = v.toLowerCase();
  const f = session.funcs.find(x => x.name.toLowerCase().includes(lv));
  if (f) return { va: f.va, desc: `${esc(f.name)} → ${hex(f.va)}` };
  const im = session.imports.find(x => x.name.toLowerCase().includes(lv));
  if (im) return { va: im.va, desc: `${esc(im.name)} → ${hex(im.va)} (import)` };
  return null;
}

// sunucu fallback: /api/funcs?q= (isim + hex adres sunucuda da eşleşir)
let gotoDeb = null;
function gotoPreview() {
  const v = $("gotoInput").value;
  const r = resolveGotoLocal(v);
  const pv = $("gotoPreview");
  if (r) { pv.innerHTML = `<span class="gp ok">${r.desc}</span>`; return; }
  pv.innerHTML = `<span class="gp dim">çözümleniyor… (sunucuda aranıyor)</span>`;
  clearTimeout(gotoDeb);
  if (v.trim().length < 2) return;
  gotoDeb = setTimeout(async () => {
    const cur = $("gotoInput").value;
    if (cur !== v) return;
    try {
      const j = await API(`/api/funcs?n=5&q=${encodeURIComponent(v.trim())}`);
      const f = (j.items || [])[0] || (j.imports || [])[0];
      if (f && $("gotoInput").value.trim() === v.trim()) {
        pv.innerHTML = `<span class="gp ok">${esc(f.name)} → ${hex(f.va)}</span>`;
        pv.dataset.va = "0x" + f.va.toString(16);
      } else if ($("gotoInput").value.trim() === v.trim()) {
        pv.innerHTML = `<span class="gp err">bulunamadı: ${esc(v)}</span>`;
        delete pv.dataset.va;
      }
    } catch (e) { /* sessiz */ }
  }, 250);
}

async function doGotoValue() {
  const v = $("gotoInput").value.trim();
  if (!v) return;
  let r = resolveGotoLocal(v);
  if (!r) {
    // sunucu çözümü (isim / adres)
    try {
      const j = await API(`/api/funcs?n=5&q=${encodeURIComponent(v)}`);
      const f = (j.items || [])[0] || (j.imports || [])[0];
      if (f) r = { va: f.va, desc: f.name };
    } catch (e) { /* yoksay */ }
  }
  if (!r) { logLine("adres/ad bulunamadı: " + v, "warn"); return; }
  closeGoto();
  logLine(`[git] ${v} → ${hex(r.va)}`);
  if (session.full.on) fullShow(r.va, true);
  else showDisasm(r.va, true);
  selectFunction(r.va, { noDisasm: true });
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
// v2: sonuç kaydı / listesi / görüntüleme (sonuclar/)
// ============================================================================
async function saveResult() {
  if (!session.lastSim) { logLine("kaydedilecek simülasyon sonucu yok — önce çalıştır", "warn"); return; }
  const label = prompt("Sonuç etiketi (dosya adına eklenir):", "");
  if (label === null) return;
  busy(true, "sonuç yazılıyor...");
  try {
    const j = await API("/api/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: label || "sim" }),
    });
    if (j.err) { logLine("kayıt hatası: " + j.err, "err"); return; }
    logLine(`[kayıt] ${j.file} (${j.bytes} bayt)${j.trace ? " + iz: " + j.trace : ""}`, "ok");
    switchTab("results");
    await loadResults();
    await viewResult(j.file);
  } catch (e) {
    logLine("ağ hatası: " + e, "err");
  } finally { busy(false); }
}

async function loadResults() {
  const j = await API("/api/results");
  const list = $("resultsList");
  const items = j.items || [];
  if (!items.length) {
    list.innerHTML = `<div class="empty">henüz kayıt yok — simülasyon çalıştırıp "Sonucu Kaydet"e basın</div>`;
    return;
  }
  let h = `<table class="dt"><tr><th>Kayıt</th><th>Mod</th><th>Boyut</th><th></th></tr>`;
  for (const r of items) {
    h += `<tr><td class="nm">${esc(r.name)}</td><td class="a">${esc(r.mode || "?")}${r.isTrace ? " (iz)" : ""}</td>` +
         `<td class="a">${fmtBytes(r.bytes)}</td>` +
         `<td><button class="mini" onclick="viewResult('${esc(r.name)}')">Görüntüle</button>` +
         ` <button class="mini" onclick="downloadResult('${esc(r.name)}')">İndir</button></td></tr>`;
  }
  h += `</table>`;
  list.innerHTML = h;
}

function fmtBytes(n) {
  if (n > 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " MB";
  if (n > 1024) return (n / 1024).toFixed(1) + " KB";
  return n + " B";
}

async function viewResult(name) {
  const j = await API(`/api/result?name=${encodeURIComponent(name)}`);
  const view = $("resultView");
  if (j.err) { view.textContent = j.err; return; }
  if (j.isTrace) {
    let h = `// iz kaydı: ${esc(j.name)} — toplam ${j.totalLines} satır (ilk ${j.shown})\n`;
    for (const L of j.lines || []) h += (typeof L === "string" ? L : JSON.stringify(L)) + "\n";
    view.textContent = h;
  } else {
    let pretty = j.content || "";
    try { pretty = JSON.stringify(JSON.parse(j.content), null, 2); } catch (e) { /* olduğu gibi */ }
    view.textContent = pretty;
  }
}

async function downloadResult(name) {
  try {
    const j = await API(`/api/result?name=${encodeURIComponent(name)}&raw=1`);
    if (j.err) { logLine("indirme hatası: " + j.err, "err"); return; }
    const blob = new Blob([j.content || ""], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
    logLine("[indir] " + name, "ok");
  } catch (e) {
    logLine("indirme hatası: " + e, "err");
  }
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
  if (typeof j.sections !== "undefined") h += `<tr><td class="k">Bölüm</td><td>${j.sections}</td></tr>`;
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
  $("btnSaveResult").disabled = false;      // v2: sonuç kaydedilebilir
  $("btnSimSave").disabled = false;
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
  };
  Object.assign(body, opts.extra || {});
  logLine(`[UI] /api/simulate → mode=${mode}${body.addr ? " addr=" + hex(body.addr) : ""}${body.confirm ? " CONFIRM" : ""}`);
  busy(true, `simülasyon çalışıyor (${mode})...`);
  try {
    const j = await API("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (j.err) { logLine("HATA: " + j.err, "err"); return null; }
    renderSimTree(j);
    if (mode === "explore") renderExplore(j);
    switchSide("tree");
    return j;
  } catch (e) {
    logLine("ağ hatası: " + e, "err");
    return null;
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

function shortName(va) {
  const f = session.funcs.find(x => x.va === va);
  if (f) return f.name;
  const im = session.imports.find(x => x.va === va);
  if (im) return im.name;
  return "sub_" + va.toString(16).toUpperCase().padStart(8, "0");
}

// ============================================================================
// olay bağlama
// ============================================================================
window.addEventListener("DOMContentLoaded", async () => {
  $("btnOpen").onclick = openExe;
  $("exePath").addEventListener("keydown", e => { if (e.key === "Enter") openExe(); });
  $("pdbPath").addEventListener("keydown", e => { if (e.key === "Enter") openExe(); });

  document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => {
    switchTab(b.dataset.tab);
    if (b.dataset.tab === "strings") loadStrings();
    if (b.dataset.tab === "trace") loadTrace();
    if (b.dataset.tab === "results") loadResults();
  });
  document.querySelectorAll("#sidetabs button").forEach(b => b.onclick = () => switchSide(b.dataset.side));

  // v2: canlı arama — yazdıkça yenilenir (isim + hex adres sunucuda eşleşir)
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
  $("importsToggle").onclick = () => {
    session.importsOpen = !session.importsOpen;
    renderImports();
  };

  // v2: tam modül disassembly
  $("dsFull").addEventListener("change", () => toggleFull($("dsFull").checked));
  $("dsSec").addEventListener("change", () => {
    if (!session.full.on) return;
    session.full.sec = $("dsSec").value;
    fullShow(session.imageBase + 0x1000, true);   // bölüm başına dön
  });
  $("disasm").addEventListener("scroll", onDsScroll);

  // v2: Ctrl+G git diyaloğu
  $("btnGoto").onclick = openGoto;
  $("gotoCancel").onclick = closeGoto;
  $("gotoGo").onclick = doGotoValue;
  $("gotoInput").addEventListener("input", gotoPreview);
  $("gotoInput").addEventListener("keydown", e => { if (e.key === "Enter") doGotoValue(); });
  document.addEventListener("keydown", e => {
    if (e.ctrlKey && (e.key === "g" || e.key === "G")) {
      e.preventDefault();
      openGoto();
    }
    if (e.key === "Escape") closeGoto();
  });

  // v2: sonuç kaydı (ağaç paneli + Sonuçlar sekmesi)
  $("btnSaveResult").onclick = saveResult;
  $("btnSimSave").onclick = saveResult;
  $("btnLoadResults").onclick = loadResults;

  $("btnRun").onclick = () => {
    const mode = currentMode();
    if (mode === "ultra") ultraDry();
    else runSim({});
  };
  $("btnUltraDry").onclick = ultraDry;
  $("btnUltraConfirm").onclick = ultraConfirm;

  $("btnConClear").onclick = () => { $("console").innerHTML = ""; };
  $("btnLoadTrace").onclick = loadTrace;

  setInterval(pollConsole, 1200);
  logLine("[UI] MVP_GOD_SSS_TIER_SIMULATOR_UI v2 hazır — exe yolunu girip 'Aç / Analiz Et'");
  logLine("[UI] modlar: Tam (K0-K10) | ULTRA (gerçek etki) | Sadece Fonksiyon | Tüm Olasılıklar");
  logLine("[UI] v2: Ctrl+G git · canlı arama · Tam Modül disasm · Imports (IAT) grubu · sonuç kaydı");

  // oturum sunucuda önceden açıksa (ör: mvp_ui serve PORT pe/01_hello.exe)
  // otomatik sahiplen — yeniden analiz maliyeti yok
  try {
    const j = await API("/api/info");
    if (j && j.ok && j.exe) {
      logLine("[UI] sunucuda açık oturum bulundu: " + j.exe);
      $("exePath").value = j.exe;
      session.loaded = true;
      session.exe = j.exe; session.is64 = j.is64;
      session.imageBase = j.imageBase; session.entryVa = j.entryVa;
      const chips = [];
      chips.push(`<span class="chip">arch <b>${j.is64 ? "x64" : "x86"}</b></span>`);
      chips.push(`<span class="chip">base <b>${hex(j.imageBase)}</b></span>`);
      chips.push(`<span class="chip">EP <b>${hex(j.entryVa)}</b></span>`);
      chips.push(`<span class="chip">fonksiyon <b>${j.functions}</b></span>`);
      chips.push(`<span class="chip ${j.pdbLoaded ? "pdb" : "nopdb"}">${j.pdbLoaded ? "PDB OK" : "PDB'siz"}</span>`);
      $("chips").innerHTML = chips.join("");
      logLine("[UI] analiz: " + (j.pdbStatus || ""));
      renderStartPanel(j);
      await loadFuncs();
      await Promise.all([loadSections(), loadModules()]);
      await showDisasm(session.entryVa, true);
      await loadInfo();
      selectFunction(session.entryVa, { noDisasm: true });
    }
  } catch (e) { /* oturum yok — normal başlangıç */ }
});

// inline onclick için
window.simAt = simAt;
window.viewResult = viewResult;
window.downloadResult = downloadResult;
