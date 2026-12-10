// Runs the page's own scripts (cut from page/page.html by page_test.go) under
// Node with the real WebAssembly checker, and reports what they produce. The
// Go test holds every expectation; this file only drives and records.
//
// node pagetest.js WASM_EXEC_JS SCRIPTS_JS PACKED_CHECKER SCREEN_ONLY_JS < input.json > output.json
"use strict";
const fs = require("fs"), path = require("path");
// Every way a script here could make a request, replaced before anything
// loads by one that records the attempt and refuses it.
const network = [];
for (const name of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource"]) {
  globalThis[name] = function (target) { network.push(name + " " + String(target)); throw new Error(name + " is not available to the page"); };
}
require(process.argv[2]);
const page = require(process.argv[3]);
const screenOnly = require(process.argv[5]); // the screen script without the logic script
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const bytes = p => new Uint8Array(fs.readFileSync(p));

// A stand-in for the few document features the screen script uses.
function fakePage() {
  const doc = { byId: {}, activeElement: null, liveWrites: 0 };
  class El {
    constructor(tag, id) {
      this.tagName = tag; this.id = id || ""; this.kids = []; this.className = ""; this.listeners = {};
      this.disabled = false; this.hidden = false; this.checked = false; this.files = []; this.v = "";
      const cls = new Set();
      this.classList = { add: c => cls.add(c), remove: c => cls.delete(c), contains: c => cls.has(c) };
    }
    get textContent() { return this.kids.map(k => typeof k === "string" ? k : k.textContent).join(""); }
    set textContent(t) { this.kids = [String(t)]; }
    get value() { return this.v; }
    set value(t) { this.v = t; if (t === "") this.files = []; }
    append(...n) { this.kids.push(...n); }
    replaceChildren(...n) { this.kids = n; if (this.id === "live") doc.liveWrites++; }
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
    focus() { doc.activeElement = this; }
    all(tag) { return this.kids.flatMap(k => typeof k === "string" ? [] : (k.tagName === tag ? [k] : []).concat(k.all(tag))); }
  }
  doc.getElementById = id => doc.byId[id] || (doc.byId[id] = new El("div", id));
  doc.createElement = tag => new El(tag);
  const win = new El("window");
  win.requestAnimationFrame = f => setImmediate(f);
  win.setTimeout = (f, ms) => setTimeout(f, ms);
  win.DataTransfer = class { constructor() { this.files = []; this.items = { add: f => this.files.push(f) }; } };
  // As page.html starts.
  doc.getElementById("run").disabled = true;
  doc.getElementById("remove-signers").hidden = true;
  doc.getElementById("live").kids = ["Nothing checked yet."];
  doc.getElementById("loading").textContent = "Getting the checker ready…";
  return { doc, win, $: id => doc.getElementById(id) };
}

async function fire(el, type, extra) {
  const e = Object.assign({ type, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } }, extra);
  await Promise.all((el.listeners[type] || []).map(f => f(e)));
  return e;
}

function file(p, name) {
  const b = fs.readFileSync(p);
  return { name: name || path.basename(p), size: b.length, arrayBuffer: async () => Uint8Array.from(b).buffer };
}

// rowsOf reads the what-was-checked list: each row's label element and value
// element, and whether the value is exactly one name box holding only text.
function rowsOf(live) {
  const banner = live.kids.find(k => typeof k === "object" && k.tagName === "div");
  if (!banner) return [];
  const text = el => el.kids.every(k => typeof k === "string");
  return banner.all("dl").flatMap(dl => dl.kids).map(row => {
    const [dt, dd, ...rest] = row.kids;
    const box = dd && dd.kids.length === 1 && typeof dd.kids[0] === "object" ? dd.kids[0] : null;
    return { tag: row.tagName + ">" + (dt && dt.tagName) + "+" + (dd && dd.tagName) + (rest.length ? "+more" : ""), label: dt.textContent, value: dd.textContent,
      dtPlain: text(dt), plain: text(dd), boxed: !!box && box.tagName === "code" && box.className === "name" && text(box) };
  });
}

// outsideBoxes is every text node in the live region that is not inside a name box.
function outsideBoxes(el) {
  if (typeof el === "string") return [el];
  if (el.tagName === "code" && el.className === "name") return [];
  return el.kids.flatMap(outsideBoxes);
}

function snap(f) {
  const live = f.$("live"), lis = f.$("report").all("li");
  return {
    live: live.textContent, liveClass: live.kids[0] && typeof live.kids[0] === "object" ? live.kids[0].className : "",
    rows: rowsOf(live), outside: outsideBoxes(live).filter(t => t !== ""), liveWrites: f.doc.liveWrites,
    lines: lis.length, classes: lis.map(l => l.kids[0].textContent + "=" + l.kids[0].className),
    anchors: f.$("anchors").textContent, note: f.$("note").textContent, dropMessage: f.$("drop-message").textContent,
    button: f.$("run").disabled, removeHidden: f.$("remove-signers").hidden, loading: f.$("loading").textContent,
    exportFile: f.$("export").files.length ? f.$("export").files[0].name : "", signerFiles: f.$("signers").files.length,
    focus: f.doc.activeElement ? f.doc.activeElement.id : "",
  };
}

(async () => {
  const out = { badStart: await page.startChecker("not the checker").then(() => "started", e => "failed: " + e.message) };
  const checker = await page.startChecker(fs.readFileSync(process.argv[4], "utf8"));

  const viewInput = c => ({
    exportName: c.ExportName || path.basename(c.Export), exportSize: 0, exportBytes: bytes(c.Export), rpId: c.RPID, origin: c.Origin,
    signersName: c.Signers === "" ? null : (c.SignersName || path.basename(c.Signers)), signersSize: 0,
    signerBytes: c.Signers === "" ? null : bytes(c.Signers), head: c.Head, strict: c.Strict,
  });
  out.calls = input.calls.map(c => {
    if (c.Export === "") return { raw: checker.verify(42, c.RPID, c.Origin, null, c.Head, c.Strict) };
    const vi = viewInput(c);
    if (c.Answer === undefined) {
      return { raw: checker.verify(vi.exportBytes, c.RPID, c.Origin, vi.signerBytes, c.Head, c.Strict), view: page.checkView(checker, vi) };
    }
    let args = null;
    const b64 = x => x instanceof Uint8Array ? Buffer.from(x).toString("base64") : x;
    const spy = c.Answer === "missing" ? null : { clip: checker.clip, verify: (...a) => {
      args = a.map(b64);
      if (c.Answer === "throw") throw new Error("Go program has already exited");
      return c.Answer;
    } };
    return { view: page.checkView(spy, vi), args };
  });
  out.clip = input.clip.map(s => checker.clip(s));

  // The screen, driven the way a person would.
  const ex = input.examples, limits = { maxExport: 1 << 20, maxSigners: 1 << 20 };
  const fill = (f, exportPath, signers, head, strict) => {
    f.$("export").files = [file(exportPath)];
    f.$("signers").files = signers ? [file(ex.signers)] : [];
    f.$("rp-id").value = "forelead.example"; f.$("origin").value = "https://forelead.example";
    f.$("head").value = head ? ex.head : ""; f.$("strict").checked = strict;
  };
  const s = {};
  const newPage = l => { const f = fakePage(); const ui = page.makePage(f.doc, f.win, l || limits); return { f, ui }; };
  const newPageNoUI = () => ({ f: fakePage() });

  let { f, ui } = newPage();
  s.beforeReady = snap(f);
  ui.ready(checker);
  s.ready = snap(f);
  fill(f, ex.export, true, true, true);
  await fire(f.$("form"), "submit");
  s.pass = snap(f);
  await fire(f.$("form"), "input");
  s.afterInput = snap(f);
  await fire(f.$("form"), "input");
  s.afterInputAgain = snap(f);
  fill(f, ex.broken, true, true, true);
  await fire(f.$("form"), "submit");
  s.fail = snap(f);
  await fire(f.$("form"), "change");
  s.afterChange = snap(f);
  fill(f, ex.export, false, false, false);
  await fire(f.$("form"), "submit");
  s.open = snap(f);
  s.dropTwo = await fire(f.win, "drop", { dataTransfer: { files: [file(ex.broken), file(ex.signers)] } }).then(e => Object.assign(snap(f), { prevented: e.defaultPrevented }));
  s.dropOne = await fire(f.win, "drop", { dataTransfer: { files: [file(ex.broken, "dropped.json")] } }).then(e => Object.assign(snap(f), { prevented: e.defaultPrevented }));
  s.dragover = { prevented: (await fire(f.win, "dragover")).defaultPrevented };

  // Signer list chosen, then removed.
  fill(f, ex.export, true, true, true);
  await fire(f.$("form"), "change");
  s.signersChosen = snap(f);
  await fire(f.$("form"), "submit");
  await fire(f.$("remove-signers"), "click");
  s.signersRemoved = snap(f);

  // A late result: an input changes while the file is still being read.
  let release;
  const slow = file(ex.export);
  slow.arrayBuffer = () => new Promise(r => { release = () => r(Uint8Array.from(fs.readFileSync(ex.export)).buffer); });
  fill(f, ex.export, true, true, true);
  f.$("export").files = [slow];
  const pending = fire(f.$("form"), "submit");
  await new Promise(r => setImmediate(r));
  s.pending = snap(f);
  await fire(f.$("form"), "input");
  release();
  await pending;
  s.late = snap(f);

  // Over the size limit: refused before reading.
  ({ f, ui } = newPage({ maxExport: 100, maxSigners: 100 }));
  let verified = 0;
  ui.ready({ clip: checker.clip, verify: (...a) => { verified++; return checker.verify(...a); } });
  fill(f, ex.export, false, false, false);
  await fire(f.$("form"), "submit");
  s.tooLarge = Object.assign(snap(f), { verified });

  // The checker did not start: the reason stays, typing does not hide it.
  ({ f, ui } = newPage());
  ui.failed(new TypeError("Failed to fetch"));
  s.startFailed = snap(f);
  await fire(f.$("form"), "input");
  s.startFailedAfterInput = snap(f);

  // Names that try to read as the page's own words.
  for (const [i, n] of input.forged.entries()) {
    ({ f, ui } = newPage());
    ui.ready(checker);
    fill(f, ex.export, true, true, false);
    f.$("export").files = [file(ex.export, n[0])];
    f.$("signers").files = [file(ex.signers, n[1])];
    await fire(f.$("form"), "submit");
    s["forged" + i] = snap(f);
  }

  // boot, as the page's start-up script calls it.
  ({ f } = newPageNoUI());
  f.$("checker").textContent = fs.readFileSync(process.argv[4], "utf8");
  await page.boot(f.doc, f.win, limits);
  s.booted = snap(f);
  fill(f, ex.export, true, true, true);
  await fire(f.$("form"), "submit");
  s.bootedCheck = snap(f);
  ({ f } = newPageNoUI());
  f.$("checker").textContent = "not the checker";
  await page.boot(f.doc, f.win, limits);
  s.bootFailed = snap(f);

  // The browser puts a chosen signer list back (Back) with no change event.
  ({ f, ui } = newPage());
  ui.ready(checker);
  fill(f, ex.export, true, true, true);
  await fire(f.win, "pageshow", { persisted: false });
  s.restored = snap(f);
  await fire(f.$("form"), "submit");
  await fire(f.win, "pageshow", { persisted: true });
  s.shownAgain = snap(f);

  // The logic script did not load.
  const g = fakePage();
  screenOnly.makePage(g.doc, g.win, limits).ready(checker);
  fill(g, ex.export, true, true, true);
  await fire(g.$("form"), "submit");
  s.damaged = snap(g);

  // A change bundle on the screen, with the list that names its instance key.
  ({ f, ui } = newPage());
  ui.ready(checker);
  fill(f, ex.change, false, false, true);
  f.$("signers").files = [file(ex.signersV2)];
  await fire(f.$("form"), "submit");
  s.change = snap(f);

  // A NOT PROVED line on the screen: drawn as open, and the banner is not a pass.
  ({ f, ui } = newPage());
  ui.ready({ clip: checker.clip, verify: () => ({ passed: true, fail: 0, notProved: 1, notAnchored: 0, result: "RESULT: stand-in", changeBundle: false,
    lines: [{ group: "signatures", status: "PASS", text: "a" }, { group: "signatures", status: "NOT PROVED", text: "b" }] }) });
  fill(f, ex.export, false, false, false);
  await fire(f.$("form"), "submit");
  s.notProved = snap(f);

  out.screen = s;
  out.network = network;
  fs.writeSync(1, JSON.stringify(out));
  process.exit(0);
})().catch(err => { console.error(err); process.exit(1); });
