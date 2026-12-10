// Runs the page's checkView (cut from page/page.html by page_heads_test.go)
// under Node with the real WebAssembly checker, for end-of-the-trail fields
// that hold one head or a list of saved heads. The Go test holds every
// expectation; this file only drives and records.
//
// node pageheads.js WASM_EXEC_JS SCRIPTS_JS PACKED_CHECKER < input.json > output.json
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
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const bytes = p => new Uint8Array(fs.readFileSync(p));

(async () => {
  const checker = await page.startChecker(fs.readFileSync(process.argv[4], "utf8"));
  const calls = input.map(c => {
    const signerBytes = c.Signers === "" ? null : bytes(c.Signers);
    const view = page.checkView(checker, {
      exportName: path.basename(c.Export), exportSize: 0, exportBytes: bytes(c.Export), rpId: c.RPID, origin: c.Origin,
      signersName: c.Signers === "" ? null : path.basename(c.Signers), signersSize: 0, signerBytes, head: c.Head, strict: c.Strict,
    });
    return { raw: checker.verify(bytes(c.Export), c.RPID, c.Origin, signerBytes, c.Head, c.Strict), view };
  });
  fs.writeSync(1, JSON.stringify({ calls, network }));
  process.exit(0);
})().catch(err => { console.error(err); process.exit(1); });
