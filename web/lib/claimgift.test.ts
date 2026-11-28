// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// scripts/claim-gift.mjs, the way to a gift and its letter without unimap, run as a recipient would
// against a fake Esplora on localhost: the sweep takes every coin in one transaction (dust left, a
// fee that leaves too little refused), and a letter locked with a password (只给收信人) opens with it.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { hex } from "@scure/base";

import { encryptLetter } from "./capsule.ts";
import { b64url, buildReveal, describeTx, encodeContent, giftTaproot, letterScript, packTimelock, splitKey, xonlyOf, type Timelock } from "./gift.ts";

const SCRIPT = fileURLToPath(new URL("../scripts/claim-gift.mjs", import.meta.url));
const TO = "tb1pqxuqm6tl9ahdr6pu00w67cj3ynt7c65rkct9un6q2y9tueenhzwqqx4cd7";
const H = 271_000;

/** A fake Esplora: the tip, an address's coins and transactions, and raw transactions by txid. */
async function fakeEsplora(state: { utxos: Record<string, unknown[]>; txs: Record<string, unknown[]>; raw: Record<string, string> }) {
  const server = createServer((req, res) => {
    const url = req.url ?? "";
    if (url === "/blocks/tip/height") return res.writeHead(200).end(String(H));
    let m = url.match(/^\/address\/(\w+)\/(utxo|txs)$/);
    if (m) return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify((m[2] === "utxo" ? state.utxos : state.txs)[m[1]] ?? []));
    m = url.match(/^\/tx\/([0-9a-f]{64})\/hex$/);
    if (m && state.raw[m[1]]) return res.writeHead(200).end(state.raw[m[1]]);
    res.writeHead(404).end("not found");
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address() as { port: number };
  return { base: `http://127.0.0.1:${port}`, close: () => new Promise<void>((ok) => server.close(() => ok())) };
}

/** The script, run in a directory of its own (a letter's photo is written to letter.jpg there). */
const run = (args: string[]) =>
  new Promise<{ code: number; out: string; err: string }>((ok) => {
    const cwd = mkdtempSync(join(tmpdir(), "claim-gift-"));
    const at = (flag: string) => args.includes(flag) ? args[args.indexOf(flag)+1] : undefined;
    const request = { card: args[0], action: args.includes("--letter") ? "letter" : args.includes("--refund") ? "refund" : "claim", destination: at("--to"), esplora: at("--esplora"), feeRate: at("--fee-rate"), key: at("--key"), password: at("--password"), serverHalf: at("--server-half") };
    const child = execFile(process.execPath, [SCRIPT, "--request-stdin"], { cwd }, (e, out, err) => (rmSync(cwd, { recursive: true, force: true }), ok({ code: e ? Number(e.code ?? 1) : 0, out, err })));
    child.stdin!.end(JSON.stringify(request));
  });

const giftKey = new Uint8Array(32).fill(3);
const keys = { height: H, recipient: xonlyOf(giftKey), sender: null, refund: false };
const card = (o: Partial<Timelock> = {}): Timelock => ({
  v: 1, net: "signet", c: "abc", to: "小满", h: H, a: 100_000, r: false, rk: hex.encode(xonlyOf(giftKey)), sk: null, gk: hex.encode(giftKey),
  b: "A".repeat(43), d: 1, s: "tb1q", t: null, ct: null, ...o,
});

test("claim-gift.mjs sweeps every coin in one transaction, leaves dust, and refuses a fee that leaves too little", async () => {
  const address = giftTaproot(keys).address!;
  const e = await fakeEsplora({
    utxos: { [address]: [{ txid: "22".repeat(32), vout: 0, value: 100_000 }, { txid: "44".repeat(32), vout: 3, value: 150 }, { txid: "33".repeat(32), vout: 1, value: 20_000 }] },
    txs: {},
    raw: {},
  });
  try {
    const packed = packTimelock(card());
    const r = await run([packed, "--to", TO, "--esplora", e.base, "--fee-rate", "2", "--dry-run"]);
    assert.equal(r.code, 0, r.err);
    const tx = describeTx(r.out.trim());
    assert.deepEqual(tx.inputs.map((i) => i.txid), ["22".repeat(32), "33".repeat(32)]); // the 150-sat coin costs more than it holds
    assert.equal(tx.outputs.length, 1);
    assert.equal(tx.outputs[0].address, TO);
    assert.equal(tx.outputs[0].value, 120_000 - Math.ceil((43 + 11 + 2 * 85) * 2));
    assert.match(r.err, /leaving 1 coin/);
    // A fee rate that would eat the gift: refused, nothing printed to send.
    const high = await run([packed, "--to", TO, "--esplora", e.base, "--fee-rate", "700", "--dry-run"]);
    assert.equal(high.code, 1);
    assert.match(high.err, /at most 50/);
    assert.equal(high.out, "");
    assert.equal((await run([packed, "--to", TO, "--esplora", e.base, "--fee-rate", "-1", "--dry-run"])).code, 1);
  } finally {
    await e.close();
  }
});

test("claim-gift.mjs reads a letter locked with a password (只给收信人), and only with it", async () => {
  const pw = "小满生日那天下着雨";
  const photo = new Uint8Array([0xff, 0xd8, 0xff, 1, 2, 3]);
  const sealed = await encryptLetter("只给你看。", photo, pw);
  const bytes = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const { server, recipient } = splitKey(b64url.decode(sealed.key));
  const body = encodeContent({ net: "signet", h: H, round: 1, tlock: "-----BEGIN AGE ENCRYPTED FILE-----x", fingerprint: sealed.fingerprint, letter: bytes(sealed.ciphertext), photo: bytes(sealed.photo!) });
  const secret = new Uint8Array(32).fill(5);
  const reveal = buildReveal({ secret, envelope: letterScript(xonlyOf(secret), body, { opens: H }), commit: { txid: "aa".repeat(32), vout: 0, value: 101_000 }, giftAddress: giftTaproot(keys).address!, giftSats: 100_000 });
  const e = await fakeEsplora({ utxos: {}, txs: {}, raw: { [reveal.txid]: reveal.hex } });
  try {
    const packed = packTimelock(card({ t: reveal.txid, b: b64url.encode(recipient), pw: 1 }));
    const args = [packed, "--letter", "--server-half", b64url.encode(server), "--esplora", e.base];
    const r = await run([...args, "--password", pw]);
    assert.equal(r.code, 0, r.err);
    assert.equal(r.out.trim(), "只给你看。");
    const wrong = await run([...args, "--password", "not the password"]);
    assert.equal(wrong.code, 1);
    assert.match(wrong.err, /wrong password/);
    assert.match((await run(args)).err, /--password/);
  } finally {
    await e.close();
  }
});
