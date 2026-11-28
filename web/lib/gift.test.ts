// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from "node:assert/strict";
import { test } from "node:test";

import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hex } from "@scure/base";
import * as btc from "@scure/btc-signer";

import { commitInputs } from "./gift.ts";
import {
  buildReveal,
  bumpReveal,
  bumpRate,
  revealBudget,
  REVEAL_SEQUENCE,
  clampFeeRate,
  buildSweep,
  commitTaproot,
  decodeContent,
  describeTx,
  encodeContent,
  feeAddressAt,
  feeAddressOk,
  giftLeaves,
  giftLine,
  giftTaproot,
  inscriptionScript,
  isTestAddress,
  joinKey,
  lockLeaf,
  MAX_FEE_RATE,
  NUMS,
  packTimelock,
  parseInscription,
  parseXonly,
  REFUND_BLOCKS,
  revealFee,
  sameScript,
  splitKey,
  sweepPsbt,
  timelockAddress,
  timelockFromHash,
  unpackTimelock,
  xonlyOf,
  amountProblem,
  bodyBytes,
  COMMIT_VBYTES,
  checkCommit,
  commitPsbt,
  commitVbytes,
  finishCommit,
  outputVbytes,
  P2TR_OUTPUT_VBYTES,
  P2WPKH_OUTPUT_VBYTES,
  envelopeLength,
  HEADER_BYTES,
  inscriptionVbytes,
  letterLine,
  revealVbytes,
  CONTENT_TYPE,
  LEGACY_CONTENT_TYPE,
  capsuleContent,
  cborDecode,
  cborEncode,
  delegateBytes,
  delegateId,
  envelopeSvg,
  inscriptionProblem,
  letterMetadata,
  letterScript,
  metadataLength,
  SVG_TYPE,
  type Cbor,
  type Face,
  type Timelock,
  b64url,
  finishSweep,
  giftHolder,
  giftSecret,
  keyMatchesAddress,
  lockGiftKey,
  walletGiftKey,
  alreadySent,
  BroadcastRefused,
  dustOf,
  plainCoins,
  sendOnce,
  sweepFee,
  sweepPlan,
  REFUND_SPANS,
  timelockSpans,
} from "./gift.ts";
import { SECRET_LOCK_BYTES, WrongPassword } from "./capsule.ts";
import { derivePrivate, mnemonicFromEntropy, mnemonicToSeed } from "./newwallet.ts";

// The same vectors as tests/test_gift.py: the recipient's secret is 0x01 * 32, the sender's 0x02 * 32.
const R_SECRET = new Uint8Array(32).fill(1), S_SECRET = new Uint8Array(32).fill(2);
const RECIPIENT = xonlyOf(R_SECRET), SENDER = xonlyOf(S_SECRET);
const H = 900_000;
const WITH_REFUND = "tb1pgreg42agpy0ag3lf275wvlms95c7kju5gktypleeg060cgf6l0vsyjap3c";
const NO_REFUND = "tb1pqxuqm6tl9ahdr6pu00w67cj3ynt7c65rkct9un6q2y9tueenhzwqqx4cd7";
const keys = { height: H, recipient: RECIPIENT, sender: SENDER, refund: true };

test("an explorer's fee estimate is clamped: at least 1, never more than MAX_FEE_RATE sats/vB", () => {
  assert.equal(clampFeeRate(1.2), 2);
  assert.equal(clampFeeRate(0), 1);
  assert.equal(clampFeeRate(undefined), 1);
  assert.equal(clampFeeRate(NaN), 1);
  assert.equal(clampFeeRate(10_000), MAX_FEE_RATE); // a wrong, hijacked or malicious explorer can't spend the wallet on fees
  assert.equal(MAX_FEE_RATE, 50);
});

test("the internal key is BIP-341's NUMS point", () => {
  assert.equal(hex.encode(NUMS), "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");
});

test("leaf scripts: CLTV at H for the recipient, at H + 52560 for the refund", () => {
  assert.equal(hex.encode(RECIPIENT), "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f");
  assert.equal(hex.encode(lockLeaf(H, RECIPIENT)), "03a0bb0db17520" + hex.encode(RECIPIENT) + "ac");
  const [one, two] = giftLeaves(keys);
  assert.deepEqual(one, lockLeaf(H, RECIPIENT));
  assert.equal(hex.encode(two), "03f0880eb17520" + hex.encode(SENDER) + "ac");
  assert.equal(H + REFUND_BLOCKS, 0x0e88f0);
});

test("same keys and H give the same address, the one api/gift.py builds", () => {
  assert.equal(giftTaproot(keys).address, WITH_REFUND);
  assert.equal(giftTaproot({ ...keys }).address, WITH_REFUND);
  assert.notEqual(giftTaproot({ ...keys, height: H + 1 }).address, WITH_REFUND);
  assert.notEqual(giftTaproot({ ...keys, recipient: SENDER, sender: RECIPIENT }).address, WITH_REFUND);
});

test("with the refund off there is one leaf", () => {
  const off = { ...keys, refund: false, sender: null };
  assert.equal(giftLeaves(off).length, 1);
  const t = giftTaproot(off);
  assert.equal(t.address, NO_REFUND);
  assert.equal(t.tapLeafScript?.length, 1);
  assert.equal(giftTaproot(keys).tapLeafScript?.length, 2);
  assert.throws(() => giftLeaves({ ...keys, sender: null }));
});

test("amounts: tiers and custom from 50,000", () => {
  assert.equal(amountProblem(50_000, 1_000_000), null);
  assert.equal(amountProblem(49_999, 1_000_000), "min");
  assert.equal(amountProblem(1_000_001, 1_000_000), "max");
  assert.equal(amountProblem(60_000.5, 1_000_000), "whole");
});

test("keys: x-only, compressed, rejected", () => {
  assert.deepEqual(parseXonly(hex.encode(RECIPIENT)), RECIPIENT);
  assert.deepEqual(parseXonly("03" + hex.encode(RECIPIENT).toUpperCase()), RECIPIENT);
  assert.equal(parseXonly("00".repeat(32)), null);
  assert.equal(parseXonly("xyz"), null);
  assert.ok(isTestAddress(WITH_REFUND));
  assert.ok(!isTestAddress("bc1pxnjyjj0cxauyt5hhmu29qg3yqa2pljnnqtpnjuelzgwqn6f64tnq8rtqhp"));
});

test("one script on mainnet and on a test network: the sign-in address pays an unsigned letter's commit", () => {
  const key = RECIPIENT;
  const main = btc.p2tr(key, undefined, btc.NETWORK).address!, test_ = btc.p2tr(key, undefined, btc.TEST_NETWORK).address!;
  assert.ok(sameScript(main, test_));
  assert.ok(sameScript(main.toUpperCase(), main));
  assert.ok(sameScript(btc.p2wpkh(secp256k1.getPublicKey(new Uint8Array(32).fill(3)), btc.NETWORK).address!, btc.p2wpkh(secp256k1.getPublicKey(new Uint8Array(32).fill(3)), btc.TEST_NETWORK).address!));
  assert.ok(sameScript(btc.p2sh(btc.p2wpkh(secp256k1.getPublicKey(new Uint8Array(32).fill(3)))).address!, btc.p2sh(btc.p2wpkh(secp256k1.getPublicKey(new Uint8Array(32).fill(3)), btc.TEST_NETWORK), btc.TEST_NETWORK).address!));
  assert.ok(!sameScript(main, WITH_REFUND)); // another key
  assert.ok(!sameScript(main, btc.p2tr(SENDER, undefined, btc.TEST_NETWORK).address!));
  assert.ok(!sameScript(main, "not an address"));
});

test("the backup key splits in two, and only both open it", () => {
  const k = crypto.getRandomValues(new Uint8Array(32));
  const { server, recipient } = splitKey(k);
  assert.deepEqual(joinKey(server, recipient), k);
  assert.notDeepEqual(server, k);
  assert.notDeepEqual(recipient, k);
});

test("the gift line matches api/gift.py", () => {
  assert.equal(giftLine({ sats: 100000, address: WITH_REFUND, height: H, network: "signet" }), `gift: 100000 sats to ${WITH_REFUND} unlocking at block 900000 on signet`);
});

test("an inscribed letter's line matches api/gift.py", () => {
  assert.equal(letterLine({ network: "signet", drand_round: 12_345_678 }), "inscribed: on signet, key timelocked to drand round 12345678");
});

const DELEGATE = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fi0";
const REVERSED = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";

test("the reveal's vsize is worked out byte for byte, before anything is built", () => {
  const secret = new Uint8Array(32).fill(9);
  // Body sizes either side of each push and CBOR boundary, for both faces (the SVG at 6 and 7 digits).
  for (const face of [{ opens: H }, { opens: 1_234_567 }, { delegate: DELEGATE }, { delegate: DELEGATE.replace(/i0$/, "i300") }] as Face[]) {
    for (const n of [1, 23, 24, 75, 76, 255, 256, 470, 471, 520, 521, 899, 2_800, 30_801, 52_801, 65_535, 65_536]) {
      const body = new Uint8Array(n).fill(0x5a);
      assert.equal(metadataLength(n), letterMetadata(body).length, `metadata for ${n}`);
      const envelope = letterScript(xonlyOf(secret), body, face);
      assert.equal(envelopeLength(n, face), envelope.length, `envelope for ${n}`);
      const reveal = buildReveal({ secret, envelope, giftAddress: NO_REFUND, giftSats: 546, commit: { txid: "11".repeat(32), vout: 0, value: 1_000_000 } });
      assert.equal(revealVbytes(n, face), reveal.vsize, `reveal for ${n}`);
    }
  }
  // The witness weighs a quarter: 4,000 more bytes of letter are about 1,000 vbytes.
  const svg = { opens: H };
  assert.ok(Math.abs(revealVbytes(bodyBytes(4_000, 0), svg) - revealVbytes(bodyBytes(0, 0), svg) - 1_000) < 30);
  assert.equal(inscriptionVbytes(100, 0, svg), COMMIT_VBYTES + revealVbytes(HEADER_BYTES + 28 + 100, svg, P2TR_OUTPUT_VBYTES));
  assert.equal(inscriptionVbytes(100, 25_000, svg) - inscriptionVbytes(100, 0, svg), revealVbytes(HEADER_BYTES + 128 + 25_028, svg, P2TR_OUTPUT_VBYTES) - revealVbytes(HEADER_BYTES + 128, svg, P2TR_OUTPUT_VBYTES));
  // 只给收信人: the password's header and tag in the letter (48), its iv and tag in the photo (28).
  assert.equal(bodyBytes(100, 0, true), bodyBytes(100, 0) + 48);
  assert.equal(bodyBytes(100, 25_000, true), bodyBytes(100, 25_000) + 48 + 28);
  assert.equal(inscriptionVbytes(100, 0, svg, 0, true), COMMIT_VBYTES + revealVbytes(HEADER_BYTES + 28 + 100 + 48, svg, P2TR_OUTPUT_VBYTES));
  assert.equal(inscriptionVbytes(100, 25_000, svg, 0, true), COMMIT_VBYTES + revealVbytes(HEADER_BYTES + 28 + 100 + 48 + 28 + 25_000 + 28, svg, P2TR_OUTPUT_VBYTES));
  assert.equal(inscriptionVbytes(100, 0, { opens: H }, P2TR_OUTPUT_VBYTES, true) - inscriptionVbytes(100, 0, { opens: H }, 0, true), 43);
  // The fallback SVG is its bytes / 4 more than the delegate: ~165 vB.
  const more = inscriptionVbytes(300, 0, svg) - inscriptionVbytes(300, 0, { delegate: DELEGATE });
  assert.ok(more > 150 && more < 180, String(more));
});

test("the commit's vsize, with and without the service fee's output, byte for byte once signed", () => {
  // The wallet: P2WPKH, the larger input, as COMMIT_VBYTES counts it; change P2TR.
  const secret = new Uint8Array(32).fill(8), pub = secp256k1.getPublicKey(secret, true);
  const wallet = btc.p2wpkh(pub, btc.TEST_NETWORK);
  const coin = { txid: "cc".repeat(32), vout: 0, value: 500_000, address: wallet.address!, publicKey: hex.encode(pub) };
  const wpkhFee = btc.p2wpkh(secp256k1.getPublicKey(new Uint8Array(32).fill(6), true), btc.TEST_NETWORK).address!;
  for (const [service, extra] of [[null, 0], [{ address: NO_REFUND, sats: 2000 }, P2TR_OUTPUT_VBYTES], [{ address: wpkhFee, sats: 2000 }, P2WPKH_OUTPUT_VBYTES]] as const) {
    assert.equal(service ? outputVbytes(service.address) : 0, extra);
    const p = commitPsbt({ utxos: [coin], commitAddress: WITH_REFUND, amount: 30_000, change: NO_REFUND, feeRate: 1, service });
    const tx = btc.Transaction.fromPSBT(Uint8Array.from(atob(p.psbt), (c) => c.charCodeAt(0)));
    tx.sign(secret);
    const signed = finishCommit(btoa(String.fromCharCode(...tx.toPSBT())));
    const d = describeTx(signed.hex), vsize = btc.Transaction.fromRaw(hex.decode(signed.hex)).vsize;
    assert.equal(vsize, commitVbytes(extra), `commit with ${service?.address ?? "no fee"}`);
    assert.equal(p.fee, commitVbytes(extra)); // at 1 sat/vB the network fee is its vsize
    // [inscription funding, service fee, change]: the wallet confirms all of it at once.
    assert.deepEqual(d.outputs.map((o) => o.address), service ? [WITH_REFUND, service.address, NO_REFUND] : [WITH_REFUND, NO_REFUND]);
    assert.equal(d.outputs[0].value, 30_000);
    if (service) assert.equal(d.outputs[1].value, 2000);
    assert.equal(d.outputs.reduce((n, o) => n + o.value, 0) + p.fee, coin.value);
  }
  assert.equal(commitVbytes(0), COMMIT_VBYTES);
  assert.equal(inscriptionVbytes(100, 0, { opens: H }, P2TR_OUTPUT_VBYTES) - inscriptionVbytes(100, 0, { opens: H }), 43);
  assert.throws(() => commitPsbt({ utxos: [{ ...coin, value: 32_000 }], commitAddress: WITH_REFUND, amount: 30_000, change: NO_REFUND, feeRate: 1, service: { address: NO_REFUND, sats: 2000 } }), /not enough coins/);
});

test("before signing, the commit is checked against the plan: another fee, address or output refuses it (F1)", () => {
  const secret = new Uint8Array(32).fill(8), pub = secp256k1.getPublicKey(secret, true);
  const wallet = btc.p2wpkh(pub, btc.TEST_NETWORK);
  const coin = { txid: "cc".repeat(32), vout: 0, value: 500_000, address: wallet.address!, publicKey: hex.encode(pub) };
  const service = { address: NO_REFUND, sats: 2000 };
  const want = { commitAddress: WITH_REFUND, amount: 30_000, change: wallet.address!, service };
  const p = commitPsbt({ utxos: [coin], feeRate: 3, ...want });
  assert.deepEqual(checkCommit(p.psbt, { ...want, fee: p.fee }), { fee: p.fee, change: coin.value - 32_000 - p.fee });
  // A fee the user didn't see, the fee to another address, more or less to the inscription, change elsewhere.
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee, service: { ...service, sats: 1000 } }), /output 1 pays 2000/);
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee, service: { ...service, address: WITH_REFUND } }), /output 1 pays/);
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee, service: null }), /3 outputs, expected 1 or 2/);
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee, amount: 29_000 }), /output 0 pays 30000/);
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee, change: NO_REFUND }), /change goes to/);
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee - 1 }), /network fee/);
  // Change under the dust line went to the fee: allowed, up to that much.
  const tight = commitPsbt({ utxos: [{ ...coin, value: 32_000 + commitVbytes(P2TR_OUTPUT_VBYTES) + 100 }], feeRate: 1, ...want });
  assert.equal(checkCommit(tight.psbt, { ...want, fee: tight.fee }).change, 0);
  // No service fee: two outputs.
  const free = commitPsbt({ utxos: [coin], feeRate: 1, ...want, service: null });
  assert.equal(checkCommit(free.psbt, { ...want, service: null, fee: free.fee }).fee, free.fee);
  assert.throws(() => checkCommit(free.psbt, { ...want, fee: free.fee }), /output 1 pays/);
});

test("the commit's change: under its script's dust line it goes to the fee (P2SH's is 540, not 330)", () => {
  assert.deepEqual([NO_REFUND, "2N3oefVeg6stiTb5Kh3ozCSkaqmx91FDbsm", "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", "nonsense"].map(dustOf), [330, 540, 546, 546]);
  const secret = new Uint8Array(32).fill(8), pub = secp256k1.getPublicKey(secret, true);
  const wallet = btc.p2wpkh(pub, btc.TEST_NETWORK);
  assert.equal(dustOf(wallet.address!), 294);
  const p2sh = btc.p2sh(btc.p2wpkh(pub, btc.TEST_NETWORK), btc.TEST_NETWORK).address!; // Xverse's payment address
  const coin = { txid: "cc".repeat(32), vout: 0, value: 0, address: wallet.address!, publicKey: hex.encode(pub) };
  const fee = commitVbytes(0); // at 1 sat/vB
  for (const [change, left, kept] of [[NO_REFUND, 400, true], [p2sh, 400, false], [p2sh, 540, true]] as const) {
    const p = commitPsbt({ utxos: [{ ...coin, value: 30_000 + fee + left }], commitAddress: WITH_REFUND, amount: 30_000, change, feeRate: 1 });
    const outs = btc.Transaction.fromPSBT(Uint8Array.from(atob(p.psbt), (c) => c.charCodeAt(0))).outputsLength;
    assert.equal(outs, kept ? 2 : 1, `${left} sats of change to ${change}`);
  }
});

test("paying: small coins (likely inscriptions or runes) are left alone, on every network", () => {
  const coins = [{ value: 546 }, { value: 1_000 }, { value: 1_001 }, { value: 330 }, { value: 250_000 }];
  assert.deepEqual(plainCoins(coins), [{ value: 1_001 }, { value: 250_000 }]);
});

test("a broadcast whose answer was lost: sent again, the network having it already is a success", async () => {
  for (const why of [
    'sendrawtransaction RPC error: {"code":-27,"message":"Transaction already in block chain"}',
    "txn-already-in-mempool",
    "txn-already-known",
    "txn-same-nonwitness-data-in-mempool",
    "Transaction outputs already in utxo set",
  ])
    assert.ok(alreadySent(why), why);
  assert.ok(!alreadySent("bad-txns-inputs-missingorspent"));
  assert.ok(!alreadySent("min relay fee not met"));
  const tx = { hex: "00", txid: "ab".repeat(32) };
  const chain = (refuse: string | null, known: boolean | null) => ({
    sent: 0,
    async broadcast(this: { sent: number }) {
      this.sent++;
      if (refuse) throw new Error(refuse);
      return tx.txid;
    },
    txHex: async () => {
      if (known) return "00";
      throw new Error(known === false ? "404 Transaction not found" : "502 bad gateway");
    },
  });
  assert.equal(await sendOnce(chain(null, null), tx), "sent");
  assert.equal(await sendOnce(chain("txn-already-in-mempool", null), tx), "known");
  // Refused for spent inputs, yet the explorer has it: it went out the first time (the reveal, signed again, or a mined commit).
  assert.equal(await sendOnce(chain("bad-txns-inputs-missingorspent", true), tx), "known");
  // Refused, and the explorer doesn't know it: its coins went elsewhere, so it may be made anew.
  const stale = await sendOnce(chain("bad-txns-inputs-missingorspent", false), tx).catch((e) => e);
  assert.ok(stale instanceof BroadcastRefused && stale.stale);
  // The explorer can't say: refused, but never taken as gone.
  const unsure = await sendOnce(chain("bad-txns-inputs-missingorspent", null), tx).catch((e) => e);
  assert.ok(unsure instanceof BroadcastRefused && !unsure.stale);
  const other = await sendOnce(chain("min relay fee not met", false), tx).catch((e) => e);
  assert.ok(other instanceof BroadcastRefused && !other.stale && /min relay fee/.test(other.message));
});

test("a reveal signed again has its txid but not its bytes: the one kept as signed is what goes out again", () => {
  const secret = new Uint8Array(32).fill(5), envelope = inscriptionScript(xonlyOf(secret), CONTENT_TYPE, new Uint8Array([1, 2, 3]));
  const commit = { txid: "dd".repeat(32), vout: 0, value: 120_000 };
  const a = buildReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000 });
  const b = buildReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000 });
  assert.equal(a.txid, b.txid);
  assert.notEqual(a.hex, b.hex); // a node holding a refuses b: txn-same-nonwitness-data-in-mempool
});

test("CBOR: what the metadata needs, round trip, and the bytes api/gift.py writes", () => {
  const meta = letterMetadata(new Uint8Array([1, 2, 3]));
  // {"t": "application/x-unimap-capsule", "v": 1, "b": h'010203'}
  assert.equal(hex.encode(meta), "a3" + "6174" + "781c" + hex.encode(new TextEncoder().encode(CONTENT_TYPE)) + "6176" + "01" + "6162" + "43010203");
  for (const v of [0, 23, 24, 255, 256, 65_535, 65_536, 4_294_967_295, "", "封", new Uint8Array(0), new Uint8Array(300).fill(7), [1, "a", [new Uint8Array([9])]], { a: 1, b: { c: "d" } }] as Cbor[])
    assert.deepEqual(cborDecode(cborEncode(v)), v);
  assert.equal(hex.encode(cborEncode(500)), "1901f4");
  assert.equal(hex.encode(cborEncode(new Uint8Array(70_000))).slice(0, 10), "5a00011170");
  assert.throws(() => cborDecode(new Uint8Array([0x43, 1, 2]))); // cut short
  assert.throws(() => cborDecode(new Uint8Array([0x01, 0x01]))); // bytes after it
  assert.throws(() => cborDecode(new Uint8Array([0x5f, 0xff]))); // indefinite length: not here
  assert.throws(() => cborEncode(-1));
});

test("the delegate id as ord serializes it: txid reversed, index little-endian with trailing zeros dropped", () => {
  // ord's docs: 000102…1fi0 is the 32 bytes 1f1e…00, nothing after them.
  assert.equal(hex.encode(delegateBytes(DELEGATE)), REVERSED);
  assert.equal(hex.encode(delegateBytes(DELEGATE.replace(/i0$/, "i255"))), REVERSED + "ff");
  assert.equal(hex.encode(delegateBytes(DELEGATE.replace(/i0$/, "i256"))), REVERSED + "0001");
  assert.equal(hex.encode(delegateBytes(DELEGATE.replace(/i0$/, "i16777216"))), REVERSED + "00000001");
  for (const i of [0, 1, 255, 256, 65_536, 4_294_967_295]) assert.equal(delegateId(delegateBytes(DELEGATE.replace(/i0$/, `i${i}`))), DELEGATE.replace(/i0$/, `i${i}`));
  assert.throws(() => delegateBytes("xyz"));
  assert.equal(delegateId(new Uint8Array(31)), null);
});

test("the fallback envelope: under a kilobyte, the block and nothing else, the bytes api/gift.py writes", () => {
  const svg = envelopeSvg(H);
  assert.ok(svg.length < 1_000);
  const text = new TextDecoder().decode(svg);
  assert.match(text, /^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"[^]*Opens at block 900000<\/text><\/svg>$/);
  assert.equal(hex.encode(sha256(svg)), "530dd86f7f3371473667ca920626a95f89e77ff8f1df85a5dde013a02fb44784");
  // Whole envelopes, as tests/test_gift.py builds and parses them.
  const key = new Uint8Array(32).fill(7), body = new Uint8Array(600).fill(0x5a);
  assert.equal(hex.encode(sha256(letterScript(key, body, { opens: H }, LEGACY_CONTENT_TYPE))), "52c6f4daf161a48e34cc4d0827739a2cb1594b8569962140edc35cf91aef1bef");
  assert.equal(hex.encode(sha256(letterScript(key, body, { delegate: DELEGATE.replace(/i0$/, "i300") }, LEGACY_CONTENT_TYPE))), "f659c8e49c6f70a9ffaa50cf4b8a5f73b176ea225a2b3f0d76b7dfd107ddb00e");
  // Under manent's name since 2026-11-09.
  assert.equal(hex.encode(sha256(letterScript(key, body, { opens: H }))), "ca99f01e5e4a7053a323c697fd540bb3493b8988e41b142506c727e811643c27");
  assert.equal(hex.encode(sha256(letterScript(key, body, { delegate: DELEGATE.replace(/i0$/, "i300") }))), "192286dd6ac403e124f07625d401a792b04454af3bfc73d4fa67c45e1f369579");
});

test("manent's name is written, unimap's still read, and nothing else", () => {
  assert.equal(CONTENT_TYPE, "application/x-manent-capsule");
  assert.equal(CONTENT_TYPE.length, LEGACY_CONTENT_TYPE.length); // the same size and fee under either
  const c = { net: "mainnet" as const, h: H, round: 7, tlock: "x", fingerprint: "f", letter: new Uint8Array([1, 2]), photo: null };
  const body = encodeContent(c);
  assert.match(new TextDecoder().decode(body), /^\{"p":"manent-capsule"/);
  assert.equal(letterMetadata(body).length, metadataLength(body.length));
  assert.equal(letterMetadata(body, LEGACY_CONTENT_TYPE).length, metadataLength(body.length));
  const old = new TextEncoder().encode(new TextDecoder().decode(body).replace('"p":"manent-capsule"', '"p":"unimap-capsule"'));
  const other = new TextEncoder().encode(new TextDecoder().decode(body).replace('"p":"manent-capsule"', '"p":"other-capsule"'));
  assert.deepEqual(decodeContent(old)?.letter, c.letter);
  assert.equal(decodeContent(other), null);
  const key = new Uint8Array(32).fill(7);
  for (const type of [CONTENT_TYPE, LEGACY_CONTENT_TYPE]) {
    assert.deepEqual(capsuleContent(parseInscription(letterScript(key, body, { opens: H }, type)))?.letter, c.letter, type);
    assert.deepEqual(capsuleContent(parseInscription(inscriptionScript(key, type, body)))?.letter, c.letter, type);
  }
  assert.equal(capsuleContent(parseInscription(letterScript(key, body, { opens: H }, "application/x-other-capsule"))), null);
  assert.equal(capsuleContent(parseInscription(inscriptionScript(key, "application/x-other-capsule", body))), null);
});

const CONTENT = { net: "signet" as const, h: H, round: 123, tlock: "-----BEGIN AGE ENCRYPTED FILE-----\nx\n-----END AGE ENCRYPTED FILE-----\n", fingerprint: "ab".repeat(32), letter: new Uint8Array([1, 2, 3, 10, 5]), photo: crypto.getRandomValues(new Uint8Array(1500)) };

test("the inscription: the letter in the metadata, an envelope shown, the reveal paying the gift as output 0", () => {
  const body = encodeContent(CONTENT);
  assert.deepEqual(decodeContent(body), CONTENT);
  const secret = new Uint8Array(32).fill(7);
  const envelope = letterScript(xonlyOf(secret), body, { opens: H });
  // <key> CHECKSIG OP_0 IF PUSH3 "ord" PUSH1 01 PUSH13 "image/svg+xml" PUSH1 05 PUSHDATA2 <520 bytes of metadata> …
  assert.equal(hex.encode(envelope.slice(33, 61)), "ac0063036f7264" + "0101" + "0d" + hex.encode(new TextEncoder().encode(SVG_TYPE)) + "0105" + "4d0802");
  const ins = parseInscription(envelope)!;
  assert.deepEqual(ins, { contentType: SVG_TYPE, body: envelopeSvg(H), metadata: letterMetadata(body), delegate: null });
  assert.deepEqual(capsuleContent(ins), CONTENT);
  const fee = revealFee(secret, envelope, WITH_REFUND, 100_000, 2);
  const commit = commitTaproot(secret, envelope);
  assert.match(commit.address!, /^tb1p/);
  const reveal = buildReveal({ secret, envelope, giftAddress: WITH_REFUND, giftSats: 100_000, commit: { txid: "11".repeat(32), vout: 1, value: 100_000 + fee } });
  assert.ok(Math.ceil(reveal.vsize * 2) <= fee);
  const seen = describeTx(reveal.hex);
  assert.equal(seen.txid, reveal.txid);
  assert.deepEqual(seen.outputs, [{ address: WITH_REFUND, value: 100_000 }]);
  assert.deepEqual(seen.inputs.map((i) => [i.txid, i.vout]), [["11".repeat(32), 1]]);
  assert.deepEqual(capsuleContent(seen.inscription), CONTENT);

  // By delegate: no content of its own, the shared envelope's id after the metadata.
  const shared = letterScript(xonlyOf(secret), body, { delegate: DELEGATE });
  assert.equal(hex.encode(shared.slice(-36)), "010b" + "20" + REVERSED + "68"); // PUSH1 0b, PUSH32 <id>, ENDIF
  assert.deepEqual(parseInscription(shared), { contentType: "", body: new Uint8Array(0), metadata: letterMetadata(body), delegate: DELEGATE });
  assert.deepEqual(capsuleContent(parseInscription(shared)), CONTENT);
});

test("metadata over 520 bytes goes in 520-byte pushes, each after its own tag 5", () => {
  const body = new Uint8Array(1_200).fill(0x33);
  const ops = btc.Script.decode(letterScript(new Uint8Array(32).fill(1), body, { delegate: DELEGATE }));
  const meta: Uint8Array[] = [];
  for (let i = 0; i < ops.length; i++) if (ops[i] instanceof Uint8Array && (ops[i] as Uint8Array).length === 1 && (ops[i] as Uint8Array)[0] === 5) meta.push(ops[++i] as Uint8Array);
  const whole = letterMetadata(body);
  assert.deepEqual(meta.map((m) => m.length), [520, 520, whole.length - 1_040]);
  assert.deepEqual(new Uint8Array(meta.flatMap((m) => [...m])), whole);
});

test("letters inscribed before metadata still read: the body as the content", () => {
  const body = encodeContent(CONTENT);
  const old = parseInscription(inscriptionScript(xonlyOf(new Uint8Array(32).fill(7)), CONTENT_TYPE, body))!;
  assert.deepEqual(old, { contentType: CONTENT_TYPE, body, metadata: null, delegate: null });
  assert.deepEqual(capsuleContent(old), CONTENT);
  // Something else entirely carries no capsule.
  assert.equal(capsuleContent(parseInscription(inscriptionScript(xonlyOf(new Uint8Array(32).fill(7)), "text/plain", new TextEncoder().encode("hi")))), null);
  assert.equal(capsuleContent({ contentType: SVG_TYPE, body: envelopeSvg(H), metadata: cborEncode({ t: "other", v: 1, b: body }), delegate: null }), null);
  assert.equal(capsuleContent(null), null);
});

test("what the server checks of a reveal's inscription (as api/gift.py check_inscription)", () => {
  const content = { ...CONTENT, photo: null, letter: new Uint8Array([4, 5, 6]) };
  const body = encodeContent(content), key = xonlyOf(new Uint8Array(32).fill(7));
  const fingerprint = hex.encode(sha256(content.letter));
  const want = { fingerprint, height: H, envelopes: [DELEGATE] };
  assert.equal(inscriptionProblem(parseInscription(letterScript(key, body, { opens: H })), want), null);
  assert.equal(inscriptionProblem(parseInscription(letterScript(key, body, { delegate: DELEGATE })), want), null);
  assert.equal(inscriptionProblem(parseInscription(inscriptionScript(key, CONTENT_TYPE, body)), want), null); // drafts from before
  assert.match(String(inscriptionProblem(parseInscription(letterScript(key, body, { opens: H + 1 })), want)), /envelope/);
  assert.match(String(inscriptionProblem(parseInscription(letterScript(key, body, { delegate: DELEGATE.replace(/i0$/, "i1") })), want)), /envelope/);
  assert.match(String(inscriptionProblem(parseInscription(letterScript(key, body, { delegate: DELEGATE })), { ...want, envelopes: [] })), /envelope/);
  assert.match(String(inscriptionProblem(parseInscription(letterScript(key, body, { opens: H })), { ...want, fingerprint: "00".repeat(32) })), /letter/);
  assert.match(String(inscriptionProblem(parseInscription(letterScript(key, body, { opens: H })), { ...want, height: H + 1 })), /letter|envelope/);
  assert.match(String(inscriptionProblem(null, want)), /letter/);
});

test("the sweep spends leaf 1 with nLockTime H", () => {
  const utxo = { txid: "22".repeat(32), vout: 0, value: 100_000 };
  const sweep = buildSweep({ keys, utxos: [utxo], secret: R_SECRET, to: NO_REFUND, feeRate: 2 });
  const seen = describeTx(sweep.hex);
  assert.equal(seen.lockTime, H);
  assert.deepEqual(seen.outputs, [{ address: NO_REFUND, value: 100_000 - sweep.fee }]);
  const w = seen.inputs[0].witness;
  assert.equal(w.length, 3);
  assert.deepEqual(w[1], lockLeaf(H, RECIPIENT));
  assert.throws(() => buildSweep({ keys, utxos: [utxo], secret: S_SECRET, to: NO_REFUND, feeRate: 2 })); // not the recipient's key
  const refund = describeTx(buildSweep({ keys, utxos: [utxo], secret: S_SECRET, to: NO_REFUND, feeRate: 2, leaf: 1 }).hex);
  assert.equal(refund.lockTime, H + REFUND_BLOCKS);
  assert.match(sweepPsbt({ keys, utxos: [utxo], to: NO_REFUND, feeRate: 2 }), /^cHNidP/);
});

test("the sweep takes every coin at the address in one transaction, leaving dust it can't spend for less than it holds", () => {
  // The reveal's output, a second gift sent later, and dust someone sent to the public address.
  const utxos = [
    { txid: "44".repeat(32), vout: 0, value: 400 },
    { txid: "22".repeat(32), vout: 0, value: 100_000 },
    { txid: "33".repeat(32), vout: 1, value: 20_000 },
  ];
  const plan = sweepPlan(utxos, 5, NO_REFUND);
  assert.deepEqual(plan.coins.map((u) => u.value), [100_000, 20_000]);
  assert.equal(plan.left, 1);
  assert.equal(plan.fee, sweepFee(5, 2, NO_REFUND));
  assert.equal(plan.sent, 120_000 - plan.fee);
  const sweep = buildSweep({ keys, utxos, secret: R_SECRET, to: NO_REFUND, feeRate: 5 });
  const seen = describeTx(sweep.hex);
  assert.deepEqual(seen.inputs.map((i) => i.txid), ["22".repeat(32), "33".repeat(32)]);
  assert.deepEqual(seen.outputs, [{ address: NO_REFUND, value: plan.sent }]);
  for (const i of seen.inputs) assert.equal(i.witness.length, 3);
  // The estimate is at or a little over the signed size, never under it.
  const vsize = btc.Transaction.fromRaw(hex.decode(sweep.hex), { allowUnknownOutputs: true, allowUnknownInputs: true, disableScriptCheck: true }).vsize;
  assert.ok(sweepFee(1, 2, NO_REFUND) >= vsize && sweepFee(1, 2, NO_REFUND) - vsize <= 6, String(vsize));
  // Dust alone, or a fee above the gift: nothing worth sending, said before anything is signed.
  assert.equal(sweepPlan([utxos[0]], 5, NO_REFUND).enough, false);
  assert.equal(sweepPlan([{ ...utxos[2], value: 900 }], 5, NO_REFUND).enough, false);
  assert.throws(() => buildSweep({ keys, utxos: [utxos[0]], secret: R_SECRET, to: NO_REFUND, feeRate: 5 }), /too small/);
  // A wallet signs every input of the PSBT; finished, each has its witness.
  const psbt = sweepPsbt({ keys, utxos, to: NO_REFUND, feeRate: 5 });
  const tx = btc.Transaction.fromPSBT(Uint8Array.from(atob(psbt), (c) => c.charCodeAt(0)), { allowUnknownOutputs: true, allowUnknownInputs: true, disableScriptCheck: true });
  assert.equal(tx.inputsLength, 2);
  tx.sign(R_SECRET);
  const done = describeTx(finishSweep(btoa(String.fromCharCode(...tx.toPSBT()))).hex);
  for (const i of done.inputs) assert.equal(i.witness.length, 3);
});

test("the 时间锁 packs and unpacks, and rebuilds the address", () => {
  const x: Timelock = { v: 1, net: "signet", c: "abc", to: "小满", h: H, a: 100_000, r: true, rk: hex.encode(RECIPIENT), sk: hex.encode(SENDER), gk: hex.encode(R_SECRET),
    b: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", d: 77, s: "tb1qsender", t: null, ct: null };
  const packed = packTimelock(x);
  assert.match(packed, /^[A-Za-z0-9_-]+$/);
  assert.deepEqual(unpackTimelock(packed), x);
  assert.deepEqual(timelockFromHash(`#g=${packed}`), x);
  assert.equal(timelockAddress(x), WITH_REFUND);
  assert.equal(unpackTimelock(packTimelock({ ...x, gk: hex.encode(S_SECRET) })), null); // a key that isn't the leaf's
  // A mainnet card (a server that opted in, api/gift.py GIFT_MAINNET) unpacks, its address on mainnet.
  const main = { ...x, net: "mainnet" as const };
  assert.deepEqual(unpackTimelock(packTimelock(main)), main);
  assert.match(timelockAddress(main), /^bc1p/);
  assert.equal(unpackTimelock(packTimelock({ ...x, net: "regtest" as never })), null);
  // h is a block height, as CLTV reads it: one at or past 500,000,000 would be read as a time (audit 2026-11-05).
  assert.equal(unpackTimelock(packTimelock({ ...x, h: 500_000_000 })), null);
  assert.equal(unpackTimelock("garbage"), null);
});

test("只给收信人: the 礼物钥匙 locked under the password, opened only with it; old plain cards still open", async () => {
  const base: Timelock = { v: 1, net: "signet", c: "abc", to: "小满", h: H, a: 100_000, r: true, rk: hex.encode(RECIPIENT), sk: hex.encode(SENDER), gk: hex.encode(R_SECRET),
    b: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", d: 77, s: "tb1qsender", t: null, ct: null };
  // An old card: the key as it is, no password asked, whoever holds it.
  assert.equal(giftHolder(base), "link");
  assert.deepEqual(await giftSecret(unpackTimelock(packTimelock(base))!), R_SECRET);
  assert.deepEqual(await giftSecret(base, "ignored"), R_SECRET);
  // Locked: no key on the card, only ek; the same password opens it, another doesn't.
  const ek = await lockGiftKey(R_SECRET, "correct horse battery");
  assert.equal(b64url.decode(ek).length, SECRET_LOCK_BYTES);
  const x: Timelock = { ...base, gk: null, ek, pw: 1 };
  const packed = packTimelock(x);
  assert.ok(!new TextDecoder().decode(b64url.decode(packed)).includes(hex.encode(R_SECRET)));
  assert.deepEqual(unpackTimelock(packed), x);
  assert.equal(giftHolder(x), "password");
  assert.deepEqual(await giftSecret(x, "correct horse battery"), R_SECRET);
  await assert.rejects(giftSecret(x, "Correct horse battery"), WrongPassword);
  await assert.rejects(giftSecret(x, ""), WrongPassword);
  await assert.rejects(giftSecret(x), WrongPassword);
  // Each lock has its own salt and iv.
  assert.notEqual(await lockGiftKey(R_SECRET, "correct horse battery"), ek);
  // Moved onto a card for another key, it doesn't open (the leaf's key is bound in).
  const other = await lockGiftKey(S_SECRET, "correct horse battery");
  await assert.rejects(giftSecret({ ...x, ek: other }, "correct horse battery"), WrongPassword);
  // Malformed: both keys, no password flag, the wrong length.
  assert.equal(unpackTimelock(packTimelock({ ...x, gk: hex.encode(R_SECRET) })), null);
  assert.equal(unpackTimelock(packTimelock({ ...x, pw: undefined })), null);
  assert.equal(unpackTimelock(packTimelock({ ...x, ek: ek.slice(0, -4) })), null);
  // A gift locked to a wallet: nothing secret on the card.
  const wallet: Timelock = { ...base, gk: null };
  assert.equal(giftHolder(wallet), "wallet");
  assert.equal(await giftSecret(wallet, "anything"), null);
});

test("a gift locked to a wallet's own key: checked against its Taproot address, and the claim the wallet signs", () => {
  // A BIP-86 wallet on the test networks (the same derivation a wallet uses): its address, its untweaked key.
  const priv = derivePrivate(mnemonicToSeed(mnemonicFromEntropy(new Uint8Array(16))), "m/86'/1'/0'/0/0");
  const pub = secp256k1.getPublicKey(priv, true);
  const address = btc.p2tr(pub.slice(1), undefined, btc.TEST_NETWORK).address!;
  assert.equal(walletGiftKey(address, hex.encode(pub)), hex.encode(pub.slice(1))); // a 33-byte key, as OKX gives
  assert.equal(walletGiftKey(address, hex.encode(pub.slice(1))), hex.encode(pub.slice(1)));
  assert.equal(walletGiftKey(address, hex.encode(RECIPIENT)), null); // not this address's key
  // The same key's mainnet address checks too: which network the gift is on, the caller checks (components/GiftClaim.tsx).
  assert.equal(walletGiftKey(btc.p2tr(pub.slice(1), undefined, btc.NETWORK).address, hex.encode(pub)), hex.encode(pub.slice(1)));
  assert.equal(walletGiftKey(btc.p2wpkh(pub, btc.TEST_NETWORK).address, hex.encode(pub)), null); // P2WPKH: no Taproot key to check
  // The tweaked key an address shows is not the key a wallet signs a leaf with.
  const tweaked = btc.OutScript.decode(btc.OutScript.encode(btc.Address(btc.TEST_NETWORK).decode(address))) as { pubkey: Uint8Array };
  assert.equal(walletGiftKey(address, hex.encode(tweaked.pubkey)), null);
  assert.equal(keyMatchesAddress(hex.encode(pub), address), true);
  assert.equal(keyMatchesAddress(hex.encode(pub), btc.p2tr(pub.slice(1), undefined, btc.NETWORK).address!), true); // the same key's mainnet address
  assert.equal(keyMatchesAddress(hex.encode(RECIPIENT), address), false);
  assert.equal(keyMatchesAddress(hex.encode(pub), btc.p2wpkh(pub, btc.TEST_NETWORK).address!), null);

  // The gift: leaf 1 is the wallet's key. The sweep PSBT, signed as a wallet does (its untweaked key on the leaf), finished and broadcastable.
  const wkeys = { height: H, recipient: pub.slice(1), sender: SENDER, refund: true };
  const gift = giftTaproot(wkeys);
  const utxo = { txid: "33".repeat(32), vout: 0, value: 100_000 };
  const psbt = sweepPsbt({ keys: wkeys, utxos: [utxo], to: address, feeRate: 2 });
  const opts = { allowUnknownOutputs: true, allowUnknownInputs: true, disableScriptCheck: true };
  const tx = btc.Transaction.fromPSBT(Uint8Array.from(atob(psbt), (c) => c.charCodeAt(0)), opts);
  assert.equal(tx.getInput(0).tapInternalKey, undefined); // no key path for a wallet to try
  assert.ok(tx.signIdx(priv, 0));
  const signed = finishSweep(btoa(String.fromCharCode(...tx.toPSBT())));
  const seen = describeTx(signed.hex);
  assert.equal(seen.lockTime, H);
  const [sig, leaf] = seen.inputs[0].witness;
  assert.deepEqual(leaf, lockLeaf(H, pub.slice(1)));
  const raw = btc.Transaction.fromRaw(hex.decode(signed.hex), opts);
  const msg = raw.preimageWitnessV1(0, [gift.script], btc.SigHash.DEFAULT, [BigInt(utxo.value)], undefined, leaf, 0xc0);
  assert.ok(schnorr.verify(sig, msg, pub.slice(1))); // the leaf's key signed this very spend
  assert.throws(() => finishSweep(psbt), /didn't sign/); // unsigned: said plainly
});

test("a card sealed with the older refund span is found under it, and its refund waits that long", () => {
  const x: Timelock = { v: 1, net: "signet", c: "abc", to: "小满", h: H, a: 100_000, r: true, rk: hex.encode(RECIPIENT), sk: hex.encode(SENDER), gk: hex.encode(R_SECRET),
    b: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", d: 77, s: "tb1qsender", t: null, ct: null };
  const spans = timelockSpans(x);
  assert.deepEqual(spans.map((s) => s.refundBlocks), [...REFUND_SPANS]);
  assert.equal(spans[1].address, "tb1p4srk47vjl9a0v4ew6uf7p6ehtqypn8yex5drmp3nv3d0hj6kul0qplhgsh"); // the same vector as tests/test_gift.py OLD_SPAN
  // A card that says its span: that one alone, its address rebuilt with it, and it packs and unpacks.
  const said = { ...x, rb: 262_800 };
  assert.deepEqual(timelockSpans(said).map((s) => s.address), [spans[1].address]);
  assert.equal(timelockAddress(said), spans[1].address);
  assert.deepEqual(unpackTimelock(packTimelock(said)), said);
  assert.equal(unpackTimelock(packTimelock({ ...x, rb: 1.5 })), null);
  assert.equal(unpackTimelock(packTimelock({ ...x, rb: 0 })), null);
  assert.equal(spans[0].address, timelockAddress(x));
  const old = giftTaproot({ height: H, recipient: RECIPIENT, sender: SENDER, refund: true, refundBlocks: 262_800 }).address;
  assert.equal(spans[1].address, old);
  assert.notEqual(spans[0].address, spans[1].address);
  assert.equal(timelockSpans({ ...x, r: false, sk: null }).length, 1);
  const utxos = [{ txid: "11".repeat(32), vout: 0, value: 100_000 }];
  const refund = buildSweep({ keys: spans[1].keys, utxos, secret: S_SECRET, to: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", feeRate: 2, leaf: 1 });
  assert.equal(btc.Transaction.fromRaw(hex.decode(refund.hex), { allowUnknownOutputs: true }).lockTime, H + 262_800);
});

test("fee addresses derive from the branch xpub as the server's (api/xpub.py)", () => {
  // BIP86's account xpub, its fee branch (1) and the vector's address 1/0; a test tpub from tests/test_xpub.py.
  const mainnet = "xpub6EmR4gT2Lt7tvAFNteXrigLhA3FQtwkCrkfZri9p7n9ggSQQkhQNUDhnTS2epuDHmuDAtKLTbMr27NeyM6UEz831o4d8KSFa5oHodvs4pqj";
  assert.equal(feeAddressAt(mainnet, 0), "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7");
  const branch = "tpubDEwaoak1jHXUmqUf7FUj6sFyJDify4fLEhomQsYQCpiYCw9QWCC4JiBSqhVByUjEqPidCssPpDpNeiaVzo2V9MLpv5C2kvqSfkFyef4QrjA";
  const want = {
    0: "tb1p6n7x39qz4kgvn8hsd93ny8slmtqv9lhwkz5z6r348fpuwtk3y0dqmuaddp",
    1: "tb1pjpzzq3ry4psplg59v5pxjex9xjjsectvt0zyd95mggt6nu62nczqamsp43",
    7: "tb1pxaljtg2n2ykd59hqslhe0tzydyfs8kg5rextfzpw6zppksxrtjpqf0hrvv",
  };
  for (const [i, a] of Object.entries(want)) assert.equal(feeAddressAt(branch, Number(i)), a);
  assert.throws(() => feeAddressAt("zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF", 0));
  assert.throws(() => feeAddressAt(branch.slice(0, -1) + (branch.endsWith("A") ? "B" : "A"), 0));
  assert.throws(() => feeAddressAt(branch, -1));
  // The check a seal's fee goes through: the rules' xpub at the letter's index, else the rules' address.
  const rule = { address: want[0], sats: 2000, xpub: branch };
  assert.ok(feeAddressOk({ address: want[7], sats: 2000, index: 7 }, rule));
  assert.ok(!feeAddressOk({ address: want[7], sats: 2000, index: 1 }, rule)); // another letter's index
  assert.ok(!feeAddressOk({ address: want[7], sats: 2000 }, rule)); // no index to check by
  assert.ok(!feeAddressOk({ address: want[0], sats: 2000 }, rule)); // the rules' own address isn't a letter's
  assert.ok(feeAddressOk({ address: want[0], sats: 2000 }, { address: want[0], sats: 2000 })); // one shared address: equal
  assert.ok(!feeAddressOk({ address: want[1], sats: 2000 }, { address: want[0], sats: 2000 }));
  assert.ok(feeAddressOk({ address: "", sats: 2000 }, rule)); // the demo's: back to the wallet, nothing to check
  assert.ok(feeAddressOk({ address: want[1], sats: 2000 }, null));
});

test("the reveal signals RBF, keeps the commit's bump room as change, and can be signed again higher (audit 2026-11-01 H1)", () => {
  const body = encodeContent(CONTENT);
  const secret = new Uint8Array(32).fill(9);
  const envelope = letterScript(xonlyOf(secret), body, { opens: H });
  const change = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
  const rate = 3;
  const budget = revealBudget(secret, envelope, WITH_REFUND, 100_000, rate, change);
  const fee = revealFee(secret, envelope, WITH_REFUND, 100_000, rate, change);
  assert.ok(budget > fee, "the commit funds more than one reveal's fee");
  assert.equal(budget, revealFee(secret, envelope, WITH_REFUND, 100_000, bumpRate(rate), change));
  const commit = { txid: "22".repeat(32), vout: 0, value: 100_000 + budget };
  const first = buildReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000, change, fee });
  assert.equal(first.fee, fee);
  assert.equal(first.change, budget - fee);
  const seen = describeTx(first.hex);
  assert.deepEqual(seen.outputs, [{ address: WITH_REFUND, value: 100_000 }, { address: change, value: budget - fee }]);
  assert.ok(Math.ceil(first.vsize * rate) <= fee);
  // Signals replaceability.
  const raw = hex.decode(first.hex);
  const seq = raw.indexOf(0xfd, 4 + 1 + 36); // the sequence after the 36-byte outpoint and the empty scriptSig
  assert.equal(REVEAL_SEQUENCE, 0xfffffffd);
  assert.ok(seq > 0 && raw[seq + 1] === 0xff && raw[seq + 2] === 0xff && raw[seq + 3] === 0xff);
  // Bumped: the same commit and output 0, a higher fee out of the change, until the room is spent.
  const b1 = bumpReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000, change, lastFee: first.fee, feeRate: rate * 1.5 })!;
  assert.ok(b1.fee > first.fee && b1.fee + b1.change === budget);
  assert.equal(describeTx(b1.hex).outputs[0].value, 100_000);
  const b2 = bumpReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000, change, lastFee: b1.fee, feeRate: 500 })!;
  assert.equal(b2.fee, budget, "capped at what the commit holds above the gift");
  assert.equal(b2.change, 0);
  assert.deepEqual(describeTx(b2.hex).outputs, [{ address: WITH_REFUND, value: 100_000 }]);
  assert.equal(bumpReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000, change, lastFee: b2.fee, feeRate: 500 }), null);
  // A draft from before (no change address) builds as it did: everything above the gift is the fee.
  const old = buildReveal({ secret, envelope, commit, giftAddress: WITH_REFUND, giftSats: 100_000 });
  assert.equal(old.fee, budget);
  assert.equal(describeTx(old.hex).outputs.length, 1);
});

test("mainnet never takes the test networks' 10-block refund span (audit 2026-11-07 L3)", async () => {
  const { refundSpansFor, REFUND_BLOCKS } = await import("./gift.ts");
  assert.ok(!refundSpansFor("mainnet").includes(10));
  assert.ok(refundSpansFor("mainnet").every((n) => n >= REFUND_BLOCKS));
  assert.ok(refundSpansFor("signet").includes(10));
});

// Letters already on mainnet (tests/fixtures/mainnet-reveals.json, from scripts/fetch-reveals.mjs):
// every one still reads to the header it carries, whatever name it was sealed under.
test("the letters already on mainnet still read as they were sealed", async () => {
  const { readFileSync, existsSync } = await import("node:fs");
  const file = new URL("../../tests/fixtures/mainnet-reveals.json", import.meta.url);
  if (!existsSync(file)) return;
  const rows = JSON.parse(readFileSync(file, "utf8")) as { txid: string; header: { p: string; net: string; h: number; round: number; fingerprint: string; letter: number; photo: number }; hex: string }[];
  for (const r of rows) {
    const tx = describeTx(r.hex, "mainnet");
    const c = capsuleContent(tx.inscription);
    assert.ok(c, r.txid);
    assert.deepEqual(
      { net: c.net, h: c.h, round: c.round, fingerprint: c.fingerprint, letter: c.letter.length, photo: c.photo?.length ?? 0 },
      { net: r.header.net, h: r.header.h, round: r.header.round, fingerprint: r.header.fingerprint, letter: r.header.letter, photo: r.header.photo },
      r.txid,
    );
  }
});

test("the quote counts the wallet's coins as the commit takes them (3 small coins at 50 sat/vB)", () => {
  const secret = new Uint8Array(32).fill(9), xonly = schnorr.getPublicKey(secret);
  const address = btc.p2tr(xonly, undefined, btc.TEST_NETWORK).address!;
  const coins = [20_000, 15_000, 10_000].map((value, vout) => ({ txid: "dd".repeat(32), vout, value, address, publicKey: hex.encode(xonly) }));
  for (const amount of [5_000, 18_000, 30_000]) {
    const p = commitPsbt({ utxos: coins, commitAddress: WITH_REFUND, amount, change: address, feeRate: 50 });
    assert.equal(commitInputs(coins.map((c) => c.value), amount, 50, 11 + P2TR_OUTPUT_VBYTES * 2), p.inputs.length, String(amount));
  }
  // Each input past the first is what the quote adds: 58 vB, 2,900 sats at 50 sat/vB.
  assert.equal(commitInputs([20_000, 15_000, 10_000], 30_000, 50, 11 + P2TR_OUTPUT_VBYTES * 2), 3);
  assert.equal(commitInputs([], 1, 1, 0), 1);
});
