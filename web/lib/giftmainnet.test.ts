// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Gifts and inscribed letters on mainnet (api/gift.py GIFT_NETWORK=mainnet with GIFT_MAINNET=1): the
// same pieces as lib/gift.test.ts, with addresses made for mainnet and read on whichever network they
// are written for; a test network (or a caller that names none) is exactly as before.
import assert from "node:assert/strict";
import { test } from "node:test";

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hex } from "@scure/base";
import * as btc from "@scure/btc-signer";

import {
  btcNet,
  buildReveal,
  buildSweep,
  checkCommit,
  commitPsbt,
  commitTaproot,
  describeTx,
  dustOf,
  encodeContent,
  finishCommit,
  giftTaproot,
  isGiftNetwork,
  isMainAddress,
  isMainnet,
  isNetAddress,
  keyAddress,
  letterScript,
  outputVbytes,
  packTimelock,
  revealFee,
  timelockAddress,
  unpackTimelock,
  walletGiftKey,
  xonlyOf,
  type Timelock,
} from "./gift.ts";
import { postageAddress } from "./giftseal.ts";
import { MAIN_ACCOUNT_PATH, mnemonicFromEntropy, newWallet, taprootAddress } from "./newwallet.ts";

const RECIPIENT = xonlyOf(new Uint8Array(32).fill(1)), SENDER = xonlyOf(new Uint8Array(32).fill(2));
const H = 900_000;
const WITH_REFUND = "tb1pgreg42agpy0ag3lf275wvlms95c7kju5gktypleeg060cgf6l0vsyjap3c"; // lib/gift.test.ts, tests/test_gift.py
const BC_WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const TB_WPKH = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const keys = { height: H, recipient: RECIPIENT, sender: SENDER, refund: true };
const scriptOf = (a: string, net: typeof btc.NETWORK) => hex.encode(btc.OutScript.encode(btc.Address(net).decode(a)));

test("mainnet is a gift network only by name; addresses are told apart by prefix", () => {
  assert.ok(isGiftNetwork("mainnet") && isMainnet("mainnet") && !isMainnet("signet") && !isMainnet(undefined));
  assert.equal(btcNet("mainnet"), btc.NETWORK);
  for (const n of ["signet", "testnet", "testnet4", undefined, null]) assert.equal(btcNet(n), btc.TEST_NETWORK);
  assert.ok(isMainAddress(BC_WPKH) && isMainAddress("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy") && !isMainAddress(TB_WPKH));
  assert.ok(isNetAddress(BC_WPKH, "mainnet") && !isNetAddress(TB_WPKH, "mainnet"));
  assert.ok(isNetAddress(TB_WPKH, "signet") && !isNetAddress(BC_WPKH, "signet") && isNetAddress(TB_WPKH, undefined));
});

test("the gift address on mainnet: the same output key as on a test network, mainnet's prefix", () => {
  const main = giftTaproot({ ...keys, net: "mainnet" }).address!;
  assert.match(main, /^bc1p/);
  assert.equal(giftTaproot(keys).address, WITH_REFUND); // no net: a test network, as before
  assert.equal(giftTaproot({ ...keys, net: "signet" }).address, WITH_REFUND);
  assert.equal(scriptOf(main, btc.NETWORK), scriptOf(WITH_REFUND, btc.TEST_NETWORK));
  const card = { v: 1, net: "mainnet", c: "x", to: "小满", h: H, a: 100_000, r: true, rk: hex.encode(RECIPIENT), sk: hex.encode(SENDER), gk: null, b: "A".repeat(43), d: 1, s: BC_WPKH, t: null, ct: null, rb: 52_560 } satisfies Timelock;
  assert.deepEqual(unpackTimelock(packTimelock(card)), card);
  assert.equal(timelockAddress(card), main);
  assert.equal(keyAddress(SENDER, "mainnet"), btc.p2tr(SENDER, undefined, btc.NETWORK).address);
  assert.equal(keyAddress(SENDER, "testnet4"), btc.p2tr(SENDER, undefined, btc.TEST_NETWORK).address);
});

test("a commit on mainnet: a bc1 wallet pays the commit, a bc1 service fee and bc1 change, and checks against the plan", () => {
  const secret = new Uint8Array(32).fill(8), pub = secp256k1.getPublicKey(secret, true);
  const wallet = btc.p2wpkh(pub, btc.NETWORK).address!;
  const reveal = new Uint8Array(32).fill(7);
  const envelope = letterScript(xonlyOf(reveal), encodeContent({ net: "mainnet", h: H, round: 1, tlock: "x", fingerprint: "f", letter: new Uint8Array(40), photo: null }), { opens: H });
  const commitAddress = commitTaproot(reveal, envelope, "mainnet").address!;
  assert.match(commitAddress, /^bc1p/);
  assert.match(commitTaproot(reveal, envelope).address!, /^tb1p/); // as before without a network
  const service = { address: BC_WPKH, sats: 2000 };
  const coin = { txid: "cc".repeat(32), vout: 0, value: 500_000, address: wallet, publicKey: hex.encode(pub) };
  const want = { commitAddress, amount: 30_000, change: wallet, service };
  const p = commitPsbt({ utxos: [coin], feeRate: 3, ...want });
  assert.deepEqual(checkCommit(p.psbt, { ...want, fee: p.fee }), { fee: p.fee, change: coin.value - 32_000 - p.fee });
  // A test network's address for the fee is another plan: refused.
  assert.throws(() => checkCommit(p.psbt, { ...want, fee: p.fee, service: { ...service, address: TB_WPKH } }), /output 1 pays/);
  const tx = btc.Transaction.fromPSBT(Uint8Array.from(atob(p.psbt), (c) => c.charCodeAt(0)));
  tx.sign(secret);
  const signed = finishCommit(btoa(String.fromCharCode(...tx.toPSBT())));
  assert.deepEqual(describeTx(signed.hex, "mainnet").outputs.map((o) => o.address), [commitAddress, BC_WPKH, wallet]);
  assert.equal(outputVbytes(BC_WPKH), 31);
  assert.equal(dustOf(BC_WPKH), 294);
  assert.equal(dustOf(commitAddress), 330);
});

test("the reveal pays a mainnet gift address, and the sweep a mainnet address", () => {
  const giftAddress = giftTaproot({ ...keys, net: "mainnet" }).address!;
  const secret = new Uint8Array(32).fill(7);
  const envelope = letterScript(xonlyOf(secret), new Uint8Array(100), { opens: H });
  const fee = revealFee(secret, envelope, giftAddress, 100_000, 2);
  const reveal = buildReveal({ secret, envelope, giftAddress, giftSats: 100_000, commit: { txid: "11".repeat(32), vout: 0, value: 100_000 + fee } });
  assert.deepEqual(describeTx(reveal.hex, "mainnet").outputs, [{ address: giftAddress, value: 100_000 }]);
  assert.deepEqual(describeTx(reveal.hex).outputs, [{ address: WITH_REFUND, value: 100_000 }]); // the same script, read as a test network's
  const sweep = buildSweep({ keys: { ...keys, net: "mainnet" }, utxos: [{ txid: reveal.txid, vout: 0, value: 100_000 }], secret: new Uint8Array(32).fill(1), to: BC_WPKH, feeRate: 2 });
  assert.deepEqual(describeTx(sweep.hex, "mainnet").outputs, [{ address: BC_WPKH, value: sweep.sent }]);
});

test("a wallet's gift key on mainnet, a letter's postage address, and a new wallet's address", () => {
  const priv = new Uint8Array(32).fill(5), x = xonlyOf(priv);
  assert.equal(walletGiftKey(btc.p2tr(x, undefined, btc.NETWORK).address, hex.encode(x)), hex.encode(x));
  assert.equal(walletGiftKey(btc.p2tr(x, undefined, btc.TEST_NETWORK).address, hex.encode(x)), hex.encode(x));
  assert.equal(walletGiftKey(btc.p2tr(xonlyOf(new Uint8Array(32).fill(6)), undefined, btc.NETWORK).address, hex.encode(x)), null);
  assert.equal(postageAddress(BC_WPKH, "mainnet"), BC_WPKH);
  assert.equal(postageAddress(BC_WPKH.toUpperCase(), "mainnet"), BC_WPKH);
  assert.equal(postageAddress(TB_WPKH, "mainnet"), null);
  assert.equal(postageAddress(BC_WPKH, "signet"), null); // a test network: as before
  assert.equal(postageAddress(TB_WPKH), TB_WPKH);
  const abandon = mnemonicFromEntropy(new Uint8Array(16));
  // BIP-86's own vector: the abandon phrase's first mainnet address, UniSat's and Xverse's default account.
  assert.equal(newWallet(new Uint8Array(16), true).address, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
  assert.equal(newWallet(new Uint8Array(16)).address, taprootAddress(abandon, "m/86'/0'/0'/0/0")); // a test network: the same key, as the app's
  assert.equal(MAIN_ACCOUNT_PATH, "m/86'/0'/0'/0");
});
