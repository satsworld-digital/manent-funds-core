// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from "node:assert/strict";
import { test } from "node:test";

import { hex } from "@scure/base";
import * as btc from "@scure/btc-signer";

import { encryptLetter, WrongPassword } from "./capsule.ts";
import { onCommit } from "./giftseal.ts";
import { roundAtOrAfter } from "./drand.ts";
import { b64url, bodyBytes, capsuleContent, giftHolder, giftTaproot, refundBlocksFor, timelockAddress, giftSecret, HEADER_BYTES, CONTENT_TYPE, decodeContent, inscriptionScript, LEGACY_CONTENT_TYPE, letterScript, inscriptionVbytes, joinKey, letterLine, packTimelock, parseInscription, POSTAGE, unpackTimelock, xonlyOf } from "./gift.ts";
import { buildReveal, COMMIT_VBYTES, ESPLORA, MAX_FEE_RATE, pickFeeRate, revealFee, trustedEsplora } from "./gift.ts";
import { cardUnlockAt, checkTip, tipThenBackup, deriver, draftBackup, envelopeOf, forgetSecrets, remadeCard, faceOf, letterCost, NO_GIFT, postageAddress, prepareGift, prepareLetter, TIP_SLACK } from "./giftseal.ts";

const RULES = { network: "signet" as const, tiers: [], min_sats: 50_000, max_sats: 1_000_000, refund_blocks: 52_560, block_seconds: 600, tip: 200_000, esplora: "https://esplora.test/api", explorer: "" };
const TIP = async () => 200_000; // the explorer agrees with the rules' tip
const TB = "tb1pqxuqm6tl9ahdr6pu00w67cj3ynt7c65rkct9un6q2y9tueenhzwqqx4cd7";

test("an inscribed letter: the round at the open time, the key in two halves, postage to an address or back", async () => {
  const sealed = await encryptLetter("给十年后的你");
  const now = 1_800_000_000, openAt = now + 6_000;
  const named = await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: "小满" });
  assert.deepEqual([named.chain.network, named.chain.height, named.chain.drand_round, named.chain.address], ["signet", 200_010, roundAtOrAfter(openAt), null]);
  assert.match(named.chain.tlock, /^-----BEGIN AGE ENCRYPTED FILE-----/);
  assert.equal(named.line, letterLine(named.chain));
  assert.equal(b64url.encode(joinKey(b64url.decode(named.serverHalf), b64url.decode(named.half))), sealed.key);
  assert.notEqual(named.serverHalf, sealed.key);
  assert.deepEqual([named.draft.address, named.draft.sats, named.draft.letter.half, "timelock" in named.draft], ["", POSTAGE, named.half, false]);
  const body = decodeContent(b64url.decode(named.draft.body))!;
  assert.deepEqual([body.h, body.round, body.fingerprint, body.photo], [200_010, roundAtOrAfter(openAt), sealed.fingerprint, null]);
  // No shared envelope in the rules: the SVG for its block; the envelope carries the body in its metadata.
  assert.deepEqual(named.draft.face, { opens: 200_010 });
  assert.deepEqual(capsuleContent(parseInscription(envelopeOf({ ...named.draft, capsuleId: "x" }))), body);
  const ENVELOPE = "ab".repeat(32) + "i0";
  const shared = await prepareLetter({ rules: { ...RULES, envelope: ENVELOPE }, chainTip: TIP, ...sealed, openAt, now, recipient: "小满" });
  assert.deepEqual(shared.draft.face, { delegate: ENVELOPE });
  assert.equal(parseInscription(envelopeOf({ ...shared.draft, capsuleId: "x" }))?.delegate, ENVELOPE);
  const toAddress = await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: ` ${TB.toUpperCase()} ` });
  assert.equal(toAddress.chain.address, TB);
  assert.equal(toAddress.draft.address, TB);
});

test("只给收信人: the inscription carries the locked letter, the draft says so, and the cost counts every byte", async () => {
  const text = "只给你看：".repeat(20), photo = new Uint8Array(25_000).fill(0x5a);
  const sealed = await encryptLetter(text, photo, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const locked = await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: "小满", locked: true });
  assert.equal(locked.draft.locked, true);
  const body = decodeContent(b64url.decode(locked.draft.body))!;
  assert.equal(body.fingerprint, sealed.fingerprint);
  // What bodyBytes counts past the JSON header is exactly the two ciphertexts inscribed.
  const letterBytes = new TextEncoder().encode(text).length;
  assert.equal(bodyBytes(letterBytes, photo.length, true) - HEADER_BYTES, body.letter.length + body.photo!.length);
  assert.equal(bodyBytes(letterBytes, 0, true) - HEADER_BYTES, body.letter.length);
  const face = { opens: 200_010 };
  const cost = letterCost(letterBytes, photo.length, 4, face, 0, true);
  assert.equal(cost.vbytes, inscriptionVbytes(letterBytes, photo.length, face, 0, true));
  const more = cost.vbytes - letterCost(letterBytes, photo.length, 4, face).vbytes;
  assert.ok(more >= 19 && more <= 20, String(more)); // 76 bytes in the witness: a quarter, give or take the rounding
  const plain = await prepareLetter({ rules: RULES, chainTip: TIP, ...(await encryptLetter(text)), openAt, now, recipient: "小满" });
  assert.equal("locked" in plain.draft, false);
});

test("a gift with 只给收信人: its 礼物钥匙 goes in the 时间锁 locked under the password; with the recipient's key, none at all", async () => {
  const sealed = await encryptLetter("给你的礼物", null, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const base = { locked: true, password: "a long enough password", rules: RULES, chainTip: TIP, walletKey: null, refundAddress: null, ...sealed, openAt, now, recipient: "小满", author: "tb1qsender" };
  const choice = { ...NO_GIFT, on: true, refund: false };
  const locked = await prepareGift({ ...base, choice, locked: true, password: "a long enough password" });
  const x = locked.draft.timelock;
  assert.deepEqual([x.gk, x.pw, giftHolder(x), locked.gift.bearer], [null, 1, "password", true]);
  assert.equal(unpackTimelock(packTimelock(x))?.ek, x.ek);
  assert.equal(hex.encode(xonlyOf((await giftSecret(x, "a long enough password"))!)), x.rk);
  await assert.rejects(giftSecret(x, "not the password"), WrongPassword);
  assert.ok(!JSON.stringify(locked.draft).includes("a long enough password")); // never kept
  await assert.rejects(prepareGift({ ...base, choice, locked: true, password: null }), /口令/);
  await assert.rejects(prepareGift({ ...base, choice, locked: false, password: null }), /口令/);
  // The recipient's own key: nothing secret in the 时间锁, password or not.
  const key = hex.encode(xonlyOf(new Uint8Array(32).fill(7)));
  const toWallet = await prepareGift({ ...base, choice: { ...choice, recipientKey: key }, locked: true, password: "a long enough password" });
  assert.deepEqual([toWallet.draft.timelock.gk, toWallet.draft.timelock.ek, giftHolder(toWallet.draft.timelock), toWallet.gift.bearer], [null, undefined, "wallet", false]);
  // Written to a Taproot address: the key must be that address's, else nothing is sealed.
  const own = btc.p2tr(hex.decode(key), undefined, btc.TEST_NETWORK).address!;
  assert.equal((await prepareGift({ ...base, recipient: own, choice: { ...choice, recipientKey: key } })).draft.timelock.rk, key);
  await assert.rejects(prepareGift({ ...base, recipient: TB, choice: { ...choice, recipientKey: key } }), /不匹配/);
});

test("from the wallet's key: the same letter gives the same R, reveal key and 礼物钥匙 again, another letter others", async () => {
  const wallet = new Uint8Array(32).fill(9);
  const sealed = await encryptLetter("找得回来的信", null, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const derive = deriver(wallet, sealed.fingerprint);
  const a = await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: "小满", derive });
  assert.equal(a.half, b64url.encode(derive("link-half")));
  assert.equal(a.draft.revealSecret, hex.encode(deriver(wallet, sealed.fingerprint)("reveal-secret")));
  assert.equal(b64url.encode(joinKey(b64url.decode(a.serverHalf), b64url.decode(a.half))), sealed.key); // still opens
  assert.notEqual(a.serverHalf, b64url.encode(derive("link-half")));
  const other = deriver(wallet, "00".repeat(32));
  assert.notEqual(b64url.encode(other("link-half")), a.half);
  assert.notEqual(hex.encode(deriver(new Uint8Array(32).fill(8), sealed.fingerprint)("link-half")), hex.encode(derive("link-half")));
  // A gift: the 礼物钥匙 is the derived one; 只给收信人's has its own label, so a recovery can tell them apart.
  const base = { locked: true, password: "a long enough password", rules: RULES, chainTip: TIP, walletKey: null, refundAddress: null, ...sealed, openAt, now, recipient: "小满", author: "tb1qsender", choice: { ...NO_GIFT, on: true, refund: false }, derive };
  const g = await prepareGift(base);
  assert.equal(hex.encode((await giftSecret(g.draft.timelock, "a long enough password"))!), hex.encode(derive("gift-key-locked")));
  assert.equal(g.draft.timelock.b, b64url.encode(derive("link-half")));
  const pw = await prepareGift({ ...base, locked: true, password: "a long enough password" });
  assert.equal(pw.draft.timelock.rk, hex.encode(xonlyOf(derive("gift-key-locked"))));
  // Without a wallet (the website): random, as before.
  assert.notEqual((await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: "小满" })).half, a.half);
});

test("a lost gift card made again from the wallet: the same card, but not a password's or a random key's", async () => {
  const wallet = new Uint8Array(32).fill(9), walletKey = xonlyOf(wallet);
  const sealed = await encryptLetter("礼物", null, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const derive = deriver(wallet, sealed.fingerprint);
  const base = { locked: true, password: "a long enough password", rules: RULES, chainTip: TIP, walletKey: hex.encode(walletKey), refundAddress: btc.p2tr(walletKey, undefined, btc.TEST_NETWORK).address!, ...sealed, openAt, now, recipient: "小满", author: "tb1qsender", choice: { ...NO_GIFT, on: true, refund: true } };
  const g = await prepareGift({ ...base, derive });
  const capsule = { id: "cap1", recipient: "小满", author: "tb1qsender" };
  const gift = { ...g.gift, reveal_txid: "ab".repeat(32), commit_txid: "cd".repeat(32) };
  const card = remadeCard({ capsule, gift, round: g.gift.drand_round, senderKey: walletKey, derive });
  assert.equal(card, "password");
  const pw = await prepareGift({ ...base, derive, locked: true, password: "a long enough password" });
  assert.equal(remadeCard({ capsule, gift: { ...pw.gift, reveal_txid: null }, round: 1, senderKey: walletKey, derive }), "password");
  const random = await prepareGift(base);
  assert.equal(remadeCard({ capsule, gift: { ...random.gift, reveal_txid: null }, round: 1, senderKey: walletKey, derive }), null);
  // New cards record their refund span; one sealed with the older span is made again with it, and its address comes back.
  assert.equal(g.draft.timelock.rb, RULES.refund_blocks === refundBlocksFor(g.draft.timelock.net) ? RULES.refund_blocks : 52_560); // the rules' 10 on a test network, else a year
  const short = await prepareGift({ ...base, rules: { ...RULES, refund_blocks: 10 }, derive });
  assert.equal(short.draft.timelock.rb, 10);
  const main = await prepareGift({ ...base, rules: { ...RULES, refund_blocks: 52_560 }, derive });
  assert.equal(main.draft.timelock.rb, 52_560);
  const gk = derive("gift-key");
  const older = giftTaproot({ height: gift.height, recipient: xonlyOf(gk), sender: walletKey, refund: true, refundBlocks: 262_800 }).address!;
  const was = remadeCard({ capsule, gift: { ...gift, address: older }, round: g.gift.drand_round, senderKey: walletKey, derive });
  assert.ok(was && was !== "password");
  assert.equal(was.rb, 262_800);
  assert.equal(timelockAddress(was), older);
});

test("a draft saved before faces is still built as it was: its commit paid that envelope", () => {
  const body = new Uint8Array([1, 2, 3]), revealSecret = "07".repeat(32);
  const draft = { capsuleId: "x", network: "signet" as const, esplora: "", address: "", sats: POSTAGE, revealSecret, body: b64url.encode(body) };
  assert.deepEqual(envelopeOf(draft), inscriptionScript(xonlyOf(new Uint8Array(32).fill(7)), LEGACY_CONTENT_TYPE, body));
  // One saved before manent's name keeps unimap's, as its commit paid; one saved since says which.
  const face = { opens: 5 };
  assert.deepEqual(envelopeOf({ ...draft, face }), letterScript(xonlyOf(new Uint8Array(32).fill(7)), body, face, LEGACY_CONTENT_TYPE));
  assert.deepEqual(envelopeOf({ ...draft, face, ctype: CONTENT_TYPE }), letterScript(xonlyOf(new Uint8Array(32).fill(7)), body, face));
  assert.deepEqual(faceOf({ envelope: "nope" }, 5), { opens: 5 }); // a malformed id: the SVG
  assert.deepEqual(faceOf({}, 5), { opens: 5 });
});

test("postage goes to a test network's P2WPKH or P2TR address, else back", () => {
  assert.equal(postageAddress(TB), TB);
  assert.equal(postageAddress("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
  assert.equal(postageAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), null); // mainnet
  assert.equal(postageAddress("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"), null); // P2PKH: not one api/gift.py takes
  assert.equal(postageAddress("18 岁的小满"), null);
});

test("what inscribing costs: vbytes × fee rate, and the photo's share", () => {
  const face = { opens: 200_010 };
  const plain = letterCost(300, 0, 4, face);
  assert.deepEqual(plain, { vbytes: inscriptionVbytes(300, 0, face), photoVbytes: 0, fee: inscriptionVbytes(300, 0, face) * 4, photoFee: 0 });
  const photo = letterCost(300, 25_000, 4, face);
  assert.equal(photo.photoVbytes, inscriptionVbytes(300, 25_000, face) - inscriptionVbytes(300, 0, face));
  assert.ok(photo.photoVbytes > 6_200 && photo.photoVbytes < 6_400); // ~25,028 witness bytes / 4
  assert.equal(photo.photoFee, photo.photoVbytes * 4);
  assert.equal(letterCost(300, 0, 1.5, face).fee, Math.ceil(inscriptionVbytes(300, 0, face) * 1.5));
  assert.ok(plain.vbytes - letterCost(300, 0, 4, { delegate: "ab".repeat(32) + "i0" }).vbytes > 150); // by delegate, the SVG isn't paid for
});

test("the fee rate: the explorer's estimate floored at its lowest mined rate; no estimate, no rate", () => {
  assert.equal(pickFeeRate({ "2": 3.2 }), 4);
  // mempool's halfHourFee first (2026-11-10): an empty chain's wandering estimatesmartfee no longer sets the price.
  assert.equal(pickFeeRate({ "2": 3 }, { fastestFee: 1, halfHourFee: 1, economyFee: 1, minimumFee: 1 }), 1);
  assert.equal(pickFeeRate({ "2": 1 }, { halfHourFee: 2.4, economyFee: 1, minimumFee: 1 }), 3);
  assert.equal(pickFeeRate(null, { halfHourFee: 7 }), 7);
  assert.equal(pickFeeRate({ "6": 2 }, { economyFee: 5, minimumFee: 3 }), 5);
  assert.equal(pickFeeRate({ "2": 8 }, { economyFee: 5, minimumFee: 3 }), 8);
  assert.equal(pickFeeRate({ "2": 1 }, { minimumFee: 2 }), 2);
  assert.equal(pickFeeRate({ "2": 900 }), MAX_FEE_RATE);
  assert.throws(() => pickFeeRate({}), /no fee estimate/);
  assert.throws(() => pickFeeRate({ "144": 1 }, { economyFee: 5 }), /no fee estimate/);
  assert.throws(() => pickFeeRate(null), /no fee estimate/);
  assert.throws(() => pickFeeRate({ "2": Number.NaN }), /no fee estimate/);
});

test("the explorer: only https on mempool.space (the network's own API) or Satsworld's host; else the default", () => {
  assert.equal(trustedEsplora("https://mempool.space/signet/api/", "signet"), ESPLORA.signet);
  assert.equal(trustedEsplora(null, "mainnet"), "https://mempool.space/api");
  assert.equal(trustedEsplora("https://mempool.space/api", "mainnet"), "https://mempool.space/api");
  assert.equal(trustedEsplora("https://evil.example/api", "mainnet"), ESPLORA.mainnet);
  assert.equal(trustedEsplora("http://mempool.space/api", "mainnet"), ESPLORA.mainnet);
  assert.equal(trustedEsplora("https://mempool.space/signet/api", "mainnet"), ESPLORA.mainnet); // another network's chain
  assert.equal(trustedEsplora("https://user:pw@mempool.space/api", "mainnet"), ESPLORA.mainnet);
  assert.equal(trustedEsplora("demo", "signet"), ESPLORA.signet);
  assert.equal(trustedEsplora("not a url", "signet"), ESPLORA.signet);
  assert.equal(trustedEsplora("https://api.satsworld.test/esplora", "mainnet", ["api.satsworld.test"]), "https://api.satsworld.test/esplora");
});

test("the tip: the explorer's must agree with the rules' within a few blocks, or nothing is sealed", async () => {
  const rules = { network: "mainnet" as const, tip: 900_000 };
  assert.equal(await checkTip(rules, async () => 900_000 + TIP_SLACK), 900_000 + TIP_SLACK);
  assert.equal(await checkTip(rules, async () => 900_000 - TIP_SLACK), 900_000 - TIP_SLACK);
  await assert.rejects(checkTip(rules, async () => 900_000 + TIP_SLACK + 1), /差异过大/);
  await assert.rejects(checkTip(rules, async () => 800_000), /差异过大/);
  await assert.rejects(checkTip(rules, async () => Promise.reject(new Error("down"))), /最新区块/);
  await assert.rejects(checkTip(rules, async () => Number.NaN), /最新区块/);
  // A stuck first explorer: the backup is asked on the re-ask, and sealing goes on when it agrees.
  assert.equal(await checkTip(rules, tipThenBackup(async () => 899_988, async () => 900_001)), 900_001);
  await assert.rejects(checkTip(rules, tipThenBackup(async () => 899_988, async () => 899_988)), /差异过大/);
  await assert.rejects(checkTip(rules, tipThenBackup(async () => 899_988)), /差异过大/);
  await assert.rejects(checkTip({ ...rules, tip: null }, async () => 900_000), /最新区块/);
  // Sealing asks it: a server's tip far from the explorer's seals neither a letter nor a gift.
  const sealed = await encryptLetter("信", null, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const far = async () => RULES.tip + 50;
  await assert.rejects(prepareLetter({ rules: RULES, chainTip: far, ...sealed, openAt, now, recipient: "小满" }), /差异过大/);
  await assert.rejects(prepareGift({ locked: true, password: "a long enough password", rules: RULES, chainTip: far, walletKey: null, refundAddress: null, ...sealed, openAt, now, recipient: "小满", author: "tb1qsender", choice: { ...NO_GIFT, on: true, refund: false } }), /差异过大/);
});

test("the refund key: the untweaked key of the sender's own Taproot address, else nothing is sealed", async () => {
  const sealed = await encryptLetter("礼物", null, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const mine = xonlyOf(new Uint8Array(32).fill(5)), other = xonlyOf(new Uint8Array(32).fill(6));
  const own = btc.p2tr(mine, undefined, btc.TEST_NETWORK).address!;
  const base = { locked: true, password: "a long enough password", rules: RULES, chainTip: TIP, walletKey: hex.encode(mine), refundAddress: own, ...sealed, openAt, now, recipient: "小满", author: own, choice: { ...NO_GIFT, on: true, refund: true } };
  assert.equal((await prepareGift(base)).gift.sender_key, hex.encode(mine));
  // Pasted: the same key (33-byte form too) is taken; another one is refused.
  assert.equal((await prepareGift({ ...base, choice: { ...base.choice, senderKey: "02" + hex.encode(mine) } })).gift.sender_key, hex.encode(mine));
  await assert.rejects(prepareGift({ ...base, choice: { ...base.choice, senderKey: hex.encode(other) } }), /不匹配/);
  // The wallet's key not its address's, no Taproot address, or one on another network: refused.
  await assert.rejects(prepareGift({ ...base, walletKey: hex.encode(other) }), /不匹配/);
  await assert.rejects(prepareGift({ ...base, refundAddress: null }), /Taproot/);
  await assert.rejects(prepareGift({ ...base, refundAddress: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" }), /Taproot/);
  await assert.rejects(prepareGift({ ...base, refundAddress: btc.p2tr(mine, undefined, btc.NETWORK).address! }), /Taproot/);
  // No key from the wallet: no address at all (disconnected) or a non-Taproot one, each said plainly.
  await assert.rejects(prepareGift({ ...base, walletKey: null, refundAddress: null }), /断开/);
  await assert.rejects(prepareGift({ ...base, walletKey: null, refundAddress: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" }), /tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx/);
  // No refund: no key needed.
  assert.equal((await prepareGift({ ...base, refundAddress: null, walletKey: null, choice: { ...base.choice, refund: false } })).gift.sender_key, null);
});

test("a confirmed draft forgets the reveal key and a plain 礼物钥匙; the backup file carries them before", async () => {
  const sealed = await encryptLetter("礼物", null, "a long enough password");
  const now = 1_800_000_000, openAt = now + 6_000;
  const g = await prepareGift({ locked: true, password: "a long enough password", rules: RULES, chainTip: TIP, walletKey: null, refundAddress: null, ...sealed, openAt, now, recipient: "小满", author: "tb1qsender", choice: { ...NO_GIFT, on: true, refund: false } });
  const draft = { ...g.draft, capsuleId: "cap1", timelock: { ...g.draft.timelock, c: "cap1", gk: "12".repeat(32) }, commit: { txid: "ab".repeat(32), vout: 0, value: 120_000 }, reveal: "cd".repeat(32), done: true };
  const file = draftBackup(draft);
  assert.equal(file.name, "satsworld-gift-cap1.json");
  assert.equal(JSON.parse(file.text).draft.revealSecret, draft.revealSecret);
  const f = forgetSecrets(draft);
  assert.deepEqual([f.revealSecret, f.timelock?.gk, f.keyDropped, f.forgot], ["", null, true, true]);
  assert.ok(!JSON.stringify(f).includes(draft.revealSecret) && !JSON.stringify(f).includes(draft.timelock.gk!));
  assert.deepEqual([f.commit, f.reveal, f.timelock?.rk, f.body], [draft.commit, draft.reveal, draft.timelock.rk, draft.body]);
  // A letter (no 时间锁): its link's half stays, so the sender can still read it; nothing was a card.
  const l = await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: "小满" });
  const fl = forgetSecrets({ ...l.draft, capsuleId: "cap2", done: true });
  assert.deepEqual([fl.revealSecret, fl.letter?.half, fl.keyDropped, fl.timelock], ["", l.half, undefined, undefined]);
});

test("onCommit drops everything derived from the replaced commit in one step (R2-2)", () => {
  const d = {
    capsuleId: "c1", network: "signet", sats: 10_000, address: "tb1q", revealSecret: "00", envelope: {} as never,
    commit: { txid: "a".repeat(64), vout: 0, value: 12_000 }, reveal: "b".repeat(64), revealFee: 900, revealTx: { hex: "", txid: "b".repeat(64) }, done: true,
    timelock: { ct: "a".repeat(64), t: "b".repeat(64) } as never,
  } as never;
  const n = onCommit(d, { txid: "c".repeat(64), vout: 1, value: 12_000 }) as Record<string, unknown>;
  assert.equal((n.commit as { txid: string }).txid, "c".repeat(64));
  for (const k of ["reveal", "revealFee", "revealTx", "done"]) assert.equal(k in n, false, k);
  assert.deepEqual(n.timelock, { ct: "c".repeat(64), t: null });
  assert.equal(n.revealSecret, "00");
});

test("the fee shown is the most a reveal pays: its change back to the sender is counted (A1, 2026-11-09)", async () => {
  for (const [text, photo, locked] of [["A hello, three days late, right on time.", null, false], ["给十年后的你。".repeat(60), new Uint8Array(20_000).fill(7), true]] as const) {
    const sealed = await encryptLetter(text, photo, locked ? "a long enough password" : undefined);
    const now = 1_800_000_000, openAt = now + 6_000;
    const p = await prepareLetter({ rules: RULES, chainTip: TIP, ...sealed, openAt, now, recipient: "小满", locked });
    const draft = { ...p.draft, address: TB, capsuleId: "x" };
    const envelope = envelopeOf(draft), secret = hex.decode(draft.revealSecret);
    const face = draft.face;
    const est = letterCost(new TextEncoder().encode(text).length, photo?.length ?? 0, 3, face, 0, locked).vbytes - COMMIT_VBYTES;
    const commit = { txid: "11".repeat(32), vout: 0, value: POSTAGE + 100_000 };
    const real = buildReveal({ secret, envelope, commit, giftAddress: TB, giftSats: POSTAGE, change: TB, fee: revealFee(secret, envelope, TB, POSTAGE, 3, TB) });
    assert.ok(real.change > 0);
    assert.ok(est >= real.vsize, `estimated ${est} < real ${real.vsize}`);
    assert.ok(est - real.vsize < 40, `estimated ${est}, real ${real.vsize}: too far over`);
  }
});

test("a gift card names the envelope's day, not the earlier block estimate (E10)", () => {
  const opens = Date.UTC(2026, 10, 18) / 1000, now = Date.UTC(2026, 10, 10, 7, 50);
  const x = { h: 976_380, d: roundAtOrAfter(opens) };
  const at = cardUnlockAt(x, 975_250, now)!;
  assert.equal(new Date(at).toISOString().slice(0, 10), "2026-11-18");
  // A block due after the envelope's day: the block's day.
  assert.equal(new Date(cardUnlockAt(x, 974_000, now)!).toISOString().slice(0, 10), "2026-11-26");
  assert.equal(cardUnlockAt(x, 976_380, now), null);
  assert.equal(cardUnlockAt(x, null, now), null);
});
