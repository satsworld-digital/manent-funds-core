// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The polyfill against Node's own WebCrypto, through the website's letter code: what one seals the
// other opens, both ways, with and without a password.
import assert from "node:assert/strict";
import { test } from "node:test";
import { pbkdf2Sync, webcrypto } from "node:crypto";

import { subtle, useNativePbkdf2 } from "./subtle.ts";

const native = webcrypto.subtle;
const useSubtle = (s: unknown) => Object.defineProperty(globalThis.crypto, "subtle", { value: s, configurable: true });

const { encryptLetter, openLetter, unlockLetter, lockSecret, unlockSecret, sha256Hex, WrongPassword } = await import("../../web/lib/capsule.ts");

test("sha256 matches", async () => {
  const data = new TextEncoder().encode("时间胶囊");
  useSubtle(subtle);
  const ours = await sha256Hex(data);
  useSubtle(native);
  assert.equal(ours, await sha256Hex(data));
});

for (const [from, to, name] of [[subtle, native, "polyfill seals, WebCrypto opens"], [native, subtle, "WebCrypto seals, polyfill opens"]] as const) {
  test(name, async () => {
    const photo = new Uint8Array([1, 2, 3, 4, 5]);
    useSubtle(from);
    const plain = await encryptLetter("给 18 岁的小满", photo);
    const pw = await encryptLetter("只给你", null, "correct horse", );
    const secret = new Uint8Array(32).fill(7), bound = new Uint8Array(32).fill(9);
    const locked = await lockSecret(secret, "correct horse", bound, 2_000);
    useSubtle(to);
    const opened = await openLetter(plain.ciphertext, plain.key, plain.photo);
    assert.ok(!("locked" in opened));
    assert.equal(opened.text, "给 18 岁的小满");
    assert.deepEqual([...opened.photo!], [...photo]);
    const inner = await openLetter(pw.ciphertext, pw.key, null);
    assert.ok("locked" in inner);
    await assert.rejects(unlockLetter(inner.locked, "wrong one"), WrongPassword);
    assert.equal((await unlockLetter(inner.locked, "correct horse")).text, "只给你");
    assert.deepEqual([...(await unlockSecret(locked, "correct horse", bound))], [...secret]);
    await assert.rejects(unlockSecret(locked, "nope", bound), WrongPassword);
  });
}

test("a wrong key throws", async () => {
  useSubtle(subtle);
  const a = await encryptLetter("x"), b = await encryptLetter("y");
  await assert.rejects(openLetter(a.ciphertext, b.key, null));
});

// The system's PBKDF2 (modules/pbkdf2) stands in for the JavaScript one, and a failing one falls back.
test("a native PBKDF2 is used, and a failing one falls back", async () => {
  let calls = 0;
  useNativePbkdf2(async (pw, salt, c, len) => (calls++, new Uint8Array(pbkdf2Sync(pw, salt, c, len, "sha256"))));
  useSubtle(subtle);
  const sealed = await encryptLetter("只给你", null, "correct horse");
  assert.ok(calls > 0);
  useSubtle(native);
  const inner = await openLetter(sealed.ciphertext, sealed.key, null);
  assert.ok("locked" in inner);
  assert.equal((await unlockLetter(inner.locked, "correct horse")).text, "只给你");
  useNativePbkdf2(async () => {
    throw new Error("no module");
  });
  useSubtle(subtle);
  assert.equal((await unlockLetter(inner.locked, "correct horse")).text, "只给你");
});
