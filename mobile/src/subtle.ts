// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The slice of WebCrypto's crypto.subtle that the website's letter encryption uses (web/lib/capsule.ts),
// for React Native, which has none: SHA-256, AES-256-GCM and PBKDF2-SHA256 from @noble (audited, the
// same libraries the gift code already uses). Keys are plain objects holding their raw bytes; nothing
// outside this file looks inside them.
//
// PBKDF2 at the website's 600,000 iterations is slow in pure JavaScript on a phone (seconds, and
// minutes in a debug build). It only runs for a letter with a password (只给收信人). The system's own
// (modules/pbkdf2, handed in by ./polyfills.ts) takes a fraction of a second; without it, the
// JavaScript one says how far it has got (onPbkdf2Progress) so the screen can show it.

import { gcm } from "@noble/ciphers/aes.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { useEffect, useState } from "react";

import { t } from "../../web/lib/i18n/index.ts";

type Pbkdf2 = (password: Uint8Array, salt: Uint8Array, iterations: number, length: number) => Promise<Uint8Array>;
let native: Pbkdf2 | null = null;
/** Use the system's PBKDF2-HMAC-SHA256 instead of the JavaScript one. */
export function useNativePbkdf2(fn: Pbkdf2) {
  native = fn;
}

let progress: ((done: number) => void) | null = null;
/** Hear how far a running PBKDF2 has got, 0 to 1; returns the way to stop listening. */
export function onPbkdf2Progress(fn: (done: number) => void) {
  progress = fn;
  return () => {
    if (progress === fn) progress = null;
  };
}

/** How far the running PBKDF2 has got (0 to 1), or null when none is reporting (the system's own reports nothing). */
export function usePbkdf2Progress(): number | null {
  const [done, setDone] = useState<number | null>(null);
  useEffect(() => onPbkdf2Progress((x) => setDone(x < 1 ? x : null)), []);
  return done;
}

/** The line under a password box while it opens: how far, when the JavaScript PBKDF2 is the one running. */
export const unlocking = (done: number | null) =>
  done != null ? t("正在使用口令解密… {n}%", { n: Math.round(done * 100) }) : t("正在使用口令解密，请稍候…");

/** Lets the screen draw (the button's spinner, the line under it) before a long piece of work starts. */
export const nextFrame = () => new Promise<void>((r) => requestAnimationFrame(() => setTimeout(r, 0)));

/** PBKDF2-HMAC-SHA256 for keys of up to one block (32 bytes), yielding to the screen every ~20 ms. */
async function pbkdf2(password: Uint8Array, salt: Uint8Array, c: number, dkLen: number): Promise<Uint8Array> {
  if (dkLen > 32 || c < 1) throw new Error("PBKDF2 here makes keys of up to 32 bytes");
  const prf = hmac.create(sha256, password);
  const first = new Uint8Array(salt.length + 4);
  first.set(salt);
  first[salt.length + 3] = 1; // INT_32_BE(1)
  let w = prf.clone();
  w.update(first);
  const u = w.digest();
  const t = u.slice();
  let last = Date.now();
  for (let i = 1; i < c; i++) {
    w = prf._cloneInto(w);
    w.update(u);
    w.digestInto(u);
    for (let j = 0; j < 32; j++) t[j] ^= u[j];
    if ((i & 1023) === 0 && Date.now() - last > 20) {
      progress?.(i / c);
      await new Promise((r) => setTimeout(r, 0));
      last = Date.now();
    }
  }
  progress?.(1);
  prf.destroy();
  w.destroy();
  return t.slice(0, dkLen);
}

type Key = { type: "secret"; algorithm: { name: string }; extractable: boolean; usages: string[]; raw: Uint8Array };

const bytes = (b: BufferSource): Uint8Array =>
  b instanceof Uint8Array ? b : ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b as ArrayBuffer);
const out = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;
const nameOf = (a: AlgorithmIdentifier | { name: string }) => (typeof a === "string" ? a : a.name).toUpperCase();
const rawOf = (k: CryptoKey) => (k as unknown as Key).raw;

function aes(algorithm: AesGcmParams, key: CryptoKey) {
  if (nameOf(algorithm) !== "AES-GCM") throw new Error(`unsupported cipher ${nameOf(algorithm)}`);
  if ((algorithm.tagLength ?? 128) !== 128) throw new Error("only 128-bit GCM tags");
  const aad = algorithm.additionalData ? bytes(algorithm.additionalData) : undefined;
  return gcm(rawOf(key), bytes(algorithm.iv), aad);
}

export const subtle = {
  async digest(algorithm: AlgorithmIdentifier, data: BufferSource): Promise<ArrayBuffer> {
    if (nameOf(algorithm) !== "SHA-256") throw new Error(`unsupported digest ${nameOf(algorithm)}`);
    return out(sha256(bytes(data)));
  },
  async importKey(format: string, keyData: BufferSource, algorithm: AlgorithmIdentifier, extractable: boolean, usages: string[]): Promise<CryptoKey> {
    if (format !== "raw") throw new Error(`unsupported key format ${format}`);
    const name = nameOf(algorithm);
    const raw = bytes(keyData).slice();
    if (name === "AES-GCM" && raw.length !== 16 && raw.length !== 32) throw new Error("AES keys are 16 or 32 bytes");
    if (name !== "AES-GCM" && name !== "PBKDF2") throw new Error(`unsupported key ${name}`);
    const key: Key = { type: "secret", algorithm: { name }, extractable, usages, raw };
    return key as unknown as CryptoKey;
  },
  async deriveKey(algorithm: Pbkdf2Params, base: CryptoKey, derived: AesKeyGenParams, extractable: boolean, usages: string[]): Promise<CryptoKey> {
    if (nameOf(algorithm) !== "PBKDF2" || nameOf(algorithm.hash) !== "SHA-256") throw new Error("only PBKDF2 with SHA-256");
    if (nameOf(derived) !== "AES-GCM") throw new Error("only AES-GCM keys");
    const args = [rawOf(base), bytes(algorithm.salt), algorithm.iterations, derived.length / 8] as const;
    let raw: Uint8Array | null = null;
    if (native) raw = await native(...args).catch(() => null); // a failure falls back to the JavaScript one
    if (!raw || raw.length !== args[3]) raw = await pbkdf2(...args);
    const key: Key = { type: "secret", algorithm: { name: "AES-GCM" }, extractable, usages, raw };
    return key as unknown as CryptoKey;
  },
  async encrypt(algorithm: AesGcmParams, key: CryptoKey, data: BufferSource): Promise<ArrayBuffer> {
    return out(aes(algorithm, key).encrypt(bytes(data)));
  },
  async decrypt(algorithm: AesGcmParams, key: CryptoKey, data: BufferSource): Promise<ArrayBuffer> {
    try {
      return out(aes(algorithm, key).decrypt(bytes(data)));
    } catch {
      // WebCrypto's OperationError: a wrong key, or the bytes were changed
      throw new Error("The operation failed for an operation-specific reason");
    }
  },
};
