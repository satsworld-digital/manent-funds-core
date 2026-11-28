// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// drand timelock encryption for 礼物 (lib/gift.ts): the letter's key is encrypted to a future
// round of drand quicknet, the League of Entropy's 3-second beacon, and anyone can decrypt it once
// that round's signature is out, with or without unimap. tlock-js does the work; it is loaded only
// when a gift is sealed or opened.
//
// Encrypting needs only the network's public key, which is fixed and kept here, so sealing works
// offline. Decrypting fetches the round's beacon from drand's relays and checks its signature.

/** drand quicknet (unchained BLS on G1, RFC 9380): what tlock-js calls mainnet. */
export const QUICKNET = {
  hash: "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  genesis: 1692803367,
  period: 3,
  url: "https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
};

/** The first quicknet round out at or after unix time t (seconds). */
export function roundAtOrAfter(t: number): number {
  return Math.max(1, Math.ceil((t - QUICKNET.genesis) / QUICKNET.period) + 1);
}

/** When a round comes out (unix seconds). */
export const roundTime = (round: number) => QUICKNET.genesis + (round - 1) * QUICKNET.period;

type Tlock = typeof import("tlock-js");
/** tlock-js is CommonJS: its exports are on default under Node, on the namespace under a bundler. */
async function load(): Promise<Tlock> {
  const m = (await import("tlock-js")) as Tlock & { default?: Tlock };
  return m.default?.timelockEncrypt ? m.default : m;
}

/** bytes, timelock-encrypted to round: an armored age file (-----BEGIN AGE ENCRYPTED FILE-----). */
export async function tlockEncrypt(round: number, bytes: Uint8Array): Promise<string> {
  const tl = await load();
  const info = tl.defaultChainInfo; // quicknet's public key and scheme, as shipped with tlock-js
  if (info.hash !== QUICKNET.hash) throw new Error("tlock-js isn't on drand quicknet");
  const offline = { options: {}, chain: () => ({ baseUrl: QUICKNET.url, info: async () => info }), latest: () => Promise.reject(new Error("offline")), get: () => Promise.reject(new Error("offline")) };
  return tl.timelockEncrypt(round, tl.Buffer.from(bytes), offline as unknown as Parameters<typeof tl.timelockEncrypt>[2]);
}

/** drand's public relays, the League of Entropy's own first. */
const RELAYS = ["https://api.drand.sh", "https://api2.drand.sh", "https://api3.drand.sh", "https://drand.cloudflare.com"];

/** The beacon for a round from drand's relays, with the key and scheme kept here: no chain-info
 * fetch. Its signature isn't checked on its own: that costs two more pairings, slow on a phone
 * (Hermes runs @noble/curves' BigInt maths a long way behind Node), and the timelock already does it,
 * since a wrong signature can't open the ciphertext (lib/gift.ts reads the key it gives as AES-GCM). */
function quicknet(tl: Tlock, timeoutMs: number) {
  const info = tl.defaultChainInfo;
  const chain = { baseUrl: QUICKNET.url, info: async () => info };
  return {
    options: { disableBeaconVerification: true, noCache: false },
    chain: () => chain,
    latest: () => Promise.reject(new Error("not used")),
    // Each relay in turn, sharing the time: one down or blocked doesn't keep the letter shut.
    get: async (round: number) => {
      const until = Date.now() + timeoutMs;
      let last: unknown = null;
      for (const relay of RELAYS) {
        const left = until - Date.now();
        if (left <= 0) break;
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), Math.max(left / 2, Math.min(left, 3_000)));
        try {
          const res = await fetch(`${relay}/${QUICKNET.hash}/public/${round}`, { signal: stop.signal });
          if (res.ok) return await res.json();
          last = new Error(`drand: ${res.status}`);
        } catch (e) {
          last = e;
        } finally {
          clearTimeout(timer);
        }
      }
      throw last ?? new Error("drand didn't answer");
    },
  };
}

/** tlockEncrypt's bytes back, once the round is out; throws before then, or if drand can't be reached in time. */
export async function tlockDecrypt(armored: string, timeoutMs = 10_000): Promise<Uint8Array> {
  const tl = await load();
  if (tl.defaultChainInfo.hash !== QUICKNET.hash) throw new Error("tlock-js isn't on drand quicknet");
  const client = quicknet(tl, timeoutMs) as unknown as Parameters<typeof tl.timelockDecrypt>[1];
  return new Uint8Array(await tl.timelockDecrypt(armored, client));
}
