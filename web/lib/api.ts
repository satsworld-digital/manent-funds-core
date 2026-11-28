// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Extracted type only; source: reference/web/lib/api.ts. No HTTP client.
import type { GiftNetwork } from "./gift.ts";
export type GiftRules = { network: GiftNetwork; tiers: number[]; min_sats: number; max_sats: number; refund_blocks: number; block_seconds: number; tip: number | null; esplora: string; explorer: string; envelope?: string | null; envelopes?: Record<string, string>; live?: boolean }; // envelopes: each style's envelope inscription id; envelope: the shared envelope's inscription id (api/gift.py envelopes), null: the SVG; live: the demo's 真实 Signet (lib/signet.ts)
