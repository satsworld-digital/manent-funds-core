// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import type { GiftDraft } from './giftseal.ts';
import { t } from './i18n/index.ts';

export function needsGiftPasswordRepair(d: GiftDraft | null | undefined): d is GiftDraft {
  return !!d?.timelock && (!d.locked || d.timelock.pw !== 1 || !!d.timelock.gk || (!d.timelock.ek && !d.recipientWallet));
}
export function canRepairUnpaidGift(d: GiftDraft | null | undefined): d is GiftDraft {
  return needsGiftPasswordRepair(d) && !d.commit && !d.commitTx && !d.reveal && !d.revealTx && !d.done;
}
/** Retire only through the server's existing unpaid-only endpoint. No automatic payment.
 * Archive first; a timeout/conflict keeps the old binding, even if the server received the request.
 */
export async function repairUnpaidGift(d: GiftDraft, ops: {
  archive: () => void | Promise<void>;
  retire: () => Promise<void>;
  detach: () => void | Promise<void>;
}): Promise<void> {
  if (!canRepairUnpaidGift(d)) throw new Error(t('付款状态不允许重新设置，请保留原记录继续恢复。'));
  await ops.archive();
  await ops.retire();
  await ops.detach();
}
export function archiveGiftRepair(d: GiftDraft): void {
  // Historical storage namespace: keep it so existing recovery archives remain discoverable.
  // Renaming requires an explicit, lossless migration; branding alone is not a reason to move secrets.
  const key = `unimap.gift-repair.${d.capsuleId}`;
  const value = JSON.stringify(d);
  localStorage.setItem(key, value);
  if (localStorage.getItem(key) !== value) throw new Error(t('无法保存原记录，已停止，请保留本机数据。'));
}
