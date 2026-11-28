// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import {test} from 'node:test';import assert from 'node:assert/strict';import {sweepPlan} from '../web/lib/gift.ts';
test('mixed-case duplicate transaction output rejected',()=>{const txid='ab'.repeat(32);assert.throws(()=>sweepPlan([{txid,vout:0,value:100000},{txid:txid.toUpperCase(),vout:0,value:100000}],2),/duplicate UTXO/)});
test('distinct indices of one tx are not duplicates',()=>{const txid='ab'.repeat(32);assert.equal(sweepPlan([{txid,vout:0,value:100000},{txid:txid.toUpperCase(),vout:1,value:100000}],2).coins.length,2)});
