// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

const original = globalThis.fetch;
globalThis.fetch = (input, init) => {
 const url = new URL(typeof input === 'string' ? input : input.url ?? input);
 if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1') throw new Error('Experiment blocks all non-loopback requests');
 return original(input, init);
};
