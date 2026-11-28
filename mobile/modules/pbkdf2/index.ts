// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The system's PBKDF2-HMAC-SHA256 (./ios, ./android), or null where this module isn't built in: the
// web preview, or an app built before it was added. Bytes go across as base64.
import { requireOptionalNativeModule } from "expo";

type Native = { pbkdf2Sha512?(password: string, salt: string, iterations: number, length: number): Promise<string>; pbkdf2Sha256(password: string, salt: string, iterations: number, length: number): Promise<string> };

export const SatsPbkdf2 = requireOptionalNativeModule<Native>("SatsPbkdf2");
