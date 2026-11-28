// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Which language the server renders a page in, kept apart from index.ts so proxy.ts can use it
// without the English dictionary.

export type Lang = "zh" | "en";
export const LANG_KEY = "unimap.lang";

const isLang = (v: string | null | undefined): v is Lang => v === "zh" || v === "en";

/** ?lang= on the link first (the Chinese pages search engines are pointed to), then the visitor's
 * own choice, then Chinese for a browser that lists Chinese among its languages, and English for everyone else,
 * search engines and AI crawlers included. */
export function pickLang(query: string | null, saved: string | null | undefined, acceptLanguage: string | null): Lang {
  if (isLang(query)) return query;
  if (isLang(saved)) return saved;
  const asked = (acceptLanguage ?? "").split(",").map((l) => l.trim().toLowerCase());
  return asked.some((l) => l.startsWith("zh") && !/;\s*q=0(\.0*)?$/.test(l)) ? "zh" : "en";
}
