// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Two languages: Chinese, which the source is written in, and English.
//
// Write UI text in Chinese wrapped in t(): t("关注") or t("{n} 个街区", { n }). The English is
// looked up by that exact Chinese text in lib/i18n/en/*.ts; anything missing falls back to the
// Chinese (lib/i18n.test.ts fails on a t() literal without an English entry). For text with
// elements inside, tn() fills placeholders with React nodes: tn("属于园区 {name}", { name: <b>…</b> }).
//
// The language lives in a module variable so plain functions in lib/ can translate too.
// LangProvider sets it and re-mounts the page when it changes, so everything re-renders. On the
// server it is set per request while the page renders; code that runs outside that render, like
// generateMetadata, uses tl() with the request's language instead.

import { Fragment, createElement, type ReactNode } from "react";

import { EN } from "./en/index.ts";
import { LANG_KEY, type Lang } from "./pick.ts";

export { LANG_KEY, pickLang, type Lang } from "./pick.ts";

let current: Lang = "zh";
export const lang = () => current;
export function setLang(l: Lang) {
  current = l;
}

/** The language the visitor picked with the header's switch, if they have. The server renders in the
 * language pickLang() gives (proxy.ts), which goes by the same choice once its cookie is set. */
export function savedLang(): Lang | null {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved === "zh" || saved === "en") return saved;
  } catch {}
  return null;
}

type Vars = Record<string, string | number>;

// A key may end in "#context" when the same Chinese needs different English, e.g. t("居民#one")
// for a single resident's badge; the Chinese shown is the part before the "#". Only a lowercase
// word glued to the end counts, so "地块 #{n}" and "#Bitmap #unimap" are shown as written.
const CONTEXT = /(?<=\S)#[a-z]+$/;
function lookup(zh: string, l: Lang = current): string {
  const text = zh.replace(CONTEXT, "");
  return l === "en" ? EN[zh] ?? text : text;
}

const fill = (s: string, vars?: Vars) => (vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : s);

export const t = (zh: string, vars?: Vars): string => fill(lookup(zh), vars);

/** t() in a given language rather than the current one, for server code that knows the request's
 * language (page titles and descriptions, structured data). */
export const tl = (l: Lang, zh: string, vars?: Vars): string => fill(lookup(zh, l), vars);

/** t() with React nodes in the placeholders. */
export function tn(zh: string, vars: Record<string, ReactNode>): ReactNode {
  const parts = lookup(zh).split(/\{(\w+)\}/g);
  return parts.map((p, i) => createElement(Fragment, { key: i }, i % 2 ? (vars[p] ?? `{${p}}`) : p));
}

/** Locale for toLocaleString and friends. */
export const locale = () => (current === "en" ? "en-US" : "zh-CN");
