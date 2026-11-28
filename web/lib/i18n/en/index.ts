// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

export const EN: Record<string,string> = {
  "{n} 聪": "{n} sats",
  "大约 {n} 年": "about {n} years",
  "大约 {n} 天": "about {n} days",
  "大约 {n} 小时": "about {n} hours",
  "大约 {n} 分钟": "about {n} minutes",
  "另有 {n}随信封转给收信人：比特币要求的最低金额，信封铭文附在上面。": "Another {n} go to the recipient with the envelope: the minimum Bitcoin requires, which the envelope inscription sits on.",
  "另有 {n}随信封留在你的钱包中：比特币要求的最低金额，信封铭文附在上面，仍归你所有。": "Another {n} stay in your wallet with the envelope: the minimum Bitcoin requires, which the envelope inscription sits on. They are still yours.",
  "钱包确认时显示的金额会包含这 {n}，共 {all}。": "Your wallet's confirmation includes these {n}: {all} in all.",
  "{n} 聪（约 {usd}）": "{n} sats (about {usd})",
  "无法将照片压缩至 {size} 以内，请更换照片。": "This photo cannot be compressed to under {size}. Please choose another.",
  "约 {usd}": "About {usd}",
  "这封信用了更新的口令格式，刷新页面再试。": "This letter uses a newer password format. Reload the page and try again.",
  "书信的口令信息损坏，无法开启。请检查收信链接是否完整。": "The letter's password data is damaged. Check that you have the complete recipient link.",
  "请通过 HTTPS 安全链接访问本页，以使用浏览器加密功能。": "Open this page over HTTPS to enable encryption in your browser.",
  "{moment}写下 · {day}开启": "{moment} · opens {day}",
  "{moment}写下": "{moment}",
  "写于 {from} · {day}开启": "Written {from} · opens {day}",
  "写于 {from}": "Written {from}",
  "礼物至少 {n} 聪。": "A gift is at least {n} sats.",
  "测试网上的礼物最多 {n} 聪。": "On the test network a gift is at most {n} sats.",
  "暂无法获取测试网最新区块，请稍后重试。": "The latest test-network block is unavailable. Please try again later.",
  "收信人公钥格式不正确，应为 64 或 66 位十六进制字符。": "Invalid recipient public key. Enter 64 or 66 hexadecimal characters.",
  "没能从钱包拿到地址：钱包可能断开了和本网站的连接。请退出登录，用钱包重新连接后再封存。": "Couldn't get an address from your wallet: it may have disconnected from this site. Sign out, connect the wallet again and seal.",
  "当前钱包地址 {address} 不支持礼物取回。请在钱包中切换至以 {prefix} 开头的 Taproot 地址后重新登录。": "Your wallet's current address {address} can't reclaim a gift. Switch the wallet to a Taproot address starting {prefix} and sign in again.",
  "此公钥与收信地址不匹配。请收信人重新从钱包获取公钥，不要填写地址中的字符。": "This public key does not match the recipient address. Ask the recipient to retrieve it from their wallet again. Do not extract it from the address.",
  "礼物卡中的密钥信息损坏，请检查礼物卡是否完整。": "The gift key data is damaged. Check that your gift card is complete.",
  "这张礼物卡用了更新的口令格式，刷新页面再试。": "This gift card uses a newer password format. Refresh the page and try again.",
  "请先为「只给收信人」设置口令。": "Set a password to enable “Recipient only”.",
  "礼物最多 {n} 聪。": "A gift is at most {n} sats.",
  "暂无法获取比特币最新区块，请稍后重试。": "The latest Bitcoin block is unavailable. Please try again later.",
  "Satsworld 提供的区块高度 {server} 与区块浏览器显示的 {seen} 差异过大，本次未封存。请稍后重试；若问题持续，请联系我们。": "Satsworld's block height ({server}) differs too much from the explorer's ({seen}). Sealing was not completed. Try again later, or contact us if the issue continues.",
  "随信附送比特币需要 Taproot 地址（{prefix} 开头），钱包没有提供。请在钱包里切换到 Taproot 账户，重新连接后再封存。": "A gift needs a Taproot address (starting {prefix}), and your wallet didn't give one. Switch the wallet to a Taproot account, connect again and seal.",
  "取回公钥与钱包的 Taproot 地址不匹配，无法用于取回签名。请清空此项，使用钱包自己的公钥。": "The reclaim public key does not match your wallet's Taproot address. Clear this field to use the wallet's own key.",
  "钱包公钥与其 Taproot 地址不匹配，无法用于取回签名。请在钱包里切换到 Taproot 账户，重新连接后再封存。": "The wallet's public key does not match its Taproot address. Switch the wallet to a Taproot account, connect again and seal.",
  "付款状态不允许重新设置，请保留原记录继续恢复。": "The payment state does not permit a reset. Keep the original record and continue recovery.",
  "无法保存原记录，已停止，请保留本机数据。": "Could not preserve the original record. Stopped; keep local data.",
  "附赠 BTC 必须设置足够强度的口令，请返回修改。": "BTC gifts require a sufficiently strong password. Return to edit.",
  "附赠 BTC 的书信必须使用口令加密，请返回重新封存。": "A BTC gift letter must be password-encrypted. Return to prepare it again.",
  "此未付款礼物缺少口令保护，请返回写信页设置口令后重新封存。": "This unpaid gift lacks password protection. Return to the editor and set a password before sealing."
};
