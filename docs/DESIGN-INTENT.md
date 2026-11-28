# 当前产品的设计前提（用户已确认）

2026-11-27 确认。此为当前版本设计，供审计理解权限模型；不豁免真正的实现缺陷。

## 产品目的

Manent 当前用于给未来的自己、亲友写信与赠礼，不是不可撤销商业支付、交易托管或收信人独占资金的承诺。寄信人出于赠礼意愿交付礼物，但当前产品不要求其在封存后永久丧失单方面取回能力。

## 时间与权限

- 最终礼物输出建立后、达到领取高度 H 之前：双方都不得绕过脚本提前花费。
- 达到 H 后：拥有对应领取私钥的人可以领取。默认礼物钥匙由寄信端生成，寄信人可能保留或通过其钱包恢复，所以也可以走领取路径，不必等额外一年。
- 达到 H+R 后：若该输出启用了退款叶，持有寄信人退款私钥的人可以走独立退款路径。当前默认 R=52,560 区块，历史输出按实际参数处理。
- 两种路径争用同一未花费输出；领取分支在退款条件满足后仍有效。任一路径已经确认花费后，另一路径不能再次花费。退款不自动执行。

因此，“寄信人到 H 后使用自己已持有的礼物钥匙领取”是预期权限，不应仅因这一行为将当前协议判为漏洞。独立收信人公钥模式必须单独分析，不能直接套用默认 bearer 模式的权限结论。

## 审计仍必须检查

1. 是否存在 H 前花费、未授权者取得密钥、错误地址/金额、越权签名、错误退款高度或重复付款等问题。
2. 默认礼物钥匙的生成、派生、保存、交付是否与说明一致，有无意外泄露。
3. 是否把当前产品错误呈现为“寄出后不可单方面取回”“只有收信人能领取”或“自动退款”。这种文案或交互不一致仍应报告。
4. 当前实现是否正确区分领取私钥与退款私钥；不能把前者在 H 生效误写成后者也在 H 生效。

“封存后寄信人不可单方面取回”的独立产品或模式仅是可能的未来方向，当前未承诺、未实现，也不属于本候选的验收标准。

English audit context: The default bearer-gift mode intentionally permits a sender who retains or can rederive the recipient spending key to claim after height H. It is a personal gifting product, not an irrevocable commercial escrow. The separate refund key path matures at H+R. Treat this intended authority as a design premise, while still reporting premature spending, key leakage, unauthorized access, implementation defects, and misleading product claims.
