# 当前隔离验证
`npm test`运行资金、CLI边界、口令、旧草稿修复和密钥派生测试。
`npm run experiment`须提供独立Bitcoin Core28.1路径；新临时regtest、P2P关闭、只允许回环fetch。验证到期前拒绝、到期领取、完整52560区块退款等待、双分支竞争、错误口令、无Satsworld读信和reveal替换。
只用测试币；历史drand round1用于可复现读信，不证明未来信标可用性。
本轮记录：`evidence/tests-r6.log`、`evidence/previous-r5/regtest-r5-results.json`。测试失败日志不作为通过证据。

本轮原生边界测试见 docs/CHANGES-R6.md；链脚本未改，保留r5链证据并明确为历史结果，不冒充重新运行。
