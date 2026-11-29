# 验证记录

## r6 技术验证（2026-11-28）
- 核心回归98/98通过。
- Android：修复前在JVM复现空密钥异常；修复后16组参考向量及6个非法输入用例通过。
- Swift：macOS CommonCrypto下16组向量及6个非法输入通过；未复现空输入故障，仍主动添加非空哨兵缓冲区。
- Python hashlib独立复核空输入、零字节、Unicode和SHA-256/SHA-512参数。
- 敏感缓冲清理为尽力措施，不保证消除运行时、加密提供者副本或JS字符串。
- 保留旧gift-repair存储前缀以兼容历史恢复记录。
- 沿用r5的20项Bitcoin Core regtest历史结果，包含完整52,560区块退款等待，不冒充本轮新测试。

## 文档修订（2026-11-29）
0.1.0-rc.2统一公开署名为KevinHu，Satsworld Digital Limited仍为授权发布与维护方。内部交付日志改为社区验证说明。MPL-2.0及private:true保持不变。交易、密码学与钱包行为未改变，历史测试证据保留，本次未重复运行逻辑测试。

## 边界与复现
以上不是设备验收、专业机构独立审计、商店二进制等价或正式钱包兼容认证。独立图形恢复工具v3未包含，仍限隔离测试网络。
原生探针：`python3 tests/native-probe.py android`或`swift`。Android需KOTLIN_CLASSPATH包含Kotlin 2.2.10编译器及依赖；Swift需macOS CommonCrypto。探针使用本包密码学函数体并适配桥接/协程外壳。

详见[审核边界](REVIEW.md)、[恢复说明](RECOVERY.md)和evidence目录。
