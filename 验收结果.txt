Manent r6：Gemini r5/v3反馈核实与处置
2026-11-28。仅修改私有开源候选；未同步正式产品源码、未上线、未提交商店、未操作设备或真实资金。

1. Android空输入：已复现Empty key异常。空口令仅在HMAC初始化时用单个零字节等价替代，不改变PBKDF2口令语义；空盐、含零字节输入及正常强度参数均验证。
2. iOS空输入：r5原函数在本机CommonCrypto下16组向量已通过，未复现审计所称错误；不能因此断言所有iOS运行时均安全。r6主动使用非空哨兵缓冲区，并保持逻辑长度为0。
3. 内存卫生：Android finally清除pw、salt、替代空密钥、out及每轮u/t；替换u前清除上一轮数组。Swift defer以memset_s清除持有的Data缓冲。参数解码失败路径也保留清理。仅为尽力清理：不能保证清除SecretKeySpec/加密提供者/运行库内部副本、原始Base64字符串及返回JS的种子字符串，不能宣传全内存零残留。
4. 历史存储键：保留unimap.gift-repair前缀，并补明确兼容注释。为品牌命名更改它没有安全收益，避免旧恢复记录无法找到。
5. v3网络限制：保留signet与隔离链限制，没有开放主网。正式恢复工具需另行实现网络参数、钱包与地址网络校验、错误账户和全签名流程验收，不只是替换一个常量。本次v3包不变，不重复打包。
6. 签名防篡改：复核了unsignedTx、公钥、SIGHASH_DEFAULT及独立Schnorr验签，保留现有实现。
7. 许可：MPL-2.0已由权利人确认。private:true可以继续保留以防误发npm；真正授权需要LICENSE、license字段及权属/依赖确认，不是简单删除private。本发布候选已统一为MPL-2.0，尚未公开。

验证
- Android修复前在JVM实际复现Empty key，修复后16参考向量+6非法输入通过。
- Swift从本次模块提取相同函数体，在macOS CommonCrypto下16参考向量+6非法输入通过。
- 核心98/98回归通过。
- 测试向量由Python hashlib独立复核，包含空输入、含零字节、Unicode、SHA256/SHA512及600000/2048业务参数。
- 这不是Android设备、完整Expo模块构建或iOS真机验收；内存清理控制流经源码审查，不是进程内存取证证明。
- 链脚本与交易逻辑未变，沿用r5的20项链实验结果，没有重复推进退款等待期。

复现：tests/native-probe.py android|swift。Android测试需KOTLIN_CLASSPATH包含Kotlin2.2.10编译器及依赖；测试替换Base64桥接和协程外壳，密码学函数体取自本包。Swift需要macOS CommonCrypto。不得将这些参考测试当作商店版本认证。
