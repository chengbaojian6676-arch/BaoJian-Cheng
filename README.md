# iphone18promax5ga（运营商 5GA 助手）

美版 iPhone 18 Pro Max 运营商 5G / 5GA 参数配置工具。

代码以 [biglod/iphone18promax5ga v1.3.3](https://github.com/biglod/iphone18promax5ga/tree/v1.3.3) 为基础，补入 Singtel 52501 支持。

- **已实测**：中国移动（46000，n41 频段跑出 5GA）、中国广电（46015）5GA 正常激活与驻留。
- **适配备用（未经真机插卡实测）**：中国联通、中国电信按相同原理完成官方参数适配，不保证所有环境可用。
- **已实测**：**Singtel 52501**：按 SingTel_sg 官方 74.0 carrier 配置及 iPhone 17 系列 V53/V54/V57 PRI 6.2.161 适配；本仓库 CI 可编译该版本，网络效果仍以设备实测为准。测试环境**iPhone18 Pro Max US iOS 27.3RC。**
- **适用前提**：美版**有锁**机器仍需配合原有可用的卡贴/解锁环境，**本工具不破解运营商网络锁**。

## 编译与未签名安装包
推送到 `main` 会由 GitHub Actions 在 macOS 上编译并运行构建自检。完成后打开仓库的 **Actions → Build unsigned iOS app → Artifacts** 下载 `Operator5GA-unsigned-ipa`。手动编译可运行 `bash build_standalone.sh`。

CI 产物是未签名 IPA，不包含开发者证书或描述文件；请使用自己的账号签名后安装。

### v1.3.3 更新说明
- 修复部分设备因系统原生 Overlay 文件属主为 `root` 导致写入时报 `open ... Permission denied (errno 13)` 而中止的问题：新增同目录临时文件写入后原子替换（`rename`）兜底，保留写前完整快照与失败自动回滚。
- 写入异常提示中附带文件属主、权限位与当前进程身份，便于快速定位权限问题。
- 请使用爱思助手 Apple ID 签名、AltStore / SideStore 等方式**使用你自己的账号自签**后安装。
- 请勿下载或使用他人证书代签的安装包（个人证书绑定设备 UDID，他人代签包既装不上也可能被篡改，并涉及隐私泄露）。

## 原理简述
美版 iPhone 18 Pro Max 采用与 iPhone 17 系列相同的 X80 基带。
本工具利用 hotd0g / worse_query 获取系统运营商配置目录的临时访问权限，在**不修改基带固件、不破坏系统签名**的前提下：
1. 为中国运营商写入匹配基带的官方 **PRI**（6.2.162）及配套官方签名，并以官方 74.0.2 参数还原底稿；
2. Singtel 52501 使用其自身 SingTel_sg 74.0 carrier、V53/V54/V57 PRI（6.2.161）和对应签名，不与中国运营商素材混用；
3. 中国运营商同步 `73.0` 与 `74.0.2` Overlay；Singtel 单独处理其官方 `74.0` Overlay；
4. 开启目录防回写锁，写入完成后持久保存在系统中，App 签名 7 天到期也不影响已生效配置。

许多旧工具（基于 CarrierLab / LockIPCC 思路）虽已能触发部分 5G 参数，但因缺乏完整的国内运营商 IMS 信令参数适配，IMS 注册与 IPv6 承载协商异常，常表现为开关飞行模式闪现一下 5G 后掉回 4G。本工具通过完整官方配置与官方 PRI 对齐大幅改善驻留稳定性。

## 使用方法
1. 从 GitHub Actions 下载未签名 IPA，用你自己的 Apple ID 自签并安装（证书 7 天有效足够完成写入）。
2. 打开 App（纯本地运行，无任何联网上报），主页自动识别卡 1 / 卡 2 运营商。
3. 点击对应卡片 **「开启 5G/5GA」**，工具会在写入前自动备份原配置并显示进度。
4. 写入成功后 **手动关机再开机**（滑动关机，等屏幕全黑约 10 秒后再按电源键开机）。
5. 开机后进入「设置 → 蜂窝网络 → 对应 SIM → 蜂窝数据选项（语音与数据）」，选择「启用 5G」或「自动 5G」，等待 1～2 分钟网络注册。
6. 如需还原：点击对应卡片的「恢复配置」（单卡独立恢复，不回滚另一张卡的配置），再手动关机重启。

## 调试与日志
App 内置数据线 USB 日志通道（保持 App 在前台运行）：
- 沙盒 `Documents/engine_log.txt`：工具执行日志。
- 沙盒 `Documents/deep_diag_latest.txt`：详细配置体检报告（可在 App「日志 → 体检 → 生成体检」生成）。
- 可使用 `pymobiledevice3 apps pull <bundle_id> Documents/engine_log.txt ./engine_log.txt`（house_arrest 方式）或 Xcode / 爱思文件管理读取。

## 风险声明
- 修改系统运营商配置存在导致短暂无服务、配置回滚等风险；工具虽提供自动备份与失败回滚，但**刷机风险自负**。
- iOS 系统大版本升级、抹除设备后配置可能被还原或失效，请勿在配置异常时强行升级系统。

## 开源协议与第三方致谢
本项目包含并修改了 GPL-3.0-or-later 开源组件，整体以 **GPL-3.0-or-later** 协议发布（详见 `LICENSE` 与 `NOTICE.txt`）：

- **hotd0g** — by Simon Münch ([@lostfnm](https://github.com/lostfnm)), GPL-3.0-or-later  
  来源：https://github.com/lostfnm/hotd0g
- **worse_query / WQ Files (WQAccess)** — by Taj C ([@forcequitOS](https://github.com/forcequitOS)), GPL-3.0-or-later  
  来源：https://github.com/forcequitOS/worse_query
- 运营商 Bundle / Overlay 软链与配置适配思路参考自 **CarrierLab**、**LockIPCC** 等社区开源项目。

作者未授权任何第三方收费代刷或倒卖本工具。二次使用与分发请遵循 GPL-3.0 协议并保留上述原作者署名与许可证。
