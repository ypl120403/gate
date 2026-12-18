# Gate 2.0 · Full Request-Control RC1

**状态：完整源码候选包，允许隔离验证，尚未批准启用真实生产发布。**
原始版本：Gate 1.2.7；完整开发基线：validation/edgetunnel-adaptation-20261217，c0e64722a4c0857d45aaac619dc1832cec087d60。
目标：EdgeTunnel Pages v2.1.20261124194656 原生 SSTP 订阅语法。此包不修改 Cloudflare Pages、Worker、现有订阅或预算分支。

## 问题与机制

用户提供的 Pages Functions 观测：121,400 次请求、31,225 次断开/资源超限/内部错误；两条异常端点占当时链式请求 99.97%；旧版检测理论 4,800 次/日。这些说明存在异常集中，但不能证明其余节点安全，也不能把 121,400 全部归因于探测任务。原版 EdgeTunnel 普通优选与 $sstp:// 链式记录不同：后者使用 /video/ 路由和 SSTP/PPP 实际出口；非链式的本地测速捷径不是有效的等价对照。

## 本版具体改动

* 完整保留已有管理、出口分类、检测、预算、增量历史、私有状态恢复、发布门禁、审计、候选试验、测试和页面；不是 Lite。
* 稳定身份：启用后，原入口、出口主机与端口相同的节点拥有固定 Gate-散列备注，订阅按行稳定排序，重排序、国家或网络分类变化不再改变身份。非严格兼容模式的入口采用顺序无关的 rendezvous hashing；严格模式只使用真实测过的入口。首次切换备注会有一次性变化；真实线路变化允许更换。
* 所有待发布线路须同时通过现有 TLS/真实出口/时序/遥测门槛，以及配对原版 EdgeTunnel 请求成本门槛。相同部署指纹、入口、真实 HTTPS 目标、同样成功样本数，时间差最多 15 分钟；拒绝本地测速捷径。两组最多每样本 2 次调用、无 CPU/断开/内部错误；Gate 调用数不得高于原版对照的 125%（初始保守操作阈值，不代表实测改善）。
* 证据哈希绑定完整链式记录；证据缺失、过期、采样覆盖不足、对照不合格，均拒绝该线路；全部不合格时不覆盖旧订阅。旧订阅保留不代表旧线路安全。过去两个隔离记录仍作为事件保护保留，但不替代全量门禁。
* 生产保持每小时一次、40 次检测预算、共享 1000 次/日权威预算、默认最多 5 个已验证链式记录。预算控制是 Gate 发起的主动检测/测量，不是对 v2rayN 日常流量的硬上限。用户主动访问/客户端重试只能通过真实遥测验证；Gate 无法独立约束浏览器或客户端的所有重连。
* 配对试验程序 gate_paired_pilot.py：只接受真实原版 / 链接与 /video/ 链接、同入口和同 TLS/WS 配置，交替测三组真实 HTTPS，失败即停，预留 12 次共享额度，使用现有 Pages tail。其日志明确标记非完整，绝不把观察到 3 条等同于所有调用。工作流仅手动触发，无生产发布。

## 配置与启用

1. 在隔离分支运行 requirements.txt + pytest 的完整回归。用于已明确授权的 ypl120403/gate 与 gate-state 权威；本包旧的通用 Fork 快速开始内容为历史参考，不是本 RC 的生产部署步骤。退役 check.yml 不提供实际检测。
2. 保持 GATE_PRODUCTION_ENABLED 关闭。原生产环境中的权威锚点、仓库保护、单写者、私有状态、DOMAIN、原有 Secret 仍然需要有效，不能重置现有预算规避限制。
3. 手动配对试验使用真实原版 VLESS/WS/TLS 订阅链接（当前仅支持未链式根路径 /）、对应 Gate 链式订阅链接、期望出口 IP、已有 Cloudflare tail 授权及共享预算。GATE_CHAIN_LINK、GATE_NATIVE_CONTROL_LINK、GATE_EXPECTED_EXIT 必须是私有 Secret；不要写入仓库或公开结果。
4. GATE_RUNTIME_PROFILE 与 GATE_RUNTIME_EVIDENCE_JSON 延续之前的严格真实线路报告。新增 GATE_NATIVE_CONTROL_JSON，同样只作为 Secret。格式见下文。独立的穷尽式遥测必须具备，不能凭采样日志推断 complete=true。生产工作流自动要求 GATE_STABLE_ROUTE_ID=true、GATE_REQUIRE_NATIVE_CONTROL=true、GATE_REQUIRE_ROUTE_EVIDENCE=true。旧本地 API 默认兼容原功能。
5. 完成实际相同入口、同目标的对照、持续观测证实请求及错误水平可接受，且授权与预算都满足后，才可考虑启用生产。当前未具备真实配对完整遥测，无自动生产批准。现有活跃订阅与 Cloudflare 部署均不修改。

## 私有原版对照报告 schema

顶层对象：version=1、profile（与链式证据一致的 64 位十六进制部署/协议指纹）、controls（列表）。
每项只含：
- route_sha256：gate_request_cost.route_digest(对应链式 evidence routes 的整行对象)；避免混用旧证据。
- entry、target：与该行完全一致。
- samples：同样数量的对象，每项 at（Unix 秒）、ok（bool）、tls_verified（bool）。
- telemetry：start/end（Unix 秒）、complete（bool）、requests、cpu_errors、disconnect_errors、internal_errors（非负整数）；必须独立完整归属。
- gate_internal_errors：对应链式全时段独立归属的内部错误数。
样本及遥测必须由真实客户端、实际服务端记录提供。测试中虚构数据不具备部署资格。配对 pilot 只能提供观察报告，不能自动生成已可信的 complete=true 生产凭据；如无完整来源，必须继续隔离。本限制尚未解决。
