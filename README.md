# Gate 1.2.8-beta.1

本包用于隔离验收，正式切换须另行确认。生产流程默认关闭。当前仓库与状态服务绑定到 ypl120403/gate 和私有 gate-state，不支持将本包直接覆盖到其他 Fork。

## 订阅与质量

主文件仍为 nodes.txt、index.html 和 data.json。nodes.txt 是原版 EdgeTunnel 的上游输入，v2rayN 继续导入 EdgeTunnel 生成的客户端订阅，不能把节点清单直接当作客户端配置。默认最多 30 行，按主机去重。分组地址只使用主订阅的子集，空组不生成。公开仪表盘显示各分类链接、历史保留和本轮初筛标志。

首次未发生已知失败的当前成功记录可按开关进入 fresh 分组，下一轮不自动保留。正式成员需要达到 GATE_EVIDENCE_POLICY 的跨轮证据要求。成功记录过期或有明确后续失败时失去资格。整轮异常或无可发布内容时保留原网页和订阅，旧内容可能失效。客户端验证、实测出口与住宅证据分别处理，未测不能标成高速或已验证住宅。真实客户端证据输入格式见 gate_quality.py，未经可信身份绑定的普通测速报告不能直接导入。

## 运维

- 安装 Python 3.11 和 Git，在 Linux 上运行。依赖安装用 `python -m pip install -r requirements.txt -r requirements-dev.txt`。
- 常规验证用 `ruff check .`、`ruff format --check .`、`python acceptance/isolated_test.py -o addopts= -q`。本地跨进程模拟用 `python acceptance/runner_probe.py .`。
- 正式环境的 GitHub Actions 管理入口为 gate-production.yml，支持查看状态、预览配置、受预算限制的手动运行、暂停、恢复、修改频率与筛选参数、重新发布受信任的近期产物。暂停只停止后续准入。控制记录与检测共用受保护账本，修改控制不会解冻账本或清空用量。预览只做本地格式检查。
- 计量采用滚动 25 小时另加 60 秒余量，每个实例上限 1000。并行实验、手工和自动任务须共享同一受保护账本。客户端测量使用独立字节子限额。Cloudflare 账户计量与本地预留另列。
- 生产运行须先停旧工作流、确认无在途和其他写者，验证保护规则、迁移隔离期、私有快照独立恢复与发布标记。配置 DOMAIN、GATE_STATE_TOKEN 和受保护的 GATE_CLOUD_ANCHOR、GATE_PIN_ANCHOR、GATE_EVIDENCE_POLICY、GATE_CLOUD_RULES_VERIFIED、GATE_WRITERS_ISOLATED。首次初始化状态另需 GATE_INIT_STATE。GATE_PRODUCTION_ENABLED 默认关闭。配置或授权不完整时拒绝执行。不要清空账本或直接恢复旧定时任务。
- 详细实验与恢复说明见 [EXPERIMENT.md](EXPERIMENT.md) 和 [RECOVERY_AND_MEASUREMENT.md](RECOVERY_AND_MEASUREMENT.md)。所有时间统计使用 UTC，状态和质量记录是带时间戳的快照。

## 对照边界

隔离云测只在指定验证分支写入专用验证标记和私有快照，不发布 Pages。实测实验分开比较 1.2.7 和新版的候选选择策略，重叠样本只发一次、两边共享观察。不同后端与客户端端到端表现需要另有可审计的测量记录。
