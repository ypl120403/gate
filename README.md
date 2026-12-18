# Gate 2.0 Full Request-Control RC1

**完整 Gate + EdgeTunnel Pages v2.1.20261124194656 适配源码**。本次新增稳定订阅身份、逐线路原版对照成本门禁、配对试验工具。生产默认不启用；请先阅读 [FULL_RC_STATUS.md](FULL_RC_STATUS.md)，其配置、限制和验收要求优先于下方历史版本说明。以下旧版快速开始及配置仅作兼容性/历史参考，不可直接用于本 RC 生产启用。

---

# Gate v1.2.8 — 后端集成验证候选包

> **不可直接部署或替换现有版本。** 本包仅供隔离测试。本包包含新的、默认关闭的生产候选工作流与远端状态适配。尚未完成生产切换、权威预算迁移和实际客户端验收。

# gate

自动检测 [VPN Gate](https://www.vpngate.net/) 的 **SSTP(TCP)** 节点可用性，并用 Cloudflare Worker 实测出口 IP，最后把结果发布到 GitHub Pages，供 edgetunnel 之类的项目当作「自定义优选 IP / 订阅」使用。

> 本适配版基于 Gate 1.2.7，支持原独立检测 Worker（默认）和 edgetunnel 原生管理检测接口；不需要修改 edgetunnel。

---

## 特性

- 只用 VPN Gate 的 TCP 节点（端口由 OpenVPN TCP 配置推断，需经 Worker 验证），并发检测
- Cloudflare Worker 检测出口 IP 和响应时间；原独立检测 Worker 如提供 ASN、网络类型，则沿用原分类逻辑，edgetunnel 原生接口不提供这些字段
- 检测结果自动按国家/地区归类，住宅出口优先
- 同时产出仪表盘（`index.html`）、结构化数据（`data.json`）、订阅文件（`nodes.txt`）
- 官方源请求失败、或解析不出任何 SSTP 候选时自动回退镜像；检测整体失败、或订阅筛选后为空时**拒绝发布**，不会用空结果覆盖你上一份订阅
- 所有配置走环境变量 / GitHub Secret，不写死域名

## 架构

```
GitHub Actions (手动或 cron)
        │
        ├─ 抓取 VPN Gate API（失败回退 GitHub 镜像）
        ├─ 解析 OpenVPN 配置 → 只保留 proto tcp → 原端口 + 可选 443 候选
        ├─ 去重 + 按 Ping 预排序 +（可选）截断
        ├─ legacy: /check；edgetunnel: 登录 /login 后请求 /admin/check
        ├─ 合并静态优选域名 + 优选 API 端点
        └─ 生成 public/{data.json,index.html,nodes.txt}
                    │
                    └─ GitHub Pages → nodes.txt 作为 edgetunnel 的「自定义优选 IP」
```

## 快速开始

1. **Fork** 本仓库。
2. 打开 `Settings → Secrets and variables → Actions`，新增 Secret：
   - Name：`DOMAIN`
   - Secret：你的检测 Worker 主机名，填写 host（也兼容带 HTTPS 的地址），例如 `abc.workers.dev` 或 `check.mydomain.com`
   - 通常只需填写 host，程序会自动补全为 `https://<DOMAIN>/check?sstp=vpn:vpn@`
3. 打开 `Settings → Pages`，把 **Source** 选成 **GitHub Actions**（工作流通常也会自动开启，失败时按此手动配置）。
4. 打开 `Actions → VPN Gate Node Check → Run workflow`，跑完即可访问：
   - 订阅：`https://<你的用户名>.github.io/<仓库名>/nodes.txt`
   - 仪表盘：`https://<你的用户名>.github.io/<仓库名>/`
5. 把订阅地址填入 edgetunnel 后台的「自定义优选 IP / 订阅」中。

## 本适配版：直接使用 edgetunnel 原生检测（可选）

适配目标：edgetunnel Pages v2.1.20261124194656（源码版本 2026-11-24 19:46:56）。保持 `_worker.js` 和既有 Cloudflare 配置不变。原生模式复用其现有 `/login` 和 `/admin/check`，每轮只登录一次，同一独立 HTTP Session 保持 User-Agent 和安全 Cookie；不跟随重定向，不将管理员密码、Cookie 或检测 URL 写入公开产物。只应对本人有权管理的 edgetunnel 部署启用该模式。GitHub 仓库应由可信人员管理，管理员 Secret 不要授予不可信工作流。

| 配置类型 | 名称 | 值 |
|---|---|---|
| Actions Secret | `DOMAIN` | 自己的 edgetunnel HTTPS 主机名，不是 GitHub Pages 订阅地址 |
| Actions Secret | `EDGETUNNEL_PASSWORD` | edgetunnel 后台已有管理员登录密码，不是订阅链接 |
| Actions Variable | `CHECK_BACKEND` | `edgetunnel` |
| Actions Variable | `GROUP_BY` | `exit`（留空时原生模式默认采用 exit） |
| Actions Variable | `CHECK_REQUEST_BUDGET` | 初次验证建议 20 |
| Actions Variable | `MAX_PUBLISH_TOTAL` | 初次验证建议 10 |

先运行一次 `config_only=true`（离线零请求），再取消该选项，手动输入 `max_nodes=5`、`concurrency=2` 小规模验证。正常运行最多额外产生一次登录请求；节点检测预算仍仅统计 `/admin/check` 次数。默认 200 个检测请求加一次登录，每日 24 个成功进入检测的计划轮次最多 4,824 次此类请求，不包含客户端流量或其他调用。认证失败、返回非预期格式或返回的 SSTP 节点不匹配时拒绝新发布。并发已发出的请求仍可能结束。

原生接口只返回 `success`、`proxy`、`ip`、`loc`、`responseTime`，Gate 将 `ip`、`loc` 映射到 `exit.ip`、`exit.country_code`，保持 JSON schema 和 `nodes.txt` 格式不变。ASN、运营商及机房标志缺失时保留未知，不使用登记 IP 或国家猜测住宅属性。该接口验证的是服务端 SSTP 到 Cloudflare trace 的可达性和观察到的出口，并非客户端端到端结果，也不验证其他站点可访问性。管理员登录的真实可用性、SSTP 连通性和客户端出口需在线验证。回退原模式：将 `CHECK_BACKEND` 改回 `legacy`，同时恢复原独立检测 Worker 的 `DOMAIN`，按需恢复原 `GROUP_BY`，无需改动 edgetunnel。

## v1.2.4 运行可靠性与请求保护

教程中的工作流在本仓库对应 `.github/workflows/check.yml`。GitHub Actions 运行 Python，检测服务接收请求，GitHub Pages 发布 `nodes.txt`。edgetunnel 后台使用这个文件地址，客户端使用 edgetunnel 生成的订阅。仓库会从仓库名推导默认 Pages 地址。

- 在仓库 Actions Secret `DOMAIN` 中填检测 Worker 的主机名，或教程中的完整 `https://<检测主机>/check?sstp=vpn:vpn@`。管理页、订阅页和 `nodes.txt` 都有各自用途。
- 首次可勾选 **Run workflow → 仅校验配置**。日志会显示配置格式、模板检查结果和单轮上限。此模式使用仓库 Secret，只做本地校验，不验证远端服务，产生 0 次检测请求，跳过部署。普通手动运行和定时运行继续执行检测。
- 在仓库 **Settings → Secrets and variables → Actions → Variables** 设置 `CHECK_REQUEST_BUDGET`（默认 200，正整数）。包含追加的候选端口在内，单轮检测请求最多 200 次。每小时一次时，24 个计划轮次最多 4,800 次；手动运行、其他 Worker、Pages Functions、GitHub 重跑等另外计入。此预算并不是 Cloudflare 账户级日额度。
- `MAX_CHECK_NODES` 或手动输入可以进一步降低本轮候选数量，不能覆盖请求预算；`0` 表示使用请求预算。默认并发 16，最多 32，检测请求不会自动重试或跟随重定向。
- 遇到 HTTP 429、401/403、重定向或检测接口格式异常时停止提交后续批次。当前并发批次已提交的任务可能继续完成。发生上述情况、整轮超时、没有成功结果、或服务异常比例超过 `MAX_WORKER_ERROR_RATIO`（默认 0.5）时拒绝本轮发布，GitHub Actions 摘要仍会显示失败类别、已提交和未提交数量。
- 若镜像明确提供的时间戳显示数据超过 48 小时，停止使用该镜像，避免检测大量过期候选；没有时间戳时无法确认镜像时效。
- 仪表盘展示最近一次成功发布的数据生成时间、距今时长、检测时间及 Worker 响应耗时。超过两小时显示时效提醒；每次刷新仍只读取 Pages 静态数据。完整线路延迟以客户端为准，住宅与机房分类是估计结果。
- 普通失败的请求只记录固定类别，避免将 Worker 域名、令牌或远端原始错误文本发布到公开统计。第三方数据源 URL 和异常原文也不写入日志。
- 数据源主机名必须符合域名或 IPv4 地址格式；超长、非法控制字符或异常端口数据不会进入检测。出口元数据仅保留有效的标量字段，清除控制字符并限制文本长度。
- 对请求返回的有效正文采用流式读取并限制解压后的大小，数据源 16 MiB、检测接口 256 KiB、入口列表 512 KiB；超出检测接口限制时停止本轮后续批次并拒绝发布。历史缓存读取限制为 2 MiB。
- 连接建立与响应读取分别设置超时。连接超时为 8 秒（若读取超时更短，则取较小值），读取超时沿用现有配置。此措施用于控制故障等待时间，不能证明客户端连接延迟降低。

## 运行监控与历史趋势（不增加检测请求）

普通检测和恢复任务结束后，独立的 `monitor` 任务记录检测、恢复、发布各阶段结果，
在该次 GitHub Actions 运行的 **Summary** 中显示最近 12 条记录、已记录的发布失败连续次数、
最近成功发布内容的数据年龄，以及有检测统计的样本的成功比例。检测失败但已经形成统计时也会记录，
未形成统计的任务不被误算成零成功率。恢复既有产物及再次发布同一检测结果不重复计入检测次数。

- 已记录的发布尝试连续 3 次未成功，或最近一次有数据时间戳的成功发布内容超过 2 小时时，
  监控任务会显示 GitHub Actions 警告。警告不自动发邮件、不自动开 Issue、不触发重跑，也不改变原失败状态。
- 监控缓存最多 168 条任务尝试记录，使用独立 `.gate-monitor.json`；该文件不进入 Pages、不进入仓库。
  仅保存运行编号、尝试次数、任务状态、时间和聚合计数，不存储节点、地址或令牌。
  GitHub 缓存可能清理或无法恢复；没有证据的指标显示未知，记录不代表所有历史运行。
- 监控是附加的只读观察流程，不修改订阅、检测预算、过滤策略、检测频率或发布保护。
  监控故障不会阻止原检查和发布任务。配置自检和主动取消的运行不记录。工作流完全停用时也不会自动告警，
  可通过既有静态仪表盘的数据时间观察是否停止更新。
- 成功比例仅为检测服务端聚合统计，不等于客户端端到端可用率。客户端历史测速需要另行记录测试时间、方式和对应分组。

## GitHub Pages 发布重试（零检测请求）

检测（`check`）、发布（`deploy`）和恢复已有产物（`recover`）分别运行。
如果检测与产物上传成功但发布失败，可在对应的 Actions 运行中只重跑失败的 `deploy` 任务，不需要再检测节点。

也可以在 `Run workflow` 中填写 `reuse_run_id`，即已有运行详情 URL 末尾的数字 ID，并保持 `config_only` 未勾选。
程序仅复用同一仓库、同一分支的 Gate 工作流产物，验证文件内容、发布数量及两小时时效后重新上传静态产物。
这一恢复模式不会调用检测 Worker。产物已过期、内容损坏或数据超过两小时则拒绝恢复。

## 自动更新

每小时第 17、47 分钟（UTC）提供调度机会，GitHub 可能延迟或漏触发。自动任务读取最近实际 check 的启动时间；60 分钟内已检测则不调用 Worker，不改动 Pages。读取记录失败则停止自动检测。main 上对 gate_refresh.py 的推送会先测试再经过同一冷却检查。手动触发及重跑不计入自动预算，配置预检和恢复发布不触发新检测。Pages 更新不会自动刷新客户端，请单独更新对应订阅组。

```yaml
on:
  schedule:
    - cron: '47 * * * *'
    - cron: '17 * * * *'
```

GitHub 调度可能延迟，且长期不活跃的公开仓库可能自动停用定时任务。可在仓库 Actions 中关闭工作流，或删除 YAML 的 schedule 段以恢复仅手动更新。

## 配置项

全部通过环境变量传入，工作流里已经处理好常用的几个。

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CHECK_WORKER` | 无（必需） | 检测地址前缀或主机。工作流使用 Secret `DOMAIN`，按 `CHECK_BACKEND` 选择接口 |
| `CHECK_BACKEND` | `legacy` | 原检测 Worker 或 `edgetunnel` 原生检测 |
| `EDGETUNNEL_PASSWORD` | 无 | 原生模式必需的管理员 Secret |
| `DOMAIN` | 无 | Secret 形式，Worker 的 host 或完整检测地址 |
| `CHECK_CONCURRENCY` | `16` | 并发检测数，范围 1–32 |
| `CHECK_TIMEOUT` | `25` | 单节点读取超时（秒），连接建立另外限制为最多 8 秒 |
| `CHECK_DEADLINE` | `1200` | 整轮检测的总截止时间（秒），到达截止时停止收集结果并取消排队请求，已发出的请求仍会自行结束 |
| `CHECK_REQUEST_BUDGET` | `200` | 单轮检测请求上限，正整数 |
| `MAX_CHECK_NODES` | `0` | 进一步限制候选数量，`0` 使用请求预算 |
| `MAX_WORKER_ERROR_RATIO` | `0.5` | 检测服务异常比例超过该值时停止发布，范围 0–1 |
| `MIN_SUCCESS_RATIO` | `0` | 成功率低于该比例时拒绝发布（0–1），`0` 表示不启用 |
| `MAX_RESIDENTIAL_PER_COUNTRY` | `20` | 每个国家/地区写入 nodes.txt 的住宅节点上限，`0` 表示不限制 |
| `MAX_DATACENTER_PER_COUNTRY` | `10` | 每个国家/地区写入 nodes.txt 的机房节点上限，`0` 表示不限制 |
| `MAX_UNKNOWN_PER_COUNTRY` | `0` | 每个国家/地区写入 nodes.txt 的未识别节点上限，默认不限量 |
| `MAX_PUBLISH_TOTAL` | `30` | nodes.txt 总行数上限（直接运行与工作流一致），`0` 不限制；超出时按既有全局发布顺序截取前 N 个。只控制发布列表，不是实际通信请求上限 |
| `GROUP_BY` | `registered` | 节点按哪个国家分组与命名：`registered`（VPN Gate 登记国家）或 `exit`（Worker 实测出口国家，缺失时回退登记国家） |
| `EDGE_HOSTS` / `HOSTS_ENTRY` | 内置池 | 自定义优选域名池，逗号分隔，可带端口，如 `a.com:443,b.com:8443` |
| `OPTIMAL_API` | `https://cf.090227.xyz/cmcc?ips=8` | 优选 API；返回每行一个 `IP:端口` 或 IPv6，支持逗号分隔多个；格式无效的端点会被丢弃并计数 |
| `EDGE_PRIORITY` | `static` | 入口分配顺序，可选 static（静态优先）或 api（动态 API 优先） |
| `PROBE_443` | `true` | 同时检测原始 TCP 候选端口与 443；相同端点自动去重；false 恢复只测原端口 |
| `HISTORY_FILE` | `.gate-history.json` | 本地近期检测历史路径，空字符串禁用历史；默认在公开产物目录外，Actions 使用缓存跨轮保存 |
| `PUBLIC_DIR` | `./public` | 产物目录 |
| `VPNGATE_API` / `VPNGATE_MIRROR` | 官方 API / 内置镜像 | 数据源，一般不用改 |
| `NODES_URL` | 自动推导 | 仅用于日志展示；默认按 `GITHUB_REPOSITORY` 推导 |

## 请求量：为什么会很快到 10 万次，怎么降

Cloudflare Workers 免费版的额度是**账户级别**的每天约 10 万次请求（以 Cloudflare 当前说明为准）。先在 Cloudflare 控制台 → Workers 和 Pages 里分别看两个 Worker 的请求数，分清是谁在涨：

**检测 Worker**：本项目每轮最多 `CHECK_REQUEST_BUDGET`（默认 200）次，每小时一轮；在默认配置、24 次计划运行且没有手动触发或重跑的情况下，最多约 4,800 次。实际数可能受配置、触发次数和其他调用者影响，超过该估算不能直接认定他人滥用。先检查 Actions 运行记录、实际请求预算和管理端日志；需要防护时使用适当的认证和限流，不依赖域名是否公开。

**edgetunnel Worker**：新建 WebSocket 会触发请求计数，实际通信产生的连接数不受这个项目的发布行数限制。订阅汇聚后的客户端节点数可能不同于 nodes.txt 行数。常见额外开销包括：

- 客户端对整份订阅自动测速、负载均衡或故障转移：仅在单客户端每条记录每次探测恰好产生 1 次请求的假设下，每日估算为订阅条数 × 每天测速次数。例如 30 条：5 分钟一次约 8,640，10 分钟一次约 4,320，30 分钟一次约 1,440；100 条在 5 分钟间隔下就是 28,800。实际探测策略、重试、合并结果和设备数量可能使计数不同。
- 多台设备订阅同一份，每台都在测速。
- 节点测试失败（例如延迟 -1）不证明客户端正在自动重试；需要结合客户端日志和服务端连接统计验证。
- 正常浏览及应用会主动建立连接。连接方式、重连行为和运行时资源限制都可能影响请求量，这部分与发布条数无直接对应关系。

运行日志和 Actions 摘要提供单客户端、固定间隔的假设性每日请求估算，不是实测或计费预测。即使只发布一条节点，实际持续通信也可能达到额度。最终用量以 Cloudflare 账户统计和计费规则为准。

**降低请求量**

1. 订阅侧（本项目）：用 `MAX_PUBLISH_TOTAL` 限制总行数（默认 30，可在 Variables 里改）；相同主机名全局去重后再应用配额，不能保证不同主机名属于不同物理服务器。该控制只能减少全量探测的潜在开销。
2. 客户端侧：不要对整份订阅自动测速。Clash/Mihomo 的 `url-test`、`fallback` 组只放少数几个节点，或把 `interval` 调长；v2rayN 关闭自动选择/负载均衡的持续探测，手动测一次后挑 3–5 个固定使用；订阅更新间隔不要太短。
3. 用规则分流：国内和不需要代理的流量直连，只代理必要的域名。
4. 不要让每台设备都订阅全量节点。
5. 连接复用（Mux）是否可用取决于你的 edgetunnel 版本和客户端，先小范围验证，本项目无法替你保证。
6. 以上仍不够时，考虑 Cloudflare 的付费 Workers 计划，额度和价格以官方说明为准。

## 近期稳定性与发布顺序

每个端点（主机和端口）保留最近 8 次有明确结论的检测结果，超过 14 天未检测的历史自动删除。Worker 异常及整体超时未完成的检查不会被计作端点失败。历史成功率采用平滑估计，在同一网络类型优先级内，成功率较高的端点排在前面，再按 Worker 响应时间排序；只有本轮检测成功的端点才参与发布。GitHub Actions 会恢复上次成功生成并上传产物后的历史缓存，缓存失效则重新积累。本地运行可通过 HISTORY_FILE 保存或禁用历史。

公开 JSON 提供各组 published、stats.published、每个检测成功结果的 published 布尔状态、追加 443 候选数以及成功端点的 history_checks / history_successes。仪表盘标明哪些成功结果实际进入本轮 nodes.txt。检测 Worker 的域名不写入公开产物。入口域名按标准主机名校验，带下划线等无效格式会记录丢弃数量；入口可用性仍需由实际网络环境验证。

## 产物说明

### `nodes.txt`

每行一个 edgetunnel 可识别的条目：

```
入口域名:端口#国家-住宅-01$sstp://vpn:vpn@节点域名:端口
```

- 备注中的 `#`、`$` 会被剔除，避免破坏行格式
- 每个国家/地区按住宅、机房、未识别三类分别应用配额，未识别默认不限量
- 相同主机与端口的链接不会重复出现；同一主机的不同端口独立检测

### `data.json`（schema_version = 1）

> 出于隐私，`data.json` 不再包含检测 Worker 的域名。

下面只截取 1 个国家/1 个节点做示例，真实文件包含成功节点和失败原因统计。`checked` 保留兼容字段，表示计划检测数量（含未送检任务）；`submitted` 是已提交任务数，也是本轮请求数上界，`not_submitted` 是未提交数量，`request_budget` 为本轮有效上限。

```json
{
  "schema_version": 1,
  "generated_at": "2026-01-01 00:00:00 UTC",
  "source": "vpngate.net/api/iphone",
  "group_by": "registered",
  "duration_s": 68.2,
  "stats": {
    "raw_nodes": 95, "sstp_nodes": 87, "extra_443_candidates": 12, "unique_candidates": 99, "checked": 99,
    "submitted": 99, "not_submitted": 0, "request_budget": 200,
    "success": 31, "failed": 68, "published": 29, "worker_errors": 0,
    "timed_out": 0, "country_mismatch": 0, "fail_reasons": {"sstp handshake timeout": 40}, "countries": 12,
    "residential_est": 18, "datacenter_est": 13, "unknown_est": 0
  },
  "countries": {
    "JP": {
      "code": "JP", "name": "Japan", "count": 1,
      "residential": 1, "datacenter": 0, "unknown": 0, "published": 1,
      "nodes": [
        {
          "host": "public-vpn-153.opengw.net", "port": 443,
          "ip": "219.100.37.153", "country": "Japan", "country_code": "JP",
          "ping": 45, "score": 123456,
          "protocol": "sstp", "link": "sstp://vpn:vpn@public-vpn-153.opengw.net:443",
          "status": "success", "success": true,
          "latency_ms": 120, "colo": "NRT",
          "residential": "residential",
          "exit": {"ip": "198.51.100.7", "country": "Japan", "country_code": "JP",
                   "city": "Tokyo", "asn": 1234, "org": "NTT EAST", "is_datacenter": false}
        }
      ]
    }
  }
}
```

## 本地运行

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 只检测前 5 个节点，结果写到 ./public
CHECK_WORKER="https://abc.workers.dev/check?sstp=vpn:vpn@" MAX_CHECK_NODES=5 python vpngate.py
```

未设置 `CHECK_WORKER` 时会直接报错并提示如何配置，不会跑出一份坏数据。

## 测试

```bash
pip install -r requirements-dev.txt
pytest        # 含离线端到端测试：本地假数据源 + 假 Worker
ruff check .
```

## 排查：为什么节点变少了

每次运行的日志末尾会打印一行「节点漏斗」，按顺序对应每一步损耗：

```
原始 95 → SSTP 87 + 443 候选 12 → 去重 99 → 送检 99 → 成功 31 → 发布 29
```

- 「SSTP」比「原始」少很多：数据源本身 TCP 节点少。
- 「成功」很低：看上方「失败原因」统计（握手超时、HTTP 5xx 等）。
- 「成功」明显大于「发布」：被每国配额截断，看日志里的 `COUNTRIES` 逐国统计，再调整 `MAX_*_PER_COUNTRY`（三个配额变量可直接在仓库 Variables 里设置）。

## 常见问题

**Q：运行失败，提示 `未配置检测地址`**
A：没加 Secret `DOMAIN`，或 Secret 名字写错（区分大小写）。

**Q：自动启用 Pages 失败（403）**
A：去 `Settings → Pages` 手动把 Source 选为 **GitHub Actions**，再重新运行工作流。

**Q：所有节点都检测失败**
A：先确认 Worker 地址能手动访问：浏览器打开
`https://<DOMAIN>/check?sstp=vpn:vpn@www.iplocate.io:443`
能返回 JSON 才说明 Worker 正常。若返回错误，检查 Worker 是否部署、路由是否过期。

**Q：Worker 全部请求异常 / 节点全红**
A：流水线会**拒绝发布**并保留上一次结果，这是预期行为，避免你的订阅被清空。

**Q：成功数很少**
A：VPN Gate 免费节点本身不稳定，且 Cloudflare 免费套餐的 CPU 配额可能不足以完成 SSTP 握手。可先用 `MAX_CHECK_NODES=10` 抽样确认，再考虑换自建检测机。

**Q：`data.json` 里的住宅/机房准不准**
A：主要依据 Worker 返回的出口 ASN 与 `is_datacenter` 标记（来自第三方 IP 库），仅供参考；is_datacenter=false 本身不足以确认住宅，缺少明确分类依据时标记为「未识别」。

## 已知限制

- VPN Gate 官方 API 只提供约 100 个节点，TCP(SSTP) 约 80–90 个，覆盖量受源站限制。
- VPN Gate 没有 HTTPS 接口，只能走 `http://`，部分网络环境可能访问不了。
- 「`proto tcp` 即 SSTP」是基于 VPN Gate 行为推断的近似：官方 API 没有 SSTP 字段，TCP 端口仅作为候选，实际是否支持 SSTP 以检测结果为准。
- 检测依赖第三方 Worker 与 IP 库，结果不代表节点长期稳定。

## 免责声明

本项目仅用于学习网络协议与自动化流水线，请遵守当地法律法规与 VPN Gate 的使用条款，不要用于任何违法用途。节点由第三方无偿提供，可用性与安全性不做任何保证。

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=hezhanleiok/gate&type=Date)](https://star-history.com/#hezhanleiok/gate&Date)

### 2.0.0-phase1.1（离线候选，不是正式发布）

- 初始送检并发不超过 4，之后正常批次沿用 CHECK_CONCURRENCY。
- 明确的 Cloudflare 1102 资源超限（CPU 或内存）停止新增检测批次；已提交请求不能撤回。
- 全批 HTTP 502/503/504 后保持小批试探，累计至少 8 次连续全批异常则停止送检；混合或正常批次重置计数。熔断触发后不发布，保留上一份订阅及历史文件。
- 单节点握手超时不被当成服务熔断；本阶段未实现跨轮冷却、每日 1000 次硬预算或缓存轮换，也没有实测真实 Worker CPU / 网络延迟。健康场景的首批小并发可能增加一次批次等待。
- 默认配置、订阅格式、两种检测后端保持原样。请勿作为已经完成 Gate 2.0 验收的正式部署版本。

### 2.0.0-phase2.1（离线候选；未进行线上验收）

- 每个 Gate 安装/仓库的 `/check` 或 `/admin/check` 与 `/login` 合计使用持久化滚动预算，`GATE_DAILY_REQUEST_LIMIT` 默认 1000，允许 1–1000。先预留后送检；结束时按已提交请求上界结算。崩溃/取消保留预留额。账本损坏或写入失败时停止，不发布新订阅。
- 预算采用 25 小时保守保留窗口（24 小时 + 最多 1 小时预留至送检间隔），不是自然日午夜重置；已达上限可暂时停止更新，后续增量检测阶段将改善利用率。单轮 deadline 不超过 1800 秒，单节点 timeout 不超过 120 秒。请求入口拒绝超额、过期与重定向请求。
- GitHub Actions 使用专用 `gate-budget-v1` 分支的 `budget.json`，通过非强制 Git push 原子更新。**首次安装须手动运行 `VPN Gate Node Check`，勾选 `init_budget`（仅在账本不存在时创建）；之后不要再勾选。** 检测 job 需要 `contents: write`。勿删除、回滚、强推账本分支。仓库组织策略不允许写分支时，Gate 将停止而非绕过预算。此方式不依赖可被清除的 Actions cache。首次启用前应先停止旧版本检测，避免未纳入账本的旧流量。
- 本地运行使用 `.gate-budget.sqlite`（可通过 `GATE_BUDGET_FILE` 指定，必须在 public 之外）。勿删除或复制后独立运行。**本地与 GitHub Actions 的预算不共享**；目前不要同时用二者调用同一 Worker。未来可选 Windows 测量组件必须另行纳入共享预算设计。
- 资源超限、持续服务异常、限流或认证失败触发 60 分钟冷却；连续 32 个超时/握手/连接类失败且尚无成功时保护性停止，冷却 10 分钟。分散抽样按持久化探索轮次轮换（跨重启），避免固定盲区；单轮仍可能遗漏稀疏可用节点。固定 200 候选、并发 16 时，7 次实际送检的轮换合计覆盖所有候选。动态候选与预算截断时不保证覆盖。若已出现成功，则保持本轮剩余检测能力。保护触发时旧订阅不被覆盖。
- 额度仅覆盖 Gate 发往检测接口及登录接口的尝试，不覆盖 EdgeTunnel 客户端、其他 Worker、第三方 API 或其他 Gate 安装；账号真实 CPU 超限必须通过 Cloudflare 指标验收。1102 可能是 CPU 或内存超限，不直接计作 CPU 次数。离线验证不代表实际 CPU、网络延迟或 GitHub 部署已验证。
- 回滚须保留账本与历史订阅；旧版本不识别预算，不应自动恢复旧版定时检测。静态 Ruff 检查仍须在拥有 Ruff 的环境执行。

## Phase 3.0：预算节奏与增量候选选择（离线候选版）

- Actions 默认 `GATE_INCREMENTAL=true`，`GATE_PACE_MINUTES=60`；原有每轮上限仍生效。本地直接运行默认关闭以兼容旧调用；可显式启用。`GATE_INCREMENTAL=false` 恢复旧送检策略，绝对预算仍在。
- 1000 次滚动 25h 保护窗口下，60 分钟额度 40 次（native 包含登录）；30 分钟为 20 次。过密手动运行共享短窗额度。此上限可导致单轮可发布节点少于原版，不承诺每次都能填满订阅。
- 历史记录仅用于候选排序，最多 75% 分给六小时内最近成功、身份和检测后端一致的候选，剩余用于从完整候选池轮换探索。历史失败不会永久排除；检测后端或登记 IP 变化不沿用旧记录。所有新发布节点均需本轮实际成功；故障时沿用旧订阅，不将旧数据伪装为实时结果。
- 本地若要和 Actions 共用额度，可在同一仓库克隆中设置 `GATE_BUDGET_BACKEND=git`，使用同一 origin 的现有 `gate-budget-v1` 分支。不得为同一检测服务另开 SQLite 账本并同时使用；共享模式需有 Git 写权限。不同仓库及其他客户端流量仍不受该账本控制。
- 真实网络延迟、Cloudflare CPU、GitHub 调度时延及真实可用节点分布尚待在线验收。请勿仅依据离线测试直接部署。


### Phase 4.1: adaptive exploration and exit metadata evidence

Incremental scheduling increases exploration from 25% to 50% only when at least twice the per-round allowance has recent successful observations, at least a quarter of the pool has scoped evidence, and the retained observations contain no failures. It falls back to the 25% floor when evidence is weaker. Only current-round checked successes are published.

Optional local `GATE_EXIT_CATALOG` points to an operator-maintained JSON file outside `PUBLIC_DIR`, schema `{"version":1,"records":[{"ip":"192.0.2.7","observed_at":1800000000,"asn":12345,"org":"Example ISP","country_code":"JP","is_datacenter":null}]}`. Example only; timestamps are Unix seconds. Exact observed exit IP, matching country and age <=24h are required. Invalid configuration stops before network access; absent/stale/conflicting entries remain unknown. Metadata is operator-provided, not independently verified, and does not prove a residential connection. No additional HTTP requests. Native results expose `exit_observation=worker_trace_only` and `client_exit_verified=false`. The fixed upstream Worker uses an insecure TLS trace client; Gate cannot establish trustworthy end-to-end client exit identity from this alone. Catalog provisioning and actual client-path verification remain separate tasks.

### Phase 5.0：可选本地性能测量与发布保护

`gate_measure.py` 为手动启用的独立测量工具，不改变客户端配置、不自动切换路由、不参与发布排序。需要 Python 3.11+、curl 8.4+（Windows 使用 curl.exe）。只测试自己控制或明确授权的 HTTPS 端点。IP 端点应返回 JSON `{"ip":"公网地址"}`；下载端点返回固定长度数据（最多 1 MiB）。默认 3 次、最多 10 次串行尝试，15 秒请求时限，无自动重试、无重定向、启用 TLS 校验。使用现有 Gate SQLite 账本或同一仓库现有 Git 预算分支，不另建独立额度；不要同时使用不同账本。直接请求也保守计入额度。例（替换端点、账本路径）：

```sh
python gate_measure.py --authorized --url https://your-authorized-host.example/ip --ledger-file .gate-budget.sqlite --output private-measure.json
```

`--proxy-port` 可选指定已配置的本机 HTTP CONNECT 代理端口；`--expected-ip` 只比较操作者提供的预期地址与本次观察，不证明路由身份。`--git-ledger` 替代 `--ledger-file` 时需提供已有共享预算分支的克隆目录。报告含 IP，勿上传到公共目录或公开仓库；建议保存在仓库之外。`--ca-file` 仅用于明确可信的测试 CA，不关闭证书校验。`--mode download` 测量有限样本下载速率，不代表饱和带宽。代理模式下 DNS/TCP 是客户端可见的代理连接阶段，不能分解远端链路内部耗时。TTFB 不是 RTT；少量样本 P95/P99 不足以估计长期尾延迟；未测量丢包、上传速率或真实 Worker CPU。测量尝试计入 Gate 账本，但不保证一个尝试对应一个 Worker 调用。真实 Windows、真实代理及部署环境仍需验收。

`GATE_MIN_PUBLISH_LINES`（默认 1）可防止低于设定数量的新订阅覆盖旧产物；旧产物可能过期，不能视为实时可用。Phase 6 起也可通过 Actions 仓库变量配置，默认仍为 1。历史增加兼容的 `last_failure_at`；观察到失败后至少 24 小时且最近三次成功才允许恢复较积极探索，旧记录缺时间时保守处理。历史仍仅用于调度，不发布缓存结果。

### Phase 6.0：私有测量决策（默认不启用）

`gate_decide.py` 离线读取由操作者整理的 JSON 列表，每项形如 `{"route":"A","context":"home-session","report":{...gate_measure.py 的完整报告...}}`。仅比较同一测量上下文和目标的 IP 模式结果。示例：`python gate_decide.py --input private-measure-series.json --incumbent A --output private-decision.json`。报告不要提交到公开仓库。路线和上下文均为操作者标签，不是程序验证的节点身份；不可将结果直接写入订阅或自动切换客户端。至少 3 批、10 次尝试、120 秒观察跨度，24 小时有效期、最近一批不得超过 15 分钟，比较窗口须重叠且双方采样时刻间隔不超过 5 分钟；拒绝重复报告和过近批次，按成功率、Wilson 下界、延迟中位数保守比较；P95/P99 至少 100 次成功样本才输出，仍是描述统计，非精确尾部估计。未证明收益时维持原选择。

测速 CLI 默认限制在共享滚动 25 小时账本的 10%（最多 100 次），`--measurement-limit` 只允许降低额度。旧版未标记的记录保守计入子预算，可能暂时拒绝测速；Python API 可显式传入 `measurement_limit`，未传时保持兼容的总预算行为。常规检测仍有总预算保护，测速仍可能占用某一轮的时间配额。`GATE_MIN_PUBLISH_LINES` 已映射到 Actions，默认 1；不是旧节点实时有效性的证明。

### Phase 7: provisional fast review (offline)
`python gate_decide.py --input private-series.json --incumbent base --output private-review.json --quick-review`
adds a separate provisional review without replacing the Phase 6 recommendation. Uses only existing recent batches (at most 60 seconds old, paired within 30 seconds) and established eligible history. A recent transport failure on the incumbent can yield a review candidate when a recently successful candidate has matching expected-IP observations. HTTP overload, certificate failures, missing or stale evidence do not trigger this path. Labels and expected-IP comparisons are operator-supplied observations, not authenticated route identities. No new network requests, automatic switching or publication. Computation time does not include measurement acquisition; no claim of WAN acceleration or physical optimum.

### Phase 8.0: local measurement preflight and optional split pacing

Windows PowerShell (Python 3.11+, curl.exe >= 8.4). Use an existing private initialized SQLite ledger, or keep using the existing Git-backed measurement CLI for shared Git mode (the new read-only preflight supports SQLite only). Replace the illustrative endpoint with one you control or are authorized to test. No automatic routing changes.

```powershell
python gate_local.py --ledger-file .gate-budget.sqlite --output private-measure-01.json --url https://example.invalid/ip --proxy-port 10808
```

Preflight reads the ledger, checks local curl, and sends no network requests. It does not authenticate route identity or certify Windows operation. If enabling coordinated split pacing, configure `GATE_INCREMENTAL=true`, `GATE_SPLIT_PACE=true`, `GATE_PACE_MINUTES=60` for detection and use `--shared-pace-minutes 60` on measurement calls, with the same ledger and daily limit. At 1000 requests and 60 minutes the split is 36 detection (including login) and 4 measurement attempts per rolling hour; old configuration remains unchanged by default. For example, a 3-sample authorized run uses the existing `gate_measure.py` CLI with `--shared-pace-minutes 60`. Low quotas may deny all measurement attempts. Active-run exclusion and shared rolling 25-hour total remain in place; a measurement in flight can still temporarily delay detection. Both callers must use the same policy; mixed versions/configurations do not guarantee separate lanes. No actual Windows/WAN or Cloudflare CPU validation is claimed.

### Phase 9.0: mixed-task ledger integrity

Split pacing policy is persisted in the shared ledger upon successful admission. A caller with a different daily limit, period or without split mode is refused (`policy_conflict`) until the last split admission is at least 25 hours old. Transition from non-split mode requires the old nonzero reservations to age out (`policy_transition`). Stop both callers and let the ledger drain naturally before changing policy; do not delete or reset it. All callers must be upgraded; an old binary does not enforce this field. This conservative transition may delay detection. Measurement no longer advances the detection exploration epoch. Active-run exclusion remains intentional.

### Phase 10.0 — final offline integrity audit

An existing SQLite ledger with missing or unexpected state is rejected rather than
silently reset. The measurement CLI additionally requires a previously initialized
local ledger. A missing ledger in ordinary detection can still initialize a new
installation; protect and back up the ledger, and never delete it to reset quota.
Publication stages all three files before replacement and rolls back completed
replacements after an ordinary I/O failure. Single-writer assumption; not atomic
across a power failure or process kill. Do not publish if rollback fails. Unique
same-directory temporary files replace predictable PID-based temp names. No change
to selection algorithms or external endpoints. Actual WAN performance, Windows,
and Cloudflare CPU limits require separate operator-controlled validation.

### E1.1 candidate — optional protected budget, not a cloud rollout

This candidate keeps legacy mode unchanged unless a private absolute `GATE_BUDGET_GUARD_FILE` is configured. Set `GATE_BUDGET_REQUIRE_GUARD=true` to refuse missing configuration rather than fall back. Both detection and measurement use the same factory. The guard requires an existing initialized ledger and a separately trusted persistent anchor, on one persistent Linux boot. It uses elapsed monotonic time from the existing ledger's last timestamp, not wall time, and refuses an unknown boot or missing/mismatched state. Hosted Actions entry is deliberately refused in this mode, Windows is unverified/unsupported. No automatic initialization, anchor reset, or production recovery. The prototype migration method `GuardedStore.migrate_existing()` is for a supervised offline migration of an independently verified ledger with all writers stopped; no production migration command or deployment is supplied. A stale ledger at initial migration cannot be independently identified. Legacy writers and protected writers must not run concurrently; guard configuration and anchor are part of the trust boundary. The same shared anchor is required for all protected Git writers. Exact Git parent is checked before mutation and by a push lease (new commit is its direct child). Joint rollback of ledger and anchor, privileged clock manipulation, or loss of both independent states is not solved. A failed two-store commit quarantines further requests; operator recovery is not yet implemented. No change to EdgeTunnel, no WAN or CPU evidence, no automatic switching. Do not deploy as a replacement for the existing cloud workflow.

### E1.2 candidate — protected GitHub authority (offline only)

The existing local/persistent-host budget guard remains unchanged. A second opt-in mode uses the existing Git budget ref as the sole cloud authority. It never creates a missing branch or resets the ledger. Both existing CLI entry points route through `configured_budget`. The workflow exposes configuration but remains disabled by default; do not deploy to production yet.

Prerequisites for future isolated staging (not performed): stop legacy writers, verify the existing ledger and exact migration commit, configure active GitHub rules preventing deletion and non-fast-forward updates with no writer bypass, and independently test these restrictions using disposable staging refs. Set `GATE_CLOUD_BUDGET=true`, `GATE_CLOUD_RULES_VERIFIED=true`, `GATE_CLOUD_ANCHOR=<verified existing commit>`, and use an appropriately scoped token. `GATE_CLOUD_REPOSITORY` defaults to `GITHUB_REPOSITORY`. The token is passed to fixed HTTPS GitHub API endpoints only; the workflow uses its own token. A manually set flag is not proof of permissions: runtime also checks active rule types. Rule bypass and source integrity require operator-side verification. Do not set the anchor to a stale or arbitrary commit.

The authority samples the GitHub ref and response Date using authenticated TLS, rejects cached/redirected/inconsistent responses, checks ancestry and parent markers, then appends with an ordinary non-force Git push. Cloud ledger expiry adds 60 seconds to the legacy 25-hour reserve window. Local wall clock does not expire the ledger. HTTP Date is not a formally guaranteed time service; real API freshness and availability must be verified before use. Simultaneous privileged ref rollback and protection bypass is outside the trust boundary and is reproduced in a negative control. Missing ref or unverifiable authority stops detection, preserving old outputs; automated 25-hour quarantine and restoration of a missing or damaged authority are not yet implemented. Normal fresh-runner continuity is tested on disposable local Git repositories, not a hosted runner. Existing old-version writers must remain stopped because old code does not enforce the new marker. No actual repository rules, tokens, Worker or account were modified.

### E1.3 candidate: verified-authority quarantine

`gate_budget_recovery.quarantine(budget, writers_isolated=True)` is an operator-side library entry, not an automatic repair or a deployed workflow. Use only with an intact verified cloud authority after isolating all old writers and outstanding sends. It appends a cooldown of at least 25 hours + 60 seconds, preserving all existing charges. The existing reserve path enforces this cooldown across fresh runners. Missing/corrupt authority remains fail-closed; this helper does not recreate or reset a branch. No real GitHub permissions or external time reliability have been verified. Do not deploy as a complete recovery solution.

### E1.3 candidate — supervised recovery hold (offline only)

`CloudStore.quarantine_existing(expected_tip, writers_stopped=True)` is a supervised recovery operation for an **existing** protected ref with verified ancestry and trusted time. It is not called by scheduled detection. The caller must independently verify the exact damaged tip and stop all legacy writers first. It appends a non-force commit recording a full 1000-request hold, with zero newly granted requests. The recovery hold expires only after 25 hours plus 180 seconds from the sampled authority time; the additional margin covers the bounded sampling/commit interval, assuming the existing one-hour send lease and trusted authority clock. No pre-recovery lease can settle against the replacement ledger. Normal reservations resume after the cooldown without another reset. Unknown authority, missing ref, stale sample, or conflicting update blocks recovery. A missing branch cannot be auto-recreated; restoration from an independently verified protected checkpoint and fresh hold must be separately designed/tested. A failed or ambiguous push requires inspection of the authoritative tip. No CLI/workflow activation is supplied, no trusted time or live permissions are certified. Do not deploy this candidate. The `writers_stopped` argument is an operator attestation, not automated proof. The trust boundary and legacy writer limitations from E1.2 remain.

### E2.1 candidate — local shadow observation journal (not enabled by default)

This is an offline integration candidate, not a new subscription policy or a
cloud deployment. Existing requests, scheduling, history, and published format
remain unchanged. A private pre-initialized SQLite journal optionally receives
completed detection batches before budget settlement and publication decisions.
Explicit unsuccessful endpoint reports are separated from infrastructure errors,
unsubmitted work and deadline stubs. No observation does not imply failure.
Records contain hashed context and endpoint identity, outcome and optional reported
latency; no raw endpoint fields or credentials. Hashes are pseudonymous, not
anonymous. The file must remain private; do not upload it to Pages or Actions cache.

Local isolated test setup only: initialize a new private path outside `PUBLIC_DIR`
using `gate_observations.initialize(path, public_dir)`, then set
`GATE_SHADOW_JOURNAL` to that file. Missing/invalid journal refuses a configured
run before requests. An observation write failure settles the existing reservation
and refuses new publication; prior output bytes are retained. GitHub Actions
explicitly rejects this local-only option. An existing journal is never silently
initialized. Capacity is bounded; no automatic deletion. Batch IDs are idempotent
within the journal; the caller currently generates a new ID for each actual run.
No automatic replays, trusted time, state authority migration, cloud state sharing,
quality admission, historical reuse in output, or automatic pruning are enabled.
This is not a release or a change to EdgeTunnel.

### E2.2 candidate — read-only evidence state projection (offline only)

`gate_state_view.project(journal, scope, as_of=..., policy=EvidencePolicy(...))`
reconstructs a scoped snapshot from the private observation journal, without
writing state or sending requests. Candidate/formal/preferred/observe are
experimental evidence labels, **not** calibrated availability claims or publish
eligibility. An explicit policy is required; no production thresholds are set.
Multiple records within the minimum separation interval are not counted as
separate evidence epochs; temporal separation does not establish independence.
A known failure suspends the evidence label until new separated successes accrue;
missing or unknown observations do not count as failures or refresh freshness.
Stale evidence is marked observe. Latest observed latency is exposed separately,
not used as a production quality gate. Future timestamps reject the snapshot.
This is a read-only local projection, not a cloud state authority. No changes to
subscription decisions, network scheduling, client routing, or budget policy.
Journal integrity/rollback, trustworthy time, cloud persistence and policy
calibration remain open. Not enabled in normal main or GitHub Actions.

### E2.3 candidate — experimental publication consistency veto (local only)

This optional veto connects the E2.2 read-only evidence view to the existing
publication path. It does not introduce a new ranking, route, historical node
reuse, or cloud state authority. It requires the existing private local journal
and an explicit `GATE_EXPERIMENTAL_PUBLISH_GUARD` JSON policy with exactly the
five EvidencePolicy fields. No default policy or production threshold is set.
Do not enable in production. The existing journal restriction against GitHub
Actions remains. A preflight checks batch consistency before any detection;
following detection and budget settlement, another consistent read checks the
existing proposed publication rows. An invalid, empty, missing, stale, failed,
insufficient or currently unverified proposal is refused; existing output files
remain untouched. A permitted proposal still follows all legacy publication
checks and ordering. The refusal log warns that old output availability is not
confirmed; existing public metadata is not rewritten. No auto switching.

Batch consistency checking reconstructs recorded batch digests. Empty batches
cannot be verified by the existing schema and are conservatively refused in
this mode. The check is not cryptographic authenticity or anti-rollback: complete
batch deletion, a matching digest rewrite, or rollback of the whole database may
escape detection. It depends on local trusted inputs and clock; concurrency
between evidence verification and output replacement is not transactionally
coupled. It is an experimental veto, not a proof of actual quality or a solution
to persistent publication membership. If a new proposal qualifies, previously
published but unobserved rows may still be omitted. All cloud validation and
formal quality criteria remain pending. Disable by leaving the variable unset.

### E2.4 candidate — local opaque membership audit (not publication)

An opt-in shadow ledger can preserve eligible historical identities and remove
expired/failed evidence independently of output generation. Explicitly initialize
`gate_member_shadow.initialize(journal, scope, policy, as_of=...)` on a private
local journal before enabling `GATE_SHADOW_MEMBERSHIP=true` with the existing
experimental guard. It stores opaque identifiers, not reusable connection
payloads; the actual subscription remains governed by the existing guard. This
is NOT production membership integration, a cloud authority, or a calibrated
quality certificate. Do not deploy. Missing or damaged state fails closed.

### E2.5 candidate — opt-in local output transaction recovery

This experimental local-only change is independent of node evaluation and does
not alter selection, ordering, membership or subscription format. With an
explicitly initialized private SQLite transaction journal, the actual output
writer records exact old/new bytes before replacing the three output files.
On restart, a pending transaction is rolled back if every file matches one of
its recorded versions. Unexpected files, missing journal or corrupted records
cause a fail-closed check before network setup. Configuration checks do not
repair an interrupted transaction. Disabled by default.

`gate_output_journal.initialize(path, public_dir)` is explicit setup; it adopts
an existing complete file set (or an entirely absent set), not a reliability
certificate. Store the database outside the repository and public directory,
with private file permissions; it contains exact output bytes. The optional
`GATE_LOCAL_OUTPUT_JOURNAL` setting selects that local authority. Do not use
multiple journals for one output directory. GitHub Actions and non-POSIX
systems are rejected. Actual validation was on Linux with a local filesystem.

This is restart recovery, not multi-file simultaneous reader visibility or an
atomic transaction with the observation database. It requires cooperating
writers, stable private paths, and a trusted journal. It does not protect
against coordinated rollback of the entire journal and files, external writer
races, or unverified storage durability after power loss. Temporary files may
remain after a kill within a staging operation. Actual retained historical
subscription membership, cloud publication and performance are not implemented.

### E2.6 candidate — local publication-time evidence binding

Optional local integrity/audit feature. With both private observation and output
journals already initialized, explicitly call
`gate_output_journal.initialize_binding(output_path, public_dir,
 gate_output_binding.manifest(observation_journal, scope))` and set
`GATE_LOCAL_OUTPUT_BINDING=true` together with the existing two journal settings.
Do not publish either private database. Migration does not certify any existing
output. A changed output is associated with the validated batch manifest in the
same SQLite commit as the output snapshot; a no-op does not relabel old bytes.
Normal appends are accepted. Missing/changed anchored observations, inconsistent
scope, or binding corruption refuse new publication. Preflight checks the
binding before any detection; the writer checks again before changing outputs.
This is a publication-time audit association, not a proof that all rows were
used in selection, nor a per-member payload association or availability claim.
An intact local output authority and cooperating processes are assumed. Loss of
unanchored observations, coordinated database rollback, concurrent uncooperative
writers, cloud persistence, and recovery when evidence itself is unavailable
remain outside this guarantee. No new ranking, selection, or routing behavior.

### E2.7 candidate — recover committed bytes before evidence preflight

With explicit local binding enabled, normal startup verifies the saved output
transaction and saved binding in the configured scope and rolls back any
interrupted publication before opening the live observation store. A missing
or invalid observation store still blocks new detection/publication. This
restores historical bytes only; it does not certify their current availability.
`--check-config` remains read-only. No change to default, cloud or selection
behavior. Requires an intact private output authority and cooperating writers.


### E-core candidate — experimental local committed membership integration

`GATE_EXPERIMENTAL_PERSISTENT_POOL=true` requires the existing explicit private
observation journal, experimental policy, membership audit, output journal and
output binding. Unmarked or unlinked old output is not silently adopted. A new
publication can carry previously published, still evidence-qualified members
from the verified committed snapshot, alongside current qualified records.
Current and historical records are labeled separately. `stats.success` remains
the current run's successes, and `pool_published_retained` counts historical
published members; the historical records are not submitted requests or new
successes. Known failures, stale observations, changed identity and missing
matching evidence prevent historical admission. Existing infrastructure and
empty-run protection still veto publication; an old subscription preserved
on failure is not evidence of current availability. Existing format, limits,
and sorting remain. Compare-and-swap protects the committed snapshot against
another cooperating publisher; the observation manifest is rechecked before
publication. No atomic guarantee across independent observation writers and
no protection against coordinated rollback of all local authority files.
The mode is disabled by default, local Linux only, and uses uncalibrated
experimental evidence policy thresholds. Not production-ready. Cloud state,
actual scheduling, network performance, and account resource verification are
still required. Do not enable on production based on the offline experiment.

### E-state-transfer candidate — offline state checkpoint handoff

`gate_state_checkpoint.export_checkpoint()` and `restore_checkpoint()` permit
explicit offline backup and relocation of a clean committed publication and
its observation evidence to a **new** private directory. All writers must first
be stopped. The SHA-256 manifest digest must be pinned separately in a trusted
latest-version record; a digest stored alongside the checkpoint does not protect
against rollback. Restore preserves the original linked flag and anchored
subset, and never grants budget or certifies new availability. The budget
ledger, credentials and remote configuration are deliberately excluded.
Do not upload these private files to public repositories, Pages or caches.
This is an offline building block, explicitly not an Actions/cloud authority;
no hosted workflow was enabled. Existing defaults and publication rules are
unchanged. Empty observation batches are now no-ops rather than invalid records.

### E-private-store candidate — private local versioned checkpoint store

`gate_checkpoint_store.LocalCheckpointStore` provides an **offline** version store
for validated checkpoint files in an existing, private local bare SHA-1 Git
repository. The caller must retain the exact expected commit ID independently.
Commits use compare-and-swap ref updates and reject lost/changed prior observation
batches. Restore targets must be new directories. Explicit first initialization
requires the zero commit ID and an empty reference set; this is never a recovery
procedure. The module is not connected to the main program or GitHub Actions.
Do not upload private snapshots to public repositories or Pages. No credentials,
budget transfer, detection, remote Git operation, or production publishing is
performed by this module. An administrator controlling both repository and trusted
pin, a semantically old payload with identical retained evidence, uncooperative
external writers, and actual power loss are outside the verified boundary.

### Private offline checkpoint history compatibility

`export_checkpoint(..., writers_stopped=True, history_path=...)` optionally includes
bounded legacy scheduling history in a version-2 checkpoint. Version-1 checkpoints
remain readable. The history is restored outside `public` and is not availability
evidence; it must be kept private. A checkpoint store that already contains this
file rejects subsequent snapshots omitting it. The caller remains responsible for
quiescing writers, retaining the independently trusted tip, using a separate
budget authority and supplying the intended history path. No GitHub Actions or
remote deployment is enabled by this change.

### Unified isolated backend lifecycle (experimental)

`gate_backend_run.run_task` joins explicit initialization or verified state restore, a synchronous task callback, checkpoint commit and readback. It returns staged output only after a successful verified state commit; normal refusal may retain evidence but must preserve output bytes. Exceptions do not authorize publication. The trusted expected version is caller-supplied, and the caller must persist the returned version independently before any handoff. Keep budget authority outside the workspace; never copy or reset it. Local-only; no automatic cloud activation, live scheduler, deployment, or stability guarantee.

### Round 3: scheduling and refusal history (isolated candidate)

Recent success trust remains six hours. The evidence coverage used to expand exploration now requires observations within twelve hours, without removing retained failure constraints. Incremental runs that refuse publication after budget settlement may retain definite observations in private scheduling history if there is no provider error or unfinished task. No stale output is represented as live; public files are unchanged on refusal. These are offline tested changes, not a cloud rollout. See ROUND3_STATUS.md for boundaries and evidence.

## 第四轮运维预检（候选版）

参见 ROUND4_STATUS.md。`gate_admin.py` 从显式本地证据生成 JSON/HTML 只读检查报告，可选择 `--cloud-summary` 读取独立云端运维预检的聚合结果。不会请求检测 Worker、修改预算或发布订阅。静态报告必须核对生成时间；未知数据不能当作零。生产控制仍使用既有官方入口，并须先完成迁移验收。


## 第五轮生产集成候选

参见 ROUND5_STATUS.md。生产入口默认关闭；旧工作流仍在真实仓库运行时严禁直接启用。完整迁移须隔离写入者、核对权威分支和凭证、执行保守隔离，且验证旧订阅恢复路径。
