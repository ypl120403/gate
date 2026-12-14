# gate

自动检测 [VPN Gate](https://www.vpngate.net/) 的 **SSTP(TCP)** 节点可用性，并用 Cloudflare Worker 实测出口 IP，最后把结果发布到 GitHub Pages，供 edgetunnel 之类的项目当作「自定义优选 IP / 订阅」使用。

> 这是一个模板仓库：**你只需要 Fork、添加一个 Secret、手动跑一次**，不需要改代码。

---

## 特性

- 只用 VPN Gate 的 TCP 节点（端口由 OpenVPN TCP 配置推断，需经 Worker 验证），并发检测
- Cloudflare Worker 检测出口 IP、ASN、网络类型（估计）和响应时间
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
        ├─ 并发请求 Cloudflare Worker: /check?sstp=vpn:vpn@host:port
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
| `CHECK_WORKER` | 无（必需） | 检测地址前缀，必须以 `sstp=vpn:vpn@` 结尾。工作流由 Secret `DOMAIN` 拼出（误填 `https://` 前缀也会被自动纠正） |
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
