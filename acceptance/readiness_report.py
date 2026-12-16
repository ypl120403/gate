"""Static, read-only audit dashboard from explicit evidence. Never deploys."""

import argparse
import html
import json
import re
from pathlib import Path


def assess(evidence):
    rules = evidence.get("authority_rules") or {}
    budget = evidence.get("budget") or {}
    pin = evidence.get("pin") or {}
    legacy = evidence.get("legacy_workflow") or {}
    ledger = budget.get("ledger") or {}
    marker = pin.get("marker") or {}
    protected = (
        rules.get("enforcement") == "active"
        and set(rules.get("targets") or []) == {"refs/heads/gate-budget-v1", "refs/heads/gate-state-pin-v1"}
        and {"deletion", "non_fast_forward"} <= set(rules.get("rules") or [])
        and rules.get("bypass_actors") == []
        and budget.get("protected") is True
        and pin.get("protected") is True
    )
    frozen = ledger.get("cooldown") == 253402300799
    uninitialized = marker.get("status") == "uninitialized" and marker.get("generation") == 0
    return {
        "protected": protected,
        "frozen": frozen,
        "uninitialized": uninitialized,
        "old_writers_frozen": legacy.get("writer_freeze_verified") is True,
        "backend_cloud": evidence.get("full_backend_cloud_run_verified") is True,
        "migration_verified": evidence.get("real_budget_migration_verified") is True,
        # A snapshot cannot authorize deployment, even if it shows green evidence.
        "production_authorized": False,
    }


def render(evidence, groups):
    a = assess(evidence)

    def esc(v):
        return html.escape(str(v), quote=True)

    checks = [
        ("权威分支保护", "已核实" if a["protected"] else "未知或不满足", a["protected"]),
        ("全局预算", "冻结；不允许授权" if a["frozen"] else "未知或已变化；需复核", False),
        ("生产状态标记", "未初始化" if a["uninitialized"] else "未知或已变化；需复核", False),
        ("旧任务停止及在途请求确认", "已核实" if a["old_writers_frozen"] else "未核实", a["old_writers_frozen"]),
        ("完整后端云端执行", "已核实" if a["backend_cloud"] else "未验收", a["backend_cloud"]),
        ("实际预算迁移", "已核实" if a["migration_verified"] else "未验收", a["migration_verified"]),
    ]
    rows = "".join(
        f'<tr><td>{esc(k)}</td><td class="{"ok" if ok else "hold"}">{esc(v)}</td></tr>' for k, v, ok in checks
    )
    stages = [
        ("1 后端与云端", "联合离线通过；完整业务云端未验收"),
        ("2 真实环境", "迁移及验收准备；未测试实际服务"),
        ("3 调度与质量", "已有策略相关回归；非新算法"),
        ("4 管理系统", "本页只读原型；无实时监控"),
        ("5 完整验收", "三组并行针对性验收；未做全量系统性能验收"),
        ("6 长期稳定性", "未开始；需要完整系统运行证据"),
    ]
    sr = "".join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in stages)
    rr = []
    for r in evidence.get("runs", []):
        run = str(r.get("id", ""))
        if not re.fullmatch(r"[0-9]+", run):
            continue
        rr.append(
            f'<tr><td>{esc(r.get("scope", "未知"))}</td><td>{esc(r.get("conclusion", "unknown"))}</td><td><a href="https://github.com/ypl120403/gate/actions/runs/{run}">{run}</a></td></tr>'
        )
    gr = "".join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in groups.items())
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gate | 并行验收记录</title><style>
    *{{box-sizing:border-box}}body{{margin:0;background:#f2f5f9;color:#182a3b;font:15px/1.65 system-ui,"Microsoft YaHei",sans-serif}}main{{max-width:990px;margin:auto;padding:36px 22px}}header{{border-bottom:2px solid #2a485e;padding-bottom:18px}}h1{{font-size:29px;margin:4px 0}}h2{{font-size:19px;margin-top:28px}}small,p.note{{color:#526579}}.notice{{border-left:4px solid #b27724;background:white;padding:14px 18px;margin:18px 0}}table{{width:100%;border-collapse:collapse;background:white}}td,th{{padding:11px 14px;text-align:left;border-bottom:1px solid #e0e7ed;overflow-wrap:anywhere}}th{{background:#e2eaf1;color:#2a485e}}.ok{{color:#17654a}}.hold{{color:#8a5717}}a{{color:#17608c}}code{{overflow-wrap:anywhere;font-size:12px}}footer{{margin-top:22px;color:#526579}}</style></head><body><main>
    <header><small>Gate / 只读证据快照 / 非生产控制台</small><h1>并行开发与验收记录</h1><p class="note">正式版本：{esc(evidence.get("release", "未知"))} · 本页不表示实时可用性或免费额度余额。</p></header>
    <div class="notice"><strong>生产部署未授权</strong><br>冻结预算保持不变。合成事务、离线回归和完整业务云端验收是不同层次的证据。</div>
    <h2>关键运行条件</h2><table><tr><th>检查项</th><th>证据状态</th></tr>{rows}</table>
    <h2>六个交付目标</h2><table><tr><th>目标</th><th>本轮结果（非正式通过）</th></tr>{sr}</table>
    <h2>本轮本地针对性验收</h2><table><tr><th>测试组</th><th>结果</th></tr>{gr}</table>
    <h2>真实云端证据</h2><table><tr><th>范围</th><th>结论</th><th>记录</th></tr>{"".join(rr)}</table>
    <h2>版本基线</h2><p>正式分支：<code>{esc(evidence.get("main", "未知"))}</code><br>隔离分支：<code>{esc(evidence.get("validation_head", "未知"))}</code></p><footer>此静态页面不会读取凭据、执行网络检测、自动发布或修改仓库。完整证据见同包 JSON 与日志。</footer></main></body></html>"""


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("snapshot", type=Path)
    p.add_argument("groups", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    args.output.write_text(
        render(json.loads(args.snapshot.read_text()), json.loads(args.groups.read_text())), encoding="utf-8"
    )
