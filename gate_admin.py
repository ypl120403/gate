"""Read-only Gate operations report. No request authorization or state writes."""

import argparse
import copy
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from gate_budget import CAP, BudgetError, validate
from gate_monitor import load_history, summarize


def read_json(path, limit=1024 * 1024):
    with Path(path).open("rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("snapshot exceeds size limit")
    return json.loads(raw)


def assess(snapshot, now):
    result = {
        "report_generated_at": now.isoformat(),
        "source": "ledger_snapshot",
        "snapshot_age_minutes": None,
        "budget_status": "unknown",
        "ledger_reserved": None,
        "cap": CAP,
        "active_reservations": None,
        "budget_hold_until": None,
        "pin_status": "unknown",
        "generation": None,
        "legacy_status": "unknown",
        "inflight_runs": None,
        "cloud_full_verified": False,
        "migration_verified": False,
        "production_authorized": False,
    }
    if not isinstance(snapshot, dict):
        return result
    try:
        observed = datetime.fromisoformat(snapshot["observed_at"].replace("Z", "+00:00"))
        age = (now - observed).total_seconds() / 60
        if not 0 <= age <= 30:
            return result
        result["snapshot_age_minutes"] = round(age, 2)
    except (KeyError, TypeError, AttributeError, ValueError):
        return result
    try:
        ledger = validate(copy.deepcopy(snapshot.get("ledger")))
        result["ledger_reserved"] = sum(e["count"] for e in ledger["entries"].values())
        result["active_reservations"] = sum(e["active"] for e in ledger["entries"].values())
        result["budget_status"] = "recorded_not_authorized"
        if ledger["cooldown"] == 253402300799:
            result["budget_status"] = "frozen"
        elif ledger["cooldown"] > now.timestamp():
            result["budget_hold_until"] = datetime.fromtimestamp(ledger["cooldown"], tz=timezone.utc).isoformat()
            result["budget_status"] = "cooldown"
    except (BudgetError, TypeError, ValueError, OSError, OverflowError):
        pass
    pin = snapshot.get("pin")
    if isinstance(pin, dict) and type(pin.get("generation")) is int and pin.get("schema") == 1:
        if pin.get("status") == "uninitialized" and pin["generation"] == 0 and pin.get("checkpoint_commit") is None:
            result["pin_status"], result["generation"] = "uninitialized", 0
        elif pin["generation"] > 0 and re.fullmatch(r"[0-9a-f]{40}", str(pin.get("checkpoint_commit", ""))):
            result["pin_status"], result["generation"] = "recorded_not_verified", pin["generation"]
    legacy = snapshot.get("legacy")
    if isinstance(legacy, dict):
        state = legacy.get("state")
        if state in ("active", "disabled_manually", "disabled_inactivity", "disabled_fork"):
            result["legacy_status"] = state
        count = legacy.get("inflight_runs")
        if type(count) is int and count >= 0:
            result["inflight_runs"] = count
    for key in ("cloud_full_verified", "migration_verified"):
        result[key] = snapshot.get(key) is True
    return result


def assess_cloud(snapshot, now):
    # Aggregate output from the isolated workflow; never a ledger authority.
    result = assess({"observed_at": snapshot.get("observed_at")} if isinstance(snapshot, dict) else None, now)
    result["source"] = "cloud_summary"
    if result["snapshot_age_minutes"] is None:
        return result
    count = snapshot.get("ledger_reserved")
    state = snapshot.get("budget")
    until = snapshot.get("budget_hold_until")
    if type(count) is int and 0 <= count <= CAP:
        if state in ("frozen", "recorded_not_authorized") and until is None:
            result["ledger_reserved"], result["budget_status"] = count, state
        elif state == "cooldown" and isinstance(until, str):
            try:
                hold_end = datetime.fromisoformat(until)
                observed = datetime.fromisoformat(snapshot["observed_at"].replace("Z", "+00:00"))
                if hold_end > observed:
                    result["ledger_reserved"] = count
                    result["budget_status"] = "recorded_not_authorized"
                    if hold_end > now:
                        result["budget_status"] = "cooldown"
                        result["budget_hold_until"] = hold_end.astimezone(timezone.utc).isoformat()
            except (TypeError, ValueError, OverflowError):
                pass
    if (
        snapshot.get("pin") == "uninitialized"
        and type(snapshot.get("generation")) is int
        and snapshot["generation"] == 0
    ):
        result["pin_status"], result["generation"] = "uninitialized", 0
    if snapshot.get("legacy_state") in ("active", "disabled_manually", "disabled_inactivity", "disabled_fork"):
        result["legacy_status"] = snapshot["legacy_state"]
    if type(snapshot.get("inflight_count")) is int and snapshot["inflight_count"] >= 0:
        result["inflight_runs"] = snapshot["inflight_count"]
    return result


def report(snapshot, history, now, *, cloud_summary=False):
    result = assess_cloud(snapshot, now) if cloud_summary else assess(snapshot, now)
    result["monitor"] = None
    if history is not None:
        h = summarize(history, now)
        result["monitor"] = {
            k: h[k]
            for k in (
                "consecutive_publication_failures",
                "publication_age_hours",
                "normal_metric_runs",
                "submitted",
                "success",
            )
        }
    return result


def render(result):
    def esc(value):
        return html.escape(str(value), quote=True)

    def val(key):
        value = result.get(key)
        return "未知" if value is None else esc(value)

    labels = {
        "frozen": "冻结",
        "cooldown": "冷却中",
        "recorded_not_authorized": "有账本记录；非授权",
        "uninitialized": "未初始化",
        "recorded_not_verified": "存在记录；未验证",
        "unknown": "未知",
        "active": "启用中",
        "disabled_manually": "手动停用",
        "disabled_inactivity": "因不活跃停用",
        "disabled_fork": "Fork 停用",
    }
    rows = [
        ("报告生成时间（UTC）", val("report_generated_at")),
        ("快照年龄（生成时，分钟）", val("snapshot_age_minutes")),
        ("预算状态", labels.get(result.get("budget_status"), "未知")),
        ("保护期截止（UTC）", val("budget_hold_until")),
        ("账本保留量（非实际用量）", val("ledger_reserved")),
        ("受控上限（非账户额度）", val("cap")),
        ("未结算预留数", val("active_reservations")),
        ("状态标记", labels.get(result.get("pin_status"), "未知")),
        ("版本代数", val("generation")),
        ("旧工作流", labels.get(result.get("legacy_status"), "未知")),
        ("旧工作流未完成运行数", val("inflight_runs")),
        ("完整后端云端验收", "有报告，待独立核实" if result.get("cloud_full_verified") else "未核实"),
        ("预算迁移", "有报告，待独立核实" if result.get("migration_verified") else "未核实"),
    ]
    monitor = result.get("monitor") or {}
    for name, key in [
        ("连续发布失败", "consecutive_publication_failures"),
        ("发布数据年龄（小时）", "publication_age_hours"),
        ("有数据的检测轮次", "normal_metric_runs"),
        ("累计提交（记录范围内）", "submitted"),
        ("累计成功（记录范围内）", "success"),
    ]:
        value = monitor.get(key)
        rows.append((name, "未知" if value is None else esc(value)))
    table = "".join(f"<tr><th>{esc(k)}</th><td>{v}</td></tr>" for k, v in rows)
    notes = []
    if result.get("legacy_status") == "active":
        notes.append("旧工作流仍启用；正式迁移前必须停止旧写入者并核对在途任务。")
    elif result.get("legacy_status") == "unknown":
        notes.append("旧工作流状态未知；不能证明旧写入者停止。")
    if result.get("inflight_runs") is None or result["inflight_runs"] > 0:
        notes.append("旧任务尚未确认全部结束；禁止切换。")
    if result.get("budget_status") == "frozen":
        notes.append("账本冻结；必须按权威迁移流程核对，不得直接清零或解冻。")
    if result.get("budget_status") == "cooldown":
        notes.append("预算保护期内不得发起检测；到期需重新核对，不等于已获授权。")
    if result.get("pin_status") != "recorded_not_verified":
        notes.append("生产版本标记尚未确认已初始化。")
    if not result.get("cloud_full_verified"):
        notes.append("完整候选尚无云端验收记录；仅预检不能替代验收。")
    diagnosis = "<ul>" + "".join("<li>" + esc(note) + "</li>" for note in notes) + "</ul>"
    return (
        """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gate 运维检查</title><style>body{font:16px/1.6 system-ui,sans-serif;max-width:850px;margin:auto;padding:20px;color:#243242;background:#f6f8fa}table{width:100%;border-collapse:collapse;background:white}th,td{padding:10px;border-bottom:1px solid #ddd;text-align:left}th{width:55%}a{color:#175b9b}.hold{border-left:4px solid #a66b1c;padding:12px;background:white}</style><h1>Gate 运维检查</h1><p class="hold">生产未获授权。本页是只读快照，不提供解冻、启动、发布或删除操作。</p><p>报告是生成时的静态记录，打开旧报告不会更新；生成时超过30分钟的快照、无效输入或缺失记录显示未知；账本保留量不是 Cloudflare 账户用量。记录不证明客户端可用。</p><table>"""
        + table
        + "</table><h2>诊断建议</h2>"
        + diagnosis
        + """<h2>操作入口（需人工确认）</h2><p><a href="https://github.com/ypl120403/gate/actions">检查工作流及失败日志</a> · <a href="https://github.com/ypl120403/gate/settings/actions">核对 Actions 配置</a> · <a href="https://dash.cloudflare.com/">核对 Cloudflare 用量</a></p><p>正式切换须独立确认旧写入者停止、完整候选验收及预算迁移。不得根据此报告授权新请求。</p></html>"""
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--history", type=Path)
    parser.add_argument("--cloud-summary", action="store_true", help="Read aggregate cloud preflight output")
    parser.add_argument("--format", choices=["json", "html"], default="json")
    args = parser.parse_args()
    try:
        snapshot = read_json(args.snapshot)
    except (OSError, ValueError):
        snapshot = None
    try:
        history = load_history(args.history) if args.history and args.history.is_file() else None
    except (OSError, ValueError, TypeError):
        history = None
    result = report(snapshot, history, datetime.now(timezone.utc), cloud_summary=args.cloud_summary)
    print(render(result) if args.format == "html" else json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
