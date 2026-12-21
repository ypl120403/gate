"""Read-only diagnostics. No admission, repository writes or network probes."""

from gate_budget import (CAP, CLOUD_MARGIN, MEASUREMENT_BYTES_CAP, PILOT_BODY,
                         SAMPLE_BODY_CAP, WINDOW, has_live_reservation)


def snapshot(ledger, stamp):
    live = has_live_reservation(ledger, stamp)
    rows = [e for e in ledger["entries"].values() if stamp - e["at"] < WINDOW + CLOUD_MARGIN]
    counts = {
        p: sum(e["count"] for e in rows if e.get("purpose", "legacy") == p)
        for p in ("legacy", "measurement", "detection")
    }
    total = sum(counts.values())
    bound = sum(
        e.get("measurement_bytes", e["count"] * SAMPLE_BODY_CAP) for e in rows if e.get("purpose") != "detection"
    )
    recent = sum(e["count"] for e in rows if stamp - e["at"] < 7200 + CLOUD_MARGIN)
    alerts = []
    if recent >= 40:
        alerts.append("hourly_capacity_held")
    if ledger.get("operator", {}).get("paused"):
        alerts.append("paused")
    if stamp < ledger["cooldown"]:
        alerts.append("cooldown")
    if live:
        alerts.append("active_run")
    if total == CAP:
        alerts.append("capacity_held")
    # Headroom for the paired pilot's existing 100-request subquota is
    # distinct from generic detection headroom. This never grants a lease.
    pilot_alerts = list(alerts)
    remaining = max(0, 100 - counts["measurement"] - counts["legacy"])
    byte_room = max(0, MEASUREMENT_BYTES_CAP - bound)
    if not remaining:
        pilot_alerts.append("measurement_quota")
    if byte_room < PILOT_BODY:
        pilot_alerts.append("measurement_byte_quota")
    policy = ledger.get("split_policy")
    if policy and stamp - policy["at"] < WINDOW + CLOUD_MARGIN:
        pilot_alerts.append("policy_conflict")
    return dict(
        observed_at=stamp,
        cooldown_until=ledger["cooldown"],
        ledger_reserved=total,
        by_purpose=counts,
        unsettled_charges=sum(e["count"] for e in rows if e["active"]),
        next_charge_expiry=min((e["at"] + WINDOW + CLOUD_MARGIN for e in rows if e["count"]), default=None),
        daily_headroom=CAP - total,
        hourly_headroom=max(0,40-recent),
        budget_headroom=0 if alerts else min(CAP-total,40-recent),
        measurement_bytes_headroom=byte_room,
        measurement_quota_remaining=remaining,
        pilot_request_headroom=0 if pilot_alerts else min(CAP-total, 40-recent, remaining, byte_room//PILOT_BODY),
        pilot_blockers=pilot_alerts,
        next_measurement_expiry=min(
            (e["at"] + WINDOW + CLOUD_MARGIN for e in rows if e.get("purpose") != "detection"
             and (e["count"] or e.get("measurement_bytes"))), default=None),
        blockers=alerts,
        cloudflare_requests=None,
        cpu_exceeded=None,
    )


def storage(current, previous=None, *, warn_kib=512 * 1024):
    # The threshold is a local advisory, not a provider quota.
    if any(type(x) is not int or x < 0 for x in [current, warn_kib] + ([] if previous is None else [previous])):
        raise ValueError("invalid repository size")
    delta = None if previous is None else current - previous
    return dict(
        repo_size_kib=current, delta_kib=delta, alert=current >= warn_kib or (delta is not None and delta >= 32768)
    )


def repository_status(api, previous=None):
    from gate_budget import BudgetError

    try:
        meta, _, _ = api.get("")
        if meta.get("full_name") != api.repo or meta.get("private") is not True:
            raise ValueError
        return storage(meta.get("size"), previous)
    except (BudgetError, ValueError, AttributeError):
        return dict(repo_size_kib=None, delta_kib=None, alert="unknown")
