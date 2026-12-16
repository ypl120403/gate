"""Offline comparison of archived publications or paired, independently collected field measurements.

No network, reservations, automatic ranking changes or deployment. Replay is necessarily
conditioned on previously successful checks. Field records must come from a trusted collector.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from types import SimpleNamespace

import gate_member_shadow
import gate_observations as obs
import gate_quality
import vpngate
from gate_publish_guard import parse_policy
from gate_state_view import EvidencePolicy

ORIGINAL = {
    "gate_history.py": "50e5ddc6e6cf9b276eb1192eff5c62b80de06620817c5c81d2a339f942b0009a",
    "vpngate.py": "c3fd7fdfab7734e6591e4958f6c64d2ce41c62702cd4e8cd4f730ae28b6ecc8a",
}
# Standardized retrospective scenario, never an implicit production policy.
REPLAY_POLICY = EvidencePolicy(86400, 21600, 1800, 2, 3)
SCOPE = hashlib.sha256(b"Gate 1.2.7 retrospective replay only").hexdigest()
ARMS = ("baseline", "candidate")


def require(ok):
    if not ok:
        raise ValueError("invalid or incomparable experiment input")


def read(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(10 * 1024 * 1024 + 1)
    require(len(raw) <= 10 * 1024 * 1024)
    return raw


def original_selector(root):
    """Run only three pure functions from the exact 1.2.7 sources. Never import operator code."""
    namespace = {"Counter": Counter}
    for name, expected in ORIGINAL.items():
        data = read(Path(root) / name).replace(b"\r\n", b"\n")
        require(hashlib.sha256(data).hexdigest() == expected)
        tree = ast.parse(data)
        tree.body = [
            item
            for item in tree.body
            if isinstance(item, ast.FunctionDef)
            and item.name in {"stability_score", "publish_sort_key", "select_for_publish"}
        ]
        exec(compile(tree, name, "exec"), namespace)
    return namespace["select_for_publish"]


def rate(k, n):
    return round(k / n, 6) if n else None


def midpoint(xs):
    return round(median(xs), 3) if xs else None


def _publication(raw):
    doc = json.loads(raw)
    require(type(doc["schema_version"]) is int and doc["schema_version"] == 1 and doc["build"]["version"] == "1.2.7")
    require(re.fullmatch(r"[0-9]{1,20}", doc["build"]["run_id"]))
    require(re.fullmatch(r"[0-9a-f]{12}", doc["build"]["commit"]))
    stamp = datetime.strptime(doc["generated_at"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    stats = doc["stats"]
    require(
        all(
            type(stats[k]) is int and stats[k] >= 0
            for k in ("success", "submitted", "checked", "published", "worker_errors")
        )
    )
    rows = [row for group in doc["countries"].values() for row in group["nodes"]]
    require(0 < len(rows) == stats["success"] <= stats["submitted"] <= stats["checked"])
    require(len({obs.subject_identity(row) for row in rows}) == len(rows))
    require(
        all(
            row["success"] is True
            and row["request_submitted"] is True
            and row["worker_error"] is False
            and row.get("failure_code") is None
            and type(row["published"]) is bool
            for row in rows
        )
    )
    require(sum(row["published"] for row in rows) == stats["published"])
    require(doc["group_by"] in ("registered", "exit"))
    return stamp.timestamp(), doc, rows, hashlib.sha256(raw).hexdigest()


def replay(paths, select_127, *, cap=30, policy=REPLAY_POLICY):
    require(1 <= len(paths) <= 200 and type(cap) is int and 1 <= cap <= 1000)
    batches = sorted((_publication(read(p)) for p in paths), key=lambda b: b[0])
    require(len({d["build"]["run_id"] for _, d, _, _ in batches}) == len(batches))
    require(len({b[0] for b in batches}) == len(batches))
    require(len({(d["build"]["commit"], d["group_by"]) for _, d, _, _ in batches}) == 1)
    cfg = SimpleNamespace(
        max_publish_total=cap, max_residential_per_country=20, max_datacenter_per_country=10, max_unknown_per_country=0
    )
    outcomes = []
    seen = Counter()
    prior = None
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        store = obs.initialize(root / "events.sqlite", root / "public")
        journal = obs.ObservationJournal(store, root / "public")
        for when, doc, rows, digest in batches:
            stats = doc["stats"]
            published = {obs.subject_identity(x) for x in rows if x["published"]}
            observed = {obs.subject_identity(x): (x.get("exit") or {}).get("ip") for x in rows}
            old = {obs.subject_identity(n) for _, n in select_127(doc, cfg)}
            gate_quality.annotate(rows, {}, [], when)
            direct = {obs.subject_identity(n) for _, n in vpngate.select_for_publish(doc, cfg)}
            journal.record(digest[:32], SCOPE, when, rows)
            pool, *_ = gate_member_shadow.publication_members(
                journal, SCOPE, policy, as_of=when, stamp=when, results=rows, previous=None, linked=False
            )
            gate_quality.annotate(pool, {}, [], when)
            filtered = vpngate.build_outputs(pool, len(rows), len(rows), "archive", 0, 0, doc["group_by"])
            strict = {obs.subject_identity(n) for _, n in vpngate.select_for_publish(filtered, cfg)}
            timings = [x["latency_ms"] for x in rows if x.get("latency_ms") is not None]
            require(all(type(t) in (float, int) and 0 <= t <= 1e9 for t in timings))
            overlap = prior.keys() & observed.keys() if prior is not None else set()
            exit_overlap = {s for s in overlap if observed[s] and prior[s]}
            outcomes.append(
                {
                    "build": {k: doc["build"][k] for k in ("commit", "run_id", "version")},
                    "utc": doc["generated_at"],
                    "data_sha256": digest,
                    "observed_127": {
                        "submitted": stats["submitted"],
                        "worker_success": len(rows),
                        "worker_errors": stats["worker_errors"],
                        "published": len(published),
                        "estimated_home_published": sum(
                            x["published"] and x.get("residential") == "residential" for x in rows
                        ),
                        "worker_ms_median": midpoint(timings),
                        "worker_ms_n": len(timings),
                        "repeat_success_from_previous": len(overlap) if prior is not None else None,
                        "repeat_exit_compared": len(exit_overlap) if prior is not None else None,
                        "repeat_same_worker_exit": sum(observed[s] == prior[s] for s in exit_overlap)
                        if exit_overlap
                        else None,
                    },
                    "replay": {
                        "original_selected": len(old),
                        "original_matches_publication": old == published,
                        "candidate_selection_only": len(direct),
                        "selection_overlap": len(direct & old),
                        "candidate_repeated_current_only": len(strict),
                        "repeated_overlap": len(old & strict),
                    },
                }
            )
            seen.update(observed.keys())
            prior = observed
    submitted = sum(item["observed_127"]["submitted"] for item in outcomes)
    return {
        "method": "published_successes_only_no_failures_or_carry_forward",
        "cap": cap,
        "replay_policy": asdict(policy),
        "candidate_version": vpngate.build_info()["version"],
        "new_worker_requests": 0,
        "duration_hours": round((batches[-1][0] - batches[0][0]) / 3600, 3),
        "submitted": submitted,
        "worker_success": sum(seen.values()),
        "worker_success_per_submission": rate(sum(seen.values()), submitted),
        "unique_successful_subjects": len(seen),
        "subjects_successful_twice_or_more": sum(n >= 2 for n in seen.values()),
        "observations_per_subject_histogram": dict(Counter(seen.values())),
        "measured_requests": None,
        "ledger_charged": None,
        "cpu_exceeded": None,
        "client": None,
        "runs": outcomes,
    }


def _validate_arm(arm, used):
    require(arm["backend"] in ("legacy", "edgetunnel"))
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", arm["version"]))
    require(type(arm["at"]) in (int, float) and 0 < arm["at"] < 1e12)
    for key in ("context_sha256", "candidate_set_sha256", "run_sha256"):
        require(obs.HEX.fullmatch(arm[key]))
    require(arm["run_sha256"] not in used)
    used.add(arm["run_sha256"])
    for key in ("budget", "submitted", "worker_success", "published"):
        require(type(arm[key]) is int and 0 <= arm[key] <= 1000)
    require(0 < arm["budget"] and arm["worker_success"] <= arm["submitted"] <= arm["budget"])
    for key in ("ledger_charged", "measured_requests", "cpu_exceeded", "download_bytes", "actions_seconds"):
        v = arm.get(key)
        require(v is None or type(v) is int and 0 <= v <= 10**12)
    if arm.get("ledger_charged") is not None:
        require(arm["submitted"] <= arm["ledger_charged"] <= arm["budget"])
    records = arm.get("records", [])
    require(isinstance(records, list) and len(records) <= arm["published"])
    subjects = set()
    for record in records:
        subject = gate_quality._record(record)
        require(subject not in subjects)
        subjects.add(subject)
        for sample in record["samples"]:
            require(abs(sample["observed_at"] - arm["at"]) <= 300)
            key = (subject, record["edge"], sample["observed_at"])
            require(key not in used)
            used.add(key)


def _stability(records):
    routes = defaultdict(list)
    for row in records:
        routes[(row["subject"], row["edge"], row["expected_ip"])].extend(row["samples"])
    assessable = stable = 0
    for samples in routes.values():
        stamps = [sample["observed_at"] for sample in samples]
        if len(samples) < 10 or max(stamps) - min(stamps) < 86400 or len({int(s // 3600) for s in stamps}) < 3:
            continue
        assessable += 1
        if sum(s["ok"] for s in samples) / len(samples) >= 0.9:
            stable += 1
    return {
        "routes": len(routes),
        "observed_24h_or_more": assessable,
        "success_at_least_90pct": stable if assessable else None,
    }


def _summary(arms):
    records = [record for arm in arms for record in arm.get("records", [])]
    samples = [s for r in records for s in r["samples"]]
    success = sum(s["ok"] for s in samples)
    timings = [s["ttfb_ms"] for s in samples if s.get("ttfb_ms") is not None]
    speeds = [s["download_mbps"] for s in samples if s.get("download_mbps") is not None]
    exits = [s["observed_ip"] == r["expected_ip"] for r in records for s in r["samples"] if s.get("observed_ip")]
    verified = [r for r in records if sum(bool(s.get("observed_ip")) for s in r["samples"]) >= 3]
    consistent = sum(
        all(s["observed_ip"] == r["expected_ip"] for s in r["samples"] if s.get("observed_ip")) for r in verified
    )
    totals = {}
    for k in (
        "budget",
        "submitted",
        "worker_success",
        "published",
        "ledger_charged",
        "measured_requests",
        "cpu_exceeded",
        "download_bytes",
        "actions_seconds",
    ):
        totals[k] = sum(a[k] for a in arms) if all(a.get(k) is not None for a in arms) else None
    return {
        **totals,
        "longitudinal_client": _stability(records),
        "worker_success_per_submission": rate(totals["worker_success"], totals["submitted"]),
        "client_node_rounds": len(records),
        "coverage_of_published": rate(len(records), totals["published"]),
        "client_attempts": len(samples),
        "client_successes": success,
        "client_success_rate": rate(success, len(samples)),
        "ttfb_ms_median": midpoint(timings),
        "ttfb_n": len(timings),
        "download_mbps_median": midpoint(speeds),
        "download_n": len(speeds),
        "exit_samples": len(exits),
        "exit_sample_match_rate": rate(sum(exits), len(exits)),
        "verified_node_rounds": len(verified),
        "consistent_exit_node_rounds": consistent,
        "exit_consistency_rate": rate(consistent, len(verified)),
    }


def paired(pairs, *, as_of):
    """Compare aligned runs only. Repeated subject measurements remain node-rounds."""
    require(isinstance(pairs, list) and 1 <= len(pairs) <= 1000)
    require(type(as_of) in (int, float) and 0 < as_of < 1e12)
    profiles = set()
    used = set()
    for pair in pairs:
        a, b = (pair[k] for k in ARMS)
        for arm in (a, b):
            _validate_arm(arm, used)
            require(
                arm["at"] <= as_of
                and all(s["observed_at"] <= as_of for r in arm.get("records", []) for s in r["samples"])
            )
        require(all(a[k] == b[k] for k in ("budget", "context_sha256", "candidate_set_sha256")))
        require(abs(a["at"] - b["at"]) <= 300)
        profiles.add((a["context_sha256"], a["backend"], a["version"], b["backend"], b["version"]))
    require(len(profiles) == 1)
    context, ba, va, bb, vb = profiles.pop()
    report = {"context_sha256": context, "arms": [[va, ba], [vb, bb]], "as_of": as_of, "windows": {}}
    for hours in (24, 72, 168):
        selected = [p for p in pairs if as_of - min(p[n]["at"] for n in ARMS) <= hours * 3600]
        if not selected:
            report["windows"][hours] = None
            continue
        times = [max(p[n]["at"] for n in ARMS) for p in selected]
        sums = {n: _summary([p[n] for p in selected]) for n in ARMS}
        differences = defaultdict(list)
        for pair in selected:
            a, b = (_summary([pair[n]]) for n in ARMS)
            for metric in (
                "submitted",
                "ledger_charged",
                "measured_requests",
                "cpu_exceeded",
                "published",
                "worker_success",
                "client_success_rate",
                "ttfb_ms_median",
                "download_mbps_median",
                "exit_consistency_rate",
                "actions_seconds",
                "download_bytes",
            ):
                if a[metric] is not None and b[metric] is not None:
                    differences[metric].append(b[metric] - a[metric])
        report["windows"][hours] = {
            "pairs": len(selected),
            "span_hours": round((max(times) - min(times)) / 3600, 3),
            "sampled_utc_hours": len({int(t // 3600) for t in times}),
            "paired_candidate_minus_baseline": {
                k: {"median": midpoint(v), "pairs": len(v)} for k, v in differences.items()
            },
            **sums,
        }
    return report


def trials(rows, *, as_of):
    """Aggregate summaries from the single-backend shared trial with no double billing."""
    require(1 <= len(rows) <= 1000 and type(as_of) in (int, float) and 0 < as_of < 1e12)
    seen = set()
    for r in rows:
        require(r["method"] == "shared_worker_sample_v1" and r["backend"] in ("legacy", "edgetunnel"))
        require(re.fullmatch(r"[0-9]{1,20}", r["run"]) and r["run"] not in seen)
        seen.add(r["run"])
        require(obs.HEX.fullmatch(r["cohort"]) and type(r["at"]) is int and 0 < r["at"] <= as_of)
        require(type(r["comparable"]) is bool)
        require(all(type(r[k]) is int and 0 <= r[k] <= 1000 for k in ("charged", "send_attempts")))
        arms = [r[k] for k in (*ARMS, "union")]
        for x in arms:
            require(
                all(
                    type(x[k]) is int and 0 <= x[k] <= 1000
                    for k in (
                        "planned",
                        "submitted",
                        "worker_success",
                        "shared",
                        "conclusive",
                        "service_errors",
                        "resource_limit_signals",
                    )
                )
            )
            require(x["worker_success"] <= x["conclusive"] <= x["submitted"] <= x["planned"])
            require(x["shared"] <= x["planned"] and x["service_errors"] <= x["submitted"] - x["conclusive"])
        a, b, u = arms
        require(a["planned"] == b["planned"] and a["shared"] == b["shared"] == u["shared"])
        require(a["planned"] + b["planned"] - u["shared"] == u["planned"])
        require(max(r["send_attempts"], u["submitted"] + int(r["backend"] == "edgetunnel")) <= r["charged"])
        require(not r["comparable"] or all(x["conclusive"] == x["planned"] for x in arms))
    require(len({r["backend"] for r in rows}) == 1)
    report = {"backend": rows[0]["backend"], "as_of": as_of, "windows": {}}
    for hours in (24, 72, 168):
        included = [r for r in rows if as_of - r["at"] <= hours * 3600]
        if not included:
            report["windows"][hours] = None
            continue
        comparable = [r for r in included if r["comparable"]]
        distinct = [r for r in comparable if r["union"]["shared"] < r["baseline"]["planned"]]
        diffs = [r["candidate"]["worker_success"] - r["baseline"]["worker_success"] for r in distinct]
        report["windows"][hours] = {
            "runs": len(included),
            "sampled_utc_hours": len({r["at"] // 3600 for r in included}),
            "incomplete_runs": len(included) - len(comparable),
            "distinct_comparable_runs": len(distinct),
            "fully_overlapping_runs": len(comparable) - len(distinct),
            "all_ledger_charged": sum(r["charged"] for r in included),
            "all_send_attempts": sum(r["send_attempts"] for r in included),
            "all_submitted": sum(r["union"]["submitted"] for r in included),
            "all_service_errors": sum(r["union"]["service_errors"] for r in included),
            "all_resource_limit_signals": sum(r["union"]["resource_limit_signals"] for r in included),
            "measured_requests": None,
            "cpu_exceeded": None,
            "client": None,
            "comparable_worker_success": {n: sum(r[n]["worker_success"] for r in comparable) for n in ARMS}
            if comparable
            else None,
            "candidate_minus_baseline_median_on_distinct_runs": midpoint(diffs),
        }
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="mode", required=True)
    replay_cmd = commands.add_parser("replay")
    replay_cmd.add_argument("--original", type=Path, required=True)
    replay_cmd.add_argument("--cap", type=int, default=30)
    replay_cmd.add_argument("--policy", type=parse_policy, default=REPLAY_POLICY)
    replay_cmd.add_argument("publications", type=Path, nargs="+")
    paired_cmd = commands.add_parser("paired")
    paired_cmd.add_argument("file", type=Path)
    paired_cmd.add_argument("--as-of", type=int)
    trial_cmd = commands.add_parser("trial")
    trial_cmd.add_argument("files", nargs="+", type=Path)
    trial_cmd.add_argument("--as-of", type=int)
    args = cli.parse_args()
    try:
        if args.mode == "replay":
            result = replay(args.publications, original_selector(args.original), cap=args.cap, policy=args.policy)
        elif args.mode == "trial":
            result = trials(
                [json.loads(read(p)) for p in args.files],
                as_of=args.as_of if args.as_of is not None else int(datetime.now(timezone.utc).timestamp()),
            )
        else:
            result = paired(
                json.loads(read(args.file)),
                as_of=args.as_of if args.as_of is not None else int(datetime.now(timezone.utc).timestamp()),
            )
        print(json.dumps(result, indent=2, allow_nan=False))
    except (KeyError, TypeError, ValueError, AttributeError, OSError, OverflowError, RecursionError):
        cli.exit(2, "Invalid comparison input or mismatched 1.2.7 sources. No comparison issued.\n")


if __name__ == "__main__":
    main()
