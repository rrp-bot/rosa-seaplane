#!/usr/bin/env python3
"""Create an evidence report and non-deployable IAM draft from CloudTrail.

Reads CloudTrail Event History through the AWS CLI (last 90 days only). The
candidate policy is a starting point for review, not a least-privilege policy:
CloudTrail does not reliably record every IAM resource or condition key used
for authorization. No AWS resources or policies are changed.

Requires AWS CLI v2 and credentials authorized for cloudtrail:LookupEvents.
Use --all-regions (also needs ec2:DescribeRegions) or pass every relevant
region with --region. See --help for examples.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def parse_time(value: str) -> datetime:
    """Parse an ISO-8601 timestamp and require a timezone."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid ISO-8601 timestamp: {value}") from exc
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("timestamps must include a timezone, e.g. Z")
    return parsed.astimezone(timezone.utc)


def resolve_window(start: datetime | None, end: datetime | None,
                   now: datetime | None = None) -> tuple[datetime, datetime]:
    """Use the last seven days by default, preserving any explicit endpoint."""
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    resolved_end = end or current
    resolved_start = start or (resolved_end - timedelta(days=7))
    return resolved_start, resolved_end


def run_aws(args: list[str], profile: str | None = None) -> Any:
    command = ["aws", *args, "--no-cli-pager", "--output", "json"]
    if profile:
        command.extend(["--profile", profile])
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"{' '.join(command)} failed: {detail}")
    try:
        return json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"AWS CLI returned invalid JSON for {' '.join(command)}") from exc


def get_regions(args: argparse.Namespace) -> list[str]:
    if args.all_regions:
        result = run_aws(["ec2", "describe-regions", "--all-regions"], args.profile)
        return sorted(
            region["RegionName"]
            for region in result.get("Regions", [])
            if region.get("OptInStatus") in ("opted-in", "opt-in-not-required")
        )
    return sorted(set(args.region))


def lookup_events(region: str, start: datetime, end: datetime, profile: str | None) -> list[dict[str, Any]]:
    command = [
        "cloudtrail", "lookup-events",
        "--region", region,
        "--start-time", start.isoformat().replace("+00:00", "Z"),
        "--end-time", end.isoformat().replace("+00:00", "Z"),
    ]
    # AWS CLI auto-paginates LookupEvents unless --no-paginate is supplied.
    result = run_aws(command, profile)
    return result.get("Events", [])


def session_issuer_arn(event: dict[str, Any]) -> str | None:
    identity = event.get("userIdentity") or {}
    return (
        (identity.get("sessionContext") or {})
        .get("sessionIssuer", {})
        .get("arn")
    )


def service_prefix(event_source: str) -> str | None:
    """Approximate the IAM service prefix from the CloudTrail event source."""
    if event_source.endswith(".amazonaws.com.cn"):
        prefix = event_source[: -len(".amazonaws.com.cn")]
    elif event_source.endswith(".amazonaws.com"):
        prefix = event_source[: -len(".amazonaws.com")]
    else:
        return None
    # A few CloudTrail endpoint names differ from the IAM action prefix.
    return {"monitoring": "cloudwatch", "s3-control": "s3"}.get(prefix, prefix)


def observed_resource_arns(event: dict[str, Any]) -> list[str]:
    """Return only CloudTrail's explicit resource list, not inferred targets."""
    resources = event.get("resources") or []
    return sorted({
        item["ARN"]
        for item in resources
        if isinstance(item, dict)
        and isinstance(item.get("ARN"), str)
        and item["ARN"].startswith("arn:")
    })


def make_report(role_arn: str, start: datetime, end: datetime,
                matched: list[tuple[str, dict[str, Any]]], regions: list[str],
                region_errors: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    successes: dict[str, dict[str, Any]] = {}
    failures: Counter[tuple[str, str, str]] = Counter()
    action_unknown_resource: set[str] = set()
    unmapped: Counter[str] = Counter()
    event_sources: Counter[str] = Counter()
    seen_event_ids: set[str] = set()

    for region, wrapper in matched:
        raw_event = wrapper.get("CloudTrailEvent", "{}")
        try:
            event = json.loads(raw_event) if isinstance(raw_event, str) else raw_event
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict) or session_issuer_arn(event) != role_arn:
            continue
        event_id = event.get("eventID") or wrapper.get("EventId")
        if event_id and event_id in seen_event_ids:
            continue
        if event_id:
            seen_event_ids.add(event_id)

        event_name = event.get("eventName") or wrapper.get("EventName")
        event_source = event.get("eventSource") or wrapper.get("EventSource") or "unknown"
        if not event_name:
            continue
        event_sources[event_source] += 1
        prefix = service_prefix(event_source)
        action = f"{prefix}:{event_name}" if prefix else None
        resources = observed_resource_arns(event)
        failed = bool(event.get("errorCode"))
        timestamp = event.get("eventTime") or wrapper.get("EventTime")

        if failed:
            failures[(action or event_source, str(event.get("errorCode")), str(event.get("errorMessage", "")))] += 1
            continue

        if not action:
            unmapped[event_source] += 1
            continue
        record = successes.setdefault(action, {
            "count": 0,
            "regions": set(),
            "resources": set(),
            "first_seen": timestamp,
            "last_seen": timestamp,
        })
        record["count"] += 1
        record["regions"].add(region)
        record["resources"].update(resources)
        if not resources:
            action_unknown_resource.add(action)
        if timestamp:
            if not record["first_seen"] or timestamp < record["first_seen"]:
                record["first_seen"] = timestamp
            if not record["last_seen"] or timestamp > record["last_seen"]:
                record["last_seen"] = timestamp
    success_records: dict[str, Any] = {}
    for action, record in sorted(successes.items()):
        success_records[action] = {
            **record,
            "regions": sorted(record["regions"]),
            "resources": sorted(record["resources"]),
        }

    policy_statements = []
    for action, record in sorted(success_records.items()):
        resources = set(record["resources"])
        if action in action_unknown_resource or not resources:
            resources.add("*")
        policy_statements.append({
            "Sid": f"Observed{len(policy_statements) + 1:03d}",
            "Effect": "Allow",
            "Action": action,
            "Resource": sorted(resources),
        })

    report = {
        "notice": "Evidence from observed CloudTrail events only; not a complete inventory of required permissions.",
        "role_arn": role_arn,
        "window_utc": {"start": start.isoformat(), "end": end.isoformat()},
        "regions_queried": regions,
        "region_errors": region_errors,
        "complete": not region_errors,
        "successful_actions": success_records,
        "denied_or_failed_events": [
            {"action_or_event_source": action, "error_code": code,
             "error_message": message, "count": count}
            for (action, code, message), count in sorted(failures.items())
        ],
        "unmapped_successful_event_sources": dict(sorted(unmapped.items())),
        "event_counts_by_source": dict(sorted(event_sources.items())),
        "matched_event_count": sum(item["count"] for item in success_records.values())
            + sum(failures.values()) + sum(unmapped.values()),
        "limitations": [
            "Event History is limited to the previous 90 days; use trail S3 logs or CloudTrail Lake for longer windows.",
            "Event History LookupEvents contains management events, not S3 object data events. This repository's trail currently selects S3 data events only for its own log bucket, so Terraform state and artifact GetObject/PutObject activity will be absent unless separately enabled and queried from trail storage or CloudTrail Lake.",
            "Only events whose session issuer ARN exactly matches this role are included. Separately assumed target roles need separate reports.",
            "CloudTrail records observed calls, not all permissions required for untested, conditional, cleanup, or failure paths.",
            "CloudTrail resource lists may be absent or incomplete. Resource '*' in the draft means the resource was not observed; it is not a recommendation to keep wildcard access.",
            "The draft does not infer IAM condition keys, dependent actions, resource types, or service-specific authorization requirements.",
            "Successful API calls can have been authorized by resource policies or other grants; the event does not prove this role's identity policy needs the action.",
        ],
    }
    draft = {
        "_warning": "REVIEW ONLY — generated heuristically from observed successful events; do not attach without IAM and deployment review.",
        "Version": "2012-10-17",
        "Statement": policy_statements,
    }
    return report, draft


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role-arn", required=True, help="Exact IAM role ARN in the CloudTrail sessionIssuer")
    parser.add_argument("--start-time", type=parse_time, help="Inclusive ISO-8601 start (default: 7 days before end time)")
    parser.add_argument("--end-time", type=parse_time, help="Inclusive ISO-8601 end (default: now)")
    parser.add_argument("--region", action="append", default=[], help="Region to query; repeat for each region")
    parser.add_argument("--all-regions", action="store_true", help="Query every opted-in region (needs ec2:DescribeRegions)")
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--output-dir", type=Path, default=Path("cloudtrail-role-review"), help="Directory for report.json and candidate-policy.json")
    parser.add_argument("--force", action="store_true", help="Replace existing report files in the output directory")
    parser.epilog = (
        "Example: python3 scripts/analyze-cloudtrail-role.py --role-arn arn:aws:iam::123456789012:role/rc-codebuild-role "
        "--start-time 2026-12-20T00:00:00Z --end-time 2026-12-22T00:00:00Z "
        "--all-regions --output-dir ./rc-role-review"
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not re.fullmatch(r"arn:[^:]+:iam::\d{12}:role/.+", args.role_arn):
        parser.error("--role-arn must be an IAM role ARN")
    args.start_time, args.end_time = resolve_window(args.start_time, args.end_time)
    if args.start_time >= args.end_time:
        parser.error("--start-time must be before --end-time")
    if args.all_regions == bool(args.region):
        parser.error("specify exactly one of --all-regions or one or more --region values")

    print(f"Role: {args.role_arn}", file=sys.stderr, flush=True)
    print(
        f"Window (UTC): {args.start_time.isoformat()} through {args.end_time.isoformat()}",
        file=sys.stderr,
        flush=True,
    )
    print("Discovering regions..." if args.all_regions else "Preparing requested regions...",
          file=sys.stderr, flush=True)
    try:
        regions = get_regions(args)
    except (RuntimeError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if not regions:
        print("No enabled regions to query", file=sys.stderr)
        return 1
    print(f"Regions to query ({len(regions)}): {', '.join(regions)}", file=sys.stderr, flush=True)

    output_dir: Path = args.output_dir
    report_path = output_dir / "report.json"
    policy_path = output_dir / "candidate-policy.json"
    if not args.force and (report_path.exists() or policy_path.exists()):
        print(f"Refusing to overwrite existing output in {output_dir}; pass --force", file=sys.stderr)
        return 1

    matched: list[tuple[str, dict[str, Any]]] = []
    region_errors: dict[str, str] = {}
    for index, region in enumerate(regions, start=1):
        print(f"[{index}/{len(regions)}] Querying CloudTrail Event History in {region}...",
              file=sys.stderr, flush=True)
        try:
            wrappers = lookup_events(region, args.start_time, args.end_time, args.profile)
            print(f"[{index}/{len(regions)}] Retrieved {len(wrappers)} event records; matching role sessions...",
                  file=sys.stderr, flush=True)
            matched_before = len(matched)
            for wrapper in wrappers:
                try:
                    event = json.loads(wrapper.get("CloudTrailEvent", "{}"))
                except (TypeError, json.JSONDecodeError):
                    continue
                if session_issuer_arn(event) == args.role_arn:
                    matched.append((region, wrapper))
            print(f"[{index}/{len(regions)}] Matched {len(matched) - matched_before} role events in {region}.",
                  file=sys.stderr, flush=True)
        except (RuntimeError, OSError) as exc:
            region_errors[region] = str(exc)
            print(f"[{index}/{len(regions)}] ERROR in {region}: {exc}",
                  file=sys.stderr, flush=True)

    print(f"Summarizing {len(matched)} matched events...", file=sys.stderr, flush=True)
    report, draft = make_report(args.role_arn, args.start_time, args.end_time,
                                matched, regions, region_errors)
    output_dir.mkdir(parents=True, exist_ok=True)
    print(f"Writing report files to {output_dir}...", file=sys.stderr, flush=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    policy_path.write_text(json.dumps(draft, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Done. Wrote {report_path} and {policy_path}", file=sys.stderr, flush=True)
    return 2 if region_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
