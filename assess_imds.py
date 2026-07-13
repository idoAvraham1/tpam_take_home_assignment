#!/usr/bin/env python3
"""Scan EC2 for instances that still allow IMDSv1 and classify exposure risk.

HIGH if IMDSv1 is allowed and an attached SG is open to 0.0.0.0/0 or ::/0.
MEDIUM if IMDSv1 is allowed but not publicly exposed.
IMDSv2-only instances are skipped.
"""

import argparse
import json
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def get_all_regions(session):
    """Return sorted names of enabled AWS regions for the account."""
    ec2 = session.client("ec2")
    # AllRegions=False excludes opted-out regions
    resp = ec2.describe_regions(AllRegions=False)
    return sorted(r["RegionName"] for r in resp["Regions"])


def security_group_is_open_to_world(sg):
    """Return True if any inbound rule allows traffic from 0.0.0.0/0 or ::/0."""
    for perm in sg.get("IpPermissions", []):
        for ip_range in perm.get("IpRanges", []):
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                return True
        for ipv6_range in perm.get("Ipv6Ranges", []):
            if ipv6_range.get("CidrIpv6") == "::/0":
                return True
    return False


def instance_name_tag(instance):
    """Return the instance Name tag value, or None if missing."""
    for tag in instance.get("Tags", []) or []:
        if tag.get("Key") == "Name":
            return tag.get("Value")
    return None


def assess_region(session, region_name):
    """Scan one region and return IMDSv1 findings for its EC2 instances."""
    findings = []
    # EC2 clients are regional — must pass region_name explicitly
    ec2 = session.client("ec2", region_name=region_name)

    # Cache SGs once so we don't re-fetch per instance
    sg_cache = {}
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page.get("SecurityGroups", []):
            sg_cache[sg["GroupId"]] = sg

    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {
                "Name": "instance-state-name",
                # Skip terminated/shutting-down instances
                "Values": ["pending", "running", "stopping", "stopped"],
            }
        ]
    ):
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                finding = evaluate_instance(instance, sg_cache, region_name)
                if finding is not None:
                    findings.append(finding)

    return findings


def evaluate_instance(instance, sg_cache, region_name):
    """Classify one instance as HIGH/MEDIUM, or return None if IMDSv1 is not allowed."""
    metadata_options = instance.get("MetadataOptions", {}) or {}
    # optional = IMDSv1 allowed; required = IMDSv2 only
    http_tokens = metadata_options.get("HttpTokens", "optional")
    http_endpoint = metadata_options.get("HttpEndpoint", "enabled")

    # No finding when IMDS is off or IMDSv2 is enforced
    if http_endpoint == "disabled" or http_tokens == "required":
        return None

    sg_ids = [sg["GroupId"] for sg in instance.get("SecurityGroups", []) or []]
    open_sgs = []
    for sg_id in sg_ids:
        sg = sg_cache.get(sg_id)
        if sg and security_group_is_open_to_world(sg):
            open_sgs.append({"GroupId": sg_id, "GroupName": sg.get("GroupName")})

    # Spec: exposed = any inbound rule from 0.0.0.0/0 or ::/0
    publicly_exposed = len(open_sgs) > 0

    return {
        "InstanceId": instance["InstanceId"],
        "InstanceName": instance_name_tag(instance),
        "Region": region_name,
        "State": instance.get("State", {}).get("Name"),
        "HttpTokens": http_tokens,
        "HttpEndpoint": http_endpoint,
        "PublicIpAddress": instance.get("PublicIpAddress"),
        "PubliclyExposed": publicly_exposed,
        "OpenSecurityGroups": open_sgs,
        "AllSecurityGroups": [
            {"GroupId": sg["GroupId"], "GroupName": sg.get("GroupName")}
            for sg in instance.get("SecurityGroups", []) or []
        ],
        # HIGH only when IMDSv1 is active and an SG is world-open
        "RiskLevel": "HIGH" if publicly_exposed else "MEDIUM",
    }


def build_report(all_findings, regions_scanned):
    """Build the final JSON report with summary counts and sorted findings."""
    return {
        "ScanTimestampUTC": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "RegionsScanned": regions_scanned,
        "TotalFindings": len(all_findings),
        "Summary": {
            "HIGH": sum(1 for f in all_findings if f["RiskLevel"] == "HIGH"),
            "MEDIUM": sum(1 for f in all_findings if f["RiskLevel"] == "MEDIUM"),
        },
        # HIGH findings first, then by region / instance id
        "Findings": sorted(
            all_findings,
            key=lambda f: (f["RiskLevel"] != "HIGH", f["Region"], f["InstanceId"]),
        ),
    }


def main():
    """Parse CLI args, run the assessment, and print/write the JSON report."""
    parser = argparse.ArgumentParser(
        description="Audit EC2 instances for IMDSv1 exposure and public accessibility."
    )
    parser.add_argument(
        "--region",
        help="Region to scan (default: session/configured region).",
    )
    parser.add_argument(
        "--all-regions",
        action="store_true",
        help="Scan all enabled regions in the account.",
    )
    parser.add_argument("--profile", help="AWS named profile.")
    parser.add_argument("--out", help="Also write JSON report to this path.")
    args = parser.parse_args()

    session = (
        boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    )

    # Default: configured region; --all-regions covers the whole account
    if args.all_regions:
        regions = get_all_regions(session)
    elif args.region:
        regions = [args.region]
    else:
        regions = [session.region_name or "us-east-1"]

    try:
        all_findings = []
        for region in regions:
            all_findings.extend(assess_region(session, region))
    except (ClientError, BotoCoreError) as e:
        print(f"AWS error: {e}", file=sys.stderr)
        sys.exit(1)

    report_json = json.dumps(build_report(all_findings, regions), indent=2, default=str)
    print(report_json)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report_json)
            f.write("\n")


if __name__ == "__main__":
    main()
