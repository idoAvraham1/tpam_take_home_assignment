# Wiz Take-Home: EC2 IMDSv1 Risk Assessment

Home assignment for the **Technical Associate Product Manager** role at Wiz.

This repository contains the hands-on AWS artifacts and the automated auditor used in the written submission. The PDF report (not in this repo) walks through EC2 IMDS configuration, Security Group examples, and product framing for HIGH vs CRITICAL findings.

---

## Problem

EC2 instances that still allow **IMDSv1** (`HttpTokens=optional`) can expose temporary IAM credentials through SSRF and similar attack paths. Beyond that, instances with **world-open security groups** (`0.0.0.0/0` or `::/0`) raise the priority of remediation.

## Solution

`assess_imds.py` is a Python (boto3) auditor that:

1. Discovers EC2 instances where IMDSv1 is still allowed  
2. Checks attached Security Groups for inbound rules open to all IPs  
3. Emits structured JSON findings with risk levels:

| Risk | Meaning |
|------|---------|
| **HIGH** | IMDSv1 allowed **and** at least one attached SG is open to `0.0.0.0/0` or `::/0` |
| **MEDIUM** | IMDSv1 allowed, but no world-open inbound SG |
| *(no finding)* | IMDSv2 only (`HttpTokens=required`) or IMDS disabled |

Stopped instances are included (they can start again with the same metadata options and SGs). Terminated instances are skipped.

---

## Requirements

- Python 3.9+
- AWS credentials with read access to EC2
- `boto3`

```bash
pip install boto3
```

### IAM permissions (minimum)

- `ec2:DescribeInstances`
- `ec2:DescribeSecurityGroups`
- `ec2:DescribeRegions` (only if using `--all-regions`)

---

## Usage

```bash
# Scan one region and print JSON (also write to a file)
python assess_imds.py --region us-east-1 --out findings.json

# Scan all enabled regions in the account
python assess_imds.py --all-regions --out findings.json

# Use a named AWS CLI profile
python assess_imds.py --profile my-profile --region us-east-1
```

### CLI options

| Flag | Description |
|------|-------------|
| `--region` | Region to scan (default: session / configured region) |
| `--all-regions` | Scan every enabled region |
| `--profile` | AWS named profile |
| `--out` | Also write the JSON report to this path |

---

## Repository layout

```text
.
├── assess_imds.py              # IMDSv1 + SG exposure auditor
├── findings.json               # Example scan output (us-east-1)
├── Q1/
│   └── instances.json          # Full describe-instances payload (demo EC2)
└── Q2/
    ├── smb-specific-ip-sg.json # SG: SMB (445) from a specific IPv4 /32
    └── open-any-ip-sg.json     # SG: HTTPS (443) from 0.0.0.0/0 and ::/0
```

> If your local clone still has `Q2/second_SG.json`, that is the same “open any IP” security group payload; on GitHub the canonical name is `open-any-ip-sg.json`.

---

## Sample findings

A successful scan returns JSON shaped like:

```json
{
  "ScanTimestampUTC": "2026-07-13T10:34:03Z",
  "RegionsScanned": ["us-east-1"],
  "TotalFindings": 2,
  "Summary": { "HIGH": 1, "MEDIUM": 1 },
  "Findings": [ /* per-instance records */ ]
}
```

See [`findings.json`](./findings.json) for a full example from the lab account.

---

## Scope notes

- “Publicly exposed” follows the assignment definition: inbound SG allow from `0.0.0.0/0` or `::/0`.
- The script does **not** evaluate full network reachability (NACLs, route tables, Internet Gateways, load balancers) or IAM role blast radius. Those are called out as product elevation factors (HIGH → CRITICAL) in the written submission.

---

## Author

Ido Avraham
