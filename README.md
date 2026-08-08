# GRC SOC 2 Pipeline

A Python evidence collection pipeline that queries AWS Security Hub and AWS Config, maps findings to SOC 2 Trust Service Criteria, and generates a professional five-sheet Excel workbook organized by control criterion. Built without AWS Audit Manager (unavailable in new accounts after April 30, 2026) by implementing the SOC 2 control mapping layer directly in Python.

Part of the OracleRecon GRC Engineering Portfolio.

---

## What it does

Three Python modules work together as a pipeline. The Security Hub collector retrieves all active findings using boto3 pagination and maps each one to a SOC 2 criterion using a custom control ID dictionary. The Config collector pulls AWS Config rule compliance results and maps each rule to its SOC 2 criterion. The evidence report combines both datasets, calculates scores per criterion, and writes a five-sheet Excel workbook.

---

## SOC 2 results from the live OracleRecon account

| Criterion | Description | Score | Status |
|---|---|---|---|
| CC6.1 | Logical Access - Data Protection | 81% | AT RISK |
| CC6.3 | Logical Access - Role Assignment | 100% | PASSING |
| CC6.6 | Logical Access - MFA | 50% | NEEDS ATTENTION |
| CC7.2 | System Ops - Monitoring | 8% | AT RISK |
| CC7.3 | System Ops - Audit Logging | 31% | AT RISK |
| CC8.1 | Change Management | 100% | PASSING |
| A1.2 | Availability - Backup | 100% | PASSING |

Total findings processed: 457 active Security Hub findings.

---

## Excel workbook structure

**Sheet 1 — Executive Summary:** total findings, findings mapped to SOC 2, severity breakdown (CRITICAL/HIGH/MEDIUM/LOW), Config rule compliance count, account ID, region, and report timestamp.

**Sheet 2 — SOC 2 Control Status:** one row per criterion with description, total checks, passed count, failed count, percentage score, and AT RISK / NEEDS ATTENTION / PASSING status.

**Sheet 3 — Failed Findings:** all failed findings sorted by severity with remediation guidance.

**Sheet 4 — All Security Hub Findings:** complete 457-row dataset.

**Sheet 5 — Config Results:** complete Config rule compliance dataset.

---

## Setup

```
py -m venv .venv
.venv\Scripts\Activate.ps1   # Windows
source .venv/bin/activate     # Mac/Linux
pip install -r requirements.txt
```

Configure AWS credentials with SecurityHub:GetFindings and Config:DescribeComplianceByConfigRule permissions.

---

## Usage

Run the full pipeline and generate the Excel report:

```
python evidence_report.py
```

Run individual collectors:

```
python security_hub_collector.py
python config_collector.py
```

---

## Files

`security_hub_collector.py` — Retrieves all active Security Hub findings via paginator, maps each to a SOC 2 criterion, returns a pandas DataFrame.

`config_collector.py` — Retrieves Config rule compliance results, maps each rule to a SOC 2 criterion, returns a pandas DataFrame.

`evidence_report.py` — Imports both collectors, builds the Executive Summary and SOC 2 control status DataFrames, writes the five-sheet Excel workbook using pandas ExcelWriter with openpyxl.

---

## New concepts introduced

**boto3 pagination** — Security Hub returns results in pages of up to 100 findings. The get_paginator method iterates through all pages automatically. Without pagination only the first 100 of 457 findings would be retrieved.

**pandas DataFrame** — Two-dimensional labeled data structure. Raw AWS API responses are converted to list of dictionaries then to a DataFrame with `pd.DataFrame(rows)`.

**pd.ExcelWriter with openpyxl** — Context manager that writes multiple DataFrames to different sheets in one Excel file. Column widths auto-adjusted by iterating through columns.

**WorkflowStatus filter issue** — Filtering on WorkflowStatus = NEW returned only 73 findings all showing FAILED because Security Hub marks workflow as RESOLVED when findings pass. Removing the filter retrieved all 457 active findings with accurate status values.

**Virtual environments (venv)** — First project in the portfolio to use isolated Python environments. `requirements.txt` captures exact package versions.

---

## Related projects

Project 3 Terraform Baseline: https://github.com/doneal78/grc-terraform-baseline

The Config managed rules deployed in Project 3 appear in the Config collector results. The compliance score improvement from 40% to 78% is documented there.

Project 5 Event Engine: https://github.com/doneal78/grc-event-engine

Violations found by this pipeline are auto-remediated by Project 5.

Full portfolio: https://github.com/doneal78
