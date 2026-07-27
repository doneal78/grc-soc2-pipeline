import boto3
import pandas as pd
from datetime import datetime
from rich import print
from rich.panel import Panel
from rich.table import Table
from rich import box

from security_hub_collector import get_security_hub_findings
from config_collector import get_config_compliance


def build_executive_summary(sh_df, config_df, timestamp):
    total_sh = len(sh_df)
    mapped_sh = len(sh_df[sh_df["soc2_criterion"] != "Unmapped"])
    failed_sh = len(sh_df[sh_df["compliance_status"] == "FAILED"])
    passed_sh = len(sh_df[sh_df["compliance_status"] == "PASSED"])

    critical = len(sh_df[sh_df["severity"] == "CRITICAL"])
    high = len(sh_df[sh_df["severity"] == "HIGH"])
    medium = len(sh_df[sh_df["severity"] == "MEDIUM"])
    low = len(sh_df[sh_df["severity"] == "LOW"])

    config_compliant = len(config_df[config_df["compliance_status"] == "COMPLIANT"])
    config_total = len(config_df)

    summary_data = {
        "Metric": [
            "Report Generated",
            "AWS Account",
            "Region",
            "Total Security Hub Findings",
            "Findings Mapped to SOC 2",
            "Failed Controls",
            "Passed Controls",
            "Critical Severity",
            "High Severity",
            "Medium Severity",
            "Low Severity",
            "Config Rules Compliant",
            "Config Rules Total",
        ],
        "Value": [
            timestamp,
            "868832438584",
            "us-east-1",
            total_sh,
            mapped_sh,
            failed_sh,
            passed_sh,
            critical,
            high,
            medium,
            low,
            config_compliant,
            config_total,
        ]
    }
    return pd.DataFrame(summary_data)


def build_soc2_control_status(sh_df, config_df):
    soc2_criteria = {
        "CC6.1": "Logical and Physical Access Controls - Data Protection",
        "CC6.3": "Logical and Physical Access Controls - Role Assignment",
        "CC6.6": "Logical and Physical Access Controls - MFA and Authentication",
        "CC7.2": "System Operations - Monitoring and Detection",
        "CC7.3": "System Operations - Audit Logging",
        "CC8.1": "Change Management - Authorized Changes",
        "A1.2": "Availability - Recovery and Backup",
        "CC9.2": "Risk Mitigation - Vendor Management",
    }

    rows = []
    for criterion, description in soc2_criteria.items():
        sh_findings = sh_df[sh_df["soc2_criterion"] == criterion]
        config_findings = config_df[config_df["soc2_criterion"] == criterion]

        total = len(sh_findings) + len(config_findings)
        failed = len(sh_findings[sh_findings["compliance_status"] == "FAILED"]) + \
                 len(config_findings[config_findings["compliance_status"] == "NON_COMPLIANT"])
        passed = len(sh_findings[sh_findings["compliance_status"] == "PASSED"]) + \
                 len(config_findings[config_findings["compliance_status"] == "COMPLIANT"])

        if total > 0:
            score = round((passed / total) * 100)
            status = "PASSING" if failed == 0 else "NEEDS ATTENTION" if failed <= 3 else "AT RISK"
        else:
            score = 0
            status = "NO DATA"

        rows.append({
            "soc2_criterion": criterion,
            "description": description,
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "score_pct": f"{score}%",
            "status": status,
        })

    return pd.DataFrame(rows)


def build_failed_findings(sh_df):
    failed = sh_df[sh_df["compliance_status"] == "FAILED"].copy()
    if failed.empty:
        return pd.DataFrame({"message": ["No failed findings at this time."]})

    failed = failed.sort_values(
        by="severity",
        key=lambda x: x.map({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4}),
        na_position="last"
    )

    return failed[[
        "severity", "soc2_criterion", "control_id",
        "title", "resource_type", "resource_id", "remediation"
    ]].reset_index(drop=True)


def generate_excel_report(sh_df, config_df):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"soc2_evidence_report_{timestamp}.xlsx"

    print(f"\n[bold yellow]Generating Excel evidence workbook...[/bold yellow]")

    executive_df = build_executive_summary(sh_df, config_df, timestamp)
    control_status_df = build_soc2_control_status(sh_df, config_df)
    failed_df = build_failed_findings(sh_df)

    with pd.ExcelWriter(filename, engine="openpyxl") as writer:
        executive_df.to_excel(writer, sheet_name="Executive Summary", index=False)
        control_status_df.to_excel(writer, sheet_name="SOC2 Control Status", index=False)
        failed_df.to_excel(writer, sheet_name="Failed Findings", index=False)
        sh_df.to_excel(writer, sheet_name="All SH Findings", index=False)
        config_df.to_excel(writer, sheet_name="Config Results", index=False)

        for sheet_name in writer.sheets:
            ws = writer.sheets[sheet_name]
            for col in ws.columns:
                max_len = max(
                    (len(str(cell.value)) for cell in col if cell.value),
                    default=10
                )
                ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 60)

    print(f"[bold green]Report saved: {filename}[/bold green]")
    return filename


def run():
    print(Panel(
        "[bold cyan]SOC 2 Evidence Report Generator[/bold cyan]\n"
        "[dim]Project 4 - OracleRecon GRC Engineering Portfolio[/dim]"
    ))

    sh_df = get_security_hub_findings()
    config_df = get_config_compliance()

    if sh_df.empty and config_df.empty:
        print("[red]No data retrieved. Check AWS credentials and Security Hub status.[/red]")
        return

    filename = generate_excel_report(sh_df, config_df)

    table = Table(title="SOC 2 Control Status Summary", box=box.ROUNDED)
    table.add_column("Criterion", style="cyan")
    table.add_column("Description", style="white")
    table.add_column("Score", style="white")
    table.add_column("Status", style="white")

    control_status_df = build_soc2_control_status(sh_df, config_df)
    for _, row in control_status_df.iterrows():
        status_style = "green" if row["status"] == "PASSING" else \
                       "yellow" if row["status"] == "NEEDS ATTENTION" else \
                       "red" if row["status"] == "AT RISK" else "dim"
        table.add_row(
            row["soc2_criterion"],
            row["description"][:50],
            row["score_pct"],
            f"[{status_style}]{row['status']}[/{status_style}]"
        )

    print(table)
    print(f"\n[dim]Evidence workbook: {filename}[/dim]")


if __name__ == "__main__":
    run()