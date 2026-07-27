import boto3
import pandas as pd
from rich import print
from rich.panel import Panel

# SOC 2 Trust Service Criteria mapping
# CC6 = Logical Access Controls
# CC7 = System Operations and Monitoring
# CC8 = Change Management
# CC9 = Risk Mitigation
# A1 = Availability

SOC2_MAPPING = {
    # IAM Controls - CC6 Logical Access
    "IAM.1": "CC6.6",
    "IAM.2": "CC6.6",
    "IAM.3": "CC6.1",
    "IAM.4": "CC6.1",
    "IAM.5": "CC6.1",
    "IAM.6": "CC6.1",
    "IAM.7": "CC6.1",
    "IAM.8": "CC6.1",
    "IAM.9": "CC6.6",
    "IAM.18": "CC6.1",
    "IAM.19": "CC6.1",
    "IAM.21": "CC6.3",
    "IAM.22": "CC6.1",
    "IAM.27": "CC6.1",
    "IAM.28": "CC6.6",
    # S3 Controls - CC6 Data Protection
    "S3.1": "CC6.1",
    "S3.2": "CC6.1",
    "S3.3": "CC6.1",
    "S3.4": "CC6.1",
    "S3.5": "CC6.1",
    "S3.6": "CC6.1",
    "S3.8": "CC6.1",
    "S3.9": "CC7.3",
    # CloudTrail Controls - CC7 Logging and Monitoring
    "CloudTrail.1": "CC7.3",
    "CloudTrail.2": "CC7.3",
    "CloudTrail.4": "CC7.3",
    "CloudTrail.5": "CC7.3",
    "CloudTrail.6": "CC7.3",
    "CloudTrail.7": "CC7.3",
    # CloudWatch Controls - CC7 Monitoring and Alerting
    "CloudWatch.1": "CC7.2",
    "CloudWatch.3": "CC7.2",
    "CloudWatch.4": "CC7.2",
    "CloudWatch.5": "CC7.2",
    "CloudWatch.6": "CC7.2",
    "CloudWatch.7": "CC7.2",
    "CloudWatch.8": "CC7.2",
    "CloudWatch.9": "CC7.2",
    "CloudWatch.13": "CC7.2",
    "CloudWatch.14": "CC7.2",
    # Config Controls - CC7 Continuous Monitoring
    "Config.1": "CC7.2",
    # KMS Controls - CC6 Encryption
    "KMS.1": "CC6.1",
    "KMS.2": "CC6.1",
    "KMS.3": "CC6.1",
    "KMS.4": "CC6.1",
    # EC2 Controls - CC6 and CC7
    "EC2.2": "CC6.1",
    "EC2.3": "CC6.1",
    "EC2.6": "CC7.2",
    "EC2.7": "CC6.1",
    "EC2.8": "CC6.1",
    # Secrets Manager - CC6 Credential Management
    "SecretsManager.1": "CC6.1",
    "SecretsManager.2": "CC6.1",
    "SecretsManager.3": "CC6.1",
    "SecretsManager.4": "CC6.1",
    # GuardDuty - CC7 Threat Detection
    "GuardDuty.1": "CC7.2",
    # SecurityHub - CC7 Security Monitoring
    "SecurityHub.1": "CC7.2",
    # ACM - CC6 Certificate Management
    "ACM.1": "CC6.1",
    "ACM.2": "CC6.1",
    # SSM - CC8 Change Management
    "SSM.1": "CC8.1",
    "SSM.2": "CC8.1",
    "SSM.3": "CC8.1",
    "SSM.4": "CC8.1",
    # Backup - A1 Availability
    "Backup.1": "A1.2",
    # RDS - CC6 Data Protection
    "RDS.3": "CC6.1",
    "RDS.8": "CC6.1",
    # Account
    "Account.1": "CC6.1",
}


def get_security_hub_findings(region="us-east-1"):
    print(Panel("[bold cyan]Security Hub Evidence Collector[/bold cyan]\n[dim]Project 4 - OracleRecon[/dim]"))
    print("\n[bold yellow]Pulling Security Hub findings...[/bold yellow]")

    session = boto3.Session()
    sh = session.client("securityhub", region_name=region)

    findings = []
    paginator = sh.get_paginator("get_findings")

    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    }

    try:
        for page in paginator.paginate(
            Filters=filters,
            PaginationConfig={"PageSize": 100}
        ):
            findings.extend(page["Findings"])
        print(f"[green]Retrieved {len(findings)} active findings[/green]")
    except Exception as e:
        print(f"[red]Error retrieving findings: {e}[/red]")
        return pd.DataFrame()

    if not findings:
        print("[dim]No active findings found.[/dim]")
        return pd.DataFrame()

    rows = []
    for f in findings:
        control_id = ""
        generator_id = f.get("GeneratorId", "")
        if "/" in generator_id:
            parts = generator_id.split("/")
            control_id = parts[-1] if parts else ""

        soc2_criterion = SOC2_MAPPING.get(control_id, "Unmapped")

        rows.append({
            "finding_id": f.get("Id", "")[-40:],
            "title": f.get("Title", ""),
            "severity": f.get("Severity", {}).get("Label", ""),
            "compliance_status": f.get("Compliance", {}).get("Status", ""),
            "control_id": control_id,
            "soc2_criterion": soc2_criterion,
            "resource_type": f.get("Resources", [{}])[0].get("Type", "") if f.get("Resources") else "",
            "resource_id": f.get("Resources", [{}])[0].get("Id", "")[-60:] if f.get("Resources") else "",
            "account_id": f.get("AwsAccountId", ""),
            "region": f.get("Region", ""),
            "created_at": f.get("CreatedAt", ""),
            "updated_at": f.get("UpdatedAt", ""),
            "description": f.get("Description", "")[:200],
            "remediation": f.get("Remediation", {}).get("Recommendation", {}).get("Text", "")[:200],
        })

    df = pd.DataFrame(rows)
    mapped = len(df[df["soc2_criterion"] != "Unmapped"])
    print(f"[green]Mapped {mapped} of {len(df)} findings to SOC 2 criteria[/green]")
    return df


if __name__ == "__main__":
    df = get_security_hub_findings()
    if not df.empty:
        print(f"\n[bold]Findings by SOC 2 Criterion:[/bold]")
        print(df[df["soc2_criterion"] != "Unmapped"].groupby("soc2_criterion")["title"].count().to_string())