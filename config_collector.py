import boto3
import pandas as pd
from rich import print

# Maps AWS Config rule names to SOC 2 criteria
CONFIG_SOC2_MAPPING = {
    "s3-bucket-server-side-encryption-enabled": "CC6.1",
    "s3-bucket-public-read-prohibited": "CC6.1",
    "s3-bucket-public-write-prohibited": "CC6.1",
    "s3-bucket-versioning-enabled": "A1.2",
    "mfa-enabled-for-iam-console-access": "CC6.6",
    "iam-root-access-key-check": "CC6.1",
    "iam-password-policy": "CC6.1",
    "cloudtrail-enabled": "CC7.3",
    "cloud-trail-encryption-enabled": "CC7.3",
    "cloud-trail-log-file-validation-enabled": "CC7.3",
    "multi-region-cloudtrail-enabled": "CC7.3",
    "root-account-mfa-enabled": "CC6.6",
    "access-keys-rotated": "CC6.1",
    "iam-user-mfa-enabled": "CC6.6",
    "guardduty-enabled-centralized": "CC7.2",
    "securityhub-enabled": "CC7.2",
    "ec2-ebs-encryption-by-default": "CC6.1",
    "rds-storage-encrypted": "CC6.1",
    "kms-cmk-not-scheduled-for-deletion": "CC6.1",
}


def get_config_compliance(region="us-east-1"):
    print("\n[bold yellow]Pulling AWS Config compliance results...[/bold yellow]")

    session = boto3.Session()
    config = session.client("config", region_name=region)

    rows = []

    try:
        paginator = config.get_paginator("describe_compliance_by_config_rule")
        for page in paginator.paginate():
            for rule in page["ComplianceByConfigRules"]:
                rule_name = rule["ConfigRuleName"]
                compliance_type = rule["Compliance"]["ComplianceType"]
                soc2 = CONFIG_SOC2_MAPPING.get(rule_name, "Unmapped")

                rows.append({
                    "rule_name": rule_name,
                    "compliance_status": compliance_type,
                    "soc2_criterion": soc2,
                    "source": "AWS Config",
                })

        print(f"[green]Retrieved {len(rows)} Config rule results[/green]")

    except Exception as e:
        print(f"[red]Error retrieving Config results: {e}[/red]")
        return pd.DataFrame()

    df = pd.DataFrame(rows)
    mapped = len(df[df["soc2_criterion"] != "Unmapped"])
    print(f"[green]Mapped {mapped} of {len(df)} Config rules to SOC 2 criteria[/green]")
    return df


if __name__ == "__main__":
    df = get_config_compliance()
    if not df.empty:
        print(f"\n[bold]Config Compliance by Status:[/bold]")
        print(df.groupby(["compliance_status", "soc2_criterion"])["rule_name"].count().to_string())