import boto3

session = boto3.Session()
sh = session.client("securityhub", region_name="us-east-1")
paginator = sh.get_paginator("get_findings")

control_ids = set()

for page in paginator.paginate(
    Filters={"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]},
    PaginationConfig={"PageSize": 100}
):
    for f in page["Findings"]:
        generator_id = f.get("GeneratorId", "")
        if "/" in generator_id:
            control_id = generator_id.split("/")[-1]
            control_ids.add(control_id)

for control_id in sorted(control_ids):
    print(control_id)