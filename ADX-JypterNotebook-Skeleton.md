# Skeleton Jypter Notebook - ADX

## Purpose

This page serves as a skeleton for a Jypter Notebook interacting with ADX. You would obviously customize to your needs and include more queries than just the sample query provided.

---

## Cell #1 - Prepping and Setting Parameters
```kql
# ============================================================
# AZURE THREAT HUNTING FRAMEWORK
# Libraries + Investigation Variables
# ============================================================

from azure.identity import InteractiveBrowserCredential
from azure.kusto.data import KustoClient, KustoConnectionStringBuilder, ClientRequestProperties
from IPython.display import display
import pandas as pd
from pathlib import Path
from datetime import datetime

# ============================================================
# INVESTIGATION TARGETS
# ============================================================

# Supports a single IP or multiple IPs
TargetIP = ["8.8.8.8", "1.1.1.1"]

# Supports a single username or multiple usernames
TargetUser = [
    "fakeuser123",
    "fakeuser321"
]

# Investigation timeframe (UTC)
StartTime = "2026-12-01T00:00:00Z"
EndTime = "2026-12-02T00:00:00Z"

# ============================================================
# NORMALIZE INVESTIGATION TARGETS
# ============================================================

# Normalize IP addresses
ip_list = [TargetIP] if isinstance(TargetIP, str) else list(TargetIP)
ip_list = list(dict.fromkeys(ip.strip() for ip in ip_list if ip and ip.strip()))
if not ip_list:
    raise ValueError("TargetIP must contain at least one IP address.")
TargetIPs = ",".join(ip_list)

# Normalize usernames
user_list = [TargetUser] if isinstance(TargetUser, str) else list(TargetUser)
user_list = list(dict.fromkeys(user.strip() for user in user_list if user and user.strip()))
TargetUsers = ",".join(user_list)

# ============================================================
# OUTPUT DIRECTORY
# ============================================================

hunt_date = datetime.now().strftime("%Y-%m-%d")
output_dir = Path(f"{hunt_date}-AWS-Hunt")
output_dir.mkdir(parents=True, exist_ok=True)

# Display investigation configuration
print(f"Target IPs ({len(ip_list)}): {TargetIPs}")
print(f"Target Users ({len(user_list)}): {TargetUsers}")
print(f"Investigation Window: {StartTime} to {EndTime} (exclusive)")
print(f"Output Directory: {output_dir.resolve()}")
```
## Cell #2 - Connects to ADX
```kql
# ============================================================
# ADX CONNECTION
# Authenticate and establish connection (run once per session)
# ============================================================

Cluster = “<YOUR CLUSTER URL>”
database = "<YOUR DATABASE>"

# Authenticate using browser-based organizational login
credential = InteractiveBrowserCredential()

# Create ADX connection
connection = KustoConnectionStringBuilder.with_azure_token_credential(
    cluster,
    credential
)

# Initialize Kusto client
client = KustoClient(connection)

# Verify connectivity and database access
client.execute(database, ".show version")

print("Successfully authenticated and connected to ADX.")
```

## Cell #3 - Runs a Sample Query
```kql
# ============================================================
# AWS RUNINSTANCES
# ADX ACCESS: READ-ONLY
# ============================================================

import pandas as pd

from pathlib import Path
from azure.kusto.data import ClientRequestProperties

# ============================================================
# VALIDATE PARAMETERS
# ============================================================

assert isinstance(TargetIPs, str) and TargetIPs, "Run Cell #1 first: TargetIPs is missing or empty."
assert isinstance(TargetUsers, str), "TargetUsers must be a string."

print(f"Using TargetIPs: {TargetIPs}")
print(f"Using TargetUsers: {TargetUsers}")

# ============================================================
# ADX REQUEST PARAMETERS
# ============================================================

properties = ClientRequestProperties()
properties.set_parameter("StartTime", StartTime)
properties.set_parameter("EndTime", EndTime)
properties.set_parameter("TargetIPs", TargetIPs)
properties.set_parameter("TargetUsers", TargetUsers)

# ============================================================
# KQL QUERY
# ============================================================

query = r"""
declare query_parameters(StartTime:datetime, EndTime:datetime, TargetIPs:string, TargetUsers:string);
let IPList = split(TargetIPs, ",");
let UserList = split(TargetUsers, ",");
AWSCloudTrail
| where TimeGenerated >= StartTime and TimeGenerated < EndTime
| where EventSource == "ec2.amazonaws.com"
| where EventName == "RunInstances"
| where (isnotempty(TargetIPs) and SourceIpAddress in (IPList))
    or (isnotempty(TargetUsers) and UserIdentityUserName in (UserList))
| extend TargetIPMatch = isnotempty(TargetIPs) and SourceIpAddress in (IPList)
| extend TargetUserMatch = isnotempty(TargetUsers) and UserIdentityUserName in (UserList)
| extend InstanceId = extract(@"instance/(i-[a-fA-F0-9]+)", 1, tostring(Resources))
| extend ImageId = tostring(parse_json(RequestParameters).instancesSet.items[0].imageId)
| summarize
    Events = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    Accounts = make_set(RecipientAccountId, 5),
    TargetIPEvents = countif(TargetIPMatch),
    TargetUserEvents = countif(TargetUserMatch)
    by EventSource,
    EventName,
    ImageId,
    InstanceId,
    UserIdentityType,
    UserIdentityArn,
    UserIdentityAccessKeyId,
    SourceIpAddress
| order by FirstSeen asc
"""

# ============================================================
# EXECUTE READ-ONLY ADX QUERY
# ============================================================

assert "TargetIP:string" not in query, "Old parameter name 'TargetIP' still in query."
try:
    response = client.execute(database, query, properties=properties)
except Exception as e:
    http_response = getattr(e, "http_response", None)
    print("ADX error:", e)
    if http_response is not None:
        print(http_response.text)
    raise

# ============================================================
# PROCESS RESULTS
# ============================================================

result_table = response.primary_results[0]
results = pd.DataFrame(
    [list(row) for row in result_table],
    columns=[column.column_name for column in result_table.columns],
)

display(results)

# ============================================================
# EXPORT RESULTS
# ============================================================

output_dir = Path(output_dir)
output_dir.mkdir(parents=True, exist_ok=True)
output_file = output_dir / "aws-run-instances.csv"
results.to_csv(output_file, index=False)

print(f"Results saved to: {output_file.resolve()}")
print(f"Rows exported: {len(results)}")
```

## Cell $4 - Create CSV Export Archive File
```kql
# ============================================================
# ARCHIVE RESULTS
# ============================================================

import shutil

shutil.make_archive(
    str(output_dir),
    "zip",
    root_dir=output_dir
)

print(f"Archive created: {output_dir}.zip")
```
