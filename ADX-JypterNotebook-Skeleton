# Microsoft Defender for Endpoint (MDE) Queries

## Purpose

This page contains KQL queries designed to populate the CrowdStrike Incident Response Tracker using Microsoft Defender for Endpoint advanced hunting tables. Each query is structured to extract high-signal fields and format them for direct use in the tracker’s Timeline, Systems, Accounts, Host Indicators, and Network Indicators tabs.

The queries prioritize the most relevant context first (especially in concatenated Activity fields) and use the timestamp format `YY-MM-DDTHH-MM-SSZ`. They are intended as starting points that can be refined for specific investigations.

---

## DeviceProcessEvents

```kql
// Define available time options
let LookBack = 1d;
let StartTime = datetime(2026-08-01);
let EndTime = datetime(2026-08-03);
// Define tracker and investigation values
let SubmittedByValue = "<Analyst Name>";
let ComputerNameValue = "<DeviceName>";
let UserName = "<AccountName>";
// Define strings to search for
let SearchTerms = dynamic([
    "curl",
    "powershell"
]);
// Search Microsoft Defender process creation telemetry
DeviceProcessEvents
// Relative time option
| where Timestamp >= ago(LookBack)
// Alternate fixed time option
// Comment out the relative time filter above and uncomment this line when needed
// | where Timestamp between (StartTime .. EndTime)
// Limit results to activity associated with the specified account
| where AccountName has UserName
// Limit results to activity associated with the specified system
| where DeviceName has ComputerNameValue
// Search the referenced columns for any value in SearchTerms
| where ProcessCommandLine has_any (SearchTerms)
    or InitiatingProcessCommandLine has_any (SearchTerms)
    or FileName has_any (SearchTerms)
    or InitiatingProcessFileName has_any (SearchTerms)
    or FolderPath has_any (SearchTerms)
// Sort using the native Timestamp before project removes the field
// This ensures the newest process activity appears first
| order by Timestamp desc
// Format results using the tracker column names and order
| project
    // Analyst submitting or documenting the evidence
    SubmittedBy = SubmittedByValue,
    // Date this evidence record was added in MM/DD/YYYY format
    DateAdded = format_datetime(now(), "MM/dd/yyyy"),
    // Initial review or workflow status
    StatusTag = "Under Investigation",
    // Endpoint where the process executed
    SystemName = DeviceName,
    // UTC event timestamp including hours, minutes, and seconds
    // Example: 2026-11-16T19:45:32Z
    DateTimeUTC = strcat(
        format_datetime(Timestamp, "yyyy-MM-dd"),
        "T",
        format_datetime(Timestamp, "HH"),
        ":",
        format_datetime(Timestamp, "mm"),
        ":",
        format_datetime(Timestamp, "ss"),
        "Z"
    ),
    // Identifies the telemetry or event type
    TimestampType = "Process Creation",
    // Consolidate key process context into a single Activity field
    Activity = strcat(
        ProcessCommandLine, " | ",
        "Parent: ", InitiatingProcessFileName, " (", InitiatingProcessCommandLine, ") | ",
        "User: ", AccountName, " | ",
        "PID: ", tostring(ProcessId)
    ),
    // Defender table providing the evidence
    EvidenceSource = "MDE - DeviceProcessEvents",
    // Additional evidence details for the process executable
    DetailsComments = "",
    // Placeholder for ATT&CK technique or sub-technique
    ATTCKAlignment = "",
    // Placeholder for file size
    SizeBytes = "",
    // SHA256 of the process image when available
    Hash = SHA256,
    // Account associated with the process execution
    OwnerAccount = AccountName,
    // Placeholder for analyst observations
    Notes = ""
```

## DeviceEvents

## DeviceFileEvents
```kql
// Define available time options
let LookBack = 1d;
let StartTime = datetime(2026-08-01);
let EndTime = datetime(2026-08-03);
// Define tracker and investigation values
let SubmittedByValue = "<Analyst Name>";
let ComputerNameValue = "<DeviceName>";
let UserName = "<AccountName>";
// Define strings to search for
let SearchTerms = dynamic([
"microsoft",
"google"
]);
// Search Microsoft Defender file activity telemetry
DeviceFileEvents
// Relative time option
| where Timestamp >= ago(LookBack)
// Alternate fixed time option
// Comment out the relative time filter above and uncomment this line when needed
// | where Timestamp between (StartTime .. EndTime)
// Limit results to activity associated with the specified account
| where InitiatingProcessAccountName has UserName
// Limit results to activity associated with the specified system
| where DeviceName has ComputerNameValue
// Search file and initiating process context for any value in SearchTerms
| where FileName has_any (SearchTerms)
or FolderPath has_any (SearchTerms)
or InitiatingProcessCommandLine has_any (SearchTerms)
or InitiatingProcessFileName has_any (SearchTerms)
// Sort using the native Timestamp before project removes the field
// This ensures the newest file activity appears first
| order by Timestamp desc
// Format results using the tracker column names and order
| project
// Analyst submitting or documenting the evidence
SubmittedBy = SubmittedByValue,
// Date this evidence record was added in MM/DD/YYYY format
DateAdded = format_datetime(now(), "MM/dd/yyyy"),
// Initial review or workflow status
StatusTag = "Under Investigation",
// Endpoint where the file activity occurred
SystemName = DeviceName,
// UTC event timestamp including hours, minutes, and seconds
// Example: 2026-11-16T19:45:32Z
DateTimeUTC = strcat(
format_datetime(Timestamp, "yyyy-MM-dd"),
"T",
format_datetime(Timestamp, "HH"),
":",
format_datetime(Timestamp, "mm"),
":",
format_datetime(Timestamp, "ss"),
"Z"
),
// Identifies the telemetry or event type
TimestampType = "File Activity",
// Consolidate key file context into a single Activity field
Activity = strcat(
"Action: ", ActionType, " | ",
"FileName: ", FileName, " | ",
"FolderPath: ", FolderPath, " | ",
"FileSize: ", tostring(FileSize), " bytes | ",
"Process: ", InitiatingProcessFileName, " (", InitiatingProcessCommandLine, ") | ",
"User: ", InitiatingProcessAccountName, " | ",
"PID: ", tostring(InitiatingProcessId)
),
// Defender table providing the evidence
EvidenceSource = "MDE - DeviceFileEvents",
// Additional evidence details
DetailsComments = "",
// Placeholder for ATT&CK technique or sub-technique
ATTCKAlignment = "",
// Size of the affected file in bytes
SizeBytes = FileSize,
// SHA256 of the affected file when available, otherwise SHA1
Hash = iff(isnotempty(SHA256), SHA256, SHA1),
// Account associated with the initiating process
OwnerAccount = InitiatingProcessAccountName,
// Placeholder for analyst observations
Notes = ""
```

## DeviceNetworkEvents - URL First
```kql
// Define available time options
let LookBack = 1d;
let StartTime = datetime(2026-08-01);
let EndTime = datetime(2026-08-03);
// Define tracker and investigation values
let SubmittedByValue = "<Analyst Name>";
let ComputerNameValue = "<DeviceName>";
let UserName = "<AccountName>";
// Define strings to search for
let SearchTerms = dynamic([
    "microsoft",
    "google"
]);
// Search Microsoft Defender network connection telemetry
DeviceNetworkEvents
// Relative time option
| where Timestamp >= ago(LookBack)
// Alternate fixed time option
// Comment out the relative time filter above and uncomment this line when needed
// | where Timestamp between (StartTime .. EndTime)
// Limit results to activity associated with the specified account
| where InitiatingProcessAccountName has UserName
// Limit results to activity associated with the specified system
| where DeviceName has ComputerNameValue
// Search network destination and initiating process context for any value in SearchTerms
| where RemoteUrl has_any (SearchTerms)
    or RemoteIP has_any (SearchTerms)
    or InitiatingProcessCommandLine has_any (SearchTerms)
    or InitiatingProcessFileName has_any (SearchTerms)
// Sort using the native Timestamp before project removes the field
// This ensures the newest network activity appears first
| order by Timestamp desc
// Format results using the tracker column names and order
| project
    // Analyst submitting or documenting the evidence
    SubmittedBy = SubmittedByValue,
    // Date this evidence record was added in MM/DD/YYYY format
    DateAdded = format_datetime(now(), "MM/dd/yyyy"),
    // Initial review or workflow status
    StatusTag = "Under Investigation",
    // Endpoint where the network activity occurred
    SystemName = DeviceName,
    // UTC event timestamp including hours, minutes, and seconds
    // Example: 2026-11-16T19:45:32Z
    DateTimeUTC = strcat(
        format_datetime(Timestamp, "yyyy-MM-dd"),
        "T",
        format_datetime(Timestamp, "HH"),
        ":",
        format_datetime(Timestamp, "mm"),
        ":",
        format_datetime(Timestamp, "ss"),
        "Z"
    ),
    // Identifies the telemetry or event type
    TimestampType = "Network Connection",
    // Consolidate key network context into a single Activity field with URL first
    Activity = strcat(
        "URL: ", RemoteUrl, " | ",
        "RemoteIP: ", RemoteIP, ":", tostring(RemotePort), " | ",
        "LocalIP: ", LocalIP, ":", tostring(LocalPort), " | ",
        "Protocol: ", Protocol, " | ",
        "Process: ", InitiatingProcessFileName, " (", InitiatingProcessCommandLine, ") | ",
        "User: ", InitiatingProcessAccountName, " | ",
        "PID: ", tostring(InitiatingProcessId)
    ),
    // Defender table providing the evidence
    EvidenceSource = "MDE - DeviceNetworkEvents",
    // Additional evidence details
    DetailsComments = "",
    // Placeholder for ATT&CK technique or sub-technique
    ATTCKAlignment = "",
    // Placeholder for file size
    SizeBytes = "",
    // SHA256 of the initiating process when available
    Hash = InitiatingProcessSHA256,
    // Account associated with the initiating process
    OwnerAccount = InitiatingProcessAccountName,
    // Placeholder for analyst observations
    Notes = ""
```
