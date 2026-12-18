# ADX - AWS CloudTrail Analysis

## Purpose

This page contains ADX / KQL queries useful for AWS Investigations using AWS CloudTrail logs.
---

## AWS-BASE-001: CloudTrail Activity Baseline
```kql
// ============================================================
// AWS-BASE-001 - CLOUDTRAIL ACTIVITY BASELINE
// Service Discovery | API Activity | Error Analysis
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| extend AWSService=tostring(EventSource), AWSAction=tostring(EventName), AWSAccountId=tostring(RecipientAccountId), AWSSourceIP=tostring(SourceIpAddress), AWSIdentityArn=tostring(UserIdentityArn)
| summarize EventCount=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), UniqueSourceIPs=dcount(AWSSourceIP), UniqueIdentities=dcount(AWSIdentityArn), ErrorEvents=countif(isnotempty(ErrorCode)) by AWSAccountId, AWSService, AWSAction
| order by EventCount desc
```
## AWS-IAM-001: IAM Persistence and Privilege Escalation
```kql
// ============================================================
// AWS-IAM-001 - IAM PERSISTENCE AND PRIVILEGE ESCALATION
// Identity Creation | Policy Changes | MFA Manipulation
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "iam.amazonaws.com"
| where EventName in~ ("CreateUser","CreateRole","CreateAccessKey","CreateLoginProfile","UpdateLoginProfile","AttachUserPolicy","AttachRolePolicy","AttachGroupPolicy","PutUserPolicy","PutRolePolicy","PutGroupPolicy","CreatePolicy","CreatePolicyVersion","SetDefaultPolicyVersion","UpdateAssumeRolePolicy","AddUserToGroup","DeactivateMFADevice","DeleteVirtualMFADevice","CreateSAMLProvider","CreateOpenIDConnectProvider")
| extend AWSAccountId=tostring(RecipientAccountId), AWSIdentityArn=tostring(UserIdentityArn), AWSSourceIP=tostring(SourceIpAddress), AWSAction=tostring(EventName), AWSRequest=tostring(column_ifexists("RequestParameters",""))
| project TimeGenerated, AWSAccountId, AWSIdentityArn, AWSSourceIP, AWSAction, ErrorCode, AWSRequest
| order by TimeGenerated desc
```

## AWS-IAM-002: Credential Lifecycle Activity
```kql
// ============================================================
// AWS-IAM-002 - CREDENTIAL LIFECYCLE ACTIVITY
// Access Keys | Login Profiles | Service Credentials
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "iam.amazonaws.com"
| where EventName in~ ("CreateAccessKey","UpdateAccessKey","DeleteAccessKey","CreateLoginProfile","UpdateLoginProfile","DeleteLoginProfile","CreateServiceSpecificCredential","UpdateServiceSpecificCredential","ResetServiceSpecificCredential","DeleteServiceSpecificCredential")
| extend Request=parse_json(tostring(column_ifexists("RequestParameters",""))), Response=parse_json(tostring(column_ifexists("ResponseElements","")))
| extend TargetUser=tostring(Request.userName), TargetAccessKey=tostring(Request.accessKeyId), CreatedAccessKey=tostring(Response.accessKey.accessKeyId)
| project TimeGenerated, RecipientAccountId, UserIdentityArn, UserIdentityUserName, SourceIpAddress, EventName, TargetUser, TargetAccessKey, CreatedAccessKey, ErrorCode
| order by TimeGenerated desc
```

## AWS-IAM-003: Newly Created Access Key Usage
```kql
// ============================================================
// AWS-IAM-003 - NEWLY CREATED ACCESS KEY USAGE
// Credential Creation | Subsequent Usage | IP Expansion
// Optional OR-Based Creation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let CreatedKeys = materialize(
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "iam.amazonaws.com"
| where EventName == "CreateAccessKey"
| where isempty(ErrorCode)
| extend Response=parse_json(tostring(column_ifexists("ResponseElements","")))
| extend AccessKeyId=tostring(Response.accessKey.accessKeyId), CreationAccountId=tostring(RecipientAccountId), CreationIP=tostring(SourceIpAddress), CreationTime=TimeGenerated
| where isnotempty(AccessKeyId)
| summarize arg_min(CreationTime, CreationIP) by AccessKeyId, CreationAccountId
);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| extend AccessKeyId=tostring(column_ifexists("UserIdentityAccessKeyId","")), AWSAccountId=tostring(RecipientAccountId), AWSSourceIP=tostring(SourceIpAddress)
| where isnotempty(AccessKeyId)
| join kind=inner CreatedKeys on AccessKeyId
| where TimeGenerated > CreationTime
| extend SourceIPChanged=AWSSourceIP != CreationIP
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Services=make_set(EventSource,25), Actions=make_set(EventName,50), ErrorEvents=countif(isnotempty(ErrorCode)) by AccessKeyId, CreationAccountId, AWSAccountId, CreationIP, AWSSourceIP, SourceIPChanged
| order by Events desc
```

## AWS-AUTH-001: Console Authentication
```kql
// ============================================================
// AWS-AUTH-001 - AWS CONSOLE AUTHENTICATION
// Successful Logins | Failed Logins | Root | MFA
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventName == "ConsoleLogin"
| extend Response=parse_json(tostring(column_ifexists("ResponseElements",""))), Additional=parse_json(tostring(column_ifexists("AdditionalEventData","")))
| extend LoginResult=tostring(Response.ConsoleLogin), MFAUsed=tostring(Additional.MFAUsed), IdentityType=tostring(UserIdentityType)
| project TimeGenerated, RecipientAccountId, UserIdentityArn, UserIdentityUserName, IdentityType, SourceIpAddress, LoginResult, MFAUsed, ErrorCode, UserAgent
| order by TimeGenerated desc
```

## AWS-STS-001: Role Assumption and Temporary Credentials
```kql
// ============================================================
// AWS-STS-001 - ROLE ASSUMPTION AND TEMPORARY CREDENTIALS
// AssumeRole | SAML | Web Identity | Session Tokens
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "sts.amazonaws.com"
| where EventName in~ ("AssumeRole","AssumeRoleWithSAML","AssumeRoleWithWebIdentity","GetSessionToken","GetFederationToken")
| extend Request=parse_json(tostring(column_ifexists("RequestParameters","")))
| extend TargetRole=tostring(Request.roleArn), SessionName=tostring(Request.roleSessionName)
| project TimeGenerated, RecipientAccountId, UserIdentityArn, UserIdentityUserName, SourceIpAddress, EventName, TargetRole, SessionName, ErrorCode, UserAgent
| order by TimeGenerated desc
```

## AWS-S3-001: S3 Enumeration and Reconnaissance
```kql
// ============================================================
// AWS-S3-001 - S3 ENUMERATION AND RECONNAISSANCE
// Bucket Discovery | Object Enumeration | Permissions
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "s3.amazonaws.com"
| where EventName in~ ("ListBuckets","ListObjects","ListObjectsV2","HeadBucket","HeadObject","GetBucketLocation","GetBucketAcl","GetBucketPolicy","GetBucketPolicyStatus","GetBucketPublicAccessBlock","ListBucketVersions","ListObjectVersions")
| extend AWSAccountId=tostring(RecipientAccountId), AWSIdentityArn=tostring(UserIdentityArn), AWSSourceIP=tostring(SourceIpAddress)
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), UniqueActions=dcount(EventName), Actions=make_set(EventName,25), Errors=countif(isnotempty(ErrorCode)) by AWSAccountId, AWSIdentityArn, AWSSourceIP
| order by Events desc
```

## AWS-S3-002: Collection, Uploads, and Downloads
```kql
// ============================================================
// AWS-S3-002 - S3 COLLECTION AND TRANSFER ACTIVITY
// GetObject | PutObject | Multipart Uploads | Bytes
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "s3.amazonaws.com"
| where EventName in~ ("GetObject","PutObject","CopyObject","UploadPart","CompleteMultipartUpload","CreateMultipartUpload","UploadPartCopy","RestoreObject","SelectObjectContent")
| extend Additional=parse_json(tostring(column_ifexists("AdditionalEventData",""))), Request=parse_json(tostring(column_ifexists("RequestParameters","")))
| extend Bucket=tostring(Request.bucketName), ObjectKey=tostring(Request.key), BytesIn=tolong(Additional.bytesTransferredIn), BytesOut=tolong(Additional.bytesTransferredOut)
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), MeasuredBytesIn=sum(BytesIn), MeasuredBytesOut=sum(BytesOut), EventsWithByteTelemetry=countif(isnotnull(BytesIn) or isnotnull(BytesOut)) by RecipientAccountId, UserIdentityArn, SourceIpAddress, EventName, Bucket
| order by Events desc
```

## AWS-S3-CORR-001: Enumeration Followed by Object Access
```kql
// ============================================================
// AWS-S3-CORR-001 - ENUMERATION TO OBJECT ACCESS
// Reconnaissance | Collection | Transfer Correlation
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let Enumeration = AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "s3.amazonaws.com"
| where EventName in~ ("ListBuckets","ListObjects","ListObjectsV2","HeadBucket","HeadObject","GetBucketLocation")
| summarize EnumerationEvents=count(), FirstEnumeration=min(TimeGenerated), LastEnumeration=max(TimeGenerated) by Account=tostring(RecipientAccountId), Identity=tostring(UserIdentityArn), SourceIP=tostring(SourceIpAddress);
let Transfers = AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "s3.amazonaws.com"
| where EventName in~ ("GetObject","PutObject","CopyObject","UploadPart","CompleteMultipartUpload")
| summarize TransferEvents=count(), FirstTransfer=min(TimeGenerated), LastTransfer=max(TimeGenerated), TransferActions=make_set(EventName,10) by Account=tostring(RecipientAccountId), Identity=tostring(UserIdentityArn), SourceIP=tostring(SourceIpAddress);
Enumeration
| join kind=inner Transfers on Account, Identity, SourceIP
| where FirstTransfer >= FirstEnumeration
| project Account, Identity, SourceIP, EnumerationEvents, TransferEvents, FirstEnumeration, FirstTransfer, LastTransfer, TransferActions
| order by TransferEvents desc
```

## AWS-S3-CORR-002: Created Credential to S3 Activity
```kql
// ============================================================
// AWS-S3-CORR-002 - CREDENTIAL TO S3 CORRELATION
// Created Access Keys | Additional IPs | S3 Transfers
// Optional OR-Based Credential Creation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
let CreatedKeys = materialize(
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "iam.amazonaws.com"
| where EventName == "CreateAccessKey"
| where isempty(ErrorCode)
| extend Response=parse_json(tostring(column_ifexists("ResponseElements","")))
| extend AccessKeyId=tostring(Response.accessKey.accessKeyId), CreationTime=TimeGenerated, CreationIP=tostring(SourceIpAddress), CreationAccount=tostring(RecipientAccountId)
| where isnotempty(AccessKeyId)
| summarize arg_min(CreationTime, CreationIP) by AccessKeyId, CreationAccount
);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where EventSource == "s3.amazonaws.com"
| extend AccessKeyId=tostring(column_ifexists("UserIdentityAccessKeyId","")), AWSAccountId=tostring(RecipientAccountId), AWSSourceIP=tostring(SourceIpAddress)
| where isnotempty(AccessKeyId)
| join kind=inner CreatedKeys on AccessKeyId
| where TimeGenerated > CreationTime
| extend Additional=parse_json(tostring(column_ifexists("AdditionalEventData","")))
| extend BytesIn=tolong(Additional.bytesTransferredIn), BytesOut=tolong(Additional.bytesTransferredOut), NewSourceIP=AWSSourceIP != CreationIP
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Actions=make_set(EventName,30), MeasuredBytesIn=sum(BytesIn), MeasuredBytesOut=sum(BytesOut) by AccessKeyId, CreationAccount, AWSAccountId, CreationIP, AWSSourceIP, NewSourceIP
| order by Events desc
```

## AWS-S3-CORR-003: Cross-Account S3 Activity
```kql
// ============================================================
// AWS-S3-CORR-003 - CROSS-ACCOUNT S3 ACTIVITY
// Caller Accounts | Recipient Accounts | Infrastructure
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "s3.amazonaws.com"
| extend CallerAccount=tostring(column_ifexists("UserIdentityAccountId","")), RecipientAccount=tostring(RecipientAccountId), AWSIdentityArn=tostring(UserIdentityArn), AWSSourceIP=tostring(SourceIpAddress), AWSAccessKeyId=tostring(column_ifexists("UserIdentityAccessKeyId","")), AWSUserAgent=tostring(column_ifexists("UserAgent",""))
| extend AccountRelationship=case(isempty(CallerAccount) or isempty(RecipientAccount),"Unknown",CallerAccount == RecipientAccount,"SameAccount","DifferentAccount")
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Actions=make_set(EventName,30), Errors=countif(isnotempty(ErrorCode)) by CallerAccount, RecipientAccount, AccountRelationship, AWSIdentityArn, AWSSourceIP, AWSAccessKeyId, AWSUserAgent
| order by Events desc
```

## AWS-INFRA-001: EC2 and Network Infrastructure Attribution
```kql
// ============================================================
// AWS-INFRA-001 - EC2 AND NETWORK INFRASTRUCTURE ATTRIBUTION
// EC2 | ENI | Private IP | VPC | Subnet
// Optional OR-Based Investigation Scope
// ADX ACCESS: READ-ONLY
// ============================================================
let EnableScopeFiltering = false;
let TargetIPs = dynamic([]);
let TargetUsers = dynamic([]);
let TargetAccounts = dynamic([]);
let TargetIdentityArns = dynamic([]);
let TargetAccessKeys = dynamic([]);
AWSCloudTrail
| where TimeGenerated >= ago(30d)
| where not(EnableScopeFiltering)
    or (array_length(TargetIPs) > 0 and tostring(SourceIpAddress) in (TargetIPs))
    or (array_length(TargetUsers) > 0 and tostring(UserIdentityUserName) in~ (TargetUsers))
    or (array_length(TargetAccounts) > 0 and tostring(RecipientAccountId) in (TargetAccounts))
    or (array_length(TargetIdentityArns) > 0 and tostring(UserIdentityArn) in (TargetIdentityArns))
    or (array_length(TargetAccessKeys) > 0 and tostring(column_ifexists("UserIdentityAccessKeyId","")) in (TargetAccessKeys))
| where EventSource == "ec2.amazonaws.com"
| where EventName in~ ("RunInstances","DescribeInstances","CreateNetworkInterface","AttachNetworkInterface","AssignPrivateIpAddresses","UnassignPrivateIpAddresses","ModifyNetworkInterfaceAttribute","DeleteNetworkInterface","AssociateAddress","DisassociateAddress","CreateVpc","CreateSubnet")
| extend Request=parse_json(tostring(column_ifexists("RequestParameters",""))), Response=parse_json(tostring(column_ifexists("ResponseElements","")))
| extend InstanceId=coalesce(tostring(Response.instancesSet.items[0].instanceId),tostring(Request.instanceId)), NetworkInterfaceId=coalesce(tostring(Response.networkInterface.networkInterfaceId),tostring(Request.networkInterfaceId)), PrivateIP=coalesce(tostring(Response.instancesSet.items[0].privateIpAddress),tostring(Response.networkInterface.privateIpAddress),tostring(Request.privateIpAddress)), VpcId=coalesce(tostring(Response.networkInterface.vpcId),tostring(Request.vpcId)), SubnetId=coalesce(tostring(Response.instancesSet.items[0].subnetId),tostring(Response.networkInterface.subnetId),tostring(Request.subnetId))
| project TimeGenerated, RecipientAccountId, UserIdentityArn, SourceIpAddress, EventName, InstanceId, NetworkInterfaceId, PrivateIP, VpcId, SubnetId, ErrorCode
| order by TimeGenerated desc
```
