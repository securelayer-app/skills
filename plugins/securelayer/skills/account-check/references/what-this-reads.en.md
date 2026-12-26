# What Account Check for AWS reads

Account Check for AWS reads your account's settings and writes a report. It changes nothing and sends nothing to Secure Layer.

It holds 51 checks and makes 78 kinds of call to AWS, all listed below.

## The permission asked

Give it AWS's SecurityAudit policy (`arn:aws:iam::aws:policy/SecurityAudit`), which can read settings and cannot change them.

Every command also gets its region and these options: `--region <region> --output json --no-cli-pager --cli-read-timeout 20 --cli-connect-timeout 10`

## Before the checks

These calls read who is signed in and which regions are enabled.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws sts get-caller-identity` | `sts:GetCallerIdentity` | once | AWS answers this call for any signed-in identity: no policy grants or denies it. |
| `aws account list-regions --region-opt-status-contains ENABLED ENABLED_BY_DEFAULT` | `account:ListRegions` | once |  |

## The checks, one by one

### `SL-ACCESS-001` The root user has MFA and no access key

Why: The root user can do everything in the account, including closing it. A second sign-in step and no long-lived key keep that power in the hands of the people you chose.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam get-account-summary` | `iam:GetAccountSummary` | once |  |

### `SL-ACCESS-002` No active access key is older than 90 days or was never used

Why: A long-lived access key works from anywhere until someone turns it off. Old keys and keys nothing uses are the ones a team forgets, so they are the first to tidy.

This check is based on security guides from AWS, NIST and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |

### `SL-ACCESS-003` Every IAM user who can sign in to the console has MFA

Why: A password alone can be guessed, reused elsewhere or stolen by a fake site. With a second sign-in step, a stolen password is no longer enough to get into the account.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |

### `SL-ACCESS-004` At most 3 IAM users are administrators, and none of them is a script or a deployment tool

Why: An administrator can do everything in the account: each one is one more credential that opens it all if it is stolen. A script or a deployment tool is riskier still, because its access key stays valid until someone turns it off and is often copied into several tools. This list only shows the users who have AWS's AdministratorAccess policy: someone who gets every right another way is not in it.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess` | `iam:ListEntitiesForPolicy` | once |  |
| `aws iam get-group --group-name {item.GroupName}` | `iam:GetGroup` | per group that holds the policy |  |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |

### `SL-ACCESS-005` The root user was not used in the last 7 days

Why: The root user has full permissions that nothing can limit, and it can close the account. If several people use it, nobody can tell who did what. AWS advises keeping it for the few tasks only it can do. If you have just done one of those tasks, this point goes away by itself after 7 days.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |

### `SL-EXPOSE-001` S3 buckets are protected from being opened to the internet

Why: When Block Public Access is on for the whole account, opening a bucket is a deliberate choice instead of a slip. Without it, a bucket made public is readable by anyone who finds its address.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws s3control get-public-access-block --account-id {account_id}` | `s3:GetAccountPublicAccessBlock` | once |  |
| `aws s3api list-buckets` | `s3:ListAllMyBuckets` | once | only when `s3.account_public_access_block` does not show all of these settings on: `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets` |
| `aws s3api get-bucket-policy-status --bucket {item.Name}` | `s3:GetBucketPolicyStatus` | per bucket |  |

### `SL-EXPOSE-002` No administration or database port is open to the whole internet

Why: Robots look all day for SSH, RDP and databases open to everyone. The password is then your only barrier.

What this check reads: The check looks at ports 22, 3389, 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, and at any rule that opens every port. A rule that opens only web traffic to the public does not count.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 describe-security-group-rules` | `ec2:DescribeSecurityGroupRules` | per enabled region |  |

### `SL-EXPOSE-003` No database is set to be reachable from the internet

Why: A database with public access turned on gets a public address: only its security group and its password stand between your data and the internet. A database that serves an application only needs to be reachable from that application.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |

### `SL-EXPOSE-004` No copies of disks, machines or databases are made public

Why: A disk snapshot, a machine image (AMI) or a database snapshot made public can be copied by any AWS account, with all the data it holds. This is a complete data leak, and it leaves no trace in your account.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 describe-snapshots --owner-ids self --restorable-by-user-ids all` | `ec2:DescribeSnapshots` | per enabled region |  |
| `aws ec2 describe-images --owners self --executable-users all` | `ec2:DescribeImages` | per enabled region |  |
| `aws rds describe-db-snapshots --snapshot-type manual` | `rds:DescribeDBSnapshots` | per enabled region |  |
| `aws rds describe-db-snapshot-attributes --db-snapshot-identifier {item.DBSnapshotIdentifier}` | `rds:DescribeDBSnapshotAttributes` | per manual database snapshot |  |
| `aws rds describe-db-cluster-snapshots --snapshot-type manual` | `rds:DescribeDBClusterSnapshots` | per enabled region |  |
| `aws rds describe-db-cluster-snapshot-attributes --db-cluster-snapshot-identifier {item.DBClusterSnapshotIdentifier}` | `rds:DescribeDBClusterSnapshotAttributes` | per manual cluster snapshot |  |

### `SL-NOTICE-001` CloudTrail records activity in every enabled region

Why: CloudTrail is the record of who did what in the account. With a trail that is switched on and covers every region, a question about last month has an answer.

This check is based on security guides from AWS, NIST and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws cloudtrail describe-trails` | `cloudtrail:DescribeTrails` | once |  |
| `aws cloudtrail get-trail-status --name {item.TrailARN}` | `cloudtrail:GetTrailStatus` | per trail, in its home region |  |

### `SL-RECOVER-001` Every database has backups

Why: A backup is what turns a deleted table or a bad migration into a short interruption. A database with automated backups off has nothing to go back to.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | per enabled region |  |
| `aws backup list-protected-resources` | `backup:ListProtectedResources` | per enabled region |  |

### `SL-NOTICE-002` GuardDuty is on in every enabled region

Why: GuardDuty reads your account's activity and raises a finding when something is out of the ordinary: a key used from an unusual place, an instance talking to an address known to be malicious. It works region by region: a region where it is off is a region where nothing is reported.

This check is based on security guides from AWS, NIST and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws guardduty list-detectors` | `guardduty:ListDetectors` | per enabled region |  |
| `aws guardduty get-detector --detector-id {item}` | `guardduty:GetDetector` | per detector | Keeps only `Status`, `Features[].Name`, `Features[].Status`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-003` GuardDuty findings raise an alert in every region where GuardDuty is on

Why: A finding nobody opens changes nothing. An EventBridge rule can pass each finding to an email list, a chat channel or a ticket queue.

What this check reads: The check sees that such a rule exists on the default event bus and has a target. It cannot see whether a person reads what arrives, and it does not see rules on other event buses or in your organisation's GuardDuty administrator account. In a member account of an organisation, the rule is usually in that administrator account. In a region where GuardDuty is off, the check asks for no rule, and the row that checks GuardDuty is on says to turn it on in that region.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws events list-rules` | `events:ListRules` | per enabled region |  |
| `aws events list-targets-by-rule --rule {item.Name}` | `events:ListTargetsByRule` | per rule | Only for the items whose `EventPattern` names `aws.guardduty` as its `source`. Keeps only `Targets[].Arn`: the rest of the answer is removed before it is written. |
| `aws guardduty list-detectors` | `guardduty:ListDetectors` | per enabled region |  |
| `aws guardduty get-administrator-account --detector-id {item}` | `guardduty:GetAdministratorAccount` | per detector | Keeps only `Administrator.RelationshipStatus`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-004` AWS has a security contact for the account

Why: When AWS sees a problem, such as a leaked key, it writes to this contact. Without one, the message goes only to the root user's address.

This check is based on security guides from AWS, NIST and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws account get-alternate-contact --alternate-contact-type SECURITY` | `account:GetAlternateContact` | once | Keeps only `AlternateContact.AlternateContactType`: the rest of the answer is removed before it is written. |

### `SL-RECOVER-002` Every DynamoDB table can go back to a past moment

Why: Point in time recovery keeps a continuous backup of a DynamoDB table: a bad write or a deleted item is undone by going back to the second before. A table without it has only the backups someone remembered to take.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws dynamodb list-tables` | `dynamodb:ListTables` | per enabled region |  |
| `aws dynamodb describe-continuous-backups --table-name {item}` | `dynamodb:DescribeContinuousBackups` | per table |  |

### `SL-BILL-001` A budget on the whole bill sends an alert on actual spend

Why: A budget alert on actual spend tells you during the month that the bill has passed a line you chose, instead of when the invoice arrives. Only a cost budget with no filter, on the primary billing view, follows the whole bill.

What this check reads: The check reads only whether a budget on the whole bill has this alert, never the amounts or the filter values.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws budgets describe-budget-notifications-for-account --account-id {account_id}` | `budgets:ViewBudget` | once | Keeps only `BudgetNotificationsForAccount[].BudgetName`, `BudgetNotificationsForAccount[].Notifications[].NotificationType`: the rest of the answer is removed before it is written. This read is granted by budgets:ViewBudget, an action the AWS authorization reference lists as a read. |
| `aws budgets describe-budgets --account-id {account_id} --show-filter-expression` | `budgets:ViewBudget` | once | Keeps only `Budgets[].BudgetName`, `Budgets[].BudgetType`, `Budgets[].CostFilters{}`, `Budgets[].BillingViewArn`, `Budgets[].Metrics`, `Budgets[].SpendAttributions`, `Budgets[].BudgetLimitDimensions?`, `Budgets[].FilterExpression.Dimensions.Key`, `Budgets[].FilterExpression.Not.Dimensions.Key`, `Budgets[].FilterExpression.And[].Dimensions.Key`, `Budgets[].FilterExpression.And[].Not.Dimensions.Key`, `Budgets[].FilterExpression.Or[].Dimensions.Key`, `Budgets[].FilterExpression.Or[].Not.Dimensions.Key`, `Budgets[].FilterExpression.Not.And[].Dimensions.Key`, `Budgets[].FilterExpression.Not.Or[].Dimensions.Key`: the rest of the answer is removed before it is written. This read is granted by budgets:ViewBudget, an action the AWS authorization reference lists as a read. |

SecurityAudit does not grant `budgets:ViewBudget`. With that policy alone, the report cannot judge this check, and says where to look in the AWS console.

### `SL-BILL-002` A cost anomaly monitor alerts someone

Why: Cost Anomaly Detection learns your usual spend and flags a jump, such as a forgotten test instance or a key used to start machines. A monitor with an alert subscription sends it to someone.

What this check reads: The check reads only whether a monitor and someone to tell exist, never the amounts.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ce get-anomaly-monitors` | `ce:GetAnomalyMonitors` | once | Keeps only `AnomalyMonitors[].MonitorArn`: the rest of the answer is removed before it is written. |
| `aws ce get-anomaly-subscriptions` | `ce:GetAnomalySubscriptions` | once | Keeps only `AnomalySubscriptions[].MonitorArnList`, `AnomalySubscriptions[].Subscribers[].Status`: the rest of the answer is removed before it is written. |

SecurityAudit does not grant `ce:GetAnomalyMonitors`, `ce:GetAnomalySubscriptions`. With that policy alone, the report cannot judge this check, and says where to look in the AWS console.

### `SL-ACCESS-006` IAM Access Analyzer is on for outside access in every enabled region

Why: This free service lists everything that someone outside your account can reach: buckets, roles, encryption keys, queues. Without it, a resource shared by mistake goes unseen.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws accessanalyzer list-analyzers` | `access-analyzer:ListAnalyzers` | per enabled region | Keeps only `analyzers[].type`, `analyzers[].status`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-007` No IAM user keeps a password or an access key unused for 90 days

Why: A password or an access key that has not been used for 90 days usually belongs to someone who left or to a tool that was switched off. It still opens the account, and nobody would notice a stranger using it.

What this check reads: A password or a key that was never used is counted from the day it was created.

This check is based on security guides from AWS and NIST.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |

### `SL-EXPOSE-005` Every EC2 instance requires IMDSv2 for its metadata service

Why: Each EC2 instance has a metadata service that hands the instance its temporary AWS credentials. With the first version, IMDSv1, one request is enough to read them. A web application that an attacker tricks into calling an address of the attacker's choosing then hands those credentials over. IMDSv2 asks for a session token first, which blocks that attack.

This check is based on security guides from AWS and NIST.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 describe-instances` | `ec2:DescribeInstances` | per enabled region | Keeps only `Reservations[].Instances[].InstanceId`, `Reservations[].Instances[].State.Name`, `Reservations[].Instances[].MetadataOptions.HttpEndpoint`, `Reservations[].Instances[].MetadataOptions.HttpTokens`, `Reservations[].Instances[].PublicIpAddress?`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-006` New EBS volumes are encrypted by default in every enabled region

Why: Today, a new volume is encrypted only when the person who creates it thinks of it. With this setting on, every new volume is encrypted without anyone having to remember.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 get-ebs-encryption-by-default` | `ec2:GetEbsEncryptionByDefault` | per enabled region | Keeps only `EbsEncryptionByDefault`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-007` No SQS queue or SNS topic is open to everyone

Why: A queue or a topic whose access policy allows everyone can be used from any AWS account. A stranger can then read the messages of a queue, send false ones, or subscribe to a topic and receive what your systems publish.

What this check reads: The check reads the access policy only, never a message. A statement that allows everyone counts as open unless a condition limits it to a named account, organisation, resource or network.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws sqs list-queues` | `sqs:ListQueues` | per enabled region |  |
| `aws sqs get-queue-attributes --queue-url {item} --attribute-names Policy` | `sqs:GetQueueAttributes` | per queue | Keeps only `Attributes.Policy`: the rest of the answer is removed before it is written. |
| `aws sns list-topics` | `sns:ListTopics` | per enabled region |  |
| `aws sns get-topic-attributes --topic-arn {item.TopicArn}` | `sns:GetTopicAttributes` | per topic | Keeps only `Attributes.Policy`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-005` No GuardDuty finding of high or critical severity is left open

Why: This is how GuardDuty says that one of your resources is probably being used by someone else. An alert stays open until someone has handled and archived it.

What this check reads: The check reads the reference of these findings and counts them, never their contents.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws guardduty list-detectors` | `guardduty:ListDetectors` | per enabled region |  |
| `aws guardduty list-findings --detector-id {item} --finding-criteria {"Criterion":{"severity":{"Gte":7},"service.archived":{"Eq":["false"]}}}` | `guardduty:ListFindings` | per detector | Keeps only `FindingIds[]`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-006` Billing and operations contacts are set

Why: AWS writes to the billing contact when a payment fails, and to the operations contact when maintenance or an outage touches your resources. Without them, those messages go only to the root user's address, which often one person alone reads.

What this check reads: The script reads only whether each contact exists, never who it is.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws account get-alternate-contact --alternate-contact-type BILLING` | `account:GetAlternateContact` | once | Keeps only `AlternateContact.AlternateContactType`: the rest of the answer is removed before it is written. |
| `aws account get-alternate-contact --alternate-contact-type OPERATIONS` | `account:GetAlternateContact` | once | Keeps only `AlternateContact.AlternateContactType`: the rest of the answer is removed before it is written. |

### `SL-RECOVER-003` AWS Backup has a backup plan and holds backups

Why: A backup plan is the one place that says what is backed up, how often, and how long each backup is kept. Without a plan, each service keeps its own backups under its own settings, and a database or a disk added later is easily forgotten. A plan that has produced no backup protects nothing yet.

What this check reads: The script reads whether a plan exists and whether AWS Backup holds at least one backup. It does not read which of your resources the plan covers.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws backup list-backup-plans` | `backup:ListBackupPlans` | per enabled region | Keeps only `BackupPlansList[].BackupPlanId`: the rest of the answer is removed before it is written. |
| `aws backup list-protected-resources` | `backup:ListProtectedResources` | per enabled region |  |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | per enabled region |  |
| `aws dynamodb list-tables` | `dynamodb:ListTables` | per enabled region |  |

### `SL-RECOVER-005` AWS Backup made a backup in the last 8 days

Why: A plan can stop producing backups without anyone noticing: a role loses a permission, a resource changes tag, a job fails night after night. The backups you hold then get older every day, and a restore brings back old data.

What this check reads: The script reads the date of the last backup AWS Backup holds for each resource and keeps the most recent one. It does not say that every resource has a recent backup.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws backup list-protected-resources` | `backup:ListProtectedResources` | per enabled region |  |

### `SL-RECOVER-004` Each backup vault in use is locked, or its backups are copied elsewhere

Why: An attacker who gets into the account, or a script run by mistake, can delete backups along with the data they protect. A vault lock stops anyone from deleting the backups of a vault before their retention ends. A copy in another region or another account survives the loss of the first one.

What this check reads: The script reads each vault that holds backups, whether it is locked, and whether a plan copies what it stores there to another region or account.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws backup list-backup-vaults` | `backup:ListBackupVaults` | per enabled region | Keeps only `BackupVaultList[].BackupVaultName`, `BackupVaultList[].BackupVaultArn`, `BackupVaultList[].NumberOfRecoveryPoints`, `BackupVaultList[].Locked`, `BackupVaultList[].VaultType`: the rest of the answer is removed before it is written. |
| `aws backup list-backup-plans` | `backup:ListBackupPlans` | per enabled region | Keeps only `BackupPlansList[].BackupPlanId`: the rest of the answer is removed before it is written. |
| `aws backup get-backup-plan --backup-plan-id {item.BackupPlanId}` | `backup:GetBackupPlan` | per backup plan | Keeps only `BackupPlan.Rules[].TargetBackupVaultName`, `BackupPlan.Rules[].CopyActions[].DestinationBackupVaultArn`: the rest of the answer is removed before it is written. |

### `SL-RECOVER-006` Every RDS database and Aurora cluster has deletion protection

Why: With deletion protection off, one command or one click deletes an RDS database or an Aurora cluster, and a script pointed at the wrong account is enough. With it on, AWS refuses the deletion until someone turns the protection off first, which leaves time to notice the mistake. It costs nothing and changes nothing else in how either one runs.

This check is based on security guides from AWS and NIST.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | per enabled region |  |

### `SL-RECOVER-007` Every S3 bucket keeps earlier versions of its files

Why: Without versioning, a file that is overwritten or deleted in a bucket is gone. With versioning, S3 keeps the earlier version, and a deletion by mistake, by a faulty program or by ransomware can be undone.

What this check reads: The script reads the versioning setting of each bucket, never a file. It cannot tell a bucket whose content you could produce again, logs or build files for example, from one you could not.

This check is based on security guides from AWS and NIST.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws s3api list-buckets` | `s3:ListAllMyBuckets` | once | Keeps only `Buckets[].Name`: the rest of the answer is removed before it is written. |
| `aws s3api get-bucket-versioning --bucket {item.Name}` | `s3:GetBucketVersioning` | per bucket | Keeps only `Status`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-015` Your databases, Kubernetes clusters, caches and search engines are still under AWS standard support

Why: AWS supports each version of a database, Kubernetes, cache or search engine until a date it publishes. After that date, security fixes come late or not at all, AWS charges an extended support fee for some services, and in the end it upgrades the engine by itself on a date you did not choose.

What this check reads: The version of each engine is compared with the end-of-support dates AWS publishes, which ship with the script: it does not look them up when it runs. The table also holds RDS for Oracle, SQL Server and Db2, Neptune and DocumentDB. AWS ends RDS Custom for Oracle on 31 March 2027, whatever the version, so these databases are never counted as supported. RDS Custom for SQL Server and ElastiCache Serverless caches are not judged, because AWS publishes no end-of-support date for them. A version that the table does not hold is never counted as supported.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | per enabled region |  |
| `aws eks list-clusters` | `eks:ListClusters` | per enabled region |  |
| `aws eks describe-cluster --name {item}` | `eks:DescribeCluster` | per cluster | Keeps only `cluster.name`, `cluster.version`, `cluster.resourcesVpcConfig.endpointPublicAccess`: the rest of the answer is removed before it is written. |
| `aws elasticache describe-cache-clusters` | `elasticache:DescribeCacheClusters` | per enabled region | Keeps only `CacheClusters[].CacheClusterId`, `CacheClusters[].ReplicationGroupId`, `CacheClusters[].Engine`, `CacheClusters[].EngineVersion`: the rest of the answer is removed before it is written. |
| `aws opensearch list-domain-names` | `es:ListDomainNames` | per enabled region | Keeps only `DomainNames[].DomainName`: the rest of the answer is removed before it is written. |
| `aws opensearch describe-domain --domain-name {item.DomainName}` | `es:DescribeDomain` | per search domain | Keeps only `DomainStatus.DomainName`, `DomainStatus.EngineVersion`, `DomainStatus.VPCOptions.VPCId`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-008` The IAM password policy requires at least 14 characters

Why: IAM users who sign in to the console choose their own password. When the account has no password policy, AWS applies its default rule, which accepts passwords shorter than 14 characters. A short password gets guessed, or has already leaked from another site where the same person used it.

What this check reads: This only matters while IAM users have a console password.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |
| `aws iam get-account-password-policy` | `iam:GetAccountPasswordPolicy` | once | Keeps only `PasswordPolicy.MinimumPasswordLength`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-009` People sign in through IAM Identity Center or an identity provider, and at most 1 IAM user keeps a console password

Why: An IAM user with a console password is one more account to create, to protect and to close by hand when someone leaves. With IAM Identity Center or your company's identity provider, each person signs in with the account they already use at work, gets temporary credentials, and loses access the day that account is closed. AWS recommends keeping one IAM user for emergencies, for the day the identity provider cannot be reached.

What this check reads: This check counts the IAM users that have a console password and looks for an IAM Identity Center instance or a SAML identity provider in the account. It cannot tell who really signs in through it.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |
| `aws iam list-saml-providers` | `iam:ListSAMLProviders` | once | Keeps only `SAMLProviderList[].CreateDate`: the rest of the answer is removed before it is written. |
| `aws sso-admin list-instances` | `sso:ListInstances` | per enabled region | Keeps only `Instances[].Status`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-010` The root user's second sign-in step is a security key, a passkey or a hardware token, not an authenticator app

Why: A fake sign-in page can collect the codes of an authenticator app, while a security key or a passkey answers only AWS's real sign-in page. The root user can do everything in the account, including closing it, so this is where that phishing costs the most. An app's secret also lives on a phone that gets replaced, backed up and lost.

What this check reads: AWS Security Hub asks for a hardware device on the root user.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam get-account-summary` | `iam:GetAccountSummary` | once |  |
| `aws iam list-virtual-mfa-devices --assignment-status Assigned` | `iam:ListVirtualMFADevices` | once | Keeps only `VirtualMFADevices[].User.Arn`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-011` No role that a machine or a function can take holds AdministratorAccess

Why: A server, a container or a function runs with the rights of its role. If that role holds AdministratorAccess, a flaw in the application is enough for an attacker to take the whole account, because the code can ask AWS for the role's credentials.

What this check reads: This check reads the roles that hold AWS's AdministratorAccess policy and looks at who may take each one. It does not read home-made policies that grant as much.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --entity-filter Role` | `iam:ListEntitiesForPolicy` | once | Keeps only `PolicyRoles[].RoleName`: the rest of the answer is removed before it is written. |
| `aws iam list-roles` | `iam:ListRoles` | once | Keeps only `Roles[].RoleName`, `Roles[].AssumeRolePolicyDocument.Statement[].Effect`, `Roles[].AssumeRolePolicyDocument.Statement[].Action`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.AWS`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Service`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Federated`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringEquals{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringLike{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.Null{}`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-012` Every role that another AWS account can take requires an external ID, or is limited to your organisation

Why: A vendor that monitors or manages your account does it through a role you let its AWS account take. The vendor uses the same account for all its customers. Without an external ID, another of its customers who learns the name of your role can ask the vendor's tool to act in your account. The external ID is a value the vendor gives you, which its tool must present each time.

What this check reads: This check leaves out the role your own organisation's management account uses. It also leaves out the deployment roles that the cdk bootstrap command creates in your account for the account you chose.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam list-roles` | `iam:ListRoles` | once | Keeps only `Roles[].RoleName`, `Roles[].AssumeRolePolicyDocument.Statement[].Effect`, `Roles[].AssumeRolePolicyDocument.Statement[].Action`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.AWS`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Service`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Federated`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringEquals{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringLike{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.Null{}`: the rest of the answer is removed before it is written. |
| `aws organizations describe-organization` | `organizations:DescribeOrganization` | once | Keeps only `Organization.MasterAccountId`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-013` No IAM user exists only to hold an access key, with no console password

Why: An IAM user with no console password and an active access key is a tool: a deployment pipeline, a script, a server outside AWS. Its key never expires, and it sits in a settings file or in the secrets of another service, where it can be copied. A role gives the same tool credentials that last about an hour and renew themselves.

What this check reads: This check sees that the key exists. It cannot see what the tool is, or whether it could use a role.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | once | It asks IAM to prepare the report the next call reads. It changes nothing in the account, and SecurityAudit grants it. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | once |  |

### `SL-ACCESS-014` The organisation's management account holds no EC2 instance and no RDS database

Why: The management account pays for every account of the organisation and can create, close or take control of each one. The guardrails an organisation sets on its member accounts do not apply to it. One flaw in an application that runs there is enough to reach the whole organisation. AWS recommends keeping the management account for the organisation's own administration and putting every application in a member account.

What this check reads: This check looks for EC2 instances and RDS databases only.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws organizations describe-organization` | `organizations:DescribeOrganization` | once | Keeps only `Organization.MasterAccountId`: the rest of the answer is removed before it is written. |
| `aws ec2 describe-instances` | `ec2:DescribeInstances` | per enabled region | Keeps only `Reservations[].Instances[].InstanceId`, `Reservations[].Instances[].State.Name`, `Reservations[].Instances[].MetadataOptions.HttpEndpoint`, `Reservations[].Instances[].MetadataOptions.HttpTokens`, `Reservations[].Instances[].PublicIpAddress?`: the rest of the answer is removed before it is written. |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |

### `SL-ACCESS-015` The account belongs to an AWS organisation that holds more than one account

Why: With a single account, production, tests and experiments share the same rights and the same data. A mistake in a test, or a key leaked from a trial, reaches production. Separate accounts are the strongest wall AWS offers. What happens in one cannot touch the other unless you allow it. An organisation groups the accounts under one bill and lets you set rules for all of them.

What this check reads: This check sees whether the organisation holds more than one account. It cannot see what each one is used for.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws organizations describe-organization` | `organizations:DescribeOrganization` | once | Keeps only `Organization.MasterAccountId`: the rest of the answer is removed before it is written. |
| `aws organizations list-accounts` | `organizations:ListAccounts` | once | The command is not run when `organizations.organization` shows that this account is not the management account of an organisation. Keeps only `Accounts[].State`, `Accounts[].Status`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-016` No long-term Amazon Bedrock API key is active

Why: A long-term Bedrock API key is a single line of text. Whoever holds it can call the models on your bill, until it expires or someone revokes it. It gets pasted into notebooks, settings files and chat messages, and a stolen one is used to run models at your expense. AWS rates it as riskier than a short-term key.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws iam list-service-specific-credentials --all-users --service-name bedrock.amazonaws.com --max-items 1000` | `iam:ListServiceSpecificCredentials` | once | Keeps only `ServiceSpecificCredentials[].UserName`, `ServiceSpecificCredentials[].Status`, `ServiceSpecificCredentials[].ExpirationDate`, `IsTruncated`: the rest of the answer is removed before it is written. |

### `SL-ACCESS-024` No Lambda function has an environment variable named like a secret

Why: A password or an API key placed in a function's environment variables can be read by anyone allowed to view the function's configuration, and it ends up in deployment files and screenshots.

What this check reads: This check reads the names of the variables and never their values, which it drops before writing anything. A name such as DB_PASSWORD or API_KEY suggests the value is a secret. A name that points to where the secret is kept, such as DB_SECRET_ARN, is not counted. A secret stored under a plain name is not seen.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws lambda list-functions` | `lambda:ListFunctions` | per enabled region | Keeps only `Functions[].FunctionName`, `Functions[].Runtime`, `Functions[].PackageType`, `Functions[].Environment.Variables{}`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-008` Public sharing of EBS snapshots and machine images is blocked in every enabled region

Why: An EBS snapshot or a machine image shared with everyone can be copied by any AWS account, with the data it holds. AWS offers a block public access setting, region by region, that refuses this sharing.

What this check reads: For snapshots, the check expects the mode that blocks all public sharing, which also hides snapshots made public before it was turned on. For machine images, AWS offers one mode, which blocks new public sharing. The check reads this setting only. Whether a copy is public today is another point of this list.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 get-snapshot-block-public-access-state` | `ec2:GetSnapshotBlockPublicAccessState` | per enabled region | Keeps only `State`: the rest of the answer is removed before it is written. |
| `aws ec2 get-image-block-public-access-state` | `ec2:GetImageBlockPublicAccessState` | per enabled region | Keeps only `ImageBlockPublicAccessState`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-009` Default security groups let no traffic in or out

Why: Each VPC has a default security group, and AWS puts in it what you launch without choosing a group. AWS creates it with two rules: traffic between the members of the group, and all outbound traffic. A machine placed there by mistake can then reach every other member and send data anywhere.

What this check reads: The check lists each default group that still holds a rule, AWS's own two included, so a new VPC shows here until they are removed.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 describe-security-groups --filters Name=group-name,Values=default` | `ec2:DescribeSecurityGroups` | per enabled region | Keeps only `SecurityGroups[].GroupId`, `SecurityGroups[].GroupName`, `SecurityGroups[].IpPermissions[].IpProtocol`, `SecurityGroups[].IpPermissionsEgress[].IpProtocol`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-010` No OpenSearch domain, Redshift cluster or EKS cluster is set to be reachable from the internet

Why: A search engine, a data warehouse or the management endpoint of a Kubernetes cluster that is reachable from the internet is open to attempts from anyone, anywhere. Only an access policy, a password or a key then stands between your data and the internet, and one mistake is enough.

What this check reads: The check reads the setting AWS keeps for each: an OpenSearch domain outside a VPC, a Redshift cluster marked publicly accessible, an EKS cluster whose public endpoint is on, even when limited to a few addresses. It does not read a domain's access policy, so a domain listed may still refuse strangers.

This check is based on security guides from AWS, NIST, CERT-FR and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws opensearch list-domain-names` | `es:ListDomainNames` | per enabled region | Keeps only `DomainNames[].DomainName`: the rest of the answer is removed before it is written. |
| `aws opensearch describe-domain --domain-name {item.DomainName}` | `es:DescribeDomain` | per search domain | Keeps only `DomainStatus.DomainName`, `DomainStatus.EngineVersion`, `DomainStatus.VPCOptions.VPCId`: the rest of the answer is removed before it is written. |
| `aws redshift describe-clusters` | `redshift:DescribeClusters` | per enabled region | Keeps only `Clusters[].ClusterIdentifier`, `Clusters[].PubliclyAccessible`: the rest of the answer is removed before it is written. |
| `aws eks list-clusters` | `eks:ListClusters` | per enabled region |  |
| `aws eks describe-cluster --name {item}` | `eks:DescribeCluster` | per cluster | Keeps only `cluster.name`, `cluster.version`, `cluster.resourcesVpcConfig.endpointPublicAccess`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-011` Every running EC2 instance is managed by Systems Manager

Why: Session Manager, part of Systems Manager, opens a session on a machine with no open SSH or RDP port and no key to keep, and it records who connected. It only works on a machine that Systems Manager manages: its agent runs, its role allows it, and it can reach AWS.

What this check reads: The check compares the running instances with the ones Systems Manager sees online. In a region where Systems Manager sees none, every instance is listed: the agent, the role or the access to AWS is missing there. Whether SSH or RDP is open to the whole internet is another point of this list.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws ec2 describe-instances` | `ec2:DescribeInstances` | per enabled region | Keeps only `Reservations[].Instances[].InstanceId`, `Reservations[].Instances[].State.Name`, `Reservations[].Instances[].MetadataOptions.HttpEndpoint`, `Reservations[].Instances[].MetadataOptions.HttpTokens`, `Reservations[].Instances[].PublicIpAddress?`: the rest of the answer is removed before it is written. |
| `aws ssm describe-instance-information` | `ssm:DescribeInstanceInformation` | per enabled region | Keeps only `InstanceInformationList[].InstanceId`, `InstanceInformationList[].PingStatus`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-012` Internet-facing Application Load Balancers and CloudFront distributions send every visitor to HTTPS

Why: A page served over HTTP travels in clear text: someone on the same network can read it or change it on the way, sign-in forms and session cookies included.

What this check reads: The check reads each internet-facing Application Load Balancer: each HTTP listener must answer with a redirect to HTTPS or a fixed response, in its default action and in its rules. It reads each CloudFront distribution: no behavior may let a visitor in over HTTP without redirecting them. Network Load Balancers and Classic Load Balancers are not read.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws elbv2 describe-load-balancers` | `elasticloadbalancing:DescribeLoadBalancers` | per enabled region | Keeps only `LoadBalancers[].LoadBalancerArn`, `LoadBalancers[].LoadBalancerName`, `LoadBalancers[].Scheme`, `LoadBalancers[].Type`: the rest of the answer is removed before it is written. |
| `aws elbv2 describe-listeners --load-balancer-arn {item.LoadBalancerArn}` | `elasticloadbalancing:DescribeListeners` | per load balancer | Keeps only `Listeners[].ListenerArn`, `Listeners[].Protocol`, `Listeners[].Port`: the rest of the answer is removed before it is written. |
| `aws elbv2 describe-rules --listener-arn {item.ListenerArn}` | `elasticloadbalancing:DescribeRules` | per listener | Keeps only `Rules[].IsDefault`, `Rules[].Actions[].Type`, `Rules[].Actions[].RedirectConfig.Protocol`: the rest of the answer is removed before it is written. |
| `aws cloudfront list-distributions` | `cloudfront:ListDistributions` | once | Keeps only `DistributionList.Items[].Id`, `DistributionList.Items[].DefaultCacheBehavior.ViewerProtocolPolicy`, `DistributionList.Items[].CacheBehaviors.Items[].ViewerProtocolPolicy`, `DistributionList.Items[].WebACLId`, `DistributionList.IsTruncated`, `DistributionList.NextMarker`: the rest of the answer is removed before it is written. |

### `SL-EXPOSE-013` Every RDS database and Aurora cluster is encrypted at rest

Why: An unencrypted database leaves its data readable on its disks, in its automated backups, its snapshots and its replicas. Encryption at rest is chosen when the database is created and cannot be turned on later.

What this check reads: The check reads this setting for each database and each cluster, never the key used. The instances of a cluster are judged through their cluster, a read replica through its source.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | per enabled region |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | per enabled region |  |

### `SL-EXPOSE-014` No Lambda function is open to everyone

Why: A function whose resource-based policy allows everyone can be invoked from any AWS account, or from the internet through a function URL with no authentication. A stranger can then run your code, with your data and on your bill.

What this check reads: The check reads each function's policy only, never its code or its settings. A statement that allows everyone counts as open unless a condition limits it to a named account, organisation, resource or network. So does a statement that lets Amazon S3 invoke the function with no such condition.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws lambda list-functions` | `lambda:ListFunctions` | per enabled region | Keeps only `Functions[].FunctionName`, `Functions[].Runtime`, `Functions[].PackageType`, `Functions[].Environment.Variables{}`: the rest of the answer is removed before it is written. |
| `aws lambda get-policy --function-name {item.FunctionName}` | `lambda:GetPolicy` | per function | Keeps only `Policy`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-007` CloudTrail log files are validated and their bucket policy does not make them public

Why: Someone who gets into an account often tries to erase their tracks. With log file validation on, CloudTrail writes a signed digest file every hour, so you can prove later that no log file was changed or deleted. These files also describe everything that happens in the account, so they must not be readable by anyone.

What this check reads: For each trail that covers every region, the check reads whether validation is on, and whether the policy of the bucket that receives the files makes that bucket public. It does not read the bucket's access control lists. When the bucket belongs to another account, often the organisation's log archive account, its policy usually cannot be read from this account. The row then says so, and that policy is checked from that account.

This check is based on security guides from AWS, NIST and ENISA.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws s3api list-buckets` | `s3:ListAllMyBuckets` | once | Keeps only `Buckets[].Name`: the rest of the answer is removed before it is written. |
| `aws cloudtrail describe-trails` | `cloudtrail:DescribeTrails` | once |  |
| `aws s3api get-bucket-policy-status --bucket {item.S3BucketName}` | `s3:GetBucketPolicyStatus` | per trail | Keeps only `PolicyStatus.IsPublic`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-008` AWS Config records changes in every enabled region

Why: AWS Config keeps a history of how your resources are set up: who opened a security group, when a bucket became public. After an incident, it tells you what changed and when. It works region by region, through a recorder that has to be started.

What this check reads: In each region, the check reads whether that recorder exists and is recording. It does not read which resource types are recorded.

This check is based on security guides from AWS, NIST and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws configservice describe-configuration-recorder-status` | `config:DescribeConfigurationRecorderStatus` | per enabled region | Keeps only `ConfigurationRecordersStatus[].recording`, `ConfigurationRecordersStatus[].lastStatus`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-009` Security Hub CSPM, which compares your settings with AWS best practices, is on in every enabled region

Why: Security Hub CSPM compares your account's settings with AWS best practices and gathers the findings of GuardDuty, Inspector and other services in one place. It works region by region: in a region where it is off, no setting is compared.

What this check reads: The check reads whether it is on. It does not read which standards are turned on.

This check is based on security guides from AWS.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws securityhub describe-hub` | `securityhub:DescribeHub` | per enabled region | Keeps only `SubscribedAt`: the rest of the answer is removed before it is written. |

### `SL-NOTICE-010` An EventBridge rule sends root user sign-ins to a target

Why: The root user can do everything in the account. You need to know at once about a sign-in you did not expect.

What this check reads: While a trail is logging, CloudTrail passes each console sign-in to EventBridge, in the region where it is recorded. For the root user, AWS records it in one of these regions: us-east-1, us-east-2, us-west-2. In each of them, the check reads whether an enabled rule of the default event bus receives these sign-ins and has a target. It also reads whether a trail that covers every region is logging. It cannot see whether a person reads what arrives, and it does not see an alarm built on a metric filter of the CloudTrail logs.

This check is based on security guides from AWS and CERT-FR.

| Command | IAM action | Scope | Note |
| --- | --- | --- | --- |
| `aws cloudtrail describe-trails` | `cloudtrail:DescribeTrails` | once |  |
| `aws cloudtrail get-trail-status --name {item.TrailARN}` | `cloudtrail:GetTrailStatus` | per trail, in its home region |  |
| `aws events list-rules` | `events:ListRules` | per enabled region |  |
| `aws events list-targets-by-rule --rule {item.Name}` | `events:ListTargetsByRule` | per rule | Only for the items whose `EventPattern` names `AWS Console Sign In via CloudTrail` as its `detail-type`. Keeps only `Targets[].Arn`: the rest of the answer is removed before it is written. |

## What the check never reads

A test of the check fails as soon as a call touches one of these actions.

- The contents of your S3 files: the check reads bucket settings, never what the buckets hold. Actions: `s3:GetObject*`, `s3:SelectObjectContent`.
- The values of your secrets, and what your encryption keys protect: nothing is decrypted. Actions: `kms:Decrypt`, `kms:GenerateDataKey*`, `secretsmanager:BatchGetSecretValue`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`.
- The values of your Systems Manager parameters. Actions: `ssm:GetParameter`, `ssm:GetParameters`, `ssm:GetParametersByPath`.
- The contents of your logs: CloudWatch Logs, your database logs and the CloudTrail event history. Actions: `cloudtrail:LookupEvents`, `logs:FilterLogEvents`, `logs:GetLogEvents`, `logs:GetQueryResults`, `logs:StartQuery`, `rds:DownloadDBLogFilePortion`.
- The amounts on your bill and your costs. Actions: `aws-portal:*`, `billing:*`, `budgets:DescribeBudget*`, `budgets:ViewBudget`, `ce:*`, `cur:*`, `freetier:*`.
  Except these reads, named one by one:
  - `aws budgets describe-budget-notifications-for-account` (`budgets:ViewBudget`): It says which budget has an alert and whether that alert is on actual spend. Each alert's threshold is removed before the answer is written.
  - `aws budgets describe-budgets` (`budgets:ViewBudget`): It says each budget's type, what it measures, the billing view it is on and whether it is limited by a filter or split per person. Only the budget's name, its type, the name of its metric, the identifier of its billing view, the names of its filters, the kind of identity whose spend it counts (IAM Identity Center users or IAM principals) and whether its limit applies to each of them are kept. Which users or roles a budget covers is not kept. The limit, the spend and the filter values are removed before the answer is written.
  - `aws ce get-anomaly-monitors` (`ce:GetAnomalyMonitors`): It says whether a cost anomaly monitor exists. Only each monitor's identifier is kept.
  - `aws ce get-anomaly-subscriptions` (`ce:GetAnomalySubscriptions`): It says whether a monitor has an alert subscription with someone to receive it. The threshold, the name and the subscribers' addresses are removed before the answer is written.
- The environment variables of your Lambda functions, which often hold secrets. Actions: `lambda:GetFunction`, `lambda:GetFunctionConfiguration`, `lambda:ListFunctions`.
  Except these reads, named one by one:
  - `aws lambda list-functions` (`lambda:ListFunctions`): It lists your functions and the names of their environment variables, which is enough to spot a secret kept in the wrong place. AWS's answer holds the values too. The check removes them in memory and keeps the names only, before anything is written.
- The start-up scripts of your EC2 instances (user data), which often hold secrets. Actions: `ec2:DescribeInstanceAttribute`, `ec2:DescribeLaunchTemplateVersions`, `ec2:GetConsoleOutput`, `ec2:GetLaunchTemplateData`.
- The items in your DynamoDB tables and the messages in your SQS queues and SNS topics. Actions: `dynamodb:BatchGetItem`, `dynamodb:GetItem`, `dynamodb:Query`, `dynamodb:Scan`, `sns:Publish`, `sqs:ReceiveMessage`.
- The text of your CloudFormation templates, which can hold values in plain text. Actions: `cloudformation:GetTemplate`.

## Where the answers go

The check sends nothing to anyone: it only talks to AWS, and its files stay with you. It installs nothing and does not update itself. If Claude Code shows you the report, its text goes through your Claude session.

There is one exception. If the AWS CLI is missing, too old or not signed in, an assistant that has an AWS MCP server can make the same calls in the script's place. AWS's full answers then pass through the assistant, and so through the provider of its model, including what the script usually removes: the values of your Lambda environment variables, the amounts of your budgets, the addresses of your contacts. The assistant saves them on your machine for the script, which deletes those files as soon as its own record is written. The assistant has to tell you this and wait for your yes before it starts.
