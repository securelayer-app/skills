# Secure Layer plugin

This plugin adds Account Check for AWS to Claude Code. The check reads the security settings of your AWS account and writes a report: what to fix first and how, what is already fine, and what could not be read. In French, it is called « État des lieux AWS ».

## Install

```
/plugin marketplace add securelayer-app/skills
/plugin install securelayer@securelayer-app
```

## Run the check

Type `/securelayer:account-check`, or ask in your own words, for example "check the security of my AWS account".

You need Claude Code with a terminal, the AWS CLI version 2 signed in to your account, and Python 3.9 or later. Claude Code looks for them before it starts and tells you what is missing.

Sign in with a role that holds AWS's [SecurityAudit policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html), which can read settings and cannot change them. AWS explains how to [use a role in the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-role.html). If you use named profiles, set `AWS_PROFILE` before you start Claude Code. The check reads the account you are signed in to, one account per run.

By default, Claude Code asks you before it runs a command. Leave that on, because it can use any AWS profile your terminal can.

SecurityAudit does not cover these checks:

- `SL-BILL-001` A budget on the whole bill sends an alert on actual spend. It needs `budgets:ViewBudget`.
- `SL-BILL-002` A cost anomaly monitor alerts someone. It needs `ce:GetAnomalyMonitors` and `ce:GetAnomalySubscriptions`.

Without these permissions, the report marks them Not checked and says where to look in the AWS console. To have them read, add the permissions to the role.

## Without the AWS CLI

Claude Code can make the same calls through an AWS MCP server you have connected to it: the [AWS MCP Server](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/getting-started-aws-mcp-server.html) that AWS runs, or the open-source [AWS API MCP Server](https://github.com/awslabs/mcp/tree/main/src/aws-api-mcp-server), which AWS is retiring. You still need a terminal and Python 3.9 or later. To sign in to the first one from the browser, the role also needs the `AWSMCPSignInOAuthAccessPolicy` policy.

One difference matters. AWS's full answers then pass through your Claude session, including values the script otherwise removes, such as the environment variables of your Lambda functions, which can hold secrets. Claude Code tells you so and waits for your yes. If that is a problem for your account, install the AWS CLI instead.

## What the report tells you

The report opens on "Fix next", the first 5 things to fix. Signs of an attack come first, then what is open to everyone. Each one says where the problem is, why it matters and how to fix it. The others follow with the same detail. After them come the checks that passed, and the ones that could not be read, with the reason. A check that could not be read is never shown as passed.

Run the check again after your fixes: the next report shows what changed.

The reports are in `securelayer-check/<account id>/`, inside the folder you run the check from, in English and in French, as Markdown and as HTML. They hold names and settings from your account, so keep that folder out of git. To pass a report on, ask Claude Code for a copy to share, where a code replaces each name from your account.

## A sample

The first lines of a report on a demo account. It is the copy to share, so `R-002` stands for a name from the account.

> Fix next
>
> **At least one serious GuardDuty alert is still open**
>
> - Where: `R-002`
> - Why: This is how GuardDuty says that one of your resources is probably being used by someone else. An alert stays open until someone has handled and archived it.
> - How: Open each finding listed in the GuardDuty console of its region, starting with the critical ones. Follow the steps GuardDuty gives for that type of finding, for example replacing the sign-in credentials concerned or isolating the instance. Archive the finding once it is handled, or once you have confirmed the activity was yours. Sample findings generated for a test count too, archive them.
>
> This check is based on security guides from AWS and CERT-FR.
>
> **IAM Access Analyzer is off in some regions**
>
> - Where: regions eu-west-3 and us-east-1
> - Why: This free service lists everything that someone outside your account can reach: buckets, roles, encryption keys, queues. Without it, a resource shared by mistake goes unseen.
> - How: In each region listed, create an external access analyzer with your account as the zone of trust. If your organisation already has one analyzer for all its accounts, this point is covered.
>
> This check is based on security guides from AWS and CERT-FR.

## What it reads

The script only makes read calls. Each one is listed, with its IAM permission, in [what-this-reads.en.md](skills/account-check/references/what-this-reads.en.md) and in French in [what-this-reads.fr.md](skills/account-check/references/what-this-reads.fr.md). It changes nothing in your account and sends nothing to Secure Layer. Claude Code reads the report to show it to you, so its text goes through your Claude session.

## What a run costs

Secure Layer charges nothing. AWS bills a few of the reads: less than one cent for a run on a demo account. If you add the rights to read cost anomalies, count $0.02 more.

## The checks

This version runs 51 checks, on 2 levels: level 1 is "First things", level 2 is "A growing account".

### Who can get in?

| Id | Check | Level |
| --- | --- | --- |
| `SL-ACCESS-001` | The root user has MFA and no access key | 1 |
| `SL-ACCESS-002` | No active access key is older than 90 days or was never used | 1 |
| `SL-ACCESS-003` | Every IAM user who can sign in to the console has MFA | 1 |
| `SL-ACCESS-004` | At most 3 IAM users are administrators, and none of them is a script or a deployment tool | 1 |
| `SL-ACCESS-005` | The root user was not used in the last 7 days | 1 |
| `SL-ACCESS-006` | IAM Access Analyzer is on for outside access in every enabled region | 1 |
| `SL-ACCESS-007` | No IAM user keeps a password or an access key unused for 90 days | 1 |
| `SL-ACCESS-008` | The IAM password policy requires at least 14 characters | 2 |
| `SL-ACCESS-009` | People sign in through IAM Identity Center or an identity provider, and at most 1 IAM user keeps a console password | 2 |
| `SL-ACCESS-010` | The root user's second sign-in step is a security key, a passkey or a hardware token, not an authenticator app | 2 |
| `SL-ACCESS-011` | No role that a machine or a function can take holds AdministratorAccess | 2 |
| `SL-ACCESS-012` | Every role that another AWS account can take requires an external ID, or is limited to your organisation | 2 |
| `SL-ACCESS-013` | No IAM user exists only to hold an access key, with no console password | 2 |
| `SL-ACCESS-014` | The organisation's management account holds no EC2 instance and no RDS database | 2 |
| `SL-ACCESS-015` | The account belongs to an AWS organisation that holds more than one account | 2 |
| `SL-ACCESS-016` | No long-term Amazon Bedrock API key is active | 2 |
| `SL-ACCESS-024` | No Lambda function has an environment variable named like a secret | 2 |

### What is open to the internet?

| Id | Check | Level |
| --- | --- | --- |
| `SL-EXPOSE-001` | S3 buckets are protected from being opened to the internet | 1 |
| `SL-EXPOSE-002` | No administration or database port is open to the whole internet | 1 |
| `SL-EXPOSE-003` | No database is set to be reachable from the internet | 1 |
| `SL-EXPOSE-004` | No copies of disks, machines or databases are made public | 1 |
| `SL-EXPOSE-005` | Every EC2 instance requires IMDSv2 for its metadata service | 1 |
| `SL-EXPOSE-006` | New EBS volumes are encrypted by default in every enabled region | 1 |
| `SL-EXPOSE-007` | No SQS queue or SNS topic is open to everyone | 1 |
| `SL-EXPOSE-008` | Public sharing of EBS snapshots and machine images is blocked in every enabled region | 2 |
| `SL-EXPOSE-009` | Default security groups let no traffic in or out | 2 |
| `SL-EXPOSE-010` | No OpenSearch domain, Redshift cluster or EKS cluster is set to be reachable from the internet | 2 |
| `SL-EXPOSE-011` | Every running EC2 instance is managed by Systems Manager | 2 |
| `SL-EXPOSE-012` | Internet-facing Application Load Balancers and CloudFront distributions send every visitor to HTTPS | 2 |
| `SL-EXPOSE-013` | Every RDS database and Aurora cluster is encrypted at rest | 2 |
| `SL-EXPOSE-014` | No Lambda function is open to everyone | 2 |
| `SL-EXPOSE-015` | Your databases, Kubernetes clusters, caches and search engines are still under AWS standard support | 2 |

### Would you notice?

| Id | Check | Level |
| --- | --- | --- |
| `SL-NOTICE-001` | CloudTrail records activity in every enabled region | 1 |
| `SL-NOTICE-002` | GuardDuty is on in every enabled region | 1 |
| `SL-NOTICE-003` | GuardDuty findings raise an alert in every region where GuardDuty is on | 1 |
| `SL-NOTICE-004` | AWS has a security contact for the account | 1 |
| `SL-NOTICE-005` | No GuardDuty finding of high or critical severity is left open | 1 |
| `SL-NOTICE-006` | Billing and operations contacts are set | 2 |
| `SL-NOTICE-007` | CloudTrail log files are validated and their bucket policy does not make them public | 2 |
| `SL-NOTICE-008` | AWS Config records changes in every enabled region | 2 |
| `SL-NOTICE-009` | Security Hub CSPM, which compares your settings with AWS best practices, is on in every enabled region | 2 |
| `SL-NOTICE-010` | An EventBridge rule sends root user sign-ins to a target | 2 |

### Could you recover?

| Id | Check | Level |
| --- | --- | --- |
| `SL-RECOVER-001` | Every database has backups | 1 |
| `SL-RECOVER-002` | Every DynamoDB table can go back to a past moment | 1 |
| `SL-RECOVER-003` | AWS Backup has a backup plan and holds backups | 2 |
| `SL-RECOVER-004` | Each backup vault in use is locked, or its backups are copied elsewhere | 2 |
| `SL-RECOVER-005` | AWS Backup made a backup in the last 8 days | 2 |
| `SL-RECOVER-006` | Every RDS database and Aurora cluster has deletion protection | 2 |
| `SL-RECOVER-007` | Every S3 bucket keeps earlier versions of its files | 2 |

### Is the bill watched?

| Id | Check | Level |
| --- | --- | --- |
| `SL-BILL-001` | A budget on the whole bill sends an alert on actual spend | 1 |
| `SL-BILL-002` | A cost anomaly monitor alerts someone | 1 |

## Updates

This is version 0.0.1. To get a new one, run `claude plugin update securelayer@securelayer-app` in a terminal, then restart Claude Code. `CHANGELOG.md`, at the root of the repository, says what changed.

## Licence

Apache License 2.0. See `LICENSE` in this folder, and `NOTICE` at the root of the repository.
