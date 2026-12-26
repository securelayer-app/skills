# Account Check for AWS

Find out which security settings to fix first in your AWS account, and how to fix them. Account Check for AWS, called « État des lieux AWS » in French, is a free check that runs in Claude Code. It reads your account's settings, writes a report, and changes nothing.

The report opens on the first things to fix, each with where the problem is, why it matters and how to fix it. The others follow with the same detail, then what is already fine and what could not be read. Run the check again after your fixes, and the next report shows what changed. Each run writes the report in English and in French.

## Install

```
/plugin marketplace add securelayer-app/skills
/plugin install securelayer@securelayer-app
```

On Claude Code v2.1.275 or later, one line does both.

```
/plugin install securelayer --marketplace securelayer-app/skills
```

## Run

Type `/securelayer:account-check`, or ask in your own words, for example "check the security of my AWS account".

You need Claude Code with a terminal, the AWS CLI version 2 signed in to your account, and Python 3.9 or later. Sign in with a role that holds the AWS managed policy SecurityAudit, which can read settings and cannot change them. The [plugin's README](plugins/securelayer/README.md) lists every check, the few that need one more permission, and what to do without the AWS CLI.

The reports are in `securelayer-check/<account id>/`, inside the folder you run the check from. Keep that folder out of git, because it holds names and settings from your account.

## What it reads

The script only makes read calls, each one listed in [what-this-reads.en.md](plugins/securelayer/skills/account-check/references/what-this-reads.en.md) and in French in [what-this-reads.fr.md](plugins/securelayer/skills/account-check/references/what-this-reads.fr.md). It sends nothing to Secure Layer. Claude Code reads the report to show it to you, so its text goes through your Claude session.

Secure Layer charges nothing. AWS bills a few of the reads, less than one cent for a run on a demo account.

## Who maintains this

I'm Sabri Eddir. I worked almost eight years at AWS Security. Since I started Secure Layer, my own consulting company, I see how companies really run on AWS, and many of them don't know where their cloud security stands. I built this check to give them a free first answer, run from their own machine.

You can reach me through securelayer.app or on LinkedIn. Report a bug in the issues, and a security flaw through private reporting, as SECURITY.md explains.

## What a review adds

A script does not see everything. In a review, I read the account with you, put the fixes in the order that fits your company and cover what a script cannot read. To talk about it: [securelayer.app](https://securelayer.app).

## Issues

Open an issue for a wrong result, a missing check or a problem installing. For a security flaw, use private reporting, as [SECURITY.md](SECURITY.md) explains.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
