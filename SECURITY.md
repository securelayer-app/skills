# Security policy

This repository holds a script that reads AWS accounts. I want to hear about a flaw in it before anyone can use it.

## Report a flaw

Report it in private, not in a public issue. Open the Security tab of this repository and choose "Report a vulnerability". GitHub sends me your report and keeps it between us.

I send a first reply within 7 days.

## What is in scope

- The script, the Python files in `plugins/securelayer/skills/account-check/scripts/`. A flaw is anything that makes it run a command its catalog does not list, change something in an account, write outside its own folder, or send data anywhere.
- The catalog, `plugins/securelayer/skills/account-check/references/catalog.json`. A flaw is a call in it that does more than read.

A wrong result, a missing check or a problem installing is a bug. Open an issue for it.
