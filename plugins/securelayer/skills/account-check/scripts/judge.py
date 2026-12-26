"""The judge: recorded answers in, a result out. Pure code: no network, no process, no clock.

One named function per check, looked up by the catalog's `judge` field. Each reads the answers
of its check's calls and returns a status and the names concerned. "Now" is the evidence's
`collected_at`, so the same evidence always gives the same result.

Adding a check takes a catalog entry, one function here (listed in JUDGES) and recorded
answers for every status the entry declares; nothing else in the scripts changes.

A read that failed never counts as fine: the check is `not_checked`, with the reason. Names
that come from the account are reduced to a safe character set and a capped length before
they enter the result (common.sanitise), so the result and the report hold fixed words and
filtered names only.

The result file (format version FORMAT_VERSION):

    {
      "format_version": 1,            this file's format
      "catalog_version": "0.3.0",     the catalog that judged
      "layout_version": 1,            the report layout written beside it
      "evidence_format_version": 1,
      "generated_at": "...Z",         when the run was made (the only field that differs
                                      between two runs on the same evidence)
      "collected_at": "...Z",         when the account was read
      "account_id": "123456789012",
      "covered": {"levels": [1], "modules": ["account"], "regions": ["eu-west-3"],
                  "regions_closed": []},  enabled regions where a policy of the account's organisation
                                      refused every read: left out of every check, named in the report
      "counts": {"total": 5, "ok": 3, "to_fix": 1, "not_checked": 1, "not_applicable": 0},
      "levels": [{"level": 1, "ok": 3, "total": 5}],   total leaves out not_applicable
      "rows": [                       one per check, in the report's fixed order
        {"id": "SL-<area>-<number>", "area": "<area>", "level": 1, "module": "account",
         "status": "to_fix", "identifiers": ["a-name"], "identifiers_more": 0,
                                      what is weak; on a `not_checked` row, what could not be judged
         "reason": null,              why it is `not_checked`: one of common.REASONS
         "unread": [],                the IAM actions of the reads that failed
         "list_built_at": "...Z"}     optional, on the rows whose catalog entry has `list_age` (the two that read
                                      the IAM credential report): when AWS built the list the row was read
                                      from; AWS rebuilds it at most every four hours. Absent when it was not read
                                      or its time does not parse; no format bump
      ],
      "management_account": true      optional: present, and true, only when the account is its
                                      organisation's management account; no format bump
    }
"""

import base64
import collections
import csv
import datetime
import io
import json
import re

import common

FORMAT_VERSION = 1

Verdict = collections.namedtuple("Verdict", "status identifiers failures")
ROOT_ROW = "<root_account>"

# The names a judge writes that do not come from the account: fixed markers. The copy to share
# leaves them readable and replaces every other identifier. They are listed here, in one place;
# a judge that writes a new marker adds it here (the account-wide ones come from the catalog).
ROOT_NO_MFA = "root:no-mfa"
ROOT_ACCESS_KEY = "root:access-key"
ROOT_SIGNED_IN = "root:signed-in-recently"
ROOT_KEY_USED = "root:key-used-recently"
ROOT_MARKERS = (ROOT_NO_MFA, ROOT_ACCESS_KEY, ROOT_SIGNED_IN, ROOT_KEY_USED)
SECURITY_CONTACT_NONE = "security-contact:none"
BUDGET_NONE = "budget:none"
ANOMALY_MONITOR_NONE = "anomaly-monitor:none"
ANOMALY_ALERT_NONE = "anomaly-alert:none"
BILLING_CONTACT_NONE = "billing-contact:none"
OPERATIONS_CONTACT_NONE = "operations-contact:none"
BACKUP_PLAN_NONE = "backup-plan:none"
BACKUP_NONE_YET = "backup:none-yet"
BACKUP_NEWEST_TOO_OLD = "backup:newest-too-old"
TRAIL_NONE_ALL_REGIONS = "trail:none-all-regions"
TRAIL_NOT_LOGGING = "trail:not-logging"
OTHER_MARKERS = (SECURITY_CONTACT_NONE, BUDGET_NONE, ANOMALY_MONITOR_NONE, ANOMALY_ALERT_NONE, BILLING_CONTACT_NONE, OPERATIONS_CONTACT_NONE, BACKUP_PLAN_NONE, BACKUP_NONE_YET, BACKUP_NEWEST_TOO_OLD, TRAIL_NONE_ALL_REGIONS, TRAIL_NOT_LOGGING)
ACCOUNT_MARKER = "account/"


def fixed_markers(catalog):
    """Every identifier the judges write that is not a name from the account."""
    markers = set(ROOT_MARKERS) | set(OTHER_MARKERS) | set(LEVEL_TWO_MARKERS)
    for check in catalog["checks"]:
        for call in check["calls"]:
            markers.update(ACCOUNT_MARKER + key for key in call.get("skip_when_all_true", {}).get("keys", []))
    return markers


def _ok():
    return Verdict("ok", [], [])


def _to_fix(identifiers):
    return Verdict("to_fix", list(identifiers), [])


def _not_applicable():
    return Verdict("not_applicable", [], [])


def _not_checked(failures, identifiers=()):
    """Not read. `identifiers` names what could not be judged, when the judge knows it (an engine the table does not hold)."""
    return Verdict("not_checked", list(identifiers), list(failures))


def _failed(answer):
    return answer["status"] == "failed"


def _missing(call_id, region=None):
    """The stand-in for an answer the evidence should hold and does not: a failed read."""
    return {"call": call_id, "region": region, "params": {}, "status": "failed", "reason": "other", "code": None}


def closed_regions(evidence, probe_id=None):
    """The enabled regions the organisation closes: where the role cannot read anything, with whatever permission.

    A region is closed when its answer to the probe (`common.probe_call`, named by `probe_id`) was refused by an
    organisation policy, whatever its other answers hold: the collector's own rule (`common.regions_closed_by_probe`, one definition for both),
    so a run collected today and an evidence file saved before the rule (EFS tagged `no_permission` there, some reads
    ok) give the same regions. A region holding no answer to the probe, or judged without one (`probe_id` None), is
    closed when every answer it holds was refused that way. A closed region is left out of the checks and the report
    names it as not read. A region where only some reads were refused that way, the probe not among them, is not
    closed: those reads stay failures, and their checks are `not_checked`."""
    by_region = collections.defaultdict(list)
    for answer in evidence["answers"]:
        if answer.get("region") in evidence["regions"]:
            by_region[answer["region"]].append(answer)
    probed = common.regions_closed_by_probe(
        [answer for answer in evidence["answers"] if probe_id is not None and answer.get("call") == probe_id],
        evidence["regions"],
    )
    return sorted(
        region
        for region, answers in by_region.items()
        if region in probed or all(common.refused_by_organisation(answer) for answer in answers)
    )


class Answers:
    """The answers of one check's calls, as its judge reads them."""

    def __init__(self, evidence, check, probe_id=None):
        self.collected_at = common.parse_time(evidence["collected_at"])
        closed = closed_regions(evidence, probe_id)
        # The regions a judge goes through: the ones that could be read. When the organisation
        # closes every region there is none, and the judge meets the refusals: a failed read, never fine.
        self.regions = [region for region in evidence["regions"] if region not in closed] or list(evidence["regions"])
        self.listed = list(evidence["regions"])  # every enabled region the account listed, closed ones included
        self.account_id = str(evidence.get("account_id", ""))
        wanted = {call["id"] for call in check["calls"]}
        self._by_call = collections.defaultdict(list)
        for answer in evidence["answers"]:
            if answer.get("call") in wanted:
                self._by_call[answer["call"]].append(answer)

    def all(self, call_id):
        return list(self._by_call[call_id])

    def one(self, call_id):
        answers = self._by_call[call_id]
        return answers[0] if answers else _missing(call_id)

    def in_region(self, call_id, region):
        for answer in self._by_call[call_id]:
            if answer.get("region") == region:
                return answer
        return _missing(call_id, region)


# ---------------------------------------------------------------- the checks


def judge_root_mfa(check, answers):
    """`ok` when the root user has MFA and no access key.

    `not_applicable` when it has no password and no access key: there is nothing to sign in with, so
    no MFA to ask for. That is an account of an organisation whose root credentials were never set
    or were removed (AWS's own rule root-account-mfa-enabled answers the same). AWS reports it in
    `AccountPasswordPresent`; an answer without that field is read as a root user with a password.
    """
    summary = answers.one("iam.account_summary")
    if _failed(summary):
        return _not_checked([summary])
    values = summary["data"]["SummaryMap"]
    has_password = values.get("AccountPasswordPresent", 1) != 0
    weak = []
    if has_password and values["AccountMFAEnabled"] != 1:
        weak.append(ROOT_NO_MFA)
    if values["AccountAccessKeysPresent"] != 0:
        weak.append(ROOT_ACCESS_KEY)
    if weak:
        return _to_fix(weak)
    return _ok() if has_password else _not_applicable()


def judge_access_keys(check, answers):
    """`to_fix`: an active access key older than the limit, or never used. Root's key is the root check's."""
    report = answers.one("iam.credential_report")
    if _failed(report):
        start = answers.one("iam.credential_report_start")
        return _not_checked([start, report] if _failed(start) else [report])
    text = base64.b64decode(report["data"]["Content"]).decode("utf-8")
    limit = answers.collected_at - datetime.timedelta(days=check["params"]["max_age_days"])
    active, weak = 0, []
    for row in csv.DictReader(io.StringIO(text)):
        if row["user"] == ROOT_ROW:
            continue
        for number in ("1", "2"):
            if row["access_key_" + number + "_active"].lower() != "true":
                continue
            active += 1
            too_old = common.parse_time(row["access_key_" + number + "_last_rotated"]) < limit
            never_used = row["access_key_" + number + "_last_used_date"] == "N/A"
            if too_old or never_used:
                weak.append(row["user"] + "/key-" + number)
    if weak:
        return _to_fix(weak)
    return _ok() if active else _not_applicable()


def judge_public_bucket(check, answers):
    """`ok` when the account's Block Public Access is fully on. Otherwise, bucket by bucket."""
    lock = answers.one("s3.account_public_access_block")
    if _failed(lock):
        return _not_checked([lock])
    settings = lock["data"]["PublicAccessBlockConfiguration"] if lock["status"] == "ok" else {}
    listing = next(call for call in check["calls"] if call["id"] == "s3.buckets")
    off = [key for key in listing["skip_when_all_true"]["keys"] if settings.get(key) is not True]
    if not off:
        return _ok()
    buckets = answers.one("s3.buckets")
    if _failed(buckets):
        return _not_checked([buckets])
    names = [bucket["Name"] for bucket in buckets["data"]["Buckets"]]
    if not names:
        return _not_applicable()
    by_bucket = {answer["params"].get("bucket"): answer for answer in answers.all("s3.bucket_policy_status")}
    public, failures = [], []
    for name in names:
        status = by_bucket.get(name, _missing("s3.bucket_policy_status"))
        if _failed(status):
            failures.append(status)
        elif status["status"] == "ok" and status["data"]["PolicyStatus"]["IsPublic"] is True:
            public.append(name)
    if public:
        return _to_fix(public)
    if failures:
        return _not_checked(failures)
    # No bucket policy is public, and the account lock that also covers access lists is not fully on.
    return _to_fix(ACCOUNT_MARKER + key for key in off)


def judge_cloudtrail_on(check, answers):
    """`ok` when one trail covers every region and is logging."""
    trails = answers.one("cloudtrail.trails")
    if _failed(trails):
        return _not_checked([trails])
    trail_list = trails["data"]["trailList"]
    everywhere = [trail for trail in trail_list if trail.get("IsMultiRegionTrail") is True]
    if not everywhere:
        return _to_fix(trail["Name"] for trail in trail_list)
    by_trail = {answer["params"].get("name"): answer for answer in answers.all("cloudtrail.trail_status")}
    switched_off, failures = [], []
    for trail in everywhere:
        status = by_trail.get(trail["TrailARN"], _missing("cloudtrail.trail_status"))
        if _failed(status):
            failures.append(status)
        elif status["data"]["IsLogging"] is True:
            return _ok()
        else:
            switched_off.append(trail["Name"])
    return _not_checked(failures) if failures else _to_fix(switched_off)


def judge_backups_present(check, answers):
    """`to_fix`: a database with automated backups off that AWS Backup does not protect either.

    A cluster's member instances are judged through their cluster, a read replica through its source.
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        instances = answers.in_region("rds.db_instances", region)
        clusters = answers.in_region("rds.db_clusters", region)
        databases = []
        if _failed(instances):
            failures.append(instances)
        else:
            for item in instances["data"]["DBInstances"]:
                if item.get("DBClusterIdentifier") or item.get("ReadReplicaSourceDBInstanceIdentifier"):
                    continue
                if item.get("ReadReplicaSourceDBClusterIdentifier"):
                    continue
                databases.append((item["DBInstanceIdentifier"], item["DBInstanceArn"], item["BackupRetentionPeriod"]))
        if _failed(clusters):
            failures.append(clusters)
        else:
            for item in clusters["data"]["DBClusters"]:
                databases.append((item["DBClusterIdentifier"], item["DBClusterArn"], item["BackupRetentionPeriod"]))
        found += len(databases)
        without = [database for database in databases if not database[2] > 0]
        if not without:
            continue
        protected = answers.in_region("backup.protected_resources", region)
        if _failed(protected):
            failures.append(protected)
            continue
        arns = {resource["ResourceArn"] for resource in protected["data"]["Results"]}
        weak.extend((region or "") + "/" + name for name, arn, _ in without if arn not in arns)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def _credential_rows(answers):
    """The credential report's rows, or (None, the failed reads) when it could not be read."""
    report = answers.one("iam.credential_report")
    if _failed(report):
        start = answers.one("iam.credential_report_start")
        return None, ([start, report] if _failed(start) else [report])
    text = base64.b64decode(report["data"]["Content"]).decode("utf-8")
    return list(csv.DictReader(io.StringIO(text))), []


def _true(value):
    """A credential report flag: AWS's guide writes TRUE, the reports seen in the wild true."""
    return str(value).strip().lower() == "true"


def judge_console_mfa(check, answers):
    """`to_fix`: an IAM user with a console password and no MFA. Root is the root check's."""
    rows, failures = _credential_rows(answers)
    if rows is None:
        return _not_checked(failures)
    with_password = [row for row in rows if row["user"] != ROOT_ROW and _true(row["password_enabled"])]
    weak = [row["user"] for row in with_password if not _true(row["mfa_active"])]
    if weak:
        return _to_fix(weak)
    return _ok() if with_password else _not_applicable()


def judge_administrators(check, answers):
    """`to_fix`: more IAM users hold AWS's AdministratorAccess than `max_admins`, or one is a robot.

    A user holds it directly or through a group. A robot is a user with an active access key and
    no console password. Roles and home-made policies are not counted (the catalog text says so).
    """
    entities = answers.one("iam.admin_entities")
    if _failed(entities):
        return _not_checked([entities])
    admins = {user["UserName"] for user in entities["data"]["PolicyUsers"]}
    by_group = {answer["params"].get("group-name"): answer for answer in answers.all("iam.admin_group")}
    failures = []
    for group in entities["data"]["PolicyGroups"]:
        members = by_group.get(group["GroupName"], _missing("iam.admin_group"))
        if _failed(members):
            failures.append(members)
        else:
            admins.update(user["UserName"] for user in members["data"]["Users"])
    rows, report_failures = _credential_rows(answers)
    weak = []
    if rows is None:
        failures.extend(report_failures)
    else:
        by_user = {row["user"]: row for row in rows}
        for name in admins:
            row = by_user.get(name)
            if row is None or _true(row["password_enabled"]):
                continue
            if _true(row["access_key_1_active"]) or _true(row["access_key_2_active"]):
                weak.append(name + "/key-only")
    if len(admins) > check["params"]["max_admins"]:
        weak.extend(admins)
    if weak:
        return _to_fix(weak)
    return _not_checked(failures) if failures else _ok()


def _recent(value, since):
    """True when a credential report date is on or after `since`; N/A and no_information are not dates."""
    try:
        return common.parse_time(value) >= since
    except ValueError:
        return False


def judge_root_not_used(check, answers):
    """`to_fix`: the root user signed in, or its access key was used, in the last `recent_days` days."""
    rows, failures = _credential_rows(answers)
    if rows is None:
        return _not_checked(failures)
    root = next((row for row in rows if row["user"] == ROOT_ROW), None)
    if root is None:  # every report holds the root row: one without it is a shape the judge does not know
        return _not_checked([_missing("iam.credential_report")])
    since = answers.collected_at - datetime.timedelta(days=check["params"]["recent_days"])
    weak = []
    if _recent(root["password_last_used"], since):
        weak.append(ROOT_SIGNED_IN)
    if any(_recent(root["access_key_" + number + "_last_used_date"], since) for number in ("1", "2")):
        weak.append(ROOT_KEY_USED)
    return _to_fix(weak) if weak else _ok()


_OPEN_TO_ALL = ("0.0.0.0/0", "::/0")
_PORT_PROTOCOLS = ("tcp", "udp", "6", "17")
_ALL_PROTOCOLS = ("-1", "all")


def judge_open_ports(check, answers):
    """`to_fix`: an inbound rule from any address (IPv4 or IPv6) to a listed port, or to every port.

    Every security group counts, attached or not. Named `<group id>/<port>` or `<group id>/all`.
    """
    ports = check["params"]["ports"]
    weak, failures = [], []
    for region in answers.regions or [None]:
        rules = answers.in_region("ec2.security_group_rules", region)
        if _failed(rules):
            failures.append(rules)
            continue
        for rule in rules["data"]["SecurityGroupRules"]:
            if rule["IsEgress"] is not False:
                continue
            if rule.get("CidrIpv4") not in _OPEN_TO_ALL and rule.get("CidrIpv6") not in _OPEN_TO_ALL:
                continue
            protocol = str(rule["IpProtocol"]).lower()
            if protocol in _ALL_PROTOCOLS:
                weak.append(rule["GroupId"] + "/all")
            elif protocol in _PORT_PROTOCOLS:
                low, high = rule["FromPort"], rule["ToPort"]
                weak.extend(rule["GroupId"] + "/" + str(port) for port in ports if low <= port <= high)
    if weak:
        return _to_fix(weak)
    return _not_checked(failures) if failures else _ok()


def judge_public_database(check, answers):
    """`to_fix`: a database instance with `PubliclyAccessible` on. Named `<region>/<identifier>`."""
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        instances = answers.in_region("rds.db_instances", region)
        if _failed(instances):
            failures.append(instances)
            continue
        for item in instances["data"]["DBInstances"]:
            found += 1
            if item["PubliclyAccessible"] is True:
                weak.append((region or "") + "/" + item["DBInstanceIdentifier"])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


# A region where a service is off is written "<region>/<what>": the region alone is printed in the
# report's header too, so a bare region name would be a name the copy to share must code and cannot.
GUARDDUTY_OFF = "guardduty-off"
FINDINGS_NOT_SENT = "findings-not-sent"
SENT_TO_ADMIN = "sent-to-administrator"


def _region_of(answer, region):
    return answer.get("region") == region


def judge_guardduty_on(check, answers):
    """`to_fix`: an enabled region with no GuardDuty detector switched on, named "<region>/guardduty-off"."""
    off, failures = [], []
    for region in answers.regions or [None]:
        listing = answers.in_region("guardduty.detectors", region)
        if _failed(listing):
            failures.append(listing)
            continue
        details = {
            answer["params"].get("detector-id"): answer
            for answer in answers.all("guardduty.detector")
            if _region_of(answer, region)
        }
        statuses, missing = [], []
        for detector in listing["data"]["DetectorIds"]:
            detail = details.get(detector, _missing("guardduty.detector", region))
            if _failed(detail):
                missing.append(detail)
            elif detail["status"] == "ok":
                statuses.append(detail["data"]["Status"])
        if "ENABLED" in statuses:
            continue
        if missing:
            failures.extend(missing)
        else:
            off.append((region or "") + "/" + GUARDDUTY_OFF)
    if off:
        return _to_fix(off)
    return _not_checked(failures) if failures else _ok()


def _administrator_of(answers, region):
    """What a region's GuardDuty detectors say about an administrator account: (enabled, failures).

    `enabled` is True when a detector's administrator has a relationship status of exactly `Enabled`. A
    status other than that, an answer with no administrator in it (the account is the administrator, or
    stands alone) and a region with no detector do not count. A read that failed is a failure, unless another
    detector of the region already says `Enabled`: the status is then known. Only the status is read, never
    the administrator's account.
    """
    listing = answers.in_region("guardduty.detectors", region)
    if _failed(listing):
        return False, [listing]
    by_detector = {
        answer["params"].get("detector-id"): answer
        for answer in answers.all("guardduty.administrator")
        if _region_of(answer, region)
    }
    enabled, failures = False, []
    for detector in listing["data"]["DetectorIds"]:
        found = by_detector.get(detector, _missing("guardduty.administrator", region))
        if _failed(found):
            failures.append(found)
        elif found["status"] == "ok" and found["data"].get("Administrator", {}).get("RelationshipStatus") == "Enabled":
            enabled = True
    return enabled, ([] if enabled else failures)


def judge_guardduty_routed(check, answers):
    """`to_fix`: an enabled region where no enabled rule of the default event bus sends GuardDuty findings to a
    target, named "<region>/findings-not-sent".

    A rule counts when its event pattern, read as JSON, names aws.guardduty as its source (the
    filter the catalog gives the targets call), its state is enabled, and it has a target.

    A region with no such rule whose GuardDuty detector has an administrator account with an enabled
    relationship (a member account of an organisation) sends its findings there too, and the rule that
    routes them is in that other account, which this check does not see. That region is not
    `to_fix` and never fine: it is named "<region>/sent-to-administrator" and the row is `not_checked`
    with the reason `administrator`. A `to_fix` region wins over it in the same row, and so does a read that failed.

    A region with no such rule and no GuardDuty detector (GuardDuty is off there) has no finding to send: it is
    not asked for a rule. It is named "<region>/guardduty-off" and, alone, makes the row `not_checked` with the
    reason service_off, never fine; SL-NOTICE-002 is the row that says to turn GuardDuty on. Every other case wins
    over it: a region with GuardDuty on and no rule, then a read that failed, then the administrator case. A region whose rule routes the
    findings stays fine with or without a detector.
    """
    targets_call = next(call for call in check["calls"] if call["id"] == "events.rule_targets")
    where = targets_call["for_each"]["where"]
    silent, administrated, failures, off, off_failures = [], [], [], [], []
    for region in answers.regions or [None]:
        rules = answers.in_region("events.rules", region)
        if _failed(rules):
            failures.append(rules)
            continue
        by_rule = {
            answer["params"].get("rule"): answer
            for answer in answers.all("events.rule_targets")
            if _region_of(answer, region)
        }
        routed, missing = False, []
        for rule in rules["data"]["Rules"]:
            if not common.where_matches(rule, where) or not str(rule.get("State", "")).startswith("ENABLED"):
                continue
            targets = by_rule.get(rule["Name"], _missing("events.rule_targets", region))
            if _failed(targets):
                missing.append(targets)
            elif targets["status"] == "ok" and targets["data"]["Targets"]:
                routed = True
        if routed:
            continue
        if missing:
            failures.extend(missing)
            continue
        listing = answers.in_region("guardduty.detectors", region)
        if not _failed(listing) and not listing["data"]["DetectorIds"]:
            # No detector, so no administrator to ask either: the read the region would need is not made.
            off.append((region or "") + "/" + GUARDDUTY_OFF)
            off_failures.append(_off("guardduty.administrator", region))
            continue
        enabled, unread = _administrator_of(answers, region)
        if enabled:
            administrated.append((region or "") + "/" + SENT_TO_ADMIN)
        elif unread:
            failures.extend(unread)
        else:
            silent.append((region or "") + "/" + FINDINGS_NOT_SENT)
    if silent:
        return _to_fix(silent)
    if failures:
        return _not_checked(failures, off)
    if administrated:
        return _not_checked([_unjudged("administrator")], sorted(administrated + off))
    return _not_checked(off_failures, off) if off else _ok()


def judge_security_contact(check, answers):
    """`ok` when the account has a security contact. Only its existence is read, never who it is."""
    contact = answers.one("account.security_contact")
    if _failed(contact):
        return _not_checked([contact])
    if contact["status"] == "ok" and contact["data"]["AlternateContact"]["AlternateContactType"] == "SECURITY":
        return _ok()
    return _to_fix([SECURITY_CONTACT_NONE])


def judge_dynamodb_pitr(check, answers):
    """`to_fix`: a DynamoDB table with point in time recovery off. A table gone between the two reads is left out."""
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        tables = answers.in_region("dynamodb.tables", region)
        if _failed(tables):
            failures.append(tables)
            continue
        by_table = {
            answer["params"].get("table-name"): answer
            for answer in answers.all("dynamodb.continuous_backups")
            if _region_of(answer, region)
        }
        for name in tables["data"]["TableNames"]:
            backups = by_table.get(name, _missing("dynamodb.continuous_backups", region))
            if _failed(backups):
                failures.append(backups)
                continue
            if backups["status"] != "ok":
                continue
            found += 1
            description = backups["data"]["ContinuousBackupsDescription"]
            recovery = description.get("PointInTimeRecoveryDescription") or {}
            if recovery.get("PointInTimeRecoveryStatus") != "ENABLED":
                weak.append((region or "") + "/" + name)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


# Each RDS snapshot list: (list call, list key, id key, attribute call, its param, result key, attributes key).
_RDS_SNAPSHOTS = (
    ("rds.manual_db_snapshots", "DBSnapshots", "DBSnapshotIdentifier", "rds.db_snapshot_attributes",
     "db-snapshot-identifier", "DBSnapshotAttributesResult", "DBSnapshotAttributes"),
    ("rds.manual_cluster_snapshots", "DBClusterSnapshots", "DBClusterSnapshotIdentifier", "rds.cluster_snapshot_attributes",
     "db-cluster-snapshot-identifier", "DBClusterSnapshotAttributesResult", "DBClusterSnapshotAttributes"),
)
# The EC2 reads ask AWS for the public ones only (`all`): whatever they list is public.
_EC2_PUBLIC = (("ec2.public_snapshots", "Snapshots", "SnapshotId"), ("ec2.public_images", "Images", "ImageId"))


def judge_public_copies(check, answers):
    """`to_fix`: an EBS snapshot, an AMI or an RDS manual snapshot of the account that anyone can use.

    An RDS snapshot is public when its `restore` attribute holds `all`. Named `<region>/<identifier>`.
    """
    weak, failures = [], []
    for region in answers.regions or [None]:
        prefix = (region or "") + "/"
        for call_id, list_key, id_key in _EC2_PUBLIC:
            listing = answers.in_region(call_id, region)
            if _failed(listing):
                failures.append(listing)
            else:
                weak.extend(prefix + item[id_key] for item in listing["data"][list_key])
        for call_id, list_key, id_key, attributes_id, param, result_key, attributes_key in _RDS_SNAPSHOTS:
            listing = answers.in_region(call_id, region)
            if _failed(listing):
                failures.append(listing)
                continue
            by_name = {answer["params"].get(param): answer for answer in answers.all(attributes_id) if answer["region"] == region}
            for item in listing["data"][list_key]:
                attributes = by_name.get(item[id_key], _missing(attributes_id, region))
                if _failed(attributes):
                    failures.append(attributes)
                    continue
                for attribute in attributes["data"][result_key][attributes_key]:
                    if attribute["AttributeName"] == "restore" and "all" in attribute["AttributeValues"]:
                        weak.append(prefix + item[id_key])
    if weak:
        return _to_fix(weak)
    return _not_checked(failures) if failures else _ok()


def _record_types_only(expression):
    """Whether every condition of a kept filter expression is on the record type (credits, refunds, taxes...).

    The collector keeps the names of dimensions only, so a tag, a cost category or a nesting it does not follow
    is an empty expression here: a real filter, never a record type. So is the `true` of an older evidence file."""
    if not isinstance(expression, dict) or not expression:
        return False
    for operator, inner in expression.items():
        if operator == "Dimensions":
            only = inner.get("Key") == "RECORD_TYPE"
        elif operator == "Not":
            only = _record_types_only(inner)
        else:  # And, Or: a list of expressions
            only = bool(inner) and all(_record_types_only(item) for item in inner)
        if not only:
            return False
    return True


BILLED_METRICS = ("BlendedCost", "UnblendedCost", "AmortizedCost", "NetUnblendedCost", "NetAmortizedCost")
AI_METRICS = ("PublicOnDemandCost", "EstimatedContractedCost")  # AI cost budgets only: AWS refuses them without an AI service filter


def _whole_bill(budget):
    """True, False, or None when the description does not say: a cost budget on the primary billing view, with no filter, on a billed cost.

    The collector keeps a budget's type, its metric, its billing view, the kind of principal it counts, whether its
    limit is per principal, the key names of its `CostFilters` and the dimension names of its `FilterExpression`,
    never a value or an amount. An AI cost budget, for accounts or per principal, counts the usage of a few AI
    services only. A budget limited to a service, a region, an account, a tag or a cost category watches part of
    the bill only. A custom billing view may hold part of the bill, and a filter on record types may leave out more
    than credits and refunds: neither says. AWS leaves `BillingViewArn` out of a budget made without one, which is
    on the primary view. A metric this check does not know does not say what it follows; no metric at all is AWS's
    older answer, a billed cost."""
    if budget is None or "BudgetType" not in budget:
        return None
    if budget["BudgetType"] != "COST" or budget.get("CostFilters"):
        return False
    metrics = budget.get("Metrics") or []
    if budget.get("SpendAttributions") or budget.get("BudgetLimitDimensions") or any(metric in AI_METRICS for metric in metrics):
        return False
    if "FilterExpression" in budget and not _record_types_only(budget["FilterExpression"]):
        return False
    if "FilterExpression" in budget or not budget.get("BillingViewArn", ":billingview/primary").endswith(":billingview/primary"):
        return None
    if any(metric not in BILLED_METRICS for metric in metrics):
        return None
    return True


def judge_budget_alert(check, answers):
    """`ok` when a cost budget on the whole bill has an alert on actual spend. No amount is read.

    The alerts say which budget alerts on actual spend; the budgets say what each one counts. `ok` only
    when one of them is positively a whole-bill cost budget; an alerting budget the description does not
    cover, or whose billing view, record types or metric leave the question open, leaves the row unread, never fine."""
    listing = answers.one("budgets.notifications")
    described = answers.one("budgets.budgets")
    failed = [answer for answer in (listing, described) if _failed(answer)]
    if failed:
        return _not_checked(failed)
    budgets = listing["data"].get("BudgetNotificationsForAccount", []) if listing["status"] == "ok" else []
    by_name = {budget["BudgetName"]: budget for budget in described["data"].get("Budgets", [])} if described["status"] == "ok" else {}
    undescribed, unclear = [], []
    for budget in budgets:
        if any(notification["NotificationType"] == "ACTUAL" for notification in budget.get("Notifications", [])):
            description = by_name.get(budget["BudgetName"])
            whole = _whole_bill(description)
            if whole:
                return _ok()
            if whole is None:
                described_well = description is not None and "BudgetType" in description
                (unclear if described_well else undescribed).append(budget["BudgetName"])
    if undescribed:  # a failed read comes first, and names no budget
        return _not_checked([_missing("budgets.budgets")])
    if unclear:
        return _not_checked([_unjudged("budget_scope")], unclear)
    return _to_fix([budget["BudgetName"] for budget in budgets] or [BUDGET_NONE])


def judge_cost_anomaly_alert(check, answers):
    """`ok` when a cost anomaly monitor has an alert subscription with a subscriber who has not declined."""
    monitors = answers.one("ce.anomaly_monitors")
    subscriptions = answers.one("ce.anomaly_subscriptions")
    failed = [answer for answer in (monitors, subscriptions) if _failed(answer)]
    if failed:
        return _not_checked(failed)
    arns = {monitor["MonitorArn"] for monitor in monitors["data"].get("AnomalyMonitors", [])}
    if not arns:
        return _to_fix([ANOMALY_MONITOR_NONE])
    for subscription in subscriptions["data"].get("AnomalySubscriptions", []):
        listened = any(subscriber.get("Status") != "DECLINED" for subscriber in subscription.get("Subscribers", []))
        if listened and arns & set(subscription.get("MonitorArnList", [])):
            return _ok()
    return _to_fix([ANOMALY_ALERT_NONE])


# ---------------------------------------------------------------- the level 1 additions of catalog 0.3.0

ACCESS_ANALYZER_OFF = "access-analyzer-off"
EBS_ENCRYPTION_OFF = "ebs-encryption-off"
# The analyzers that look for access from outside the account or the organisation. The ones for
# unused or internal access answer another question.
_EXTERNAL_ANALYZERS = ("ACCOUNT", "ORGANIZATION")


def _off(call_id, region):
    """The stand-in for a read that was not made because the service it reads is off in the region."""
    return {"call": call_id, "region": region, "params": {}, "status": "failed", "reason": "service_off", "code": None}


def judge_access_analyzer_on(check, answers):
    """`to_fix`: an enabled region with no active external access analyzer, named "<region>/access-analyzer-off".

    An analyzer an organisation runs from another account is not listed here: the catalog text says so.
    """
    off, failures = [], []
    for region in answers.regions or [None]:
        listing = answers.in_region("accessanalyzer.analyzers", region)
        if _failed(listing):
            failures.append(listing)
            continue
        analyzers = listing["data"]["analyzers"]
        if not any(item["type"] in _EXTERNAL_ANALYZERS and item["status"] == "ACTIVE" for item in analyzers):
            off.append((region or "") + "/" + ACCESS_ANALYZER_OFF)
    if off:
        return _to_fix(off)
    return _not_checked(failures) if failures else _ok()


def _last_served(row, used, made):
    """When a password or a key last served, or when it was set if it never did.

    N/A and no_information are not dates: the day the user was created is the last resort. A row
    that dates none of the three is a shape the judge does not know.
    """
    for field in (used, made, "user_creation_time"):
        try:
            return common.parse_time(row[field])
        except ValueError:
            continue
    raise ValueError("a credential with no date")


def judge_idle_credentials(check, answers):
    """`to_fix`: an IAM user's enabled password or active key that has not served for `idle_days` days.

    Named `<user>/password` or `<user>/key-<n>`. Root is the root checks'.
    """
    rows, failures = _credential_rows(answers)
    if rows is None:
        return _not_checked(failures)
    limit = answers.collected_at - datetime.timedelta(days=check["params"]["idle_days"])
    live, idle = 0, []
    for row in rows:
        if row["user"] == ROOT_ROW:
            continue
        if _true(row["password_enabled"]):
            live += 1
            if _last_served(row, "password_last_used", "password_last_changed") < limit:
                idle.append(row["user"] + "/password")
        for number in ("1", "2"):
            key = "access_key_" + number
            if _true(row[key + "_active"]):
                live += 1
                if _last_served(row, key + "_last_used_date", key + "_last_rotated") < limit:
                    idle.append(row["user"] + "/key-" + number)
    if idle:
        return _to_fix(idle)
    return _ok() if live else _not_applicable()


_INSTANCE_GONE = ("terminated", "shutting-down")


def judge_metadata_token_required(check, answers):
    """`to_fix`: an EC2 instance whose metadata service is on and does not require a session token.

    Named `<region>/<instance id>`. An instance being terminated is left out.
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        listing = answers.in_region("ec2.instances", region)
        if _failed(listing):
            failures.append(listing)
            continue
        for reservation in listing["data"]["Reservations"]:
            for instance in reservation["Instances"]:
                if instance["State"]["Name"] in _INSTANCE_GONE:
                    continue
                found += 1
                options = instance["MetadataOptions"]
                if options["HttpEndpoint"] != "disabled" and options["HttpTokens"] != "required":
                    weak.append((region or "") + "/" + instance["InstanceId"])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def judge_ebs_encryption_by_default(check, answers):
    """`to_fix`: an enabled region where new EBS volumes are not encrypted by default, named "<region>/ebs-encryption-off"."""
    off, failures = [], []
    for region in answers.regions or [None]:
        setting = answers.in_region("ec2.ebs_encryption_by_default", region)
        if _failed(setting):
            failures.append(setting)
        elif setting["data"]["EbsEncryptionByDefault"] is not True:
            off.append((region or "") + "/" + EBS_ENCRYPTION_OFF)
    if off:
        return _to_fix(off)
    return _not_checked(failures) if failures else _ok()


# The condition keys that pin who may use a resource, and the operators that compare them to a value.
_PINNING_KEYS = (
    "aws:sourceowner", "aws:sourceaccount", "aws:sourcearn", "aws:principalaccount", "aws:principalarn",
    "aws:principalorgid", "aws:sourcevpc", "aws:sourcevpce",
)
_PINNING_OPERATORS = ("stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike")
_NOT_FIXED = ("*", "?", "${")


def _everyone(principal):
    """True when a statement's principal is every AWS identity: "*", or "*" as its AWS value."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        named = principal.get("AWS", [])
        return "*" in ([named] if isinstance(named, str) else named)
    return False


def _pinned(condition):
    """True when a condition limits the statement to a fixed account, organisation, resource or network.

    One pinning key under a comparing operator, whose every value is a fixed text: no wildcard, no
    policy variable. A statement with any other condition counts as open.
    """
    for operator, tests in (condition or {}).items():
        if operator.lower() not in _PINNING_OPERATORS:
            continue
        for key, values in tests.items():
            values = values if isinstance(values, list) else [values]
            fixed = values and all(isinstance(value, str) and not any(mark in value for mark in _NOT_FIXED) for value in values)
            if key.lower() in _PINNING_KEYS and fixed:
                return True
    return False


def open_to_everyone(policy_text):
    """True when an access policy, as the JSON text AWS returns, has a statement that allows everyone."""
    statements = json.loads(policy_text)["Statement"]
    for statement in [statements] if isinstance(statements, dict) else statements:
        if statement["Effect"] != "Allow":
            continue
        if ("NotPrincipal" in statement or _everyone(statement["Principal"])) and not _pinned(statement.get("Condition")):
            return True
    return False


def _queue_urls(data):
    # AWS answers with no list at all when a region holds no queue.
    return data.get("QueueUrls", [])


def _topic_arns(data):
    return [topic["TopicArn"] for topic in data["Topics"]]


# Each kind of messaging resource: (list call, how to read its addresses, policy call, its param,
# the word in the identifier, the separator before the name in an address).
_MESSAGING = (
    ("sqs.queues", _queue_urls, "sqs.queue_policy", "queue-url", "queue", "/"),
    ("sns.topics", _topic_arns, "sns.topic_policy", "topic-arn", "topic", ":"),
)


def judge_public_queues_topics(check, answers):
    """`to_fix`: an SQS queue or an SNS topic whose access policy allows everyone.

    Named `<region>/queue/<name>` or `<region>/topic/<name>`. A queue or a topic with no policy
    is its owner's only. One gone between the two reads is left out.
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        for list_id, addresses, policy_id, param, word, separator in _MESSAGING:
            listing = answers.in_region(list_id, region)
            if _failed(listing):
                failures.append(listing)
                continue
            by_address = {answer["params"].get(param): answer for answer in answers.all(policy_id) if _region_of(answer, region)}
            for address in addresses(listing["data"]):
                policy = by_address.get(address, _missing(policy_id, region))
                if _failed(policy):
                    failures.append(policy)
                    continue
                if policy["status"] != "ok":
                    continue
                found += 1
                text = policy["data"].get("Attributes", {}).get("Policy")
                if text and open_to_everyone(text):
                    weak.append((region or "") + "/" + word + "/" + address.rsplit(separator, 1)[-1])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def judge_guardduty_findings(check, answers):
    """`to_fix`: a GuardDuty finding of high or critical severity that nobody archived, named `<region>/<finding id>`.

    The severity floor and "not archived" are the filter the catalog gives the call: whatever it
    lists counts. A region with no detector has no finding to list: the row is `not_checked`, never
    fine, and names it "<region>/guardduty-off" (the name SL-NOTICE-002 gives it). When GuardDuty
    answered with no open finding in at least one region, the reason is `no_detector`: the
    service is on and clean there, and only the regions named have no detector. When no region has a
    detector, the reason stays service_off. A finding wins over both, and a read that failed wins over
    a region with no detector: the row then names no region, as the failure is not theirs.
    """
    weak, failures, off, clean = [], [], [], False
    for region in answers.regions or [None]:
        listing = answers.in_region("guardduty.detectors", region)
        if _failed(listing):
            failures.append(listing)
            continue
        detectors = listing["data"]["DetectorIds"]
        if not detectors:
            off.append(region)
            continue
        by_detector = {
            answer["params"].get("detector-id"): answer
            for answer in answers.all("guardduty.open_findings")
            if _region_of(answer, region)
        }
        for detector in detectors:
            findings = by_detector.get(detector, _missing("guardduty.open_findings", region))
            if _failed(findings):
                failures.append(findings)
            else:
                clean = True
                weak.extend((region or "") + "/" + finding for finding in findings["data"]["FindingIds"])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures + [_off("guardduty.open_findings", region) for region in off])
    named = [(region or "") + "/" + GUARDDUTY_OFF for region in off]
    if off and clean:
        return _not_checked([_unjudged("no_detector")], named)
    if off:
        return _not_checked([_off("guardduty.open_findings", region) for region in off], named)
    return _ok()


# ---------------------------------------------------------------- recovery, end of support and contacts (catalog 0.4.0)

# Each alternate contact the check reads: (call, the type AWS answers with, the marker when there is none).
_CONTACTS = (
    ("account.billing_contact", "BILLING", BILLING_CONTACT_NONE),
    ("account.operations_contact", "OPERATIONS", OPERATIONS_CONTACT_NONE),
)


def judge_billing_operations_contacts(check, answers):
    """`ok` when the account has a billing contact and an operations contact. Only their existence is read."""
    missing, failures = [], []
    for call_id, kind, marker in _CONTACTS:
        contact = answers.one(call_id)
        if _failed(contact):
            failures.append(contact)
        elif contact["status"] != "ok" or contact["data"]["AlternateContact"]["AlternateContactType"] != kind:
            missing.append(marker)
    if missing:
        return _to_fix(missing)
    return _not_checked(failures) if failures else _ok()


def _databases(answers, region, failures):
    """The databases of a region, each once, as the answers hold them: (name, the instance or cluster as read).

    A cluster's member instances are judged through their cluster, a read replica through its source.
    A list that could not be read goes to `failures`.
    """
    found = []
    instances = answers.in_region("rds.db_instances", region)
    if _failed(instances):
        failures.append(instances)
    else:
        for item in instances["data"]["DBInstances"]:
            if item.get("DBClusterIdentifier") or item.get("ReadReplicaSourceDBInstanceIdentifier"):
                continue
            if item.get("ReadReplicaSourceDBClusterIdentifier"):
                continue
            found.append((item["DBInstanceIdentifier"], item))
    clusters = answers.in_region("rds.db_clusters", region)
    if _failed(clusters):
        failures.append(clusters)
    else:
        found.extend((item["DBClusterIdentifier"], item) for item in clusters["data"]["DBClusters"])
    return found


def _databases_with(answers, field):
    """`to_fix`: a database whose `field` is not on, named `<region>/<identifier>`."""
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        for name, item in _databases(answers, region, failures):
            found += 1
            if item[field] is not True:
                weak.append((region or "") + "/" + name)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def judge_database_deletion_protection(check, answers):
    """`to_fix`: a database instance or cluster with deletion protection off."""
    return _databases_with(answers, "DeletionProtection")


def _protected(answers, region, failures):
    """What AWS Backup has backed up in a region, or None (and the failed read in `failures`)."""
    listing = answers.in_region("backup.protected_resources", region)
    if _failed(listing):
        failures.append(listing)
        return None
    return listing["data"]["Results"]


def judge_backup_plan(check, answers):
    """`ok` when a region has a backup plan and AWS Backup holds a backup of at least one resource.

    `to_fix`: no plan while the account holds a database, a table or a backup; or a plan that has
    backed up nothing. `not_applicable`: no plan, no backup, no database and no table.
    """
    plans, backups, data, plan_failures, backup_failures, data_failures = 0, 0, 0, [], [], []
    for region in answers.regions or [None]:
        listing = answers.in_region("backup.plans", region)
        if _failed(listing):
            plan_failures.append(listing)
        else:
            plans += len(listing["data"]["BackupPlansList"])
        backups += len(_protected(answers, region, backup_failures) or [])
        data += len(_databases(answers, region, data_failures))
        tables = answers.in_region("dynamodb.tables", region)
        if _failed(tables):
            data_failures.append(tables)
        else:
            data += len(tables["data"]["TableNames"])
    if plans and backups:
        return _ok()
    if plans:
        return _not_checked(backup_failures) if backup_failures else _to_fix([BACKUP_NONE_YET])
    if plan_failures:  # a plan may live in the region that was not read
        return _not_checked(plan_failures)
    if backups or data:
        return _to_fix([BACKUP_PLAN_NONE])
    unread = backup_failures + data_failures
    return _not_checked(unread) if unread else _not_applicable()


def _moment(value):
    """A date as the AWS CLI writes it: a text (2026-11-20T02:00:00+00:00), or the seconds since 1970 AWS sent (version 1's default)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    return common.parse_time(value)


def judge_backup_recent(check, answers):
    """`ok` when the newest backup AWS Backup holds, over every region, is at most `recent_days` old."""
    limit = answers.collected_at - datetime.timedelta(days=check["params"]["recent_days"])
    newest, failures = None, []
    for region in answers.regions or [None]:
        for resource in _protected(answers, region, failures) or []:
            when = _moment(resource["LastBackupTime"])
            newest = when if newest is None or when > newest else newest
    if newest is not None and newest >= limit:
        return _ok()
    if failures:  # the region that was not read may hold a newer one
        return _not_checked(failures)
    return _to_fix([BACKUP_NEWEST_TOO_OLD]) if newest is not None else _not_applicable()


_AIR_GAPPED = "LOGICALLY_AIR_GAPPED_BACKUP_VAULT"


def _vault_place(arn):
    """(region, account, name) of a backup vault ARN: arn:aws:backup:<region>:<account>:backup-vault:<name>."""
    parts = str(arn).split(":", 6)
    if len(parts) != 7 or parts[5] != "backup-vault":
        raise ValueError("not a backup vault ARN")
    return parts[3], parts[4], parts[6]


def judge_backups_locked_or_copied(check, answers):
    """`to_fix`: a vault that holds backups, is not locked, and whose backups no plan copies elsewhere.

    A vault passes when it is locked, is logically air-gapped, has a plan rule that stores into it and
    copies to a vault in another region or account, or is the destination of such a copy from another
    region. Named `<region>/<vault name>`.
    """
    vaults, copies, failures, vaults_unread, plans_unread = [], [], [], False, False
    for region in answers.regions or [None]:
        listing = answers.in_region("backup.vaults", region)
        if _failed(listing):
            failures.append(listing)
            vaults_unread = True
        else:
            vaults.extend((region, vault) for vault in listing["data"]["BackupVaultList"] if vault["NumberOfRecoveryPoints"] > 0)
        plans = answers.in_region("backup.plans", region)
        if _failed(plans):
            failures.append(plans)
            plans_unread = True
            continue
        details = {
            answer["params"].get("backup-plan-id"): answer for answer in answers.all("backup.plan") if _region_of(answer, region)
        }
        for plan in plans["data"]["BackupPlansList"]:
            detail = details.get(plan["BackupPlanId"], _missing("backup.plan", region))
            if _failed(detail):
                failures.append(detail)
                plans_unread = True
                continue
            if detail["status"] != "ok":  # the plan went away between the two reads
                continue
            for rule in detail["data"]["BackupPlan"]["Rules"]:
                for action in rule.get("CopyActions", []):
                    # (where the rule stores, where it copies to)
                    copies.append(((region, rule["TargetBackupVaultName"]), _vault_place(action["DestinationBackupVaultArn"])))
    weak, unsure = [], []
    for region, vault in vaults:
        _, account, name = _vault_place(vault["BackupVaultArn"])
        if vault.get("Locked") is True or vault.get("VaultType") == _AIR_GAPPED:
            continue
        sends = any(source == (region, name) and target[:2] != (region, account) for source, target in copies)
        receives = any(target == (region, account, name) and source[0] != region for source, target in copies)
        if not (sends or receives):
            # With a plan unread, a copy rule may exist that was not seen: the vault is not judged.
            (unsure if plans_unread else weak).append((region or "") + "/" + name)
    if weak:
        return _to_fix(weak)
    if vaults_unread or unsure:
        return _not_checked(failures)
    return _ok() if vaults else _not_applicable()


def judge_bucket_versioning(check, answers):
    """`to_fix`: a bucket whose versioning is not enabled (never set, or suspended). Only the setting is read."""
    buckets = answers.one("s3.all_buckets")
    if _failed(buckets):
        return _not_checked([buckets])
    names = [bucket["Name"] for bucket in buckets["data"]["Buckets"]]
    by_bucket = {answer["params"].get("bucket"): answer for answer in answers.all("s3.bucket_versioning")}
    weak, failures, found = [], [], 0
    for name in names:
        setting = by_bucket.get(name, _missing("s3.bucket_versioning"))
        if _failed(setting):
            failures.append(setting)
            continue
        if setting["status"] != "ok":  # the bucket went away between the two reads
            continue
        found += 1
        if setting["data"].get("Status") != "Enabled":
            weak.append(name)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


# ---------------------------------------------------------------- end of standard support, against the dated table


def _unjudged(reason):
    """The stand-in for something the judge could not decide though every read answered: no call is named."""
    return {"call": None, "region": None, "params": {}, "status": "failed", "reason": reason, "code": None}


# RDS names an engine by its edition; AWS dates the release, whatever the edition. Exact names only: RDS
# Custom has its own support terms and stays out of the table. AWS ends RDS Custom for Oracle as a
# service on the check's `custom_oracle_shutdown`, whatever the version: its engines (RDS_CUSTOM_ORACLE) are put
# aside before the table is asked, never fine, with their own reason. AWS dates no version of RDS Custom for SQL
# Server (custom-sqlserver-ee, -se, -web, read 2026-12-21): they stay absent, so not_in_table, never fine.
RDS_CUSTOM_ORACLE = ("custom-oracle-ee", "custom-oracle-ee-cdb", "custom-oracle-se2", "custom-oracle-se2-cdb")
RDS_ENGINE_FAMILIES = {
    "oracle-ee": "oracle",
    "oracle-ee-cdb": "oracle",
    "oracle-se2": "oracle",
    "oracle-se2-cdb": "oracle",
    "sqlserver-ee": "sqlserver",
    "sqlserver-se": "sqlserver",
    "sqlserver-ex": "sqlserver",
    "sqlserver-web": "sqlserver",
    "db2-se": "db2",
    "db2-ae": "db2",
}


def support_end(table, service, engine, version):
    """(True, the end of standard support) for a version the table holds, else (False, None).

    A table key is a version prefix: "8.0" holds 8.0.36, "16" holds 16.4, never "7.1" for 7.10. The
    longest key that fits wins. The end is a day, a month ("2029-06"), or None when AWS had
    announced none on the table's date. An RDS edition is looked up under its family (RDS_ENGINE_FAMILIES).
    """
    if service == "rds":
        engine = RDS_ENGINE_FAMILIES.get(engine, engine)
    versions = table.get(service, {}).get(engine, {}).get("versions", {})
    keys = [key for key in versions if version == key or str(version).startswith(key + ".")]
    if not keys:
        return False, None
    return True, versions[max(keys, key=len)]


def last_day(end):
    """The last day an end of support covers: the day itself, or the last day of a month given alone."""
    if len(end) == 7:
        year, month = int(end[:4]), int(end[5:])
        first_of_next = datetime.date(year + month // 12, month % 12 + 1, 1)
        return first_of_next - datetime.timedelta(days=1)
    return datetime.date.fromisoformat(end)


def _engines(answers, region, failures):
    """Every managed engine read in a region: (service, name, engine, version)."""
    found = [("rds", name, item["Engine"], item["EngineVersion"]) for name, item in _databases_all(answers, region, failures)]
    clusters = answers.in_region("eks.clusters", region)
    if _failed(clusters):
        failures.append(clusters)
    else:
        details = {answer["params"].get("name"): answer for answer in answers.all("eks.cluster") if _region_of(answer, region)}
        for name in clusters["data"]["clusters"]:
            detail = details.get(name, _missing("eks.cluster", region))
            if _failed(detail):
                failures.append(detail)
            elif detail["status"] == "ok":
                found.append(("eks", name, "kubernetes", detail["data"]["cluster"]["version"]))
    caches = answers.in_region("elasticache.cache_clusters", region)
    if _failed(caches):
        failures.append(caches)
    else:
        for item in caches["data"]["CacheClusters"]:
            # The nodes of one replication group run one version: they are named once, by the group.
            name = item.get("ReplicationGroupId") or item["CacheClusterId"]
            found.append(("elasticache", name, item["Engine"], item["EngineVersion"]))
    domains = answers.in_region("opensearch.domain_names", region)
    if _failed(domains):
        failures.append(domains)
    else:
        details = {answer["params"].get("domain-name"): answer for answer in answers.all("opensearch.domain") if _region_of(answer, region)}
        for item in domains["data"]["DomainNames"]:
            detail = details.get(item["DomainName"], _missing("opensearch.domain", region))
            if _failed(detail):
                failures.append(detail)
            elif detail["status"] == "ok":
                # AWS writes the engine and its version as one word: OpenSearch_2.11, Elasticsearch_7.10.
                engine, _, version = detail["data"]["DomainStatus"]["EngineVersion"].partition("_")
                found.append(("opensearch", item["DomainName"], engine, version))
    return sorted(set(found))


def _databases_all(answers, region, failures):
    """Like _databases, with the read replicas: each instance outside a cluster runs its own engine version."""
    found = []
    instances = answers.in_region("rds.db_instances", region)
    if _failed(instances):
        failures.append(instances)
    else:
        found.extend((item["DBInstanceIdentifier"], item) for item in instances["data"]["DBInstances"] if not item.get("DBClusterIdentifier"))
    clusters = answers.in_region("rds.db_clusters", region)
    if _failed(clusters):
        failures.append(clusters)
    else:
        found.extend((item["DBClusterIdentifier"], item) for item in clusters["data"]["DBClusters"])
    return found


def judge_engines_supported(check, answers):
    """`to_fix`: a managed engine whose version is past its end of standard support in the catalog's dated table.

    Named `<region>/<service>/<name>/<engine>-<version>`. An engine or a version the table does not hold
    is `not_checked` (reason not_in_table, the engines named), never fine. So is a version the table
    would pass when the table is older than `table_max_age_days` on the day of the run (table_too_old).
    RDS Custom for Oracle is `not_checked` with the reason rds_custom_oracle_ends, the databases named:
    the service itself ends, so the table is not asked and it never counts as supported.
    """
    params = check["params"]
    today = answers.collected_at.date()
    too_old = (today - datetime.date.fromisoformat(params["table_date"])).days > params["table_max_age_days"]
    past, unknown, ending, vouched, failures, found = [], [], 0, 0, [], 0
    for region in answers.regions or [None]:
        for service, name, engine, version in _engines(answers, region, failures):
            found += 1
            label = "/".join(((region or ""), service, name, engine + "-" + version))
            if service == "rds" and engine in RDS_CUSTOM_ORACLE:
                ending += 1
                unknown.append(label)
                continue
            held, end = support_end(params["end_of_support"], service, engine, version)
            if not held:
                unknown.append(label)
            elif end is not None and today > last_day(end):
                past.append(label)
            else:
                vouched += 1
    if past:
        return _to_fix(past)
    if ending:
        failures.append(_unjudged("rds_custom_oracle_ends"))
    if len(unknown) > ending:  # `unknown` names both: an engine or a version the table does not hold is there too
        failures.append(_unjudged("not_in_table"))
    if vouched and too_old:
        failures.append(_unjudged("table_too_old"))
    if failures:
        return _not_checked(failures, unknown)
    return _ok() if found else _not_applicable()


# ---------------------------------------------------------------- level 2, ACCESS

PASSWORD_POLICY_NONE = "password-policy:none"
PASSWORD_POLICY_SHORT = "password-policy:short"
ROOT_VIRTUAL_MFA = "root:virtual-mfa"
ORGANIZATION_NONE = "organization:none"
ORGANIZATION_ONE_ACCOUNT = "organization:one-account"
LEVEL_TWO_MARKERS = (PASSWORD_POLICY_NONE, PASSWORD_POLICY_SHORT, ROOT_VIRTUAL_MFA, ORGANIZATION_NONE, ORGANIZATION_ONE_ACCOUNT)


def _password_users(rows):
    """The IAM users who can sign in to the console with a password. Root is the root checks'."""
    return [row["user"] for row in rows if row["user"] != ROOT_ROW and _true(row["password_enabled"])]


def judge_password_policy(check, answers):
    """`to_fix`: IAM users sign in with a password, and the account's password policy is missing
    (IAM's default applies) or asks for fewer than `min_length` characters."""
    rows, failures = _credential_rows(answers)
    if rows is None:
        return _not_checked(failures)
    if not _password_users(rows):
        return _not_applicable()
    policy = answers.one("iam.password_policy")
    if _failed(policy):
        return _not_checked([policy])
    if policy["status"] == "absent":
        return _to_fix([PASSWORD_POLICY_NONE])
    length = policy["data"]["PasswordPolicy"]["MinimumPasswordLength"]
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("a password length that is not a number")
    return _to_fix([PASSWORD_POLICY_SHORT]) if length < check["params"]["min_length"] else _ok()


def judge_federated_sign_in(check, answers):
    """`to_fix`: more IAM users than `max_password_users` have a console password, or one has and the
    account has neither an IAM Identity Center instance nor a SAML identity provider.

    Named by user. What the reads cannot say: who really signs in through the provider.
    """
    rows, failures = _credential_rows(answers)
    if rows is None:
        return _not_checked(failures)
    users = _password_users(rows)
    if len(users) > check["params"]["max_password_users"]:
        return _to_fix(users)
    federated, failures = False, []
    providers = answers.one("iam.saml_providers")
    if _failed(providers):
        failures.append(providers)
    elif providers["data"]["SAMLProviderList"]:
        federated = True
    for region in answers.regions or [None]:
        listing = answers.in_region("sso.instances", region)
        if _failed(listing):
            failures.append(listing)
        elif any(instance.get("Status", "ACTIVE") == "ACTIVE" for instance in listing["data"]["Instances"]):
            federated = True
    if federated:
        return _ok()
    if failures:
        return _not_checked(failures)
    return _to_fix(users) if users else _not_applicable()


def judge_root_mfa_device(check, answers):
    """`to_fix`: the root user has a password and no MFA, or its MFA device is a virtual one (an
    authenticator app).

    `not_applicable` when the root user has no password: there is no sign-in to put a second factor
    on, and no authenticator app to replace, whatever the device list says (so it is not read). That
    is the root check's own rule (`judge_root_mfa`, AWS's rule root-account-mfa-enabled answers the
    same); an answer without `AccountPasswordPresent` is read as a root user with a password.

    What is left when both are false is a security key, a passkey or a hardware token: the reads do
    not say which.
    """
    summary = answers.one("iam.account_summary")
    if _failed(summary):
        return _not_checked([summary])
    values = summary["data"]["SummaryMap"]
    if values.get("AccountPasswordPresent", 1) == 0:
        return _not_applicable()
    if values["AccountMFAEnabled"] != 1:
        return _to_fix([ROOT_NO_MFA])
    devices = answers.one("iam.virtual_mfa_devices")
    if _failed(devices):
        return _not_checked([devices])
    for device in devices["data"]["VirtualMFADevices"]:
        if str(device.get("User", {}).get("Arn", "")).endswith(":root"):
            return _to_fix([ROOT_VIRTUAL_MFA])
    return _ok()


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _trust_statements(role):
    """The Allow statements of a role's trust policy, as the keep list left them.

    Raises on a shape the judge does not know (a statement that is not in a list, a principal in a
    form that is not kept): the role is then not read, never fine.
    """
    statements = role["AssumeRolePolicyDocument"]["Statement"]
    if not isinstance(statements, list) or not statements:
        raise ValueError("a trust policy with no statement list")
    allowed = []
    for statement in statements:
        if statement["Effect"] == "Deny":
            continue
        if statement["Effect"] != "Allow" or not statement.get("Principal"):
            raise ValueError("a trust statement in a form that is not kept")
        allowed.append(statement)
    return allowed


def judge_machine_admin_roles(check, answers):
    """`to_fix`: a role that holds AWS's AdministratorAccess and that one of `machine_services` can take.

    Named by role. Home-made policies as wide as AdministratorAccess are not looked at.
    """
    holders = answers.one("iam.admin_roles")
    if _failed(holders):
        return _not_checked([holders])
    names = [role["RoleName"] for role in holders["data"]["PolicyRoles"]]
    if not names:
        return _not_applicable()
    roles = answers.one("iam.roles")
    if _failed(roles):
        return _not_checked([roles])
    by_name = {role["RoleName"]: role for role in roles["data"]["Roles"]}
    machines = [service.lower() for service in check["params"]["machine_services"]]
    weak, failures = [], []
    for name in names:
        try:
            services = [
                str(service).lower()
                for statement in _trust_statements(by_name[name])
                for service in _as_list(statement["Principal"].get("Service", []))
            ]
        except (KeyError, TypeError, ValueError, AttributeError):
            failures.append(_missing("iam.roles"))
            continue
        if any(service in machines for service in services):
            weak.append(name)
    if weak:
        return _to_fix(weak)
    return _not_checked(failures) if failures else _ok()


# The account a principal of a trust policy belongs to: an account id alone, or inside an IAM or STS
# ARN. A star stands for every account. Anything else is the id AWS leaves when the principal was
# deleted: nobody can use it.
_PRINCIPAL_ACCOUNT = re.compile(r"^(?:arn:aws[a-z-]*:(?:iam|sts)::)?([0-9]{12}|\*)(?::.*)?$")
# The condition keys that limit who, in another account, may take a role.
_TRUST_LIMITS = ("sts:externalid", "aws:principalorgid")
# The operators a limit is read under. `Null` is never one: it tests whether a key is there, it does not
# ask the caller for a value (the CDK bootstrap roles use it to refuse an external ID).
_TRUST_LIMIT_OPERATORS = ("StringEquals", "StringLike")
# The actions of a trust statement that do not let anyone take the role: they only add to a session that
# an AssumeRole statement already allowed. Any other action, a star included, counts.
_NOT_A_TAKING = frozenset(("sts:tagsession", "sts:setsourceidentity", "sts:setcontext"))
# The name of a role `cdk bootstrap` makes: the qualifier, the role's use, the account, the region.
_BOOTSTRAP_ROLE = r"^cdk-[a-z0-9]+-(?:deploy|file-publishing|image-publishing|lookup)-role-%s-[a-z]{2}(?:-[a-z]+)+-[0-9]+$"


def _lets_take_the_role(statement):
    """Whether a trust statement lets a principal take the role (False: a tag or context statement only).

    Raises on a statement with no action in what the keep list left (no `Action`, or a `NotAction`, which is
    not kept): the judge does not know that shape, the role is then not read, never fine.
    """
    action = statement.get("Action")
    actions = [str(one).lower() for one in _as_list(action)] if action is not None else []
    if not actions:
        raise ValueError("a trust statement with no action in a form that is not kept")
    return any(one not in _NOT_A_TAKING for one in actions)


def _is_limited(statement):
    """A limit to the organisation or an external ID, required under StringEquals or StringLike."""
    conditions = statement.get("Condition", {})
    return any(
        str(key).lower() in _TRUST_LIMITS
        for operator in _TRUST_LIMIT_OPERATORS
        for key in conditions.get(operator, [])
    )


def _bootstrap_role_of(role, account_id):
    """Whether the role is one `cdk bootstrap` made in this account, trusting accounts and nothing else.

    The name says it, and a role of that name exists so that the account the customer chose with
    `cdk bootstrap --trust` can deploy: nothing here knows that account is the customer's own (no read of
    the organisation's accounts), the name and the account id in it are what is left. Never a role that
    also trusts a service or a federated provider, never the principal `*` (see `_outside_accounts`).
    """
    if not re.match(_BOOTSTRAP_ROLE % re.escape(str(account_id)), str(role["RoleName"])):
        return False
    return not any(
        key != "AWS" for statement in _trust_statements(role) for key in statement["Principal"]
    )


def _outside_accounts(role, inside, account_id=None):
    """(the outside accounts that may take the role with no limit, how many outside principals it names).

    A CDK bootstrap role of this account counts the accounts it names as inside, except the star.
    """
    bootstrap = account_id is not None and _bootstrap_role_of(role, account_id)
    unlimited, seen = set(), 0
    for statement in _trust_statements(role):
        principals = _as_list(statement["Principal"].get("AWS", []))
        if not principals:
            continue
        if not _lets_take_the_role(statement):
            continue
        limited = _is_limited(statement)
        for principal in principals:
            found = _PRINCIPAL_ACCOUNT.match(str(principal))
            if not found or found.group(1) in inside:
                continue
            if bootstrap and found.group(1) != "*":
                continue
            seen += 1
            if not limited:
                unlimited.add(found.group(1))
    return unlimited, seen


def judge_outside_roles(check, answers):
    """`to_fix`: a role another AWS account can take, with no external ID and no limit to the organisation.

    Named by role. This account and its organisation's management account are not "another account".
    """
    roles = answers.one("iam.roles")
    if _failed(roles):
        return _not_checked([roles])
    organization = answers.one("organizations.organization")
    inside = {answers.account_id}
    if organization["status"] == "ok":
        inside.add(str(organization["data"]["Organization"]["MasterAccountId"]))
    weak, failures, outside = [], [], 0
    for role in roles["data"]["Roles"]:
        try:
            unlimited, seen = _outside_accounts(role, inside, answers.account_id)
        except (KeyError, TypeError, ValueError, AttributeError):
            failures.append(_missing("iam.roles"))
            continue
        outside += seen
        if unlimited:
            weak.append(role["RoleName"])
    if weak and _failed(organization):
        # One of them may be the management account: without the organisation, nothing says which.
        return _not_checked([organization])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if outside else _not_applicable()


def judge_key_only_users(check, answers):
    """`to_fix`: an IAM user with no console password and an active access key, named `<user>/key-<n>`.

    The report says a tool holds a key that never expires; it does not say what the tool is.
    """
    rows, failures = _credential_rows(answers)
    if rows is None:
        return _not_checked(failures)
    users = [row for row in rows if row["user"] != ROOT_ROW]
    if not users:
        return _not_applicable()
    weak = []
    for row in users:
        if _true(row["password_enabled"]):
            continue
        weak.extend(row["user"] + "/key-" + number for number in ("1", "2") if _true(row["access_key_" + number + "_active"]))
    return _to_fix(weak) if weak else _ok()


def _place_in_organization(answers):
    """("none" | "member" | "management", []) from the organisation's description, or (None, the failed read)."""
    organization = answers.one("organizations.organization")
    if _failed(organization):
        return None, [organization]
    if organization["status"] == "absent":
        return "none", []
    management = str(organization["data"]["Organization"]["MasterAccountId"])
    return ("management" if management == answers.account_id else "member"), []


def judge_management_account_empty(check, answers):
    """`to_fix`: the account is its organisation's management account and holds an EC2 instance or an
    RDS database, named `<region>/<id>`. An instance being terminated is left out."""
    place, failures = _place_in_organization(answers)
    if place is None:
        return _not_checked(failures)
    if place != "management":
        return _not_applicable()
    held, failures = [], []
    for region in answers.regions or [None]:
        instances = answers.in_region("ec2.instances", region)
        if _failed(instances):
            failures.append(instances)
        else:
            for reservation in instances["data"]["Reservations"]:
                for instance in reservation["Instances"]:
                    if instance["State"]["Name"] not in _INSTANCE_GONE:
                        held.append((region or "") + "/" + instance["InstanceId"])
        databases = answers.in_region("rds.db_instances", region)
        if _failed(databases):
            failures.append(databases)
        else:
            held.extend((region or "") + "/" + database["DBInstanceIdentifier"] for database in databases["data"]["DBInstances"])
    if held:
        return _to_fix(held)
    return _not_checked(failures) if failures else _ok()


def judge_several_accounts(check, answers):
    """`to_fix`: the account is in no organisation, or is the management account of one that holds it alone.

    A member account proves a second account. The list of accounts is asked in the management
    account only, and when the organisation could not be read: AWS refuses it in a member account.
    """
    place, failures = _place_in_organization(answers)
    if place is None:
        return _not_checked(failures)
    if place == "none":
        return _to_fix([ORGANIZATION_NONE])
    if place == "member":
        return _ok()
    accounts = answers.one("organizations.accounts")
    if accounts["status"] != "ok":
        return _not_checked([accounts if _failed(accounts) else _missing("organizations.accounts")])
    active = 0
    for account in accounts["data"]["Accounts"]:
        state = account["State"] if "State" in account else account["Status"]  # AWS is retiring Status for State
        active += state == "ACTIVE"
    return _ok() if active > 1 else _to_fix([ORGANIZATION_ONE_ACCOUNT])


def judge_bedrock_api_keys(check, answers):
    """`to_fix`: an IAM user holds an active long-term Amazon Bedrock API key that has not expired, named `<user>/bedrock-key`."""
    listing = answers.one("iam.bedrock_api_keys")
    if _failed(listing):
        return _not_checked([listing])
    weak = []
    for credential in listing["data"]["ServiceSpecificCredentials"]:
        if credential["Status"] != "Active":
            continue
        expires = credential.get("ExpirationDate")
        if expires is not None and common.parse_time(expires) <= answers.collected_at:
            continue
        weak.append(credential["UserName"] + "/bedrock-key")
    if weak:
        return _to_fix(weak)
    if listing["data"].get("IsTruncated"):
        return _not_checked([_missing("iam.bedrock_api_keys")])  # the list was cut: the rest was not read
    return _ok()


def _name_words(name):
    """DB_PASSWORD, dbPassword and db-password1 all give [DB, PASSWORD]."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    words = (re.sub(r"[0-9]+$", "", word) for word in re.split(r"[^A-Za-z0-9]+", spaced.upper()))
    return [word for word in words if word]


def named_like_a_secret(name, secret_words, pointer_endings):
    """True when a setting's name says it holds a secret: one of its words, or two words in a row
    joined (API_KEY), is in `secret_words`, and its last word is not one that points elsewhere
    (DB_PASSWORD_SECRET_ARN). The value is never read: it is not in the evidence."""
    words = _name_words(name)
    if not words or words[-1] in pointer_endings:
        return False
    joined = set(words) | {first + second for first, second in zip(words, words[1:])}
    return bool(joined & set(secret_words))


def judge_secret_named_settings(check, answers):
    """`to_fix`: a Lambda function has a setting whose name says it holds a secret, named `<region>/<function>/<NAME>`.

    Judged on names alone. A function whose settings AWS could not show (its key refused to decrypt
    them) is not read.
    """
    words, endings = check["params"]["secret_words"], check["params"]["pointer_endings"]
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        listing = answers.in_region("lambda.functions", region)
        if _failed(listing):
            failures.append(listing)
            continue
        for function in listing["data"]["Functions"]:
            found += 1
            settings = function.get("Environment")
            if settings is None:
                continue
            if not isinstance(settings.get("Variables"), list):
                failures.append(dict(_missing("lambda.functions", region), reason="no_permission"))
                continue
            weak.extend(
                (region or "") + "/" + function["FunctionName"] + "/" + name
                for name in settings["Variables"]
                if named_like_a_secret(name, words, endings)
            )
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


# ---------------------------------------------------------------- level 2, EXPOSE

# A region where a setting is open is written "<region>/<what>", as the other region-wide settings are.
SNAPSHOT_SHARING_OPEN = "snapshot-sharing-open"
IMAGE_SHARING_OPEN = "image-sharing-open"
# Each account setting the check reads: (call, the field of its answer, the one state that blocks, the marker).
# For snapshots the source control asks for the mode that blocks all sharing; for images AWS has one blocking mode.
_SHARING_BLOCKS = (
    ("ec2.snapshot_block_public_access", "State", "block-all-sharing", SNAPSHOT_SHARING_OPEN),
    ("ec2.image_block_public_access", "ImageBlockPublicAccessState", "block-new-sharing", IMAGE_SHARING_OPEN),
)


def judge_public_sharing_blocked(check, answers):
    """`to_fix`: an enabled region where public sharing of EBS snapshots is not fully blocked, or of AMIs not blocked.

    Named "<region>/snapshot-sharing-open" or "<region>/image-sharing-open". The settings exist in every
    region, with or without a snapshot or an image: never `not_applicable`.
    """
    open_, failures = [], []
    for region in answers.regions or [None]:
        for call_id, field, blocking, marker in _SHARING_BLOCKS:
            setting = answers.in_region(call_id, region)
            if _failed(setting):
                failures.append(setting)
            elif setting["data"][field] != blocking:
                open_.append((region or "") + "/" + marker)
    if open_:
        return _to_fix(open_)
    return _not_checked(failures) if failures else _ok()


def judge_default_groups_closed(check, answers):
    """`to_fix`: a VPC's default security group that holds an inbound or an outbound rule, AWS's own two included.

    Named `<region>/<group id>`. `not_applicable` when no region holds a default group (no VPC).
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        listing = answers.in_region("ec2.default_security_groups", region)
        if _failed(listing):
            failures.append(listing)
            continue
        for group in listing["data"]["SecurityGroups"]:
            if group["GroupName"] != "default":
                continue
            found += 1
            if group.get("IpPermissions") or group.get("IpPermissionsEgress"):
                weak.append((region or "") + "/" + group["GroupId"])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def _fanned_out(answers, call_id, region, param):
    """The answers of a call made once per item in a region, by the value of the param that names the item."""
    return {answer["params"].get(param): answer for answer in answers.all(call_id) if _region_of(answer, region)}


def judge_public_endpoints(check, answers):
    """`to_fix`: an OpenSearch domain outside a VPC, a Redshift cluster marked publicly accessible, or an EKS
    cluster whose public endpoint is on, whatever addresses it is limited to.

    Named `<region>/opensearch/<name>`, `<region>/redshift/<name>`, `<region>/eks/<name>`. The access
    policy of a domain is not read: the setting alone makes the endpoint reachable.
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        place = (region or "") + "/"
        domains = answers.in_region("opensearch.domain_names", region)
        if _failed(domains):
            failures.append(domains)
        else:
            details = _fanned_out(answers, "opensearch.domain", region, "domain-name")
            for item in domains["data"]["DomainNames"]:
                detail = details.get(item["DomainName"], _missing("opensearch.domain", region))
                if _failed(detail):
                    failures.append(detail)
                elif detail["status"] == "ok":
                    found += 1
                    if not detail["data"]["DomainStatus"].get("VPCOptions", {}).get("VPCId"):
                        weak.append(place + "opensearch/" + item["DomainName"])
        warehouses = answers.in_region("redshift.clusters", region)
        if _failed(warehouses):
            failures.append(warehouses)
        else:
            for item in warehouses["data"]["Clusters"]:
                found += 1
                if item["PubliclyAccessible"] is True:
                    weak.append(place + "redshift/" + item["ClusterIdentifier"])
        clusters = answers.in_region("eks.clusters", region)
        if _failed(clusters):
            failures.append(clusters)
        else:
            details = _fanned_out(answers, "eks.cluster", region, "name")
            for name in clusters["data"]["clusters"]:
                detail = details.get(name, _missing("eks.cluster", region))
                if _failed(detail):
                    failures.append(detail)
                elif detail["status"] == "ok":
                    found += 1
                    if detail["data"]["cluster"]["resourcesVpcConfig"]["endpointPublicAccess"] is not False:
                        weak.append(place + "eks/" + name)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def judge_machines_managed(check, answers):
    """`to_fix`: a running EC2 instance that Systems Manager does not list as online, named `<region>/<instance id>`.

    Only running instances count. A region where Systems Manager lists none of them names them all: the
    agent, its role or its way to AWS is missing there, and the catalog's text says so.
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        listing = answers.in_region("ec2.instances", region)
        if _failed(listing):
            failures.append(listing)
            continue
        running = [
            instance["InstanceId"]
            for reservation in listing["data"]["Reservations"]
            for instance in reservation["Instances"]
            if instance["State"]["Name"] == "running"
        ]
        if not running:
            continue
        managed = answers.in_region("ssm.instance_information", region)
        if _failed(managed):
            failures.append(managed)
            continue
        online = {item["InstanceId"] for item in managed["data"]["InstanceInformationList"] if item.get("PingStatus") == "Online"}
        found += len(running)
        weak.extend((region or "") + "/" + instance for instance in running if instance not in online)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def _never_in_clear(action, secure):
    """True for a listener action that serves no page in clear text: a redirect to the secure protocol, or a fixed response."""
    if action["Type"] == "fixed-response":
        return True
    return action["Type"] == "redirect" and action.get("RedirectConfig", {}).get("Protocol") == secure


def judge_web_encrypted(check, answers):
    """`to_fix`: a clear-text listener of an internet-facing Application Load Balancer whose default action or
    one of its rules serves the request instead of redirecting it to the secure protocol, or a CloudFront
    distribution with a behaviour whose viewer policy lets viewers in clear text (`open_viewer_policy`).

    Named `<region>/load-balancer/<name>/<port>` and `cloudfront/<distribution id>`. The protocol words are the
    catalog's params. Network and Classic Load Balancers are not read.
    """
    clear, secure, open_policy = (check["params"][key] for key in ("clear_protocol", "secure_protocol", "open_viewer_policy"))
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        balancers = answers.in_region("elbv2.load_balancers", region)
        if _failed(balancers):
            failures.append(balancers)
            continue
        listeners_of = _fanned_out(answers, "elbv2.listeners", region, "load-balancer-arn")
        rules_of = _fanned_out(answers, "elbv2.listener_rules", region, "listener-arn")
        for balancer in balancers["data"]["LoadBalancers"]:
            if (balancer["Scheme"], balancer["Type"]) != ("internet-facing", "application"):
                continue
            listeners = listeners_of.get(balancer["LoadBalancerArn"], _missing("elbv2.listeners", region))
            if _failed(listeners):
                failures.append(listeners)
                continue
            if listeners["status"] != "ok":
                continue  # gone between the two reads
            found += 1
            for listener in listeners["data"]["Listeners"]:
                if listener["Protocol"] != clear:
                    continue
                rules = rules_of.get(listener["ListenerArn"], _missing("elbv2.listener_rules", region))
                if _failed(rules):
                    failures.append(rules)
                    continue
                if rules["status"] != "ok":
                    continue
                actions = [action for rule in rules["data"]["Rules"] for action in rule["Actions"]]
                if not all(_never_in_clear(action, secure) for action in actions):
                    weak.append((region or "") + "/load-balancer/" + balancer["LoadBalancerName"] + "/" + str(listener["Port"]))
    distributions = answers.one("cloudfront.distributions")
    listing = distributions.get("data", {}).get("DistributionList", {}) if distributions["status"] == "ok" else {}
    if _failed(distributions) or listing.get("IsTruncated") is True or listing.get("NextMarker"):
        failures.append(distributions)
    else:
        for item in listing.get("Items", []):
            found += 1
            behaviours = [item["DefaultCacheBehavior"]] + item.get("CacheBehaviors", {}).get("Items", [])
            if any(behaviour["ViewerProtocolPolicy"] == open_policy for behaviour in behaviours):
                weak.append("cloudfront/" + item["Id"])
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


def judge_databases_encrypted(check, answers):
    """`to_fix`: a database instance or cluster whose storage is not encrypted. The key is never judged."""
    return _databases_with(answers, "StorageEncrypted")


_S3_PRINCIPAL = "s3.amazonaws.com"


def _invoked_by_any_bucket(statement):
    """True for an Allow statement that lets Amazon S3 invoke the function with no condition naming who may."""
    principal = statement.get("Principal")
    services = principal.get("Service", []) if isinstance(principal, dict) else []
    services = [services] if isinstance(services, str) else services
    return _S3_PRINCIPAL in services and not _pinned(statement.get("Condition"))


def judge_public_functions(check, answers):
    """`to_fix`: a Lambda function whose resource-based policy allows everyone, or lets Amazon S3 invoke it with
    no condition that names an account, a bucket or a network. Named `<region>/<function>`.

    A function with no policy is its owner's only. One gone between the two reads is left out.
    """
    weak, failures, found = [], [], 0
    for region in answers.regions or [None]:
        listing = answers.in_region("lambda.functions", region)
        if _failed(listing):
            failures.append(listing)
            continue
        policies = _fanned_out(answers, "lambda.function_policy", region, "function-name")
        for function in listing["data"]["Functions"]:
            name = function["FunctionName"]
            policy = policies.get(name, _missing("lambda.function_policy", region))
            if _failed(policy):
                failures.append(policy)
                continue
            found += 1
            if policy["status"] != "ok":
                continue
            text = policy["data"]["Policy"]
            statements = json.loads(text)["Statement"]
            statements = [statements] if isinstance(statements, dict) else statements
            allowed = [statement for statement in statements if statement["Effect"] == "Allow"]
            if open_to_everyone(text) or any(_invoked_by_any_bucket(statement) for statement in allowed):
                weak.append((region or "") + "/" + name)
    if weak:
        return _to_fix(weak)
    if failures:
        return _not_checked(failures)
    return _ok() if found else _not_applicable()


# ---------------------------------------------------------------- level 2, NOTICE

# A trail is named "<trail>/<what>", a region "<region>/<what>", as the other per-resource and region-wide
# results are. The two account-wide markers are fixed words, listed in OTHER_MARKERS.
VALIDATION_OFF = "validation-off"
BUCKET_PUBLIC = "bucket-public"
CONFIG_NOT_RECORDING = "config-not-recording"
SECURITY_HUB_OFF = "security-hub-off"
ROOT_SIGN_IN_NOT_SENT = "root-sign-in-not-sent"


def _trails_everywhere(answers):
    """(the trails that cover every region, the failed read) from the shared trail list."""
    trails = answers.one("cloudtrail.trails")
    if _failed(trails):
        return None, trails
    return [trail for trail in trails["data"]["trailList"] if trail.get("IsMultiRegionTrail") is True], None


def _own_bucket_names(answers):
    """The names of this account's own buckets (ListBuckets lists no other account's), or None when not read."""
    buckets = answers.one("s3.all_buckets")
    if _failed(buckets):
        return None
    return {bucket.get("Name") for bucket in buckets["data"]["Buckets"]}


def judge_trail_logs_protected(check, answers):
    """`to_fix`: a trail covering every region with log file validation off, or whose bucket policy is public.

    Named "<trail>/validation-off" or "<trail>/bucket-public"; "trail:none-all-regions" when no trail covers
    every region. Only the bucket policy is judged (GetBucketPolicyStatus), never its access lists.

    A refused policy read on a bucket absent from the account's own bucket list is `other_account`: the bucket
    belongs to another account (an organisation trail's log account), and no permission of this role opens it.
    When the bucket list itself was not read, the refusal keeps its recorded reason: where the bucket is, is not known.
    """
    everywhere, failure = _trails_everywhere(answers)
    if failure:
        return _not_checked([failure])
    if not everywhere:
        return _to_fix([TRAIL_NONE_ALL_REGIONS])
    by_bucket = {answer["params"].get("bucket"): answer for answer in answers.all("cloudtrail.bucket_policy_status")}
    own = _own_bucket_names(answers)
    weak, failures = [], []
    for trail in everywhere:
        if trail.get("LogFileValidationEnabled") is not True:
            weak.append(trail["Name"] + "/" + VALIDATION_OFF)
        status = by_bucket.get(trail.get("S3BucketName"), _missing("cloudtrail.bucket_policy_status"))
        if _failed(status):
            if status.get("reason") == "no_permission" and own is not None and trail.get("S3BucketName") not in own:
                status = dict(status, reason="other_account")  # a copy: the evidence keeps what AWS said
            failures.append(status)
        elif status["status"] == "ok" and status["data"]["PolicyStatus"]["IsPublic"] is not False:
            weak.append(trail["Name"] + "/" + BUCKET_PUBLIC)
    if weak:
        return _to_fix(weak)
    return _not_checked(failures) if failures else _ok()


def judge_config_recording(check, answers):
    """`to_fix`: an enabled region whose own configuration recorder is missing, stopped or failing, named
    "<region>/config-not-recording". Which resource types it records is not read."""
    off, failures = [], []
    for region in answers.regions or [None]:
        status = answers.in_region("config.recorder_status", region)
        if _failed(status):
            failures.append(status)
            continue
        recorders = status["data"]["ConfigurationRecordersStatus"]
        if not any(item.get("recording") is True and str(item.get("lastStatus")).upper() != "FAILURE" for item in recorders):
            off.append((region or "") + "/" + CONFIG_NOT_RECORDING)
    if off:
        return _to_fix(off)
    return _not_checked(failures) if failures else _ok()


def judge_security_hub_on(check, answers):
    """`to_fix`: an enabled region where the account is not subscribed to Security Hub CSPM (the catalog's
    absent code), named "<region>/security-hub-off"."""
    off, failures = [], []
    for region in answers.regions or [None]:
        hub = answers.in_region("securityhub.hub", region)
        if _failed(hub):
            failures.append(hub)
        elif hub["status"] != "ok":
            off.append((region or "") + "/" + SECURITY_HUB_OFF)
    if off:
        return _to_fix(off)
    return _not_checked(failures) if failures else _ok()


# The conditions a rule's pattern may hold besides the detail type, and the value each must list. A pattern
# with any other condition is not counted: it may leave out a root sign-in.
_SIGN_IN_TOP = {"source": "aws.signin"}
_SIGN_IN_DETAIL = {"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin"}


def _plain_list_with(value, wanted):
    return isinstance(value, list) and all(isinstance(item, str) for item in value) and wanted in value


def _matches_root_sign_in(rule, detail_type):
    """True when the rule's pattern takes every console sign-in of the root user, read as JSON."""
    try:
        pattern = json.loads(rule.get("EventPattern") or "")
    except (TypeError, ValueError):
        return False
    if not isinstance(pattern, dict) or not _plain_list_with(pattern.get("detail-type"), detail_type):
        return False
    for key, value in pattern.items():
        if key == "detail-type":
            continue
        if key in _SIGN_IN_TOP:
            if not _plain_list_with(value, _SIGN_IN_TOP[key]):
                return False
        elif key == "detail" and isinstance(value, dict):
            for inner, wanted in value.items():
                if inner in _SIGN_IN_DETAIL:
                    if not _plain_list_with(wanted, _SIGN_IN_DETAIL[inner]):
                        return False
                elif inner == "userIdentity" and isinstance(wanted, dict) and list(wanted) == ["type"]:
                    if not _plain_list_with(wanted["type"], "Root"):
                        return False
                else:
                    return False
        else:
            return False
    return True


def _trail_logging(answers):
    """(True, []) when a trail covering every region is logging; (False, failures) otherwise."""
    everywhere, failure = _trails_everywhere(answers)
    if failure:
        return False, [failure]
    by_trail = {answer["params"].get("name"): answer for answer in answers.all("cloudtrail.trail_status")}
    failures = []
    for trail in everywhere:
        status = by_trail.get(trail["TrailARN"], _missing("cloudtrail.trail_status"))
        if _failed(status):
            failures.append(status)
        elif status["data"]["IsLogging"] is True:
            return True, []
    return False, failures


def judge_root_sign_in_alert(check, answers):
    """`to_fix`: a region where AWS records root sign-ins with no enabled default-bus rule that sends them to a
    target ("<region>/root-sign-in-not-sent"), or no trail covering every region logging ("trail:not-logging").

    The regions are the catalog's: AWS records a root console sign-in in one of them. They are enabled by
    default and cannot be turned off, so a real read lists them all; each one listed is judged, a region an
    organisation policy closes included (its refused read makes the row `not_checked`). When none is listed
    (the region list could not be read) the row is `not_checked`, never fine.
    """
    weak, failures = [], []
    logging, trail_failures = _trail_logging(answers)
    if not logging:
        if trail_failures:
            failures.extend(trail_failures)
        else:
            weak.append(TRAIL_NOT_LOGGING)
    detail_type = check["params"]["sign_in_detail_type"]
    regions = [region for region in check["params"]["sign_in_regions"] if region in answers.listed]
    if not regions:
        failures.append(_missing("events.rules"))
    for region in regions:
        rules = answers.in_region("events.rules", region)
        if _failed(rules):
            failures.append(rules)
            continue
        by_rule = {
            answer["params"].get("rule"): answer
            for answer in answers.all("events.root_sign_in_targets")
            if _region_of(answer, region)
        }
        routed, missing = False, []
        for rule in rules["data"]["Rules"]:
            if not _matches_root_sign_in(rule, detail_type) or not str(rule.get("State", "")).startswith("ENABLED"):
                continue
            targets = by_rule.get(rule["Name"], _missing("events.root_sign_in_targets", region))
            if _failed(targets):
                missing.append(targets)
            elif targets["status"] == "ok" and targets["data"]["Targets"]:
                routed = True
        if routed:
            continue
        if missing:
            failures.extend(missing)
        else:
            weak.append(region + "/" + ROOT_SIGN_IN_NOT_SENT)
    if weak:
        return _to_fix(weak)
    return _not_checked(failures) if failures else _ok()


# ---------------------------------------------------------------- level 3, ACCESS


# ---------------------------------------------------------------- level 3, EXPOSE


# ---------------------------------------------------------------- the group on AI workloads (catalog 0.10.0)


def is_management_account(evidence):
    """True when the organisation's description, as read, names this account as its management account.

    The answer is found by its shape (an organisation that names its management account), not by the id of
    the call that made it: the public build holds no check that makes it, and must not name one that a kept check does.
    """
    for answer in evidence["answers"]:
        data = answer.get("data") if answer.get("status") == "ok" else None
        if isinstance(data, dict) and isinstance(data.get("Organization"), dict) and "MasterAccountId" in data["Organization"]:
            return str(data["Organization"]["MasterAccountId"]) == str(evidence["account_id"])
    return False


JUDGES = {
    function.__name__: function
    for function in (
        judge_root_mfa,
        judge_access_keys,
        judge_public_bucket,
        judge_cloudtrail_on,
        judge_backups_present,
        judge_console_mfa,
        judge_administrators,
        judge_root_not_used,
        judge_open_ports,
        judge_public_database,
        judge_public_copies,
        judge_guardduty_on,
        judge_guardduty_routed,
        judge_security_contact,
        judge_dynamodb_pitr,
        judge_budget_alert,
        judge_cost_anomaly_alert,
        judge_access_analyzer_on,
        judge_idle_credentials,
        judge_metadata_token_required,
        judge_ebs_encryption_by_default,
        judge_public_queues_topics,
        judge_guardduty_findings,
        judge_billing_operations_contacts,
        judge_backup_plan,
        judge_backup_recent,
        judge_backups_locked_or_copied,
        judge_database_deletion_protection,
        judge_bucket_versioning,
        judge_engines_supported,
        judge_password_policy,
        judge_federated_sign_in,
        judge_root_mfa_device,
        judge_machine_admin_roles,
        judge_outside_roles,
        judge_key_only_users,
        judge_management_account_empty,
        judge_several_accounts,
        judge_bedrock_api_keys,
        judge_secret_named_settings,
        judge_public_sharing_blocked,
        judge_default_groups_closed,
        judge_public_endpoints,
        judge_machines_managed,
        judge_web_encrypted,
        judge_databases_encrypted,
        judge_public_functions,
        judge_trail_logs_protected,
        judge_config_recording,
        judge_security_hub_on,
        judge_root_sign_in_alert,
    )
}

# ---------------------------------------------------------------- the engine

_REASON_ORDER = {reason: index for index, reason in enumerate(common.REASONS)}


def list_built_at(check, evidence):
    """When AWS built the list a check read, for a check whose catalog entry has `list_age`; otherwise None.

    `list_age` names the call whose answer carries the time (`GeneratedTime` of the credential report). The time is
    parsed and written again, so nothing the account supplied reaches the result as it came. A read that failed, a
    missing time or one that is not a date gives None: the row keeps its status and says nothing about the age.
    """
    entry = check.get("list_age")
    if not entry:
        return None
    try:
        answer = Answers(evidence, check).one(entry["call"])
        if _failed(answer):
            return None
        return common.format_time(common.parse_time(answer["data"]["GeneratedTime"]))
    except Exception:
        return None


def _reason(check, actions, failure):
    """Why one read failed, as the report says it.

    A refusal (`no_permission`) of an action the check's `needs` names is `read_only_role`: SecurityAudit does not
    grant it, so the read-only role the check asks for can never read it, and the report points to the console
    instead. Any other reason stays as it was recorded; one the scripts do not know is `other`.
    """
    reason = failure.get("reason") if failure.get("reason") in _REASON_ORDER else "other"
    outside = (check.get("needs") or {}).get("actions", [])
    if reason == "no_permission" and actions.get(failure.get("call")) in outside:
        return "read_only_role"
    return reason


def judge_check(check, evidence, probe_id=None):
    """One row of the result: the check's status, the names concerned, and why when it was not read.

    `probe_id` is the id of the catalog's first regional read (`common.probe_call`), which tells the closed regions."""
    try:
        verdict = JUDGES[check["judge"]](check, Answers(evidence, check, probe_id))
        if verdict.status not in check["statuses"]:
            raise ValueError(check["id"] + " returned a status its catalog entry does not declare")
    except Exception:  # an answer in a shape the judge does not know: not read, never fine
        verdict = _not_checked([_missing(None)])
    actions = {call["id"]: call["action"] for call in check["calls"]}
    reasons = sorted((_reason(check, actions, failure) for failure in verdict.failures), key=_REASON_ORDER.get)
    identifiers, more = common.sanitise_all(verdict.identifiers)
    row = {
        "id": check["id"],
        "area": check["area"],
        "level": check["level"],
        "module": check["module"],
        "status": verdict.status,
        "identifiers": identifiers,
        "identifiers_more": more,
        "reason": reasons[0] if reasons else None,
        # A read refused on another account's resource names no call: no permission of this role would read it.
        "unread": sorted(
            {
                actions[failure["call"]]
                for failure in verdict.failures
                if failure.get("call") in actions and failure.get("reason") != "other_account"
            }
        ),
    }
    built = list_built_at(check, evidence)
    if built:
        # Optional, and absent on every other row: a result written before it is read the same (no format bump).
        row["list_built_at"] = built
    return row


def judge_evidence(catalog, evidence, generated_at, layout_version):
    """The whole result, from the catalog and one evidence file."""
    if not common.ACCOUNT_ID.match(str(evidence["account_id"])):
        raise ValueError("the evidence names no valid account id")
    regions = [region for region in evidence["regions"] if common.REGION.match(str(region))]
    if len(regions) != len(evidence["regions"]):
        raise ValueError("the evidence names a region that is not a region name")
    area_order = {area["code"]: index for index, area in enumerate(catalog["areas"])}
    checks = sorted(
        catalog["checks"],
        key=lambda check: (area_order[check["area"]], check["level"], check["rank"], check["id"]),
    )
    probe = common.probe_call(catalog)
    probe_id = probe["id"] if probe else None
    rows = [judge_check(check, evidence, probe_id) for check in checks]
    counts = {status: sum(1 for row in rows if row["status"] == status) for status in common.STATUSES}
    counts["total"] = len(rows)
    levels = []
    for level in sorted({row["level"] for row in rows}):
        in_level = [row for row in rows if row["level"] == level and row["status"] != "not_applicable"]
        levels.append({"level": level, "ok": sum(1 for row in in_level if row["status"] == "ok"), "total": len(in_level)})
    module_order = [module["id"] for module in catalog["modules"]]
    closed = closed_regions(evidence, probe_id)
    result = {
        "format_version": FORMAT_VERSION,
        "catalog_version": catalog["version"],
        "layout_version": layout_version,
        "evidence_format_version": evidence["format_version"],
        "generated_at": common.format_time(generated_at),
        "collected_at": common.format_time(common.parse_time(evidence["collected_at"])),
        "account_id": evidence["account_id"],
        "covered": {
            "levels": sorted({row["level"] for row in rows}),
            "modules": [module for module in module_order if any(row["module"] == module for row in rows)],
            "regions": sorted(region for region in regions if region not in closed),
            "regions_closed": closed,
        },
        "counts": counts,
        "levels": levels,
        "rows": rows,
    }
    if is_management_account(evidence):
        # Optional, and absent otherwise: a result written before it is read the same (no format bump).
        result["management_account"] = True
    return result
