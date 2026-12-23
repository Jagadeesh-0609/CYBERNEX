"""Versioned, curated Enterprise ATT&CK rule associations, not attack verdicts."""
from copy import deepcopy

ATTACK_VERSION = "20.1"
MAPPING_VERSION = "CNX-ATTACK-1"
TACTICS = (
    ("TA0043", "Reconnaissance"), ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"), ("TA0002", "Execution"),
    ("TA0003", "Persistence"), ("TA0004", "Privilege Escalation"),
    ("TA0005", "Stealth"), ("TA0112", "Defense Impairment"),
    ("TA0006", "Credential Access"), ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"), ("TA0009", "Collection"),
    ("TA0011", "Command and Control"), ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
)
AUDIT = "Microsoft-Windows-Security-Auditing"
TRIGGERS = {
    "CNX-001": (4625, AUDIT), "CNX-002": (4624, AUDIT),
    "CNX-003": (4720, AUDIT), "CNX-004": (4726, AUDIT),
    "CNX-005": (4740, AUDIT), "CNX-006": (1102, "Microsoft-Windows-Eventlog"),
}


def technique(id, name, tactic_id, association, rationale):
    return dict(id=id, name=name, tactic_id=tactic_id, tactic=dict(TACTICS)[tactic_id],
                association=association, rationale=rationale,
                url="https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/")


GUESS = technique("T1110.001", "Password Guessing", "TA0006", "candidate",
                  "Repeated failed authentication can be consistent with password guessing; ordinary errors are possible.")
CREATE = technique("T1136", "Create Account", "TA0003", "candidate",
                   "Account creation is observable; unauthorized persistence and account scope require review.")
REMOVE = technique("T1531", "Account Access Removal", "TA0040", "candidate",
                   "Account deletion could deny access; authorized administration is also possible.")
RULES = {
    "CNX-001": ("Repeated failed authentication", [GUESS],
                "Failure thresholds flag possible guessing, not established adversary activity."),
    "CNX-002": ("Failures followed by success", [GUESS, technique(
        "T1078", "Valid Accounts", "TA0001", "context_only",
        "A correlated successful login may warrant reviewing valid-account abuse; initial access is not established.")],
        "Authentication correlation warrants review; success alone does not establish compromise."),
    "CNX-003": ("Windows account creation", [CREATE],
                "Event 4720 records creation; local or domain sub-technique cannot be inferred from the rule."),
    "CNX-004": ("Windows account deletion", [REMOVE],
                "Event 4726 records deletion; intent and loss of access require investigation."),
    "CNX-005": ("Windows account lockout", [technique(
        "T1531", "Account Access Removal", "TA0040", "context_only",
        "A lockout alone does not establish deliberate denial of account access.")],
        "Account policy, typing mistakes or ordinary administration may cause lockout."),
    "CNX-006": ("Windows Security log cleared", [technique(
        "T1685.005", "Clear Windows Event Logs", "TA0112", "candidate",
        "Event 1102 records audit log clearing; malicious defense impairment is not established.")],
        "Log clearing may be authorized; investigate the actor and change context."),
    "CNX-007": ("Suricata IDS signature", [],
                "Generic signature alerts need reviewed signature-specific mapping; no technique inferred."),
    "CNX-008": ("Threat intelligence indicator match", [],
                "An IP, domain or SHA-256 match does not establish a technique, execution or compromise."),
}


def rule_context(rule_id, trigger=None):
    title, techniques, rationale = RULES.get(rule_id, (
        "Uncatalogued rule", [], "No reviewed ATT&CK association for this rule."))
    status = ("candidate" if any(t["association"] == "candidate" for t in techniques)
              else "context_only" if techniques else "unmapped")
    check = "not_applicable"
    if rule_id in TRIGGERS:
        event_id, provider = TRIGGERS[rule_id]
        check = ("consistent" if trigger and trigger.event_id == event_id
                 and trigger.channel.casefold() == "security"
                 and trigger.provider.casefold() == provider.casefold()
                 else "missing_or_mismatched")
    return dict(rule_id=rule_id, title=title, status=status, rationale=rationale,
                techniques=deepcopy(techniques), trigger_status=check,
                attack_version=ATTACK_VERSION, mapping_version=MAPPING_VERSION)


def coverage(counts):
    # The current catalogue is deliberately independent of alert classifications.
    rules = []
    for rule in [*RULES, *sorted(set(counts) - RULES.keys())]:
        context = rule_context(rule)
        context.pop("trigger_status")
        rules.append(dict(context, alert_count=counts.get(rule, 0)))
    groups = ("candidate", "context_only", "unmapped")
    summary = {s: sum(r["alert_count"] for r in rules if r["status"] == s) for s in groups}
    summary.update(total=sum(summary.values()), known_rules=len(RULES),
                   candidate_rules=sum(rule_context(r)["status"] == "candidate" for r in RULES),
                   context_only_rules=sum(rule_context(r)["status"] == "context_only" for r in RULES),
                   unmapped_rules=sum(rule_context(r)["status"] == "unmapped" for r in RULES),
                   distinct_techniques=len({t["id"] for r in rules for t in r["techniques"]}))
    tactics = []
    for id, name in TACTICS:
        candidate = [r["rule_id"] for r in rules if any(
            t["tactic_id"] == id and t["association"] == "candidate" for t in r["techniques"])]
        context = [r["rule_id"] for r in rules if any(
            t["tactic_id"] == id and t["association"] == "context_only" for t in r["techniques"])]
        tactics.append(dict(id=id, name=name, candidate_rules=candidate, context_rules=context,
                            alert_count=sum(counts.get(r, 0) for r in set(candidate + context))))
    return dict(attack_version=ATTACK_VERSION, mapping_version=MAPPING_VERSION,
                summary=summary, tactics=tactics, rules=rules)
