"""Detection rules the Sentinel writes (rule_id sentinel.*). They are registered in the Argus
rule registry so the Detections UI, rule listing and autoresponse playbooks know them, but their
batch `evaluate` is a no-op: these rules fire from the event stream, not from the 60 s batch."""
from __future__ import annotations

from ..detections.engine import DetectionDraft, DetectionRule, RuleContext, registry

DESCRIPTIONS = {
    'sentinel.recon': ('Host reconnaissance', 'medium', 'Burst of 404s / scanner user agents from one address (T1595).'),
    'sentinel.bruteforce': ('SSH password guessing', 'medium', 'Series of failed SSH logins from one address (T1110).'),
    'sentinel.bruteforce_success': ('SSH login after guessing', 'high', 'Successful SSH login from an address that was guessing passwords.'),
    'sentinel.web_attack': ('Web application injection', 'high', 'SQL injection signatures in requests to the protected web app (T1190).'),
    'sentinel.web_exec': ('Web shell command request', 'high', 'Command parameters sent to a script in an upload directory (T1505.003).'),
    'sentinel.webshell': ('Script dropped in web root', 'high', 'A new script file appeared in the web server document root (T1505.003).'),
    'sentinel.web_exec_process': ('Shell spawned by the web server', 'high', 'The web server account started a shell or child process (T1059).'),
    'sentinel.reverse_shell': ('Reverse shell', 'critical', 'A shell holds an outbound network connection (T1059).'),
    'sentinel.c2_connection': ('Web account outbound connection', 'high', 'The web server account opened an outbound connection.'),
    'sentinel.backdoor_listener': ('Backdoor listener', 'high', 'The web server account opened a listening port.'),
    'sentinel.persistence_cron': ('Cron persistence', 'high', 'A crontab entry was added (T1053.003).'),
    'sentinel.persistence_ssh_key': ('SSH key persistence', 'high', 'A key was added to authorized_keys (T1098.004).'),
    'sentinel.critical_file': ('Critical file changed', 'critical', 'passwd/shadow/sudoers changed: a human must review.'),
    'sentinel.incident': ('Host incident (level 3)', 'critical', 'An entity crossed the incident threshold or completed a chain of 3+ stages.'),
    'sentinel.critical': ('Critical host event (level 4)', 'critical', 'A critical event that always needs a human.'),
    'sentinel.action_failed': ('Defensive action failed (level 4)', 'critical', 'A host action failed or could not be rolled back.'),
}


class SentinelRule(DetectionRule):
    # category must match the rule-id prefix (Argus registry contract): rule_id is sentinel.* (ТЗ М2)
    category = 'sentinel'
    tags = ['airsec', 'sentinel']
    default_params: dict = {'managed_by': 'sentinel'}  # streaming engine, not the 60 s batch; kept non-empty for the registry contract

    def __init__(self, rule_id: str, name: str, severity: str, description: str):
        self.id = rule_id
        self.name = name
        self.severity = severity
        self.description = description
        self.remediation = ('Review the Sentinel evidence and the autoresponse actions taken; roll back from the AIR-sec page if the activity '
                            'was legitimate.')

    def evaluate(self, ctx: RuleContext) -> list[DetectionDraft]:
        return []


def register_all(extra_rule_ids: list[str] | None = None) -> dict[str, SentinelRule]:
    out = {}
    for rule_id in sorted(set(DESCRIPTIONS) | set(extra_rule_ids or [])):
        name, severity, description = DESCRIPTIONS.get(rule_id, (rule_id.split('.', 1)[1].replace('_', ' ').title(), 'high', 'AIR-sec Sentinel rule.'))
        rule = registry._rules.get(rule_id)
        if not isinstance(rule, SentinelRule):
            rule = SentinelRule(rule_id, name, severity, description)
            registry.register(rule)
        out[rule_id] = rule
    return out
