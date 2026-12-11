import json

import pytest

from core.agents.base_agent import AgentError, BaseAgent, parse_scan_report
from core.agents.security_agent import AegisAgent

FINDING = {
    "file": "app.py",
    "line": 3,
    "cwe": "CWE-89",
    "owasp": "A03:2021 - Injection",
    "severity": "High",
    "description": "SQL injection.",
    "fix_diff": "",
}
VALID_JSON = json.dumps({"findings": [FINDING]})


class FakeClient:
    def __init__(self, response=VALID_JSON):
        self.response = response
        self.calls = []

    def generate(self, prompt):
        self.calls.append(prompt)
        return self.response


def test_parse_plain_json():
    assert len(parse_scan_report(VALID_JSON).findings) == 1


def test_parse_fenced_json():
    report = parse_scan_report(f"```json\n{VALID_JSON}\n```")
    assert report.findings[0].file == "app.py"


def test_parse_no_json_object():
    with pytest.raises(AgentError):
        parse_scan_report("no vulnerabilities here")


def test_parse_invalid_json():
    with pytest.raises(AgentError, match="not valid JSON"):
        parse_scan_report('{"findings": [}')


def test_parse_missing_field():
    bad = {k: v for k, v in FINDING.items() if k != "severity"}
    with pytest.raises(AgentError, match="expected schema"):
        parse_scan_report(json.dumps({"findings": [bad]}))


def test_analyze_empty_diff_skips_model():
    client = FakeClient()
    report = AegisAgent(client).analyze("   \n")
    assert report.findings == []
    assert client.calls == []


def test_analyze_returns_findings():
    client = FakeClient()
    report = AegisAgent(client).analyze("+query = 'x' + uid")
    assert report.findings[0].cwe == "CWE-89"
    assert "Git diff:\n+query" in client.calls[0]


def test_system_prompt_keywords():
    prompt = AegisAgent(FakeClient()).get_system_prompt()
    for word in ("OWASP", "CWE", "JSON"):
        assert word in prompt


def test_base_agent_is_abstract():
    with pytest.raises(TypeError):
        BaseAgent(FakeClient())


def test_system_prompt_mentions_secrets_eval_and_fix_diff():
    from core.agents.security_agent import SYSTEM_PROMPT

    assert "CWE-798" in SYSTEM_PROMPT
    assert "CWE-95" in SYSTEM_PROMPT
    assert "fix_diff" in SYSTEM_PROMPT
