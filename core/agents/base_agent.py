"""Base agent abstraction and model-output parsing helpers."""

import json
from abc import ABC, abstractmethod

from pydantic import ValidationError

from core.schemas import ScanReport


class AgentError(Exception):
    """Raised when the model output cannot be parsed or validated."""


def parse_scan_report(raw: str) -> ScanReport:
    """Parse raw model output into a validated ScanReport."""
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise AgentError("Model response does not contain a JSON object.")

    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise AgentError("Model response is not valid JSON.") from exc

    try:
        return ScanReport.model_validate(data)
    except ValidationError as exc:
        raise AgentError(
            f"Model response does not match the expected schema: "
            f"{exc.error_count()} error(s)."
        ) from exc


class BaseAgent(ABC):
    """Abstract agent that sends a git diff to an LLM client."""

    def __init__(self, llm_client):
        self.client = llm_client

    @abstractmethod
    def get_system_prompt(self) -> str:
        """Return the system prompt for this agent."""

    def analyze(self, diff: str) -> ScanReport:
        """Analyze a git diff and return a validated ScanReport."""
        if not diff.strip():
            return ScanReport(findings=[])
        prompt = self.get_system_prompt() + "\n\nGit diff:\n" + diff
        raw = self.client.generate(prompt)
        return parse_scan_report(raw)
