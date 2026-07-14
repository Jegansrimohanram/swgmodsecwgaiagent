from typing import Any, TypedDict


class WorkflowState(TypedDict, total=False):
    settings: Any
    window_start: str
    window_end: str
    events: list[dict[str, Any]]
    findings: dict[str, Any]
    ai_interpretation: str
    report_markdown: str
    report_path: str
    error: str
