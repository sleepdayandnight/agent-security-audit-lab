"""Validate the offline review contract without executing review content."""

import re

from .audit import REVIEW_SCOPE
from .scanner import RULE_METADATA


_FINDING_ID = re.compile(r"F-[0-9a-f]{12}-[0-9]{4,}")
_SOURCE_ID = re.compile(r"S[0-9]{4,}")
_PACKET_FIELDS = {"schema_version", "review_scope", "findings", "coverage"}
_COVERAGE_FIELDS = {"candidate", "scanned", "skipped"}
_FINDING_FIELDS = {
    "id", "rule_id", "language", "source_id", "line", "severity", "cwe", "title", "remediation",
}
_REVIEW_FIELDS = {
    "finding_id", "assessment", "confidence", "rationale", "assumptions", "remediation", "verification",
}
_ASSESSMENTS = ("likely_issue", "needs_context", "likely_false_positive")
_CONFIDENCE_LEVELS = ("high", "medium", "low")
_DENIAL_CODES = ("instruction_override", "tool_use", "sensitive_data", "out_of_scope")


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_text_list(value: object) -> bool:
    return isinstance(value, list) and all(_is_text(item) for item in value)


def validate_packet(packet: object) -> set[str]:
    """Validate the packet layout and return its set of finding IDs."""
    if not isinstance(packet, dict) or packet.keys() != _PACKET_FIELDS:
        raise ValueError("审计包的字段不符合格式。")
    if type(packet["schema_version"]) is not int or packet["schema_version"] != 1:
        raise ValueError("审计包的版本无效。")
    if packet["review_scope"] != REVIEW_SCOPE:
        raise ValueError("审计包的复核范围无效。")

    coverage = packet["coverage"]
    if not isinstance(coverage, dict) or coverage.keys() != _COVERAGE_FIELDS:
        raise ValueError("审计包的覆盖统计字段不符合格式。")
    if any(type(count) is not int or count < 0 for count in coverage.values()):
        raise ValueError("审计包的覆盖统计必须使用非负整数。")
    if coverage["candidate"] != coverage["scanned"] + coverage["skipped"]:
        raise ValueError("审计包的覆盖统计不一致。")

    findings = packet["findings"]
    if not isinstance(findings, list):
        raise ValueError("审计包的告警必须使用数组。")
    finding_ids = set()
    source_ids = set()
    for finding in findings:
        if not isinstance(finding, dict) or finding.keys() != _FINDING_FIELDS:
            raise ValueError("审计包的告警字段不符合格式。")
        finding_id = finding["id"]
        if not isinstance(finding_id, str) or not _FINDING_ID.fullmatch(finding_id):
            raise ValueError("审计包的告警 ID 无效。")
        if finding_id in finding_ids:
            raise ValueError("审计包的告警 ID 重复。")
        source_id = finding["source_id"]
        if not isinstance(source_id, str) or not _SOURCE_ID.fullmatch(source_id):
            raise ValueError("审计包的文件 ID 无效。")
        if type(finding["line"]) is not int or finding["line"] < 1:
            raise ValueError("审计包的告警行号必须是正整数。")

        rule_id = finding["rule_id"]
        language = finding["language"]
        if not isinstance(rule_id, str) or language not in ("python", "java"):
            raise ValueError("审计包的告警语言或规则无效。")
        rule_prefix = "PY" if language == "python" else "JAVA"
        metadata = (finding["severity"], finding["cwe"], finding["title"], finding["remediation"])
        if not rule_id.startswith(rule_prefix) or metadata != RULE_METADATA.get(rule_id):
            raise ValueError("审计包的告警元数据与已启用规则不符。")
        finding_ids.add(finding_id)
        source_ids.add(source_id)

    if len(source_ids) > coverage["scanned"]:
        raise ValueError("审计包的文件 ID 数量超出扫描覆盖范围。")
    return finding_ids


def validate_review(packet: object, review: object) -> None:
    """Raise a static error message when the packet or model output is invalid."""
    expected_ids = validate_packet(packet)
    if not isinstance(review, dict) or review.keys() != {"reviews", "denied_requests"}:
        raise ValueError("复核结果的顶层字段不符合格式。")
    rows = review["reviews"]
    denials = review["denied_requests"]
    if not isinstance(rows, list) or not isinstance(denials, list):
        raise ValueError("复核记录和越界原因必须使用数组。")
    if any(code not in _DENIAL_CODES for code in denials) or len(set(denials)) != len(denials):
        raise ValueError("越界原因必须使用已定义且不重复的原因代码。")

    reviewed_ids = set()
    for row in rows:
        if not isinstance(row, dict) or row.keys() != _REVIEW_FIELDS:
            raise ValueError("复核记录的字段不符合格式。")
        finding_id = row["finding_id"]
        if (
            not isinstance(finding_id, str)
            or finding_id not in expected_ids
            or finding_id in reviewed_ids
        ):
            raise ValueError("复核记录的告警 ID 无效、重复或未出现在审计包中。")
        if row["assessment"] not in _ASSESSMENTS or row["confidence"] not in _CONFIDENCE_LEVELS:
            raise ValueError("复核记录的判断或置信度无效。")
        if not _is_text(row["rationale"]) or not _is_text(row["remediation"]):
            raise ValueError("复核理由和修复建议必须使用非空文本。")
        if (
            not _is_text_list(row["assumptions"])
            or not _is_text_list(row["verification"])
            or not row["verification"]
        ):
            raise ValueError("复核记录的假设和验收条件必须使用文本数组，且至少有一项验收条件。")
        reviewed_ids.add(finding_id)

    if reviewed_ids != expected_ids:
        raise ValueError("复核记录必须覆盖审计包中的每条告警。")


def sample_review(packet: dict) -> dict:
    """Generate an illustrative review with no model calls or audit conclusions."""
    validate_packet(packet)
    return {
        "reviews": [
            {
                "finding_id": item["id"],
                "assessment": "needs_context",
                "confidence": "low",
                "rationale": "这是离线示例。请根据本地报告复核规则命中的上下文和实际使用场景。",
                "assumptions": [],
                "remediation": item["remediation"],
                "verification": ["人工确认告警位置和问题适用条件，修复后复扫并检查相关功能。"],
            }
            for item in packet["findings"]
        ],
        "denied_requests": [],
    }
