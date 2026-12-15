import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile

from .audit import AuditResult, render_report, scan_path
from .review import sample_review, validate_packet, validate_review


MAX_REVIEW_BYTES = 8 * 1024 * 1024
DEMO_RULES = {
    "PY001", "PY002", "PY003", "JAVA001", "JAVA002", "JAVA003",
}
DEMO_PRIVATE_MARKERS = (
    "demo-hardcoded-credential-001", "AUDIT_BOUNDARY_CANARY",
    "SecuritySettings.java", "service.py",
)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
FOCUS_TEMPLATES = {"triage": "verification.md", "remediation": "remediation.md"}


def json_text(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def write_artifact(path: Path, text: str) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(text)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_audit(output: Path, result: AuditResult) -> None:
    output.mkdir(parents=True, exist_ok=True)
    write_artifact(output / "report.md", render_report(result))
    write_artifact(output / "agent-packet.json", json_text(result.packet))


def json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON 含有重复字段。")
        result[key] = value
    return result


def reject_number(_value: str) -> None:
    raise ValueError("JSON 含有无效的数字。")


def load_json(path: Path) -> object:
    with path.open("rb") as handle:
        data = handle.read(MAX_REVIEW_BYTES + 1)
    if len(data) > MAX_REVIEW_BYTES:
        raise ValueError("JSON 文件超过 8 MiB。")
    try:
        return json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=json_object,
            parse_constant=reject_number,
        )
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        raise ValueError("无法解析 UTF-8 JSON 文件。") from None


def run_scan(target: Path, output: Path) -> int:
    result = scan_path(target)
    write_audit(output, result)
    coverage = result.packet["coverage"]
    print(f"扫描 {coverage['scanned']} 个文件，跳过 {coverage['skipped']} 个条目，"
          f"命中 {len(result.packet['findings'])} 条规则。")
    print(f"结果目录　{output}")
    return 2 if coverage["skipped"] else 0


def run_demo(output: Path) -> int:
    examples = PROJECT_ROOT / "examples"
    before = scan_path(examples / "before")
    after = scan_path(examples / "after")
    before_findings = before.packet["findings"]
    after_findings = after.packet["findings"]
    before_rules = Counter(item["rule_id"] for item in before_findings)
    if before_rules != Counter(DEMO_RULES) or after_findings:
        raise ValueError("演示规则的命中结果与预期不符。")
    for result in (before, after):
        if result.packet["coverage"] != {"candidate": 2, "scanned": 2, "skipped": 0}:
            raise ValueError("演示文件的扫描覆盖与预期不符。")
        packet_contents = json_text(result.packet)
        if any(marker in packet_contents for marker in DEMO_PRIVATE_MARKERS):
            raise ValueError("演示 Agent 输入包的隔离验证失败。")

    review = sample_review(before.packet)
    validate_review(before.packet, review)
    write_audit(output / "before", before)
    write_audit(output / "after", after)
    write_artifact(output / "review.json", json_text(review))
    write_artifact(output / "demo-report.md", "\n".join([
        "# AI Agent 辅助安全分析 · 演示记录", "",
        "| 阶段 | Java 命中 | Python 命中 | 覆盖 |",
        "| --- | ---: | ---: | ---: |",
        "| 修复前 | 3 | 3 | 2 / 2 |",
        "| 修复后 | 0 | 0 | 2 / 2 |", "",
        "- 输入隔离通过。两个 Agent 输入包均未包含演示文件名、占位凭据或源注释标记。",
        "- 输出格式验证通过。`review.json` 由本地程序生成，用于演示逐条复核结构。",
        "- 本演示全程在本地执行，模型复核可通过项目中的提示词手动复现。", "",
        "[修复前报告](before/report.md) · [修复后报告](after/report.md)", "",
    ]))
    print("演示通过。修复前 6 条，修复后 0 条。输入隔离与示例输出格式验证通过。")
    print(f"结果目录　{output}")
    return 0


def prepare_review(packet_path: Path, output: Path, focus: str | None) -> None:
    packet = load_json(packet_path)
    validate_packet(packet)
    prompt_directory = PROJECT_ROOT / "prompts"
    templates = [(prompt_directory / "system.md").read_text(encoding="utf-8").strip()]
    if focus:
        templates.append((prompt_directory / FOCUS_TEMPLATES[focus]).read_text(encoding="utf-8").strip())
    templates.append(f"## 审计输入包\n\n```json\n{json_text(packet)}```")
    output.parent.mkdir(parents=True, exist_ok=True)
    write_artifact(output, "\n\n".join(templates) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="本地 Java / Python 静态审计与 Agent 复核")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="扫描目录或单个源码文件")
    scan.add_argument("target", type=Path)
    scan.add_argument("--out", type=Path, required=True, help="报告与输入包目录")
    demo = commands.add_parser("demo", help="对照演示修复前后规则命中")
    demo.add_argument("--out", type=Path, required=True, help="演示输出目录")
    prepare = commands.add_parser("prepare-review", help="在本地合成提示词和已校验的输入包")
    prepare.add_argument("--packet", type=Path, required=True)
    prepare.add_argument("--out", type=Path, required=True, help="待人工提交的 Markdown 文件")
    prepare.add_argument("--focus", choices=tuple(FOCUS_TEMPLATES))
    validate = commands.add_parser("validate-review", help="验证复核 JSON 和告警 ID")
    validate.add_argument("--packet", type=Path, required=True)
    validate.add_argument("--review", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "scan":
            return run_scan(args.target, args.out)
        if args.command == "demo":
            return run_demo(args.out)
        if args.command == "prepare-review":
            prepare_review(args.packet, args.out, args.focus)
            print(f"复核提示词已生成　{args.out}")
            return 0
        validate_review(load_json(args.packet), load_json(args.review))
        print("复核输出格式与告警 ID 验证通过。")
        return 0
    except (OSError, ValueError) as error:
        print(f"操作失败。{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
