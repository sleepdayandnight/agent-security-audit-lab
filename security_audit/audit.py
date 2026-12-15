import html
import io
import os
import stat
import tokenize
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from .scanner import scan_source


LANGUAGES = {".py": "python", ".java": "java"}
MAX_SOURCE_BYTES = 1024 * 1024
IGNORED_DIRECTORIES = frozenset({
    ".git", ".venv", "__pycache__", "node_modules", "target", "build", "dist",
})
REVIEW_SCOPE = "static_code_review"
SKIP_LABELS = {
    "link": "链接或重解析点",
    "unreadable": "无法读取或枚举",
    "nonregular": "非常规文件",
    "too_large": "超过 1 MiB",
    "encoding": "不支持的编码或无效文本",
    "syntax": "分析器无法解析",
}


@dataclass(frozen=True)
class AuditResult:
    packet: dict
    sources: dict[str, str]
    skipped: list[tuple[str, str]]


def is_link(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def relative_path(path: Path, base: Path) -> str:
    return path.relative_to(base).as_posix()


def list_sources(directory: Path, skipped: list[tuple[str, str]]) -> list[Path]:
    paths = []
    pending = [directory]
    while pending:
        parent = pending.pop()
        try:
            children = sorted(parent.iterdir(), key=lambda entry: entry.name)
        except OSError:
            skipped.append((relative_path(parent, directory), "unreadable"))
            continue
        for child in children:
            if child.name.casefold() in IGNORED_DIRECTORIES:
                continue
            is_source = child.suffix.lower() in LANGUAGES
            try:
                info = child.lstat()
            except OSError:
                skipped.append((relative_path(child, directory), "unreadable"))
                continue
            if is_link(info):
                skipped.append((relative_path(child, directory), "link"))
            elif stat.S_ISDIR(info.st_mode):
                pending.append(child)
            elif is_source:
                paths.append(child)
    return sorted(paths, key=lambda path: relative_path(path, directory))


def scan_path(root: Path) -> AuditResult:
    root = root.absolute()
    for component in (*reversed(root.parents), root):
        if is_link(component.lstat()):
            raise ValueError("扫描路径含链接或重解析点，请使用实际路径。")
    root_info = root.lstat()
    skipped = []
    if stat.S_ISDIR(root_info.st_mode):
        base = root
        paths = list_sources(root, skipped)
    elif stat.S_ISREG(root_info.st_mode) and root.suffix.lower() in LANGUAGES:
        base = root.parent
        paths = [root]
    else:
        raise ValueError("请选择目录或单个 .py / .java 文件。")

    scan_id = uuid4().hex[:12]
    sources = {}
    findings = []
    for path in paths:
        local_path = relative_path(path, base)
        language = LANGUAGES[path.suffix.lower()]
        try:
            info = path.lstat()
            if is_link(info):
                skipped.append((local_path, "link"))
                continue
            if not stat.S_ISREG(info.st_mode):
                skipped.append((local_path, "nonregular"))
                continue
            if info.st_size > MAX_SOURCE_BYTES:
                skipped.append((local_path, "too_large"))
                continue
            with path.open("rb") as source_file:
                data = source_file.read(MAX_SOURCE_BYTES + 1)
        except OSError:
            skipped.append((local_path, "unreadable"))
            continue
        if len(data) > MAX_SOURCE_BYTES:
            skipped.append((local_path, "too_large"))
            continue

        try:
            encoding = "utf-8-sig"
            if language == "python":
                encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
            source = data.decode(encoding)
        except (LookupError, SyntaxError, UnicodeError):
            skipped.append((local_path, "encoding"))
            continue
        try:
            matches = scan_source(language, source)
        except (SyntaxError, RecursionError, ValueError):
            skipped.append((local_path, "syntax"))
            continue

        source_id = f"S{len(sources) + 1:04d}"
        sources[source_id] = local_path
        for match in matches:
            findings.append({
                "id": f"F-{scan_id}-{len(findings) + 1:04d}",
                "rule_id": match.rule_id,
                "language": language,
                "source_id": source_id,
                "line": match.line,
                "severity": match.severity,
                "cwe": match.cwe,
                "title": match.title,
                "remediation": match.remediation,
            })

    packet = {
        "schema_version": 1,
        "review_scope": REVIEW_SCOPE,
        "findings": findings,
        "coverage": {
            "candidate": len(sources) + len(skipped),
            "scanned": len(sources),
            "skipped": len(skipped),
        },
    }
    return AuditResult(packet=packet, sources=sources, skipped=sorted(skipped))


def markdown_path(value: str) -> str:
    safe = "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in value)
    escaped = html.escape(safe)
    return "".join(f"&#{ord(char)};" if char in "[]()!*_|`\\~" else char for char in escaped)


def render_report(result: AuditResult) -> str:
    packet = result.packet
    coverage = packet["coverage"]
    findings = packet["findings"]
    lines = [
        "# 本地代码审计报告", "",
        f"扫描 {coverage['scanned']} / {coverage['candidate']} 个条目，"
        f"跳过 {coverage['skipped']} 个，共命中 {len(findings)} 条规则。", "",
        "本报告含本地路径。Agent 复核使用单独生成的输入包。", "",
        "## 命中结果", "",
    ]
    if not findings:
        lines.extend(["本次扫描的文件没有命中已启用规则。", ""])
    for item in findings:
        path = markdown_path(result.sources[item["source_id"]])
        lines.extend([
            f"### {item['rule_id']} · {item['title']}", "",
            f"{path} 第 {item['line']} 行 · {item['severity']} · {item['cwe']} · `{item['id']}`", "",
            item["remediation"], "",
        ])
    lines.extend(["## 源文件索引", ""])
    if not result.sources:
        lines.extend(["没有已扫描文件。", ""])
    for source_id, path in result.sources.items():
        lines.append(f"- `{source_id}` · {markdown_path(path)}")
    if result.skipped:
        lines.extend(["", "## 跳过的条目", ""])
        for path, reason in result.skipped:
            lines.append(f"- {markdown_path(path)} · {SKIP_LABELS[reason]}")
    return "\n".join(lines).rstrip() + "\n"
