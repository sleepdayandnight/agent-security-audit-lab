"""Small source-only checks for common configuration and cryptography mistakes."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    cwe: str
    line: int
    title: str
    remediation: str


RULE_METADATA = {
    "PY001": (
        "high", "CWE-798", "代码中写入固定凭据",
        "通过部署环境或密钥管理服务加载凭据，并轮换已经进入版本历史的真实凭据。",
    ),
    "PY002": (
        "high", "CWE-295", "创建跳过证书校验的 TLS 上下文",
        "使用 ssl.create_default_context()，并通过可信 CA 配置私有服务的证书链。",
    ),
    "PY003": (
        "medium", "CWE-328", "使用 MD5 或 SHA-1 计算摘要",
        "确认摘要用途。完整性指纹可迁移到 SHA-256，消息认证需要 HMAC 等认证机制。",
    ),
    "JAVA001": (
        "high", "CWE-798", "代码中写入固定凭据",
        "通过部署环境或密钥管理服务加载凭据，并轮换已经进入版本历史的真实凭据。",
    ),
    "JAVA002": (
        "medium", "CWE-328", "使用 MD5 或 SHA-1 计算摘要",
        "确认摘要用途。完整性指纹可迁移到 SHA-256，消息认证需要 HMAC 等认证机制。",
    ),
    "JAVA003": (
        "medium", "CWE-327", "显式使用 ECB 或依赖 AES 默认模式",
        "显式选用 AES/GCM/NoPadding，并在同一密钥下为每次加密使用唯一 nonce。",
    ),
}
_CREDENTIAL_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|secret|token|api_key|access_key|private_key)$"
)
_WEAK_DIGESTS = {"md5", "sha1", "sha-1"}
_JAVA_TOKEN = re.compile(
    r"(?P<space>\s+)"
    r"|(?P<comment>//[^\r\n]*|/\*[\s\S]*?(?:\*/|$))"
    r'|(?P<text_block>"""(?:\\[\s\S]|(?!""")[\s\S])*(?:"""|$))'
    r'|(?P<string>"(?:\\.|[^"\\\r\n])*")'
    r"|(?P<char>'(?:\\.|[^'\\\r\n])*')"
    r"|(?P<identifier>[^\W\d][\w$]*|\$[\w$]*)"
    r"|(?P<punctuation>.)"
)


def scan_source(language: str, source: str) -> list[Finding]:
    """Scan in-memory source and return findings containing rule metadata and locations."""
    if language == "python":
        findings = _scan_python(ast.parse(source))
    elif language == "java":
        findings = _scan_java(source)
    else:
        raise ValueError(f"Unsupported language: {language}")
    return sorted(findings, key=lambda finding: (finding.line, finding.rule_id))


def _finding(rule_id: str, line: int) -> Finding:
    severity, cwe, title, remediation = RULE_METADATA[rule_id]
    return Finding(rule_id, severity, cwe, line, title, remediation)


def _credential_name(name: str) -> bool:
    separated = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", separated)
    return _CREDENTIAL_NAME.search(separated.lower()) is not None


def _scan_python(tree: ast.Module) -> list[Finding]:
    aliases = _python_aliases(tree)
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = _python_literal(node.value)
            if isinstance(value, (str, bytes)) and value:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(_credential_name(_python_target_name(target)) for target in targets):
                    findings.append(_finding("PY001", node.lineno))
        if isinstance(node, ast.Call):
            rule_id = _python_call_rule(node, aliases)
            if rule_id:
                findings.append(_finding(rule_id, node.lineno))
    return findings


def _python_aliases(tree: ast.Module) -> dict[str, str]:
    aliases = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                aliases[alias.asname or root] = alias.name if alias.asname else root
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _python_target_name(target: ast.expr) -> str:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def _python_literal(node: ast.expr | None) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _python_call_name(node: ast.expr, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, "")
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        module = aliases.get(node.value.id, "")
        return f"{module}.{node.attr}"
    return ""


def _python_call_rule(node: ast.Call, aliases: dict[str, str]) -> str | None:
    name = _python_call_name(node.func, aliases)
    if name == "ssl._create_unverified_context":
        return "PY002"
    if name not in {"hashlib.md5", "hashlib.sha1", "hashlib.new"}:
        return None

    keywords = {keyword.arg: _python_literal(keyword.value) for keyword in node.keywords}
    if keywords.get("usedforsecurity") is False:
        return None
    if name == "hashlib.new":
        algorithm = _python_literal(node.args[0]) if node.args else keywords.get("name")
        if not isinstance(algorithm, str) or algorithm.casefold() not in _WEAK_DIGESTS:
            return None
    return "PY003"


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    line: int


def _java_tokens(source: str) -> list[_Token]:
    tokens = []
    line = 1
    for match in _JAVA_TOKEN.finditer(source):
        kind = match.lastgroup
        value = match.group()
        if kind and kind not in {"space", "comment"}:
            tokens.append(_Token(kind, value, line))
        line += value.count("\n")
    return tokens


def _scan_java(source: str) -> list[Finding]:
    tokens = _java_tokens(source.replace("\r\n", "\n").replace("\r", "\n"))
    findings = []
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        if _credential_name(token.value) and _java_credential_assignment(tokens[index + 1 : index + 4]):
            findings.append(_finding("JAVA001", token.line))
        if token.value in {"MessageDigest", "Cipher"}:
            rule_id = _java_call_rule(token.value, tokens[index + 1 : index + 6])
            if rule_id:
                findings.append(_finding(rule_id, token.line))
    return findings


def _java_credential_assignment(tokens: list[_Token]) -> bool:
    if len(tokens) != 3:
        return False
    operator, literal, end = tokens
    return (
        operator.value == "="
        and literal.kind in {"string", "text_block"}
        and literal.value not in {'""', '""""""'}
        and end.value in {";", ",", ")", "}"}
    )


def _java_call_rule(owner: str, tokens: list[_Token]) -> str | None:
    if len(tokens) != 5:
        return None
    dot, method, opening, literal, delimiter = tokens
    if (dot.value, method.value, opening.value) != (".", "getInstance", "("):
        return None
    if literal.kind != "string" or delimiter.value not in {")", ","}:
        return None
    algorithm = literal.value[1:-1].strip().casefold()
    if owner == "MessageDigest" and algorithm in _WEAK_DIGESTS:
        return "JAVA002"
    if owner == "Cipher" and (algorithm == "aes" or "/ecb/" in algorithm):
        return "JAVA003"
    return None
