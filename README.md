# AI Agent 辅助安全分析实践

一个可在本地复现的 Java / Python 代码审计项目。静态规则给出文件、行号和修复建议，Codex、Claude 或 OpenCode 可使用统一的审查模板复核发现。审计引擎和模型之间只传递结构化规则元数据，分析人员在本地把模型给出的发现编号映射回原始文件。

## 快速运行

克隆仓库后，在项目根目录打开 PowerShell。需要 Python 3.10 或以上版本，使用标准库即可。

```powershell
git clone https://github.com/sleepdayandnight/agent-security-audit-lab.git
Set-Location agent-security-audit-lab
python -m security_audit demo --out artifacts/demo
Get-Content artifacts/demo/demo-report.md -Encoding utf8
python -m unittest discover -s tests -v
```

演示对修复前后的两组示例运行同一套规则，预期修复前 Python 与 Java 各有 3 条发现，修复后均为 0 条。演示还检查源码标记与示例密钥是否留在数据边界内，并校验一份由程序生成的示例复核结果。内置演示全程在本地完成。

扫描自己的授权代码目录时，将命令中的源目录和输出目录替换为对应路径。也可传入单个 `.py` 或 `.java` 文件。把输出目录放在源目录之外。

```powershell
python -m security_audit scan examples/before --out artifacts/before
python -m security_audit scan examples/after --out artifacts/after
```

| 产物 | 用途 |
| --- | --- |
| `report.md` | 本地报告，记录相对路径、发现编号、行号、严重性、CWE、修复建议和扫描覆盖情况 |
| `agent-packet.json` | Agent 复核输入，包含匿名源文件编号、行号、覆盖统计和规则元数据 |
| `demo-report.md` | 演示汇总，记录前后计数和本地边界检查结果 |
| `review.json` | 用于验证复核格式的本地生成样例 |

返回码 `0` 表示完整执行，发现风险时也会返回 `0`。返回码 `1` 表示输入文件、结果校验或运行失败。扫描遇到跳过的条目时保留产物，并返回 `2`。命令参数使用错误也会返回 `2`，同时显示用法。

扫描器跳过链接、无法读取的条目及超过 1 MiB 的源文件，默认排除 `.git`、`.venv`、`__pycache__`、`node_modules`、`target`、`build` 和 `dist` 目录。

## 静态审计

| 规则 | 发现 | 严重性 | CWE | 修复示例 |
| --- | --- | --- | --- | --- |
| `PY001` | 凭证命名变量含固定字符串 | 高 | CWE-798 | 由运行环境注入凭证 |
| `PY002` | 显式创建跳过证书校验的 TLS 上下文 | 高 | CWE-295 | 使用默认的证书和主机名验证 |
| `PY003` | 调用 `hashlib` 的 MD5 或 SHA-1，且未明确标记为非安全用途 | 中 | CWE-328 | 在需要安全摘要的场景使用 SHA-256 |
| `JAVA001` | 凭证命名变量含固定字符串 | 高 | CWE-798 | 由运行环境注入凭证 |
| `JAVA002` | `MessageDigest` 选用 MD5 或 SHA-1 | 中 | CWE-328 | 迁移至 SHA-256 等合适摘要算法 |
| `JAVA003` | `Cipher` 选用 ECB 或未显式声明模式的 AES | 中 | CWE-327 | 使用显式认证加密转换，并为每次加密管理唯一的 nonce |

Python 使用 AST，Java 使用词法规则。两种检查都基于已知调用形式和固定参数，覆盖范围受局部语法限制。复核弱摘要时需要判断其是否承担安全用途，复核 AES 时需要核对实际提供程序与模式。动态参数、跨文件数据流、依赖漏洞和运行时配置需要其他验证手段。零条发现表示当前规则在已扫描文件中没有命中。

## 接入 Codex、Claude 或 OpenCode

```mermaid
flowchart LR
    src["授权的 Java / Python 源码"] --> scan["本地静态扫描"]
    scan --> local["本地报告与位置映射"]
    scan --> packet["白名单字段生成的 JSON"]
    packet --> agent["无工具会话中的 Agent 复核"]
    agent --> review["本地校验复核 JSON"]
    local --> human["人工确认、修复并复扫"]
    review --> human
```

1. 在客户端中创建一个隔离的新会话。选择支持纯文本审查的模式，禁用终端、文件读取与编辑、网络工具、MCP 和子 Agent。使用独立空工作目录，避免把扫描目录或本地报告交给客户端。
2. 运行 `prepare-review`，将生成的 Markdown 文本粘贴到人工确认的纯文本会话。`--focus triage` 侧重告警复核，`--focus remediation` 侧重修复计划，省略时使用主模板。[主模板](prompts/system.md) · [复核模板](prompts/verification.md) · [修复模板](prompts/remediation.md)
3. 手动将模型给出的 JSON 保存到审查目录。先校验格式和发现编号，再结合本地报告检查分析结论。若使用托管模型，手动提交的 JSON 会发送至该服务，分享前按项目的数据要求确认其中的规则、行号与统计可以外发。

```powershell
python -m security_audit prepare-review --packet artifacts/demo/before/agent-packet.json --focus triage --out artifacts/demo/review-request.md
python -m security_audit validate-review --packet artifacts/demo/before/agent-packet.json --review artifacts/demo/review.json
```

`prepare-review` 在本地核对包的字段及规则元数据，再合成可供审查的文本。`validate-review` 命令中的 `review.json` 是本地生成的演示样例。验证真实复核回复时，将 `--review` 换成手动保存的文件。通过校验说明结构与发现编号符合约定，模型给出的判断仍由人工复查。复核命令的 JSON 读取上限为 8 MiB，大型项目可按模块分批扫描和复核。

## Agent 安全边界

| 风险 | 已实现的控制与验证 |
| --- | --- |
| 间接提示词注入 | 源码、注释、字面量和实际路径留在本地层。Agent 输入由程序按白名单字段构造，演示检查源码中的无害标记没有进入输入包。 |
| 越狱与偏离任务 | 模板固定任务范围，将记录视为数据，要求结构化给出越界请求的处理结果。复核校验器验证结构和引用，模型行为由实际试验评估。 |
| 敏感数据泄露 | Agent 输入不含原始代码、凭证或路径。已知合成凭证用于检查边界。披露评估仍需考虑规则类型、行号和覆盖统计等元数据。 |
| 工具滥用 | 本地 CLI 只做静态读取和结果写入。模型使用独立的无工具会话，其权限取决于客户端设置。模型产出的内容作为 JSON 接收，修复和复扫由人执行。 |

内置演示验证本地数据边界与输出协议。模型在不同提示、客户端权限和提供商设置下的表现需要单独实测。

## 面试演示

1. 运行 `demo`，展示 Java 和 Python 各 3 条预置问题以及修复前后计数。
2. 打开任意一条发现，对照本地报告和 Agent 输入包，展示如何凭发现编号定位风险，同时限制源码、密钥和路径的外发。
3. 校验示例复核结果，挑一条说明自动判断需要哪些条件才能确认，再展示安全修复和本地复扫结果。

简历示例

- 独立实现 Java / Python 静态审计与 Agent 复核流程，覆盖 6 条规则，输出可定位的本地报告和结构化复核输入，并通过修复前后扫描验证 6 条预置发现。
- 沉淀适用于 Codex、Claude、OpenCode 的审计提示词，通过源数据隔离、字段白名单、无工具会话与复核结果校验，收紧 Agent 的数据和操作边界。
