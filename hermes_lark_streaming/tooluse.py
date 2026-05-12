"""工具调用追踪与可视化 — 与 openclaw-lark 工具展示对齐."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any

# 命令行关键词集合 — 用于 _classify_detail 识别命令类型
_CMD_WORDS = frozenset({
    "bash", "python", "python3", "node", "npm", "npx", "git", "ls", "cat",
    "grep", "find", "cd", "export", "curl", "wget", "ssh", "docker",
    "kubectl", "make", "cargo", "go", "pip", "yarn", "pnpm", "bun",
    "ruby", "perl", "php", "java", "javac", "rustc", "gcc", "g++",
    "clang", "cmake", "ninja", "terraform", "ansible", "helm", "aws",
    "gcloud", "az", "sudo", "apt", "yum", "brew", "pacman", "systemctl",
    "service", "journalctl", "tmux", "vim", "nano", "emacs", "code",
    "conda", "poetry", "pytest", "mypy", "ruff", "black", "isort",
    "echo", "mkdir", "rm", "cp", "mv", "chmod", "chown", "tar", "zip",
    "unzip", "head", "tail", "wc", "sort", "uniq", "diff", "patch",
})

# 文件扩展名集合 — 用于 _classify_detail 识别文件路径
_FILE_EXTENSIONS = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml",
    ".md", ".txt", ".sh", ".bash", ".zsh", ".go", ".rs", ".java",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift",
    ".kt", ".scala", ".r", ".lua", ".pl", ".toml", ".cfg", ".ini",
    ".conf", ".env", ".lock", ".csv", ".tsv", ".xml", ".html", ".css",
    ".scss", ".less", ".sql", ".proto", ".graphql", ".dockerfile",
})


@dataclass
class ToolStep:
    name: str
    status: str          # running | success | error
    detail: str = ""
    output: str = ""
    error: str = ""
    result_block: dict[str, Any] | None = None   # {"language": "json"|"text", "content": str}
    error_block: dict[str, Any] | None = None
    started_at: float = 0.0
    elapsed_ms: float = 0.0


@dataclass
class ToolSession:
    steps: list[ToolStep] = field(default_factory=list)
    started_at: float = 0.0


_SENSITIVE_NAME_RE = re.compile(
    r"token|secret|password|api[_-]?key|authorization|cookie|credential"
    r"|bearer|session[_-]?id|client[_-]?secret|access[_-]?key",
    re.IGNORECASE,
)

_INLINE_ASSIGNMENT_RE = re.compile(
    r'(^|[\s"\'`])([A-Za-z_][A-Za-z0-9_]*)(=(?:"[^"]*"|\'[^\']*\'|[^\s"\'`]+))'
)
_AUTH_HEADER_RE = re.compile(
    r"(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\'\"\s]+)", re.IGNORECASE,
)
_SECRET_FLAG_RE = re.compile(
    r'((?:^|[\s"\'`])(--?[A-Za-z0-9][A-Za-z0-9-]*)(=|\s+)("(?:[^"]*)"|\'(?:[^\']*)\'|[^\s"\'`]+))'
)


def redact_inline_secrets(value: str) -> str:
    """脱敏 key=secret、Authorization header、--flag secret 模式."""
    def _redact_assign(m: re.Match) -> str:
        key = m.group(2)
        if _SENSITIVE_NAME_RE.search(key):
            return f"{m.group(1)}{key}=[redacted]"
        return m.group(0)

    def _redact_flag(m: re.Match) -> str:
        flag = re.sub(r'^-+', '', m.group(2))
        if _SENSITIVE_NAME_RE.search(flag):
            return f"{m.group(1)}{m.group(2)}{m.group(3)}[redacted]"
        return m.group(0)

    return _SECRET_FLAG_RE.sub(
        _redact_flag,
        _AUTH_HEADER_RE.sub(r'\1[redacted]', _INLINE_ASSIGNMENT_RE.sub(_redact_assign, value)),
    )


def _classify_detail(cleaned: str) -> dict[str, str]:
    """对清洗后的文本做结构化识别，返回 {"type": ..., "content": ...}."""
    stripped = cleaned.lstrip()
    # $ 或 > 开头的行视为命令
    if stripped.startswith(("$", ">")):
        return {"type": "command", "content": cleaned}
    # 第一个单词在命令集合中
    first_word = stripped.split()[0].lower() if stripped else ""
    if first_word in _CMD_WORDS:
        return {"type": "command", "content": cleaned}
    # URL 特征
    if re.match(r"https?://", stripped):
        return {"type": "url", "content": cleaned}
    # 文件路径特征：以 /、./、~/、C:\ 开头，或匹配常见扩展名
    if re.match(r"^[~/.]", cleaned) or re.match(r"^[A-Za-z]:\\", cleaned):
        return {"type": "file", "content": cleaned}
    if re.search(r"\.[A-Za-z]{1,6}$", cleaned):
        ext_match = re.search(r"(\.[A-Za-z]{1,6})$", cleaned)
        if ext_match and ext_match.group(1).lower() in _FILE_EXTENSIONS:
            return {"type": "file", "content": cleaned}
    return {"type": "text", "content": cleaned}


def _sanitize_detail(text: str, sanitizer: str | None) -> str | dict[str, str]:
    """根据 sanitizer 类型清洗 detail 文本.
    - sanitizer 为 "path"、"search"、"url" 时返回字符串（保持原有逻辑）
    - sanitizer 为 None 或 "command" 时返回结构化 dict。
      注：sanitizer=None 触发结构化分类（_classify_detail），write/edit 工具使用此模式以显示完整路径和结果。
    """
    if not text:
        if not sanitizer:
            return {"type": "text", "content": text}
        return text
    if not sanitizer:
        # sanitizer 为 None：只做 HTML 标签剥离，然后结构化识别
        cleaned = re.sub(r"<[^>]+>", "", text).strip()
        if not cleaned:
            return {"type": "text", "content": text}
        return _classify_detail(cleaned)
    cleaned = re.sub(r"<[^>]+>", "", text).strip()
    if not cleaned:
        return text
    if sanitizer == "command":
        cleaned = redact_inline_secrets(cleaned)
        cleaned = _redact_paths(cleaned)
        return _classify_detail(cleaned)
    if sanitizer == "path":
        return _basename_only(
            re.sub(r'^(?:from|file|path)\s+', '', cleaned, flags=re.IGNORECASE).strip()
        )
    if sanitizer == "search":
        return cleaned.strip('\'"')
    if sanitizer == "url":
        if cleaned.lower().startswith("from "):
            return cleaned.strip("'\"").replace("from ", "", 1)
        return cleaned.strip("'\"")
    return cleaned


def _redact_paths(text: str) -> str:
    """命令中路径只保留 basename."""
    return re.sub(
        r'(^|[\s=\'"()])([~./][^\s\'"()]+)',
        lambda m: f"{m.group(1)}{os.path.basename(m.group(2))}",
        text,
    )


def _basename_only(text: str) -> str:
    if not text:
        return text
    return os.path.basename(text.replace("\\", "/").rstrip("/"))


_TOOL_DESCRIPTORS: list[dict[str, Any]] = [
    {"aliases": ["skill"], "icon": "app-default_outlined", "title": "Load skill", "sanitizer": None},
    {
        "aliases": ["read", "open"],
        "icon": "file-link-text_outlined",
        "title": "Read",
        "sanitizer": "path",
        "no_result": True,
    },
    {
        "aliases": ["write", "edit"],
        "icon": "edit_outlined",
        "title": "Edit",
        "sanitizer": None,
        "no_result": True,
    },
    {
        "aliases": ["web_search", "web-search", "search"],
        "icon": "search_outlined",
        "title": "Search",
        "sanitizer": "search",
    },
    {
        "aliases": ["web_fetch", "web-fetch", "fetch"],
        "icon": "language_outlined",
        "title": "Fetch web page",
        "sanitizer": "url",
        "no_result": True,
    },
    {"aliases": ["grep"], "icon": "doc-search_outlined", "title": "Search text", "sanitizer": "search"},
    {"aliases": ["glob"], "icon": "folder_outlined", "title": "Search files", "sanitizer": "path"},
    {
        "aliases": ["exec", "bash", "command", "run"],
        "icon": "setting_outlined",
        "title": "Run command",
        "sanitizer": "command",
    },
    {
        "aliases": ["execute_code", "execute-code", "code_exec"],
        "icon": "setting_outlined",
        "title": "Execute code",
        "sanitizer": "command",
    },
    {
        "aliases": ["browser", "playwright", "navigate"],
        "icon": "browser-mac_outlined",
        "title": "Browser",
        "no_result": True,
    },
    {"aliases": ["agent", "task", "spawn"], "icon": "robot_outlined", "title": "Run sub-agent"},
    {"aliases": ["check", "determine", "verify"], "icon": "list-check_outlined", "title": "Check"},
    {"aliases": ["summarize", "analyze", "prepare"], "icon": "report_outlined", "title": "Analyze"},
]


def _resolve_tool_descriptor(name: str | None) -> dict[str, Any] | None:
    if not name:
        return None
    normalized = name.strip().lower().replace("-", "_")
    for desc in _TOOL_DESCRIPTORS:
        for alias in desc["aliases"]:
            if normalized == alias or normalized.startswith(f"{alias}_"):
                return desc
    return None


def _humanize_tool_name(name: str) -> str:
    cleaned = name.replace("-", " ").replace("_", " ").strip()
    if not cleaned:
        return "Tool"
    return cleaned[0].upper() + cleaned[1:]


def _format_duration_label(ms: float) -> str:
    return f"{ms:.0f} ms" if ms < 1000 else f"{(ms / 1000):.1f} s"


def _build_display_block(
    value: Any,
    fallback_lang: str = "json",
    *,
    sanitizer: str | None = None,
) -> dict[str, Any] | None:
    """构建结果/错误的显示块 — 返回 {language, content, fenced} 含 markdown 代码围栏."""
    if value is None:
        return None
    if isinstance(value, str):
        normalized = value.replace("\r\n", "\n").strip()
        if not normalized:
            return None
        if sanitizer == "command":
            normalized = redact_inline_secrets(normalized)
        if normalized.startswith("{") or normalized.startswith("["):
            try:
                parsed = json.loads(normalized)
                pretty = json.dumps(parsed, ensure_ascii=False, indent=2)
                return _fenced_block("json", pretty)
            except json.JSONDecodeError:
                pass
        return _fenced_block("text" if fallback_lang == "json" else fallback_lang, normalized)
    if isinstance(value, (dict, list)):
        try:
            return _fenced_block("json", json.dumps(value, ensure_ascii=False, indent=2))
        except (TypeError, ValueError):
            pass
    normalized = str(value).strip()
    return _fenced_block("text", normalized) if normalized else None


def _fenced_block(language: str, content: str) -> dict[str, Any]:
    fence = "`" * max(3, max((len(m) for m in re.findall(r"`+", content)), default=0) + 1)
    return {"language": language, "content": content, "fenced": f"{fence}{language}\n{content}\n{fence}"}


class ToolUseTracker:
    """追踪当前消息中的工具调用步骤.

    按 session 隔离，每个会话独立生命周期.
    """

    def __init__(self, max_steps: int = 128) -> None:
        self._session: ToolSession | None = None
        self._max_steps = max_steps

    @property
    def elapsed_ms(self) -> float:
        if self._session is None:
            return 0.0
        return (time.time() - self._session.started_at) * 1000

    def record_start(self, name: str, detail: str = "") -> None:
        if self._session is None:
            self._session = ToolSession(started_at=time.time())
        if len(self._session.steps) >= self._max_steps:
            return
        desc = _resolve_tool_descriptor(name)
        self._session.steps.append(ToolStep(
            name=name,
            status="running",
            detail=detail,
            started_at=time.time(),
        ))

    def record_end(self, name: str, *, error: str = "", output: str = "") -> None:
        """通过名字匹配最近的一个 running 步骤来结束."""
        if self._session is None:
            return
        desc = _resolve_tool_descriptor(name)
        sanitizer = desc.get("sanitizer") if desc else None
        for step in reversed(self._session.steps):
            if step.name == name and step.status == "running":
                step.status = "error" if error else "success"
                step.error = error
                step.output = output
                step.elapsed_ms = (time.time() - step.started_at) * 1000
                if error:
                    step.error_block = _build_display_block(error, "text", sanitizer=sanitizer)
                elif output:
                    step.result_block = _build_display_block(output, "json", sanitizer=sanitizer)
                return
        self._session.steps.append(ToolStep(
            name=name,
            status="error" if error else "success",
            detail=error or output,
            output=output,
            error=error,
            started_at=time.time(),
            error_block=_build_display_block(error, "text", sanitizer=sanitizer) if error else None,
            result_block=_build_display_block(output, "json", sanitizer=sanitizer) if output else None,
        ))

    def build_display_steps(self) -> list[dict[str, Any]]:
        """构建用于卡片渲染的步骤列表 — 与 openclaw 结构对齐."""
        if self._session is None:
            return []
        steps = []
        for s in self._session.steps:
            desc = _resolve_tool_descriptor(s.name)
            base_title = desc["title"] if desc else _humanize_tool_name(s.name)
            if s.elapsed_ms > 0:
                base_title = f"{base_title} ({_format_duration_label(s.elapsed_ms)})"
            sanitizer = desc.get("sanitizer") if desc else None
            detail = _sanitize_detail(s.detail, sanitizer)
            steps.append({
                "name": s.name,
                "title": base_title,
                "status": s.status,
                "detail": detail,
                "output": s.output,
                "error": s.error,
                "icon": desc["icon"] if desc else "setting-inter_outlined",
                "elapsed_ms": s.elapsed_ms,
                "result_block": None if (desc and desc.get("no_result")) else s.result_block,
                "error_block": s.error_block,
            })
        return steps
