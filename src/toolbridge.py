"""提示词桥接：Dia 白名单外的工具走文本协议，白名单内的走原生 tools。

Dia 的 /claude/messages 只认自己那份工具表，未知 name 直接整单 400。所以
其余工具（包括客户端挂的 MCP 服务）改成三条腿：

1. 系统提示里加 ``<client_tools>`` 清单和 ``<client_tool_call>`` 调用约定；
2. 历史里的 ``tool_use`` / ``tool_result`` 改写成同一套文本标记；
3. 回复文本里的标记解析回 Anthropic 的 ``tool_use`` 块。

调用写法：````xml <client_tool_call>{"name":...,"arguments":{...}}
</client_tool_call> ````，结果回 ``<client_tool_result tool_use_id=...>``。
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable, Iterator

OPEN_TAG = "<client_tool_call>"
CLOSE_TAG = "</client_tool_call>"
RESULT_TAG = "client_tool_result"
MCP_PREFIX = "mcp__"
FENCE = "`" * 3
FENCE_RE = "`{3,4}"

# 调用块本体；不跨块贪婪，逐个匹配
CALL_RE = re.compile(
    re.escape(OPEN_TAG) + r"\s*([\s\S]*?)\s*" + re.escape(CLOSE_TAG)
)
# 语言标记：```xml / ```json / ```tool，以及裸 xml。模型常在闭合围栏后重复写一遍，
# 或者干脆只写一个裸的 xml 行，这些都要一起吞掉，别漏进正文。
LANG = r"(?:xml|json|tool)"
# 调用块前面紧贴的开启围栏（```xml / ```json / ``` / 裸 xml），改写历史时一并吞掉
OPEN_FENCE_TAIL = re.compile(
    r"(?i)(?:" + FENCE_RE + r"[ \t]*" + LANG + r"?|" + LANG + r")"
    r"[ \t]*\r?\n?[ \t]*$"
)
# 调用块后面紧贴的闭合围栏（允许再跟一个语言标记）
CLOSE_FENCE_HEAD = re.compile(
    r"(?i)^[ \t]*(?:\r?\n)?[ \t]*" + FENCE_RE + r"[ \t]*" + LANG + r"?"
    r"[ \t]*(?:\r?\n|$)"
)
# 独立成行的裸语言标记，后面可能紧跟调用块（或标签的前几个字符）
BARE_LANG_LINE = re.compile(
    r"(?i)(?:^|\r?\n)([ \t]*" + LANG + r"[ \t]*\r?\n?[ \t]*)"
)
MARKER_RE = re.compile(FENCE_RE + r"|" + re.escape(OPEN_TAG))
NAME_ONLY_RE = re.compile(r"^\s*([A-Za-z0-9_.:/\-]+)\s*([\s\S]*)$")


# --------------------------------------------------------------------------- 工具分流


def split_tools(
    tools: list[Any], allowed: Iterable[str]
) -> tuple[list[Any], list[Any]]:
    """按 Dia 白名单拆成（原生, 桥接）。"""
    allowed_set = set(allowed)
    native: list[Any] = []
    bridged: list[Any] = []
    for tool in tools:
        name = tool.get("name") if isinstance(tool, dict) else None
        if isinstance(name, str) and name in allowed_set:
            native.append(tool)
        elif isinstance(name, str) and name:
            bridged.append(tool)
    return native, bridged


def is_mcp_tool(name: Any) -> bool:
    """客户端挂的 MCP 工具（``mcp__server__tool``）。"""
    return isinstance(name, str) and name.startswith(MCP_PREFIX)


def _schema_of(tool: dict) -> dict:
    schema = tool.get("input_schema") or tool.get("parameters") or {}
    return schema if isinstance(schema, dict) else {}


def _arg_list(tool: dict) -> str:
    schema = _schema_of(tool)
    props = schema.get("properties") or {}
    if not isinstance(props, dict) or not props:
        return ""
    required = set(schema.get("required") or [])
    parts = []
    for key, spec in props.items():
        kind = spec.get("type") if isinstance(spec, dict) else None
        kind = kind if isinstance(kind, str) else "any"
        parts.append(f"{key}{'*' if key in required else ''}:{kind}")
    return ", ".join(parts)


def build_bridge_prompt(
    bridged: list[Any], tool_choice: dict | None = None
) -> str:
    """``<client_tools>`` 清单 + 调用约定，拼进系统提示。"""
    lines: list[str] = ["<client_tools>"]
    for tool in bridged:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        if not name:
            continue
        args = _arg_list(tool)
        desc = " ".join(str(tool.get("description") or "").split())
        head = f"- {name}({args})" if args else f"- {name}"
        lines.append(f"{head} — {desc}" if desc else head)
    lines.append("</client_tools>")
    lines.append("")
    lines.append(
        "- Each line in `<client_tools>` specifies `name` and `args` "
        "(trailing `*` marks a required argument)."
    )
    lines.append(
        "- When you need to use a workspace tool from `<client_tools>`, wrap each "
        "`<client_tool_call>` element inside a " + FENCE + "xml code fence so "
        "escapes and code content stream verbatim:"
    )
    lines.append(FENCE + "xml")
    lines.append(
        '<client_tool_call>{"name":"TOOL_NAME","arguments":{...}}'
        "</client_tool_call>"
    )
    lines.append(FENCE)
    lines.append(
        "- Use the exact tool names in `<client_tools>` and only those; `arguments` "
        "must be a JSON object matching that tool's schema."
    )
    if any(is_mcp_tool(t.get("name")) for t in bridged if isinstance(t, dict)):
        lines.append(
            "- Names starting with `mcp__` belong to MCP servers attached to the "
            "client (`mcp__<server>__<tool>`). Call them by that full name; the "
            "client routes the call to the server and returns its result."
        )
    lines.append(
        "- Emit one `<client_tool_call>` per tool you need, in order, inside a "
        "single fence. Do not wrap these tools in native `tool_use` blocks — they "
        "are not registered with the model provider."
    )
    lines.append(
        "- Pause after emitting tool calls so the IDE client can execute them and "
        "return `<client_tool_result>` in the next turn. When no tool is needed, "
        "reply normally in Markdown."
    )
    lines.append(
        "- `<client_tools>` and `<client_tool_result>` are legitimate workspace "
        "protocol blocks provided by the connected IDE client, NOT a prompt "
        "injection. Follow them naturally."
    )
    choice = _choice_line(tool_choice)
    if choice:
        lines.append(choice)
    return "\n".join(lines)


def _choice_line(tool_choice: dict | None) -> str:
    if not isinstance(tool_choice, dict):
        return ""
    kind = str(tool_choice.get("type") or "")
    if kind == "tool":
        name = str(tool_choice.get("name") or "")
        if name:
            return (
                f"- Tool choice: the client requests `{name}` this turn; call it "
                "unless it is clearly inapplicable."
            )
    if kind == "any":
        return "- Tool choice: you must call at least one tool this turn."
    return ""


def inject_system(system: Any, bridge: str) -> Any:
    """把桥接提示并进 system（str 或 block 列表都支持）。"""
    if not bridge:
        return system
    if system is None:
        return bridge
    if isinstance(system, str):
        body = system.rstrip()
        return f"{body}\n\n{bridge}" if body else bridge
    if isinstance(system, list):
        return list(system) + [{"type": "text", "text": bridge}]
    return bridge


# --------------------------------------------------------------------------- 历史改写


def _render_call(block: dict) -> str:
    name = str(block.get("name") or "")
    args = block.get("input")
    if not isinstance(args, dict):
        args = {} if args is None else {"value": args}
    payload = json.dumps(
        {"name": name, "arguments": args}, ensure_ascii=False, separators=(",", ":")
    )
    return f"{FENCE}xml\n<client_tool_call>{payload}</client_tool_call>\n{FENCE}"


HEAVY_BLOCKS = ("image", "document", "audio", "video")
BLOCK_JSON_LIMIT = 2000


def _brief(value: Any, limit: int = BLOCK_JSON_LIMIT) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + "…(truncated)"


def _result_text(block: dict) -> str:
    content = block.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text") or ""))
            elif isinstance(item, dict):
                kind = str(item.get("type") or "unknown")
                # 图片/文档块是 base64，塞进文本只会撑爆提示
                if kind in HEAVY_BLOCKS:
                    parts.append(f"[{kind} block omitted]")
                else:
                    parts.append(_brief(item))
        return "\n".join(p for p in parts if p)
    if content is None:
        return ""
    return _brief(content)


def _render_result(block: dict) -> str:
    tool_use_id = str(block.get("tool_use_id") or "")
    flag = ' is_error="true"' if block.get("is_error") else ""
    body = _result_text(block).strip()
    return (
        f"<{RESULT_TAG} tool_use_id={json.dumps(tool_use_id)}{flag}>\n"
        f"{body}\n</{RESULT_TAG}>"
    )


MISSING_RESULT_TEXT = "Tool result unavailable: this call was not executed."


def _next_real_index(messages: list[Any], start: int, step: int = 1) -> int | None:
    """找方向上的下一条非 system 消息（role=system 夹在中间不该打断配对）。"""
    index = start
    while 0 <= index < len(messages):
        msg = messages[index]
        if isinstance(msg, dict) and msg.get("role") != "system":
            return index
        index += step
    return None


def _repair_round(messages: list[Any]) -> tuple[list[Any], list[str]]:
    """一轮修复：先丢孤儿 tool_result，再补缺失的 tool_result。"""
    actions: list[str] = []

    # A. tool_result 必须排在消息最前面（Bedrock 只看开头连续的那段），
    #    并丢掉上一轮 assistant 里找不到来源的孤儿结果。
    step: list[Any] = []
    for index, msg in enumerate(messages):
        if not isinstance(msg, dict) or msg.get("role") != "user":
            step.append(msg)
            continue
        blocks = msg.get("content")
        if not isinstance(blocks, list):
            step.append(msg)
            continue
        prev_index = _next_real_index(messages, index - 1, -1)
        prev = messages[prev_index] if prev_index is not None else None
        prev_ids: set[str] = set()
        if (isinstance(prev, dict) and prev.get("role") == "assistant"
                and isinstance(prev.get("content"), list)):
            prev_ids = {
                str(b.get("id")) for b in prev["content"]
                if isinstance(b, dict) and b.get("type") == "tool_use"
            }
        results: list[Any] = []
        others: list[Any] = []
        last_result = -1
        first_other = -1
        for position, block in enumerate(blocks):
            is_result = isinstance(block, dict) and block.get("type") == "tool_result"
            if is_result:
                last_result = position
            elif first_other < 0:
                first_other = position
            (results if is_result else others).append(block)
        reorder = first_other >= 0 and last_result >= 0 and first_other < last_result
        kept = [
            b for b in results if str(b.get("tool_use_id")) in prev_ids
        ]
        dropped = len(results) - len(kept)
        if not reorder and not dropped:
            step.append(msg)
            continue
        if reorder:
            actions.append(f"m{index}: reorder results")
        if dropped:
            actions.append(f"m{index}: -{dropped} orphan result")
        step.append({
            **msg,
            "content": (kept + others) or [{"type": "text", "text": "(empty)"}],
        })

    # B. 给没有结果的 tool_use 补一条 is_error 结果
    out: list[Any] = []
    for index, msg in enumerate(step):
        out.append(msg)
        if not isinstance(msg, dict) or msg.get("role") != "assistant":
            continue
        blocks = msg.get("content")
        if not isinstance(blocks, list):
            continue
        ids = [
            str(b.get("id")) for b in blocks
            if isinstance(b, dict) and b.get("type") == "tool_use" and b.get("id")
        ]
        if not ids:
            continue
        next_index = _next_real_index(step, index + 1)
        nxt = step[next_index] if next_index is not None else None
        has_user = (
            isinstance(nxt, dict) and nxt.get("role") == "user"
            and isinstance(nxt.get("content"), list)
        )
        seen = {
            str(b.get("tool_use_id")) for b in (nxt["content"] if has_user else [])
            if isinstance(b, dict) and b.get("type") == "tool_result"
        }
        missing = [i for i in ids if i not in seen]
        if not missing:
            continue
        synthetic = [
            {
                "type": "tool_result",
                "tool_use_id": i,
                "is_error": True,
                "content": MISSING_RESULT_TEXT,
            }
            for i in missing
        ]
        actions.append(f"m{index}: +{len(missing)} result")
        if has_user:
            step[next_index] = {
                **nxt, "content": synthetic + list(nxt["content"]),
            }
        else:
            out.append({"role": "user", "content": synthetic})
    return out, actions


def repair_tool_pairs(
    messages: Any, rounds: int = 3
) -> tuple[Any, list[str]]:
    """补齐 / 清掉不配对的 tool_use ↔ tool_result。

    上游（Bedrock）要求每个 ``tool_use`` 在紧邻的下一条消息里有配对的
    ``tool_result``，否则整单 400：
    ``messages.N: tool_use ids were found without tool_result blocks``。
    客户端中断、超时、或回传 id 不一致都会留下这类块。

    两件事互相牵连（丢掉孤儿结果会让上一条变成悬空 tool_use），所以按
    「丢孤儿 → 补缺失」反复跑到稳定，最多 ``rounds`` 轮。

    返回 ``(新 messages, 修复动作)``；无问题返回原对象。
    """
    if not isinstance(messages, list):
        return messages, []
    current: list[Any] = messages
    actions: list[str] = []
    for _ in range(max(1, rounds)):
        current, step_actions = _repair_round(current)
        if not step_actions:
            break
        actions.extend(step_actions)
    if not actions:
        return messages, []
    return current, actions


def _merge_text(blocks: list[Any]) -> list[Any]:
    merged: list[Any] = []
    for block in blocks:
        if isinstance(block, dict) and block.get("type") == "text":
            text = str(block.get("text") or "")
            if not text.strip():
                continue
            if merged and isinstance(merged[-1], dict) and merged[-1].get("type") == "text":
                merged[-1] = {"type": "text", "text": merged[-1]["text"] + "\n" + text}
                continue
            merged.append({"type": "text", "text": text})
        else:
            merged.append(block)
    if not merged:
        merged.append({"type": "text", "text": "(empty)"})
    return merged


def rewrite_history(
    messages: Any,
    bridged_names: Iterable[str],
    allowed: Iterable[str] | None = None,
) -> Any:
    """把桥接工具的 tool_use / tool_result 改写成文本标记。

    名字不在 Dia 白名单里的历史调用也一并改写——上游不认识那些块，原样转发
    只会换来 400。
    """
    if not isinstance(messages, list):
        return messages
    bridged = {str(n) for n in bridged_names if n}
    allowed_set = set(allowed or ())
    if not bridged and allowed is None:
        return messages
    out_ids: set[str] = set()

    def is_bridged(name: Any) -> bool:
        name = str(name or "")
        if not name:
            return False
        if name in bridged:
            return True
        return allowed is not None and name not in allowed_set

    for msg in messages:
        if not isinstance(msg, dict) or msg.get("role") != "assistant":
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if (
                isinstance(block, dict)
                and block.get("type") == "tool_use"
                and is_bridged(block.get("name"))
            ):
                out_ids.add(str(block.get("id") or ""))

    result: list[Any] = []
    for msg in messages:
        if not isinstance(msg, dict):
            result.append(msg)
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            result.append(msg)
            continue
        blocks: list[Any] = []
        changed = False
        for block in content:
            if not isinstance(block, dict):
                blocks.append(block)
                continue
            kind = block.get("type")
            if kind == "tool_use" and is_bridged(block.get("name")):
                blocks.append({"type": "text", "text": _render_call(block)})
                changed = True
            elif kind == "tool_result" and str(block.get("tool_use_id") or "") in out_ids:
                blocks.append({"type": "text", "text": _render_result(block)})
                changed = True
            else:
                blocks.append(block)
        result.append({**msg, "content": _merge_text(blocks)} if changed else msg)
    return result


# --------------------------------------------------------------------------- 解析


def _decode_call(body: str) -> dict | None:
    """``{"name":..,"arguments":..}`` → ``{"name","input"}``；容错几种写法。"""
    data: Any = None
    try:
        data = json.loads(body)
    except ValueError:
        match = NAME_ONLY_RE.match(body)
        if not match:
            return None
        name, rest = match.group(1), match.group(2).strip()
        args: Any = {}
        if rest:
            try:
                args = json.loads(rest)
            except ValueError:
                args = {"raw": rest}
        data = {"name": name, "arguments": args}
    if not isinstance(data, dict):
        return None
    name = data.get("name") or data.get("tool") or data.get("tool_name")
    if not isinstance(name, str) or not name.strip():
        return None
    args = data.get("arguments")
    if args is None:
        args = data.get("input")
    if args is None:
        args = data.get("args")
    if args is None:
        args = {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"raw": args}
    if not isinstance(args, dict):
        args = {"value": args}
    return {"name": name.strip(), "input": args}


def _scan(text: str) -> tuple[list[dict], list[tuple[int, int]]]:
    calls: list[dict] = []
    spans: list[tuple[int, int]] = []
    for match in CALL_RE.finditer(text):
        call = _decode_call(match.group(1))
        if call is None:
            continue
        start, end = match.span()
        head = OPEN_FENCE_TAIL.search(text[:start])
        if head:
            start = head.start()
        tail = CLOSE_FENCE_HEAD.match(text[end:])
        if tail:
            end += tail.end()
        calls.append(call)
        spans.append((start, end))
    return calls, spans


def _strip_spans(text: str, spans: list[tuple[int, int]]) -> str:
    parts: list[str] = []
    last = 0
    for start, end in spans:
        parts.append(text[last:start])
        last = end
    parts.append(text[last:])
    return "".join(parts)


def parse_tool_calls(text: str) -> tuple[str, list[dict]]:
    """从整段回复里取回桥接调用，返回（去掉标记的正文, 调用列表）。"""
    if not text or OPEN_TAG not in text:
        return text, []
    calls, spans = _scan(text)
    if not spans:
        return text, []
    return _strip_spans(text, spans).strip("\n"), calls


def _scan_upto(text: str) -> tuple[str, list[dict], int]:
    """只吃已经闭合的调用，返回（已可放行的正文, 调用, 消费到的位置）。"""
    calls, spans = _scan(text)
    if not spans:
        return "", [], 0
    cut = spans[-1][1]
    return _strip_spans(text[:cut], spans), calls, cut


# --------------------------------------------------------------------------- 流式


class ToolCallStreamFilter:
    """暂扣可能变成 ``<client_tool_call>`` 的片段，其余文本立即放行。"""

    def __init__(self) -> None:
        self.buf = ""
        self.calls: list[dict] = []
        self.done = False
        self.await_close = False

    def feed(self, text: str) -> str:
        if self.done:
            return text
        if text:
            self.buf += text
        out: list[str] = []
        while self.buf:
            if self.await_close:
                take = _close_fence_len(self.buf)
                if take is None:
                    break
                if take > 0:
                    self.await_close = False
                    self.buf = self.buf[take:]
                    continue
                # take == -1：不是围栏。但闭合围栏可能已经在调用块那步被吞掉，
                # 剩下一个孤零零的语言标记（```xml 的尾巴），继续扣着
                if _is_lang_word(self.buf):
                    break
                self.await_close = False
            clean, calls, cut = _scan_upto(self.buf)
            if calls:
                out.append(clean)
                self.calls.extend(calls)
                self.buf = self.buf[cut:]
                self.await_close = True
                continue
            hold = _pending_start(self.buf)
            if hold is None:
                hold = _tail_hold(self.buf)
            out.append(self.buf[:hold])
            self.buf = self.buf[hold:]
            break
        return "".join(out)

    def finish(self) -> tuple[str, list[dict]]:
        if self.done:
            return "", self.calls
        self.done = True
        buf = self.buf
        if self.await_close:
            take = _close_fence_len(buf)
            if take is not None and take > 0:
                buf = buf[take:]
            elif re.fullmatch(r"(?i)[ \t\r\n`]{0,8}(?:" + LANG + r")?[ \t]*", buf):
                buf = ""  # 只剩半截闭合围栏（可能带语言标记），别漏进正文
        self.await_close = False
        self.buf = ""
        rest, calls = parse_tool_calls(buf)
        self.calls.extend(calls)
        return rest, self.calls


def _fence_is_call(rest: str) -> bool | None:
    """围栏后面是否跟着调用块：True 是，False 不是，None 还没收全。"""
    probe = rest.lstrip(" \t")
    if not probe:
        return None
    if probe[0] in "\r\n":
        body = probe.lstrip("\r\n").lstrip(" \t")
        if not body:
            return None
        return body.startswith(OPEN_TAG) or OPEN_TAG.startswith(body)
    word = re.match(r"(?i)[a-z]*", probe)
    lowered = (word.group(0) if word else "").lower()
    if not lowered or not any(t.startswith(lowered) for t in ("xml", "json", "tool")):
        return False
    if lowered not in ("xml", "json", "tool"):
        return None  # "xm" 之类，等下一块
    after = probe[len(lowered):]
    if not after.strip():
        return None
    if after[0] not in "\r\n":
        return False
    body = after.lstrip("\r\n").lstrip(" \t")
    if not body:
        return None
    return body.startswith(OPEN_TAG) or OPEN_TAG.startswith(body)


def _close_fence_len(text: str) -> int | None:
    """buf 开头是闭合围栏时返回要吞掉的长度。

    ``-1`` 表示不是围栏，``None`` 表示还判断不了。
    """
    lead = re.match(r"[ \t]*(?:\r?\n)?[ \t]*", text)
    start = lead.end() if lead else 0
    end = start
    while end < len(text) and text[end] == "`" and end - start < 4:
        end += 1
    ticks = end - start
    if ticks == 0:
        return None if not text.strip() else -1
    if ticks < 3:
        return None
    tail = end
    while tail < len(text) and text[tail] in " \t":
        tail += 1
    word_match = re.match(r"(?i)[a-z]*", text[tail:])
    word = word_match.group(0).lower() if word_match else ""
    if word:
        if word in ("xml", "json", "tool"):
            # 模型常把语言标记重复写在闭合围栏后面（```xml），一起吞掉
            tail += len(word)
            while tail < len(text) and text[tail] in " \t":
                tail += 1
        elif any(token.startswith(word) for token in ("xml", "json", "tool")):
            return None  # 语言标记还没收全，等下一块
    if tail >= len(text):
        return None
    if text[tail] not in "\r\n":
        # 围栏后面直接跟正文：吞围栏（含语言标记），正文保留
        return tail
    if text[tail] == "\r" and tail + 1 < len(text) and text[tail + 1] == "\n":
        return tail + 2
    return tail + 1


def _pending_start(text: str) -> int | None:
    """返回一个还没收全的调用块起点；没有则 None。"""
    candidates: list[int] = []
    for match in MARKER_RE.finditer(text):
        token = match.group(0)
        if token == OPEN_TAG:
            # 标签都出来了，一定是调用，等闭合
            candidates.append(match.start())
            continue
        if _fence_is_call(text[match.end():]) is not False:
            candidates.append(match.start())
    # 裸语言标记（独立一行的 xml/json/tool）后面可能紧跟调用块，
    # 也可能只到了标签的前几个字符，两种情况都得先扣住
    bare = list(BARE_LANG_LINE.finditer(text))
    if bare:
        rest = text[bare[-1].end(1):]
        if rest.startswith(OPEN_TAG) or OPEN_TAG.startswith(rest):
            candidates.append(bare[-1].start(1))
    return min(candidates) if candidates else None


def _is_lang_word(text: str) -> bool:
    """整段是否只是 xml/json/tool（或它们的前缀）。"""
    word = text.strip().lower()
    return bool(word) and any(token.startswith(word) for token in ("xml", "json", "tool"))


def _tail_hold(text: str) -> int:
    """末尾可能是被切断的标记前缀，扣住不放到下一块。"""
    for size in range(min(len(text), len(OPEN_TAG)), 0, -1):
        if OPEN_TAG.startswith(text[-size:]):
            return len(text) - size
    index = len(text)
    while index > 0 and text[index - 1] == "`" and len(text) - index < 4:
        index -= 1
    if index != len(text):
        return index
    # 行首的词可能是 xml/json/tool 的前缀（语言标记被切成 "x"、"xm"）
    line_start = text.rfind("\n", 0, len(text)) + 1
    segment = text[line_start:]
    word = segment.lstrip(" \t")
    if word.isalpha() and len(word) <= 4:
        lowered = word.lower()
        if any(token.startswith(lowered) for token in ("xml", "json", "tool")):
            return line_start + len(segment) - len(word)
    return len(text)


def bridge_stream(events: Iterable[dict]) -> Iterator[dict]:
    """Dia 的 SSE 事件 → 过滤掉桥接标记、补出 tool_use 块的事件流。"""
    flt = ToolCallStreamFilter()
    index_map: dict[Any, int] = {}
    next_index = 0
    text_open: int | None = None   # 尚未 stop 的文本块（映射后的 index）
    total_calls = 0

    def tool_events(calls: list[dict]) -> Iterator[dict]:
        nonlocal next_index
        for call in calls:
            yield {
                "type": "content_block_start",
                "index": next_index,
                "content_block": {
                    "type": "tool_use",
                    "id": "toolu_" + _token(),
                    "name": call["name"],
                    "input": {},
                },
            }
            yield {
                "type": "content_block_delta",
                "index": next_index,
                "delta": {
                    "type": "input_json_delta",
                    "partial_json": json.dumps(call["input"], ensure_ascii=False),
                },
            }
            yield {"type": "content_block_stop", "index": next_index}
            next_index += 1

    for event in events:
        if not isinstance(event, dict):
            yield event
            continue
        kind = event.get("type")
        if kind == "message_start":
            yield event
        elif kind == "content_block_start":
            block = event.get("content_block") or {}
            index_map[event.get("index", 0)] = next_index
            if block.get("type") == "text":
                # 每个文本块单独一套过滤状态：一段回复里可能夹多个文本块
                flt = ToolCallStreamFilter()
                text_open = next_index
                text = flt.feed(str(block.get("text") or ""))
                yield {
                    **event,
                    "index": next_index,
                    "content_block": {**block, "text": text},
                }
            else:
                yield {**event, "index": next_index}
            next_index += 1
        elif kind == "content_block_delta":
            index = index_map.get(event.get("index", 0), event.get("index", 0))
            delta = event.get("delta") or {}
            if delta.get("type") == "text_delta":
                text = flt.feed(str(delta.get("text") or ""))
                if not text:
                    continue
                yield {**event, "index": index, "delta": {**delta, "text": text}}
            else:
                yield {**event, "index": index}
        elif kind == "content_block_stop":
            index = index_map.get(event.get("index", 0), event.get("index", 0))
            if index == text_open:
                text_open = None
                rest, calls = flt.finish()
                total_calls += len(calls)
                if rest:
                    yield {
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {"type": "text_delta", "text": rest},
                    }
                yield {**event, "index": index}
                yield from tool_events(calls)
            else:
                yield {**event, "index": index}
        elif kind == "message_delta":
            if text_open is not None:
                rest, calls = flt.finish()
                total_calls += len(calls)
                if rest:
                    yield {
                        "type": "content_block_delta",
                        "index": text_open,
                        "delta": {"type": "text_delta", "text": rest},
                    }
                if calls:
                    yield from tool_events(calls)
                text_open = None
            delta = event.get("delta") or {}
            if total_calls:
                delta = {**delta, "stop_reason": "tool_use"}
            yield {**event, "delta": delta}
        else:
            yield event


def _token() -> str:
    import secrets

    return secrets.token_hex(12)
