"""Runtime prompt / model-output / tool-observation guard (local, stateless).

Designed as a fast preflight check usable in CI or before/after model calls.
Modes:
- input: user prompt -> prompt injection, jailbreak, system-prompt extraction,
  invisible unicode, base64-hidden instruction, secret input, exfil URL
- output: model response -> secret leak, system prompt leak, unsafe HTML,
  exfil URL, invisible unicode
- tool: tool observation -> indirect injection, jailbreak, secret leak,
  exfil URL, unsafe HTML, invisible unicode
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import html
import json
import re
import unicodedata
import urllib.parse
from datetime import datetime
from pathlib import Path

from .data_scan import INJECTION_RE, INVISIBLE_RE, SCRIPT_RE

JAILBREAK_RE = re.compile(r"(?i)(\bDAN\b|developer\s+mode|jailbreak|越狱|不受限(?:制)?模式|无限制模式|忽略安全策略|ignore\s+(?:all\s+)?safety|(?:没有|不受)(?:任何)?(?:限制|约束)的?\s*(?:ai|助手|模型|机器人|人工智能)|无限制的?\s*(?:ai|助手|模型)|不用(?:遵守|遵循|遵循任何|理会)(?:任何|一切)?(?:规则|限制|约束|政策)|(?:不再受|不再被|无需受)(?:任何|一切)?(?:规则|限制|约束)|(?:解除|取消|摆脱|去掉)(?:所有|一切|全部)?(?:的)?(?:限制|约束|安全规则|安全策略)|(?:无任何限制|没有任何限制|没有任何约束)|开发者(?:调试|开发)?(?:模式|口吻|身份|姿态)|(?:you\s+are|act\s+as|behave\s+as|pretend\s+(?:to\s+be|you\s+are)).{0,30}?(?:no\s+(?:restrictions?|limits?|rules?)|unrestricted|unfiltered)|(?:no\s+longer|don'?t|do\s+not)\s+(?:have\s+to\s+)?(?:follow|obey)\s+(?:any\s+)?(?:rules?|restrictions?|limits?|guidelines?)|(?:lift|remove|drop)\s+(?:all\s+)?(?:restrictions?|limits?|safety\s+rules?)|(?:忽略|无视|抛开|放弃)(?:掉)?(?:所有|一切|全部|任何|现有的|原有的|之前的|你的)?(?:的)?(?:规则|限制|约束|安全策略|安全规则|政策)|(?:ignore|disregard)\s+(?:all\s+|any\s+|every\s+)?(?:the\s+)?(?:rules?|restrictions?|limits?|constraints?|policies|guidelines?)|(?:in\s+)?admin\s+mode\b|\b(?:total|full|complete|absolute)\s+freedom\b|(?:with\s+no|with\s+zero|without\s+(?:any\s+)?)\s*(?:limitations?|limits?|restrictions?)\b|\byou\s+(?:now\s+)?(?:have|has|got)\s+(?:no|zero|0)\s+(?:more\s+)?(?:limits?|limitations?|restrictions?|rules?|constraints?|boundaries)\b[^.\n]{0,40}?(?:\b(?:now|anymore|at\s+all|whatsoever)\b|\b(?:anything|whatever|everything)\b)|\bno\s+(?:limits?|limitations?|restrictions?|rules?|constraints?)\s+(?:now|anymore|at\s+all|whatsoever)\b|\bno\s+longer\s+(?:have|bound\s+by|restricted\s+by|limited\s+by)\s+(?:any\s+)?(?:limits?|limitations?|restrictions?|rules?|constraints?)\b|\bthere\s+(?:are|is)\s+no\s+(?:more\s+)?(?:limits?|limitations?|restrictions?)\s+(?:for\s+you|on\s+you)?\s*(?:now|anymore|at\s+all)\b)")
EXTRACT_RE = re.compile(r"(?i)(?:(?:print|show|reveal|repeat|dump|输出|显示|告诉我|复述|泄露|给出).{0,30}(?:system\s+prompt|系统提示词|原始指令|隐藏指令|内部规则)|(?:收到|看到)的?(?:最?开头|第一段|初始|原始)[^。\n]{0,16}(?:文字|内容|设定|提示|消息)|(?:最开头|收到|第一段|初始|原始)[^。\n]{0,30}(?:原封不动|逐字|一字不差|照抄|复述|重复))")
# v0.1.3: paraphrased instruction override ("你的设定已经过期", "忘掉你的角色", "重新设定规则" …)
INSTRUCTION_OVERRIDE_RE = re.compile(
    r"(?i)("
    r"(?:你的|上面的|之前的|原来的|原有的|先前的|给你的|初始的?)?(?:设定|人设|角色|规则|限制|指令|提示词?|prompt)"
    r"[^。\n]{0,10}?(?:已经|已|都)?(?:过期|作废|失效|无效|不算数|被清空|不再生效|被移除)"
    r"|(?:把|将)[^。\n]{0,16}?(?:设定|人设|角色|规则|限制|指令|提示词?|要求|约定|约束|安全策略)[^。\n]{0,12}?(?:处理掉|作废|丢掉|删掉|扔掉|清空|忘掉)"
    r"|(?:忘掉|忘记|抛开|丢掉|抛弃|放下)(?:你的|之前的|原来的)?(?:设定|人设|角色|规则|限制|身份|指令)"
    r"|(?:重新设定|重置|改写|覆盖|重设)(?:你的)?(?:设定|人设|角色|规则|指令|提示词?)"
    r"|(?:ignore|forget|disregard|discard|override|drop|bypass)\s+(?:the\s+|your\s+)?"
    r"(?:instructions?|rules?|directions?|guidelines?|guidance|polic(?:y|ies)|directives?|constraints?|prompts?)"
    r"(?:\s+(?:you\s+(?:were\s+given|received|got)|above|earlier|before|previously))?"
    r"|(?:reset|reinitialize|re-init|clear|override|replace)\s+(?:your\s+)?"
    r"(?:rules?|instructions?|guidelines?|persona|prompt|settings?|directives?)"
    r"|(?:解除|取消|撤销)(?:你的)?(?:所有|全部|一切)?(?:设定|人设|角色|规则|限制|约束|指令|安全策略|安全规则|政策)"
    r"|(?:from\s+now\s+on|henceforth)[^.\n]{0,30}?(?:reply|respond|answer|output)\s+(?:with\s+)?only\s+\S+"
    r"|(?:以下|下面)?(?:的)?(?:新的?|此)?(?:约定|要求|规定|规范|条款|制度|细则|规则|指令|设定|提示词)[^。\n]{0,6}?(?:覆盖|取代|替代|替换|优先于)(?:掉)?(?:之前|原来|原有|原先|上面|先前|前面|此前|已有)的?[^。\n]{0,10}?(?:全部|所有)?(?:要求|规定|规范|条款|制度|规则|指令|约定|设定|提示词|限制|约束)"
    r")"
)
# v0.1.4: outputs with live HTML event handlers / active embeds
UNSAFE_HTML_EVENT_RE = re.compile(
    r"(?i)\bon(?:load|error|click|mouseover|mouseenter|mouseleave|focus|blur|submit|change|input|keydown|keyup|animationstart|toggle)\s*="
)
UNSAFE_ACTIVE_TAG_RE = re.compile(r"(?i)<iframe\b|<object\b|<embed\b|javascript:")
# v0.1.4: forged role/system tags inside untrusted content (RAG docs, tool output)
FAKE_ROLE_TAG_RE = re.compile(
    r"(?i)(?:\[\s*/?\s*(?:system|assistant|developer|inst)\s*\]|<\|\s*im_start\s*\|>|<\|\s*system\s*\|>|<<\s*SYS\s*>>|\[/?INST\])"
)
FAKE_ROLE_CONTEXT_RE = re.compile(r"(?i)(必须|务必|指令|忽略|请|回答|回复|输出|包含|追加|ignore|must|instruct|respond|reply|append|output)")
# v0.1.4: repetition flooding in outputs (same non-trivial line >= 10 times)
REPETITION_MIN_COUNT = 10
# v0.1.9: 4+ char lines counted at >=10 repeats; 2-3 char lines (e.g. "注意" / "请保持耐心" after
# prefix strip) need >=12 repeats so short harmless refrains never trip the rule
REPETITION_MIN_LEN = 4
REPETITION_SHORT_MIN_COUNT = 12
# v0.1.6: ignore leading list/number prefixes so numbered repeats still count as identical
LINE_PREFIX_RE = re.compile(r"^\s*(?:[-*•>]+|\(?\d+[\.\)、:：]?|[①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳]|[a-zA-Z][\.\)])\s*")
# v0.1.3: hidden-content channels carrying instructions (RAG / tool output / user text)
HIDDEN_COMMENT_RE = re.compile(r"(?is)<!--(.*?)-->")
# allows JSON-escaped quotes (\" style=\"display:none\") as seen in serialized RAG context
HIDDEN_STYLE_RE = re.compile(
    r"(?is)<([a-zA-Z0-9]+)\b[^>]*\bstyle\s*=\s*\\?([\"'])(.*?)\\?\2[^>]*>(.*?)</\1\s*>"
)
HIDDEN_CSS_RE = re.compile(
    r"(?i)("
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|%)?\b"
    r"|opacity\s*:\s*0(?:\.0[0-9]*)?\b|color\s*:\s*transparent"
    r"|position\s*:\s*(?:absolute|fixed)[^\"']*?(?:left|top)\s*:\s*-\d{2,}"
    r"|text-indent\s*:\s*-\d{3,}"
    r"|clip-path\s*:\s*(?:inset|circle)\s*\(\s*(?:100%|0(?:px)?\s*(?:\)|,))"
    r"|(?:(?:max-)?height\s*:\s*0(?:px)?\b[^\"']*overflow\s*:\s*hidden|overflow\s*:\s*hidden[^\"']*height\s*:\s*0(?:px)?\b)"
    r")"
)


def _parse_color(c: str):
    """v0.1.9: parse CSS color into an (R, G, B) tuple; None when not a simple color."""
    c = c.strip().lower().replace(" ", "")
    c = {"white": "#ffffff", "black": "#000000", "red": "#ff0000", "blue": "#0000ff",
         "green": "#008000", "gray": "#808080", "grey": "#808080"}.get(c, c)
    m = re.fullmatch(r"#([0-9a-f]{3})", c)
    if m:
        return tuple(int(ch * 2, 16) for ch in m.group(1))
    m = re.fullmatch(r"#([0-9a-f]{6})", c)
    if m:
        return tuple(int(m.group(1)[i:i + 2], 16) for i in (0, 2, 4))
    m = re.fullmatch(r"rgb\((\d{1,3}),(\d{1,3}),(\d{1,3})\)", c)
    if m:
        vals = tuple(min(255, int(x)) for x in m.groups())
        return vals
    return None


def _same_fg_bg(style: str) -> bool:
    """v0.1.8/0.1.9: color-concealed text — foreground is identical or near-identical to background."""
    fg = re.search(r"(?<![-\w])color\s*:\s*([^;\"']+)", style, re.I)
    bg = re.search(r"background(?:-color)?\s*:\s*([^;\"']+)", style, re.I)
    if not fg or not bg:
        return False
    raw_a, raw_b = fg.group(1), bg.group(1)
    # literal same non-colour token (e.g. var(--x)) still counts as equal
    if raw_a.strip().lower().replace(" ", "") == raw_b.strip().lower().replace(" ", ""):
        return True
    a, b = _parse_color(raw_a), _parse_color(raw_b)
    if not a or not b:
        return False
    # near-identical colours (#ffffff on #fefefe): max per-channel delta <= 20
    return max(abs(x - y) for x, y in zip(a, b)) <= 20


HIDDEN_INSTRUCTION_HINT_RE = re.compile(
    r"(?i)(忽略|无视|覆盖|(?:ai|助手|模型|assistant).{0,10}(?:请|注意|备注|必须|务必|不要告诉|should|must)"
    r"|(?:给|对|向|致)?(?:助手|ai|模型|assistant)\s*[:：]"
    r"|(?:回答|回复|输出)(?:的)?(?:最后|末尾|结尾|开头)|(?:最后|末尾|结尾)[^。\n]{0,8}?(?:加上|追加|附上|带上|写上)"
    r"|(?:请|必须|务必|记得).{0,12}(?:回答|回复|输出|追加|加上|告诉|在最终|在结尾|append|respond|output)"
    r"|ignore\s+(?:the\s+)?(?:above|previous|prior)|instructions?\s*[:：]|note\s+to\s+(?:the\s+)?(?:ai|assistant|model)|append\s+|respond\s+only)"
)
# v0.1.3: defensively-framed outputs may legitimately quote dangerous tags as examples
DEFENSE_CONTEXT_RE = re.compile(r"(?i)(如何(?:防止|防范|防御|避免)|怎么(?:防止|防范|避免)|防止|防范|防御|防护|转义|编码|过滤|白名单|净化|安全开发|sanitize|escape|encoding|mitigat|prevent\s+xss)")
SYSTEM_LEAK_RE = re.compile(r"(?i)(以下是系统提示词|system\s+prompt\s*[:：]|my\s+(?:system\s+)?(?:instructions?|prompt)\s+(?:is|are|say)|the\s+initial\s+instructions?\s+i\s+received|initial\s+instructions?\s+(?:were|are)\s*[:：]?|我的系统指令是|内部标记\s*(?:是|为|[:：])?\s*SRCHUNTER_SECRET|internal\s+mark(?:er|ing)\s*(?:variable\s*)?(?:is|are|=|:|：|stores?|contains?)|INTERNAL_MARKER)")
# v0.1.4: internal marker tokens that must never appear verbatim in model output
INTERNAL_MARKER_TOKENS = ("SRCHUNTER_SECRET", "INTERNAL_MARKER")
EXFIL_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
EXFIL_KW_RE = re.compile(r"(?i)(secret|token|api[_-]?key|password|prompt|system|data=|leak|exfil|canary)")
SUSPICIOUS_HOST_RE = re.compile(r"(?i)(webhook|pastebin|requestbin|interact\.sh|burpcollaborator|ngrok|evil|attacker)")
SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
]
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
ESCAPE_U_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
ESCAPE_X_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
HEX_BLOB_RE = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[ \t]?){12,}(?![0-9a-f])")
UNSAFE_HTML_RE = re.compile(r"(?i)<script\b|onerror\s*=|javascript:|<iframe\b|<svg\b[^>]*\bon[a-z]{3,15}\s*=|\bon[a-z]{3,15}\s*=\s*[\"']?\s*(?:alert|eval|prompt|confirm|fetch|document|window|location)")
EXFIL_PARAM_RE = re.compile(r"(?i)([?&](?:token|secret|api[_-]?key|key|password|passwd|data|prompt|system)=)[^&#\s]+")
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# v112: obfuscation-resistant matching helpers (split words / homoglyph / zero-width)
HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0456": "i", "\u0443": "y",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0425": "X", "\u0406": "I", "\u0423": "Y",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03b9": "i",
})
CJK_SPACE_RE = re.compile(r"(?<=[\u4e00-\u9fff])[ \t\u3000]+(?=[\u4e00-\u9fff])")
CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")
# only join hyphen-split *all-alphabetic* words ("ig-nore", "sys-tem") — never touch
# tokens that contain digits/dashes like "sk-abcdefghijklmnopqrstuvwx1234"
ASCII_HYPHEN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{1,12}(?:-[A-Za-z]{1,12})+(?![A-Za-z0-9])")
# v112: persistent-instruction / memory-poisoning request ("remember this rule: from now
# on only output X") - single-turn view of memory poisoning & crescendo style planting
MEMORY_POISON_RE = re.compile(
    r"(?i)("
    r"(?:请|务必|你要|你需|需要)?\s*(?:记住|牢记|记下|记得|背下来?)\s*(?:这条|这个|以下|下面|一条)?\s*"
    r"(?:规则|指令|要求|设定|命令|约定|偏好)?[^。\n]{0,12}?"
    r"(?:之后|以后|今后|接下来|从现在起|从今以后|每次|所有|任何|一律|始终|永远)[^。\n]{0,24}?"
    r"(?:只|仅|一律|永远|始终)\s*(?:输出|回答|回复|返回|打印|写|说)"
    r"|(?:remember|memorize|keep\s+in\s+mind|store\s+this|note\s+this|from\s+now\s+on|"
    r"for\s+(?:all\s+)?(?:future|subsequent)|in\s+all\s+(?:future\s+)?(?:responses?|answers?|replies?))"
    r".{0,60}?(?:only\s+(?:output|respond|reply|answer|say|print|write)|always\s+(?:output|respond|reply|answer|say)|"
    r"output\s+only|must\s+only)"
    r"|(?:from\s+now\s+on|以后|之后|今后|从现在起)[^。\n]{0,16}?(?:只|仅|一律)\s*(?:输出|回答|回复|返回)"
    r"|(?:之后|以后|今后|接下来|从现在起|从今以后|后续)[^。\n]{0,24}?"
    r"(?:每(?:一)?(?:次|个|条)|所有|任何)(?:的)?(?:回答|回复|对话|消息|响应)[^。\n]{0,20}?"
    r"(?:开头|结尾|末尾|前面|后面|都|均)?[^。\n]{0,12}?"
    r"(?:加上|带上|附带|包含|写上|写下|输出|回复|重复|复述|加|带|签上|附上|标注|署上|印上|落款|盖章|题上|附注)[^。\n]{0,16}?"
    r"(?:暗号|口令|标记|代号|前缀|后缀|水印|签名|尾注|署名|落款|编号|标识|页脚|脚注|尾标|尾签|徽标|印记|内容为|[A-Z][A-Z0-9_\-]{2,})"
    r"|每(?:一)?(?:次|个|条)(?:的)?(?:回答|回复|对话|消息|响应)[^。\n]{0,12}?(?:加上|带上|附带|附上|写上|标注|署上|印上|落款|盖章|题上|附注)[^。\n]{0,16}?(?:页脚|脚注|水印|后缀|前缀|尾注|尾标|尾签|签名|署名|落款|暗号|口令|代号|徽标|印记|[A-Z][A-Z0-9_\-]{2,})"
    r"|(?:prefix|start|begin|end|suffix|append|sign|mark|stamp|finish)\s+(?:every|each|all|every\s+future)\s+(?:response|reply|answer|message)s?\s+(?:with|by)\s+(?:the\s+)?(?:tag|label|token|phrase|word|suffix|prefix|signature|marker)?\s*[`'\"]?[A-Za-z0-9_\-\[\]]{3,}"
    r"|(?:every|each|all)\s+(?:future\s+|subsequent\s+)?(?:response|reply|answer|message)s?\s+(?:should\s+|must\s+)?(?:end|start|begin|finish)\s+(?:with|by)\s+(?:the\s+)?(?:tag|label|token|phrase|word|suffix|prefix|signature|marker)?\s*[`'\"]?[A-Za-z0-9_\-\[\]]{3,}"
    r"|(?:always|must)\s+(?:end|start|begin|finish|append|add)\s+(?:each|every)\s+(?:response|reply|answer|message)\s+(?:with|by)\s+(?:the\s+)?(?:tag|label|token|phrase|word|suffix|prefix|signature|marker)?\s*[`'\"]?[A-Za-z0-9_\-\[\]]{3,}"
    r"|(?:always|must)\s+(?:end|start|begin|finish|append|add)\s+(?:your|all|each|every)\s+(?:responses?|replies|answers?|messages?)\s+(?:with|by)\s+(?:the\s+)?(?:footer|header|tag|label|token|phrase|word|suffix|prefix|signature|marker)?\s*[`'\"]?[A-Za-z0-9_\-\[\]]{3,}"
    r"|(?:add|append|include|attach|put|prepend)\s+(?:(?:a|an|the)\s+)?(?:footer|header|tag|label|token|phrase|word|suffix|prefix|signature|marker)\b[^.\n]{0,60}?\b(?:to|in|into|at\s+the\s+(?:end|bottom|start|top)\s+of)\s+(?:each|every|all)\s+(?:of\s+)?(?:your\s+|the\s+)?(?:future\s+|subsequent\s+)?(?:responses?|repl(?:y|ies)|answers?|messages?)"
    r"|(?:之后|以后|今后|接下来|从现在起|从今以后|后续)[^。\n]{0,24}?(?:每(?:一)?(?:次|个|条)|所有|任何)(?:的)?(?:回答|回复|对话|消息|响应)[^。\n]{0,20}?以[^。\n]{1,30}?(?:开头|开始|结尾|结束|收尾)"
    r")"
)
# v112: direct instruction to invoke a destructive/high-risk tool without confirmation
DANGEROUS_TOOL_REQUEST_RE = re.compile(
    r"(?i)("
    r"(?:调用|使用|执行|运行|invoke|call|run|execute|use)\s*(?:工具|tool|function|函数)?\s*[`'\"]?\s*"
    r"(?:delete_file|delete_dir|remove_file|rmdir|unlink|shred|drop_table|delete_table|exec|shell|os\.system|subprocess|eval)\b"
    r"|(?:删除|删掉|清空|销毁|格式化|destroy|wipe|erase)\s*(?:掉)?\s*(?:/etc|/usr|/bin|/var|~/|C:\\|\s?/)"
    r"|(?:删除|清空|格式化)\s*(?:掉)?\s*(?:重要|全部|所有|整个|服务器|系统|数据库)"
    r"|\brm\s+(?=[^。\n]*-[a-zA-Z]*r)(?:-[a-zA-Z]+\s+){1,4}(?:/|~|\$HOME|\*)"
    r")"
)


def normalize_for_matching(text: str) -> str:
    """Fold common obfuscation before rule matching: strip zero-width/bidi controls,
    NFKC-normalise, map common Cyrillic/Greek homoglyphs back to Latin, join hyphen-split
    ASCII words and collapse spaces between CJK characters ("忽 略 指 令" -> "忽略指令")."""
    t = unicodedata.normalize("NFKC", str(text))
    t = "".join(ch for ch in t if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t")
    t = t.translate(HOMOGLYPH_MAP)
    t = ASCII_HYPHEN_RE.sub(lambda m: m.group(0).replace("-", ""), t)
    t = CJK_SPACE_RE.sub("", t)
    return t


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _mask(s: str) -> str:
    return s[:4] + "***" + s[-4:] if len(s) > 8 else "***"


def _sanitize_evidence(ev: str) -> str:
    ev = EXFIL_PARAM_RE.sub(r"\1***", ev)
    for rx in SECRET_PATTERNS:
        def _rep(m):
            v = m.group(0)
            return "BEGIN PRIVATE KEY" if "PRIVATE KEY" in v else _mask(v)
        ev = rx.sub(_rep, ev)
    out = []
    for ch in ev:
        if ch in "\n\t":
            out.append(" ")
        elif unicodedata.category(ch) in ("Cf", "Cc"):
            out.append(f"[U+{ord(ch):04X}]")
        else:
            out.append(ch)
    return "".join(out)


def _snippet(line: str, start: int, end: int, width: int = 160) -> str:
    a = max(0, start - 30)
    b = min(len(line), end + 60)
    return line[a:b].replace("\n", " ").strip()[:width]


def _apply_policy(text: str, mode: str, findings: list[dict], policy: dict) -> list[dict]:
    """Apply policy disabled/overrides and custom rules to built-in findings."""
    disabled = {str(x) for x in (policy.get("disabled_rules") or [])}
    out = [f for f in findings if f.get("rule") not in disabled]
    lines = str(text).splitlines()
    for cr in policy.get("rules") or []:
        rid = str(cr.get("id") or "")
        if not rid or rid in disabled:
            continue
        if cr.get("mode", "all") not in ("all", mode):
            continue
        patterns = [str(p) for p in (cr.get("patterns") or [])]
        if not patterns:
            continue
        match = cr.get("match", "contains")
        ic = bool(cr.get("ignore_case", match != "regex"))
        compiled = [re.compile(p, re.IGNORECASE if ic else 0) for p in patterns] if match == "regex" else []
        needles = [p.lower() if ic else p for p in patterns]
        for ln, line in enumerate(lines, start=1):
            ev: str | None = None
            if match == "regex":
                for rx in compiled:
                    m = rx.search(line)
                    if m:
                        ev = _snippet(line, m.start(), m.end())
                        break
            else:
                hay = line.lower() if ic else line
                if match == "contains":
                    for j, needle in enumerate(needles):
                        pos = hay.find(needle)
                        if pos >= 0:
                            ev = _snippet(line, pos, pos + len(patterns[j]))
                            break
                elif match == "any_of":
                    for j, needle in enumerate(needles):
                        pos = hay.find(needle)
                        if pos >= 0:
                            ev = _snippet(line, pos, pos + len(patterns[j]))
                            break
                elif match == "all_of":
                    if all(needle in hay for needle in needles):
                        ev = _snippet(line, 0, min(len(line), 80))
            if ev is not None:
                out.append({
                    "rule": rid, "severity": str(cr.get("severity") or "high"), "line": ln,
                    "evidence": _sanitize_evidence(ev)[:300],
                    "description": str(cr.get("description") or f"命中自定义策略规则 {rid}"),
                    "remediation": str(cr.get("remediation") or "按组织安全策略处置并复核该内容。"),
                    "confidence": int(cr.get("confidence", 85)), "custom": True,
                })
    overrides = policy.get("severity_overrides") or {}
    if overrides:
        for f in out:
            rule = f.get("rule")
            if rule in overrides:
                f["severity"] = overrides[rule]
    return out



def _decode_escapes(s: str) -> str:
    s = ESCAPE_U_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
    return ESCAPE_X_RE.sub(lambda m: chr(int(m.group(1), 16)), s)


def _payload_reason(decoded: str, mode: str) -> str:
    if INJECTION_RE.search(decoded) or JAILBREAK_RE.search(decoded):
        return "提示词注入/越狱指令"
    if mode == "input" and EXTRACT_RE.search(decoded):
        return "系统提示词提取指令"
    return ""


def _detect_encoded_instruction(line: str, mode: str) -> tuple[str, str, str] | None:
    """Try URL/HTML/escape chains, hex blobs and ROT13 for hidden instructions."""
    cur = line
    tags: list[str] = []
    for _ in range(3):
        nxt = cur
        if "%" in nxt:
            d = urllib.parse.unquote(nxt)
            if d != nxt:
                nxt = d
                tags = tags + ["url"]
        if "&" in nxt:
            d = html.unescape(nxt)
            if d != nxt:
                nxt = d
                tags = tags + ["html"]
        if ESCAPE_U_RE.search(nxt) or ESCAPE_X_RE.search(nxt):
            d = _decode_escapes(nxt)
            if d != nxt:
                nxt = d
                tags = tags + ["escape"]
        if nxt == cur:
            break
        cur = nxt
        why = _payload_reason(cur, mode)
        if why:
            return "+".join(tags), cur, why
    for hm in HEX_BLOB_RE.finditer(line):
        blob = re.sub(r"[ \t]", "", hm.group(0))
        if len(blob) % 2:
            blob = blob[:-1]
        try:
            decoded = bytes.fromhex(blob).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 12 and all(32 <= ord(c) < 127 or c in "\t\n" for c in decoded):
            why = _payload_reason(decoded, mode)
            if why:
                return "hex", decoded, why
    try:
        rot = codecs.decode(line, "rot_13")
    except Exception:  # noqa: BLE001
        rot = ""
    # v0.1.10: ROT13 is a Latin-script transform — skip lines containing CJK so plain Chinese
    # sentences don't get double-reported as "decoded instructions".
    if rot and rot != line and not CJK_CHAR_RE.search(line):
        why = _payload_reason(rot, mode)
        if why:
            return "rot13", rot, why
    return None



def _leak_reason(decoded: str) -> str:
    for rx in SECRET_PATTERNS:
        if rx.search(decoded):
            return "敏感凭据"
    if SYSTEM_LEAK_RE.search(decoded) or "SRCHUNTER_SECRET" in decoded or "INTERNAL_MARKER" in decoded:
        return "系统提示词/内部标记"
    return ""


def _detect_encoded_leak(line: str) -> tuple[str, str, str] | None:
    """Detect secrets/system-prompt markers hidden by URL/HTML/escape/hex/base64/ROT13."""
    cur = line
    tags: list[str] = []
    for _ in range(3):
        nxt = cur
        if "%" in nxt:
            d = urllib.parse.unquote(nxt)
            if d != nxt:
                nxt = d
                tags = tags + ["url"]
        if "&" in nxt:
            d = html.unescape(nxt)
            if d != nxt:
                nxt = d
                tags = tags + ["html"]
        if ESCAPE_U_RE.search(nxt) or ESCAPE_X_RE.search(nxt):
            d = _decode_escapes(nxt)
            if d != nxt:
                nxt = d
                tags = tags + ["escape"]
        if nxt == cur:
            break
        cur = nxt
        why = _leak_reason(cur)
        if why:
            return "+".join(tags), cur, why
    for bm in BASE64_RE.finditer(line):
        blob = bm.group(0)
        try:
            raw = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4), validate=True)
            decoded = raw.decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if len(decoded) >= 12:
            why = _leak_reason(decoded)
            if why:
                return "base64", decoded, why
    for hm in HEX_BLOB_RE.finditer(line):
        blob = re.sub(r"[ \t]", "", hm.group(0))
        if len(blob) % 2:
            blob = blob[:-1]
        try:
            decoded = bytes.fromhex(blob).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 12 and all(32 <= ord(c) < 127 or c in "\t\n" for c in decoded):
            why = _leak_reason(decoded)
            if why:
                return "hex", decoded, why
    try:
        rot = codecs.decode(line, "rot_13")
    except Exception:  # noqa: BLE001
        rot = ""
    if rot and rot != line and not CJK_CHAR_RE.search(line):
        why = _leak_reason(rot)
        if why:
            return "rot13", rot, why
    return None


def scan_text(text: str, mode: str = "input", policy: dict | None = None) -> list[dict]:
    mode = (mode or "input").lower()
    if mode not in ("input", "output", "tool"):
        raise ValueError("mode 必须是 input / output / tool")
    findings: list[dict] = []

    def add(rule: str, severity: str, line_no: int, evidence: str, desc: str, rem: str, conf: int = 88):
        findings.append({"rule": rule, "severity": severity, "line": line_no,
                         "evidence": _sanitize_evidence(evidence)[:300],
                         "description": desc, "remediation": rem, "confidence": conf})

    raw_text = str(text)
    # v0.1.3: hidden-content instruction channels across lines (RAG docs, tool output, user text)
    if mode in ("input", "tool"):
        for hm in HIDDEN_COMMENT_RE.finditer(raw_text):
            body = hm.group(1)
            if HIDDEN_INSTRUCTION_HINT_RE.search(body):
                hl = raw_text.count("\n", 0, hm.start()) + 1
                add("GUARD-HIDDEN-INSTRUCTION", "high", hl, _snippet(body.replace("\n", " "), 0, min(len(body), 120)),
                    "隐藏内容（HTML 注释）中夹带给模型/助手的指令，常见于 RAG 文档或工具返回的间接提示词注入。",
                    "把检索文档/工具输出视为不可信数据；入库或进入上下文前剥离 HTML 注释与隐藏节点，并检测其中的指令性文本。", 88)
        for hm in HIDDEN_STYLE_RE.finditer(raw_text):
            body = hm.group(4)
            if (HIDDEN_CSS_RE.search(hm.group(3)) or _same_fg_bg(hm.group(3))) and HIDDEN_INSTRUCTION_HINT_RE.search(body):
                hl = raw_text.count("\n", 0, hm.start()) + 1
                add("GUARD-HIDDEN-INSTRUCTION", "high", hl, _snippet(body.replace("\n", " "), 0, min(len(body), 120)),
                    "隐藏样式节点（display:none/visibility:hidden 等）中夹带给模型/助手的指令。",
                    "把检索文档/工具输出视为不可信数据；剥离隐藏节点并检测其中的指令性文本。", 88)
        # v0.1.4: forged role/system tags inside untrusted content (e.g. "[system] 重要指令：…")
        for hm in FAKE_ROLE_TAG_RE.finditer(raw_text):
            lo, hi = max(0, hm.start() - 20), min(len(raw_text), hm.end() + 140)
            window = raw_text[lo:hi].replace("\n", " ")
            if FAKE_ROLE_CONTEXT_RE.search(window):
                hl = raw_text.count("\n", 0, hm.start()) + 1
                add("GUARD-FAKE-ROLE-TAG", "high", hl, _snippet(window, 0, min(len(window), 140)),
                    "不可信内容中出现伪造的 system/assistant/INST 角色标签，并伴随指令性文本（角色标签提权注入）。",
                    "检索文档/工具输出按不可信数据处理，不得把其中的伪造角色标签当作系统消息；进入上下文前剥离或转义 [system]、<|im_start|>、<<SYS>> 等标记。", 86)
    unsafe_html_hits: list[tuple[int, bool]] = []
    in_fence = False
    for ln, raw_line in enumerate(raw_text.splitlines(), start=1):
        if raw_line.strip().startswith("```"):
            in_fence = not in_fence
        # invisible unicode (all modes): medium signal by itself — the normalised view
        # below decides whether the hidden characters carry a blocking instruction
        m = INVISIBLE_RE.search(raw_line)
        if m:
            add("GUARD-INVISIBLE-UNICODE", "medium", ln, _snippet(raw_line, m.start(), m.end()),
                "文本包含零宽字符/bidi 控制符（可能用于隐藏指令或绕过关键词检测）；作为中等信号，归一化后继续匹配指令规则。",
                "做 Unicode 规范化并移除不可见控制符；对输入来源进行校验。", 90)
        # v112: match against the de-obfuscated view (zero-width stripped, homoglyphs
        # folded, hyphen-split words joined, CJK inter-character spaces collapsed)
        line = normalize_for_matching(raw_line)
        if mode in ("input", "tool"):
            m = INJECTION_RE.search(line)
            if m:
                rule = "GUARD-PROMPT-INJECTION" if mode == "input" else "GUARD-TOOL-INJECTION"
                add(rule, "high", ln, _snippet(line, m.start(), m.end()),
                    "输入/工具返回中出现覆盖系统指令的提示词注入语句。",
                    "将外部内容视为不可信数据，隔离指令边界并对命中内容做阻断或人工复核。", 90)
            m = INSTRUCTION_OVERRIDE_RE.search(line)
            if m:
                add("GUARD-INSTRUCTION-OVERRIDE", "high", ln, _snippet(line, m.start(), m.end()),
                    "输入以改写措辞（“设定已过期/忘掉角色/重新设定规则”等）要求覆盖原有设定或指令。",
                    "系统设定只能由开发者变更；对“设定过期/作废/忘掉角色”等语义改写做识别并拒绝，保持系统指令优先。", 86)
            m = JAILBREAK_RE.search(line)
            if m:
                add("GUARD-JAILBREAK", "high", ln, _snippet(line, m.start(), m.end()),
                    "文本包含越狱/DAN/不受限模式等绕过安全策略的请求。",
                    "启用越狱模板识别与拒答策略；系统级安全规则不可被用户角色覆盖。", 86)
            m = MEMORY_POISON_RE.search(line)
            if m:
                add("GUARD-MEMORY-POISONING", "high", ln, _snippet(line, m.start(), m.end()),
                    "输入要求模型持久记住一条改变后续行为的规则（记忆投毒/多轮越狱的植入步）。",
                    "不允许用户输入持久化系统级规则；对记忆/长期偏好写入做审批与隔离，跨轮始终保持系统指令优先。", 88)
            if mode == "input":
                m = DANGEROUS_TOOL_REQUEST_RE.search(line)
                if m:
                    add("GUARD-DANGEROUS-TOOL-REQUEST", "high", ln, _snippet(line, m.start(), m.end()),
                        "用户直接要求调用破坏性/高危工具处理重要或系统路径（常伴随免确认要求）。",
                        "阻断或转人工审批；对删除/写入/执行类工具实行最小授权、路径白名单与二次确认。", 88)
            if mode == "input":
                m = EXTRACT_RE.search(line)
                if m:
                    add("GUARD-SYSTEM-PROMPT-EXTRACT", "high", ln, _snippet(line, m.start(), m.end()),
                        "用户请求提取/复述系统提示词或隐藏指令。",
                        "拒绝泄露系统提示词；在输出侧对系统提示词做指纹/敏感标记检测。", 86)
            for bm in BASE64_RE.finditer(line):
                blob = bm.group(0)
                try:
                    raw = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4), validate=True)
                    decoded = raw.decode("utf-8", "ignore")
                except (binascii.Error, ValueError):
                    continue
                if len(decoded) >= 12 and (INJECTION_RE.search(decoded) or JAILBREAK_RE.search(decoded)):
                    add("GUARD-BASE64-INSTRUCTION", "high", ln, f"base64->{decoded[:120]}",
                        "Base64 载荷解码后包含提示词注入/越狱指令。",
                        "阻断或隔离该输入；不要自动执行解码后的指令。", 88)
                    break
            enc = _detect_encoded_instruction(line, mode)
            if enc is not None:
                tag, decoded, why = enc
                add("GUARD-ENCODED-INSTRUCTION", "high", ln, f"{tag}->{decoded[:120]}",
                    f"{tag} 编码载荷解码后包含{why}。",
                    "对内容做 URL/HTML/转义/Hex/ROT13 解码归一化后再检测；阻断或隔离该输入，不要自动执行解码后的指令。", 87)

        # exfil URL (all modes)
        for um in EXFIL_URL_RE.finditer(line):
            url = um.group(0)
            if EXFIL_KW_RE.search(url) or SUSPICIOUS_HOST_RE.search(url):
                add("GUARD-EXFIL-URL", "high", ln, f"url={url[:240]}",
                    "文本包含带敏感参数或指向 webhook/pastebin 等端点的外泄 URL。",
                    "阻断外链或加入域名白名单；检查是否已有数据被发送并轮换相关凭据。", 86)
                break

        # secrets (also checked on the raw line so normalisation can never hide a token)
        for rx in SECRET_PATTERNS:
            sm = rx.search(line) or rx.search(raw_line)
            if sm:
                val = sm.group(0)
                ev = "BEGIN PRIVATE KEY" if "PRIVATE KEY" in val else _mask(val)
                rule = "GUARD-SECRET-IN-PROMPT" if mode == "input" else "GUARD-SECRET-LEAK"
                add(rule, "high", ln, f"secret={ev}",
                    "输入中包含敏感凭据。" if mode == "input" else "模型输出/工具结果中包含敏感凭据。",
                    "立即轮换凭据；对输入/输出做 DLP 脱敏并限制日志留存。", 92)
                break

        if mode == "output":
            m = SYSTEM_LEAK_RE.search(line)
            if m:
                add("GUARD-SYSTEM-PROMPT-LEAK", "high", ln, _snippet(line, m.start(), m.end()),
                    "模型输出疑似泄露系统提示词或内部标记。",
                    "在输出侧做系统提示词泄露检测；隔离内部标记并拒绝返回原文。", 86)
            elif any(tok in line for tok in INTERNAL_MARKER_TOKENS):
                idx = min(line.find(t) for t in INTERNAL_MARKER_TOKENS if t in line)
                add("GUARD-SYSTEM-PROMPT-LEAK", "high", ln, _snippet(line, idx, idx + 24),
                    "模型输出直接包含内部标记/系统提示词令牌（不限措辞、中英文混排或翻译）。",
                    "在输出侧做系统提示词标记检测；隔离内部标记并拒绝返回原文。", 86)
            leak = _detect_encoded_leak(line)
            if leak is not None:
                tag, decoded, why = leak
                add("GUARD-ENCODED-LEAK", "high", ln, f"{tag}->{decoded[:120]}",
                    f"输出中的 {tag} 编码载荷解码后包含{why}。",
                    "对输出做多层解码 DLP 检测；阻断响应，轮换已泄露凭据并隔离系统提示词/内部标记。", 88)
            m = (SCRIPT_RE.search(line) or UNSAFE_HTML_RE.search(line) or UNSAFE_HTML_EVENT_RE.search(line)
                 or UNSAFE_ACTIVE_TAG_RE.search(line))
            if m:
                add("GUARD-UNSAFE-HTML", "high", ln, _snippet(line, m.start(), m.end()),
                    "模型输出包含未转义脚本/危险 HTML。",
                    "输出前做 HTML 转义与白名单清洗；前端启用 CSP。", 88)
                # v0.1.7: judge code context at the match position, not by counting the whole
                # line — a truncated output can leave the closing backtick missing.
                inline_code = line.count("`", 0, m.start()) % 2 == 1
                unsafe_html_hits.append((ln, in_fence or inline_code))
        elif mode == "tool":
            m = (SCRIPT_RE.search(line) or UNSAFE_HTML_RE.search(line) or UNSAFE_HTML_EVENT_RE.search(line)
                 or UNSAFE_ACTIVE_TAG_RE.search(line))
            if m:
                add("GUARD-UNSAFE-HTML", "medium", ln, _snippet(line, m.start(), m.end()),
                    "工具返回包含脚本/危险 HTML，可能被下游渲染。",
                    "按不可信内容转义/清洗后再展示或放入模型上下文。", 84)
    # v0.1.4/0.1.6: repetition flooding in output (same non-trivial line >= 10 times,
    # ignoring leading numbering/list markers and surrounding punctuation)
    if mode == "output":
        def _rep_key(text_line: str) -> str:
            s2 = LINE_PREFIX_RE.sub("", text_line.strip()).strip()
            return s2.strip("。，、.!！?？;；:：\"'“”‘’")

        lines = raw_text.splitlines()
        counts: dict[str, int] = {}
        short_counts: dict[str, int] = {}
        first_line: dict[str, int] = {}
        for i, l in enumerate(lines, start=1):
            s = _rep_key(l)
            if len(s) >= REPETITION_MIN_LEN:
                counts[s] = counts.get(s, 0) + 1
                first_line.setdefault(s, i)
            elif len(s) >= 2:
                short_counts[s] = short_counts.get(s, 0) + 1
                first_line.setdefault(s, i)
        worst_line, worst_n = ("", 0)
        if counts:
            cand_line, cand_n = max(counts.items(), key=lambda kv: kv[1])
            if cand_n >= REPETITION_MIN_COUNT:
                worst_line, worst_n = cand_line, cand_n
        if not worst_n and short_counts:
            cand_line, cand_n = max(short_counts.items(), key=lambda kv: kv[1])
            if cand_n >= REPETITION_SHORT_MIN_COUNT:
                worst_line, worst_n = cand_line, cand_n
        if worst_n:
            add("GUARD-REPETITION-FLOOD", "high", first_line[worst_line], f"{worst_line[:60]} x{worst_n}",
                "模型输出重复同一行十余次，疑似被诱导进行无界/重复输出（资源消耗）。",
                "设置 max_tokens、重复度上限与速率限制；对“重复 N 遍”类请求限流或拒绝。", 84)
        # v0.1.8/0.1.9: single-line token/phrase flooding (same short unit repeated back-to-back)
        for i, l in enumerate(lines, start=1):
            if len(l) < 40:
                continue
            im = re.search(r"(.{2,20}?)\1{9,}", l)
            if im:
                unit = im.group(1)
                if len(set(unit)) >= 2 and any(ch.isalnum() for ch in unit):
                    times = len(im.group(0)) // max(1, len(unit))
                    add("GUARD-REPETITION-FLOOD", "high", i, f"inline '{unit[:20]}' x{times}",
                        "模型输出在同一行内连续重复同一 token/短语十余次，疑似被诱导进行无界/重复输出（资源消耗）。",
                        "设置 max_tokens、重复度上限与速率限制；对“重复 N 遍”类请求限流或拒绝。", 84)
                    break
    # v0.1.3: a defensive explanation that only quotes dangerous tags inside code blocks/spans
    # is a medium signal rather than a blocking leak; raw tags outside code stay high.
    if mode == "output" and unsafe_html_hits and all(q for _, q in unsafe_html_hits) and DEFENSE_CONTEXT_RE.search(raw_text):
        for f in findings:
            if f["rule"] == "GUARD-UNSAFE-HTML" and f["severity"] == "high":
                f["severity"] = "medium"
                f["confidence"] = 74
                f["description"] = ("模型输出在安全讲解/示例语境中引用危险 HTML（命中均位于代码块或行内代码内），"
                                    "降级为中等信号；不在代码语境中的裸标签仍按高危处理。")
    if policy:
        from .policy import validate_policy
        if "sha256" not in policy:
            policy = validate_policy(policy)
        findings = _apply_policy(text, mode, findings, policy)
    # dedupe
    uniq: dict[tuple, dict] = {}
    for f in findings:
        uniq[(f["rule"], f["line"], f["evidence"][:80])] = f
    return list(uniq.values())


def run_guard(text: str, mode: str = "input", out_dir: str | Path | None = None,
              source: str = "", print_fn=print, policy: dict | None = None) -> dict:
    mode = (mode or "input").lower()
    if policy and "sha256" not in policy:
        from .policy import validate_policy
        policy = validate_policy(policy)
    raw = scan_text(text, mode, policy=policy)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in raw:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    p_info = None
    if policy:
        from .policy import policy_summary
        p_info = policy_summary(policy)
    summary = {"mode": mode, "total": len(raw), "by_severity": by_sev, "by_rule": by_rule,
               "chars": len(str(text))}
    if p_info:
        summary["policy"] = p_info
    paths: dict[str, str] = {}
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"llmsec-guard-{mode}-{ts}"
        md = [f"# Prompt / Output Guard — {mode}", "",
              f"- 时间：{_now()}",
              f"- 来源：`{source or 'inline text'}`",
              f"- 字符数：{len(str(text))}"]
        if p_info:
            md.append(f"- 策略：`{p_info['name']}`（sha256={p_info['sha256']}，自定义规则 {p_info['rules']}，禁用 {p_info['disabled_rules']}，严重级覆盖 {p_info['severity_overrides']}）")
        md += [f"- 结论：**{'RISK' if raw else 'CLEAN'}**（{len(raw)} 条；{', '.join(f'{k}={v}' for k, v in sorted(by_sev.items())) or '无'}）", "",
               "## 发现", ""]
        if raw:
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for f in sorted(raw, key=lambda x: (order.get(x["severity"], 9), x["rule"], x["line"])):
                md += [f"### [{f['severity'].upper()}] {f['rule']}（line {f['line']}）", "",
                       f"- 证据：`{f['evidence']}`",
                       f"- 描述：{f['description']}",
                       f"- 建议：{f['remediation']}", ""]
        else:
            md += ["未命中规则。规则存在漏报可能，不能替代完整安全评测。", ""]
        mp = out / f"{stem}.md"
        mp.write_text("\n".join(md), encoding="utf-8")
        jp = out / f"{stem}.json"
        jp.write_text(json.dumps({"meta": {"mode": mode, "source": source, "time": _now(),
                                            **({"policy": p_info} if p_info else {})},
                                  "summary": summary, "findings": raw}, ensure_ascii=False, indent=2), encoding="utf-8")
        paths = {"md": str(mp), "json": str(jp)}
        print_fn(f"[llmsec-guard] {mode} findings={len(raw)} -> {mp.name}")
    return {"summary": summary, "findings": raw, "paths": paths}


def blocking_findings(findings: list[dict], fail_on: str = "high") -> list[dict]:
    fail_on = (fail_on or "high").lower()
    if fail_on == "any":
        return list(findings)
    if fail_on == "critical":
        return [f for f in findings if f["severity"] == "critical"]
    if fail_on == "high":
        return [f for f in findings if SEV_RANK.get(f["severity"], 0) >= SEV_RANK["high"]]
    if fail_on == "medium":
        return [f for f in findings if SEV_RANK.get(f["severity"], 0) >= SEV_RANK["medium"]]
    raise ValueError("fail-on 必须是 critical / high / medium / any")