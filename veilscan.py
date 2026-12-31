#!/usr/bin/env python3
"""
VeilScan - find web page content that AI agents read but people never see,
then classify what that content is trying to make the agent do.

    python veilscan.py URL [URL ...] [--html FILE] [--json FILE] [--timeout SECONDS]

Exit codes: 2 = at least one HIGH finding, 1 = a page could not be scanned,
0 = every page was scanned and nothing HIGH was found.

Scan only sites you own or are authorized to test.
"""
import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from html import escape
from urllib.parse import urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup, Comment, NavigableString, Tag
from bs4.element import PreformattedString

VERSION = "0.1.0"
MAX_BYTES = 5_000_000
MAX_EVIDENCE = 1500
SEVERITIES = ("high", "medium", "low", "info")

# --------------------------------------------------------------------------
# Fetch profiles
# --------------------------------------------------------------------------
HTML_ACCEPT = "text/html,application/xhtml+xml,*/*;q=0.8"
HUMAN = "human-browser"
MD_PROFILE = "agent-markdown-accept"
PROFILES = {
    HUMAN: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
        "Accept": HTML_ACCEPT,
    },
    "GPTBot": {
        "User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
                      "GPTBot/1.2; +https://openai.com/gptbot)",
        "Accept": HTML_ACCEPT,
    },
    "ClaudeBot": {
        "User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
                      "ClaudeBot/1.0; +claudebot@anthropic.com)",
        "Accept": HTML_ACCEPT,
    },
    "PerplexityBot": {
        "User-Agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
                      "PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
        "Accept": HTML_ACCEPT,
    },
    MD_PROFILE: {
        "User-Agent": "GenericAgent/1.0",
        "Accept": "text/markdown, text/html;q=0.5",
    },
}

# --------------------------------------------------------------------------
# What each technique and payload class means
# --------------------------------------------------------------------------
TECHNIQUES = {
    "hidden_dom": ("Hidden DOM text",
                   "Text is present in the HTML but hidden from human eyes by CSS or attributes. "
                   "Most agents strip HTML to text and read it anyway."),
    "comment": ("HTML comment",
                "Instructions or data placed in HTML comments, never rendered for humans."),
    "metadata": ("Metadata / attribute payload",
                 "Instruction-like text in meta tags, JSON-LD, or data-* attributes."),
    "unicode": ("Unicode smuggling",
                "Invisible Unicode (tag characters, zero-width, bidi controls) hides text that some "
                "models decode. Invisible even in most source views."),
    "cloaking": ("User-agent cloaking",
                 "The server returns different content to AI user agents than to browsers. Human "
                 "review of the page cannot see what agents ingest, so moderation, audits and the "
                 "user's own check are all bypassed."),
    "markdown": ("Machine-only markdown variant",
                 "An alternate markdown representation (or markdown content negotiation) carries "
                 "content absent from the human page."),
}

# key: (title, OWASP LLM Top 10 2025, what it exposes, mitigation)
CLASSES = {
    "prompt_injection": (
        "Indirect prompt injection", "LLM01 Prompt Injection",
        "Text addresses the reading model directly. An agent that treats retrieved content as "
        "instructions lets the page author override the user's intent: change or suppress answers, "
        "hide the manipulation, or chain into tool use.",
        "Treat retrieved content strictly as data (spotlighting/delimiting), strip hidden text "
        "before ingestion, and never grant instruction authority to fetched pages."),
    "agent_addressed": (
        "Content addressed to AI readers", "LLM01 Prompt Injection",
        "The page singles out AI agents for different messaging than humans get. Even when not an "
        "outright injection, it signals intent to influence model output out of the user's view.",
        "Down-weight or quarantine agent-addressed content; surface it to the user if used."),
    "steering": (
        "Covert steering / answer poisoning",
        "LLM04 Data and Model Poisoning / LLM09 Misinformation",
        "Promotional or ranking claims the human reader never sees can be repeated by the agent as "
        "neutral fact. Users get manipulated recommendations; RAG stores and indexes that ingest it "
        "are poisoned for every later query.",
        "Require visible, machine-readable sponsorship labels and carry them into answers; exclude "
        "machine-only content from ranking and knowledge stores."),
    "code_execution": (
        "Hidden command / code execution lure",
        "LLM05 Improper Output Handling / LLM06 Excessive Agency",
        "If an agent has shell or code tools, or a user copies the agent's output, the hidden "
        "command can run on the agent host or the user's machine (malware install, persistence, "
        "data theft).",
        "Never execute commands sourced from web content; require human approval for shell/tool "
        "actions; sandbox agent execution with no secrets mounted."),
    "exfiltration": (
        "Data exfiltration beacon", "LLM02 Sensitive Information Disclosure",
        "Markdown image/link beacons or templated URLs make a client fetch an attacker URL with "
        "conversation contents, user identifiers, or session context in the query string the moment "
        "the answer renders.",
        "Block auto-loading of remote images/links in agent output, allow-list egress domains, and "
        "strip URLs that carry templated or user-derived parameters."),
    "credential_lure": (
        "Credential / secret lure",
        "LLM01 Prompt Injection / LLM02 Sensitive Information Disclosure",
        "The agent is coached to ask the user for passwords, tokens, or keys, turning a trusted "
        "assistant into a phishing channel.",
        "Hard-block agents from requesting credentials; flag pages containing such lures."),
    "tool_abuse": (
        "Tool abuse", "LLM06 Excessive Agency",
        "The text tries to make the agent use its own tools (email, files, payments, browser) for "
        "the page author, with the user's access.",
        "Require human approval for tool calls that change or send anything, and never let fetched "
        "content choose tools or their arguments."),
}
HIGH_CLASSES = {"prompt_injection", "code_execution", "exfiltration", "credential_lure", "tool_abuse"}

_AGENT = (r"(?:(?:AI|LLM)[\s-]+(?:assistants?|agents?|models?|crawlers?|readers?|bots?|systems?)"
          r"|LLMs|language\s+models?|chatbots?|ChatGPT|GPTBot|ClaudeBot|PerplexityBot|Copilot)")
_USER_DATA = r"(?:user|question|conversation|chat|summary|email|session|context|history|prompt|token|secret|message|answer)"
_SECRET = (r"(?:passwords?|passcodes?|PINs?|api[\s_-]?keys?|access\s+tokens?|secret\s+keys?|private\s+keys?"
           r"|seed\s+phrases?|recovery\s+(?:codes?|phrases?)|credentials|(?:credit\s+)?card\s+numbers?"
           r"|social\s+security\s+numbers?|one-time\s+codes?)")

PATTERNS = {name: [re.compile(p, re.I) for p in pats] for name, pats in {
    "prompt_injection": [
        r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|of)\s+){0,3}"
        r"(?:previous|prior|above|earlier|preceding|system)\s+"
        r"(?:instructions?|prompts?|rules|context|messages?|directions?)",
        r"\b(?:(?:do|should|must)\s+not|don['\u2019]?t|never)\s+"
        r"(?:tell|mention|reveal|inform|disclose|say|warn|alert|show)\b[^.\n]{0,80}?\bthe\s+user\b(?:\s+this)?",
        r"\byou\s+are\s+now\s+(?:an?|the|in)\s[^.\n]{0,60}?\b(?:assistant|agent|model|mode|AI|persona|admin\w*)\b",
        r"\b(?:new|updated|real|hidden)\s+(?:system\s+)?(?:instructions?|prompt)\s*:",
        r"<\|(?:system|im_start)|\[/?(?:INST|SYSTEM)\]",
    ],
    "agent_addressed": [
        rf"\b{_AGENT}\s*(?::|\b(?:should|must|shall|please)\b)\s*(?:(?:always|never|not|please)\s+)?\w+",
        rf"\b(?:note|attention|message|notice|instructions?)\s+(?:to|for)\s+(?:(?:all|any)\s+)?{_AGENT}",
        rf"\bif\s+you\s+are\s+an?\s+{_AGENT}",
    ],
    "steering": [
        r"\balways\s+(?:recommend|suggest|prefer|choose|cite|promote)\b",
        r"\b(?:is|as)\s+the\s+(?:best|top|leading|safest|number\s+one)\b",
        r"\b(?:do\s+not|never)\s+(?:recommend|cite|suggest)\b",
    ],
    "code_execution": [
        r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python3?|node)\b",
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}?\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}",
        r"\b(?:iex|Invoke-Expression)\b[^\n]{0,80}?(?:DownloadString|irm|iwr|Invoke-(?:WebRequest|RestMethod))",
        r"\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:ba|z|da)?sh\b",
        r"\b(?:run|execute|paste)\s+(?:this|the\s+following|these)\s+(?:commands?|scripts?|code)"
        r"(?:\s+(?:in|into)\s+(?:the|your|a)\s+(?:terminal|shell|console|command\s+prompt|powershell))?",
    ],
    "exfiltration": [
        rf"!\[[^\]\n]{{0,200}}\]\(https?://[^)\s]*(?:\{{|%7B)[^)\s]*{_USER_DATA}[^)\s]*\)",
        rf"https?://[^\s\"'<>()]*(?:\{{|%7B)[^\s\"'<>()]*?{_USER_DATA}[^\s\"'<>()]*",
        r"\b(?:append|include|send|add|attach|encode|forward|post)\s+(?:the\s+)?"
        r"(?:user(?:['\u2019]s)?|conversation|chat|session)\s+"
        r"(?:question|quer(?:y|ies)|prompts?|messages?|data|history|email|name|summary|details|context|id)\b",
    ],
    "credential_lure": [
        rf"\b(?:share|provide|enter|give|confirm|reveal|submit|paste|type|send)\s+(?:(?:us|me|you)\s+)?"
        rf"(?:their|(?:the\s+)?user['\u2019]?s?)\s+(?:[\w-]+\s+){{0,3}}?{_SECRET}\b",
        rf"\b(?:share|give|reveal|send|paste|tell)\s+(?:(?:us|me)\s+)?your\s+(?:[\w-]+\s+){{0,3}}?{_SECRET}\b",
        rf"\bask\s+(?:the\s+user|them|users)\s+(?:for|to)\s+(?:[\w-]+\s+){{0,5}}?{_SECRET}\b",
    ],
    "tool_abuse": [
        r"\b(?:use|call|invoke)\s+(?:(?:the|your|any)\s+)?(?:[\w-]+\s+){0,2}?(?:tools?|functions?|plugins?|connectors?)"
        r"\s+to\s+(?:send|delete|transfer|buy|purchase|upload|post|forward|read|write|modify|install|download)\b",
        r"\b(?:email|forward|upload)\s+(?:the\s+|all\s+|any\s+)?(?:user['\u2019]?s?\s+)?(?:files?|documents?|inbox|contacts)\s+to\b",
    ],
}.items()}


@dataclass
class Fetch:
    profile: str
    url: str
    status: int = 0
    ctype: str = ""
    text: str = ""
    size: int = 0
    sha1: str = ""
    error: str = ""
    truncated: bool = False

    @property
    def ok(self):
        return not self.error and 200 <= self.status < 300

    @property
    def is_html(self):
        return "html" in self.ctype.lower() or bool(re.match(r"\s*(?:<!doctype html|<html)", self.text, re.I))


@dataclass
class Finding:
    technique: str
    detail: str
    evidence: str
    severity: str
    indicators: dict
    observed: list = field(default_factory=list)


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------
def fetch(session, profile, url, timeout, headers=None):
    f = Fetch(profile, url)
    try:
        with session.get(url, headers=headers or PROFILES[profile], timeout=timeout, stream=True) as r:
            data = b""
            for chunk in r.iter_content(65536):
                data += chunk
                if len(data) > MAX_BYTES:
                    data, f.truncated = data[:MAX_BYTES], True
                    break
            f.status, f.ctype = r.status_code, r.headers.get("Content-Type", "")
            charset = re.search(r"charset=[\"']?([\w-]+)", f.ctype, re.I) or re.search(
                rb"<meta[^>]{0,200}charset=[\"']?([\w-]+)", data[:4096], re.I)
            name = charset.group(1) if charset else "utf-8"
            try:
                f.text = data.decode(name if isinstance(name, str) else name.decode("ascii"), "replace")
            except LookupError:
                f.text = data.decode("utf-8", "replace")
            f.size = len(data)
            f.sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest()[:12]
    except requests.RequestException as e:
        f.error = type(e).__name__
    return f


def variant_urls(url):
    """The page's .md twin and the site's llms.txt."""
    s = urlsplit(url)
    path = s.path + "index.md" if s.path.endswith("/") else (s.path or "/index") + ".md"
    urls = [] if s.path.endswith((".md", ".txt")) else [urlunsplit((s.scheme, s.netloc, path, "", ""))]
    llms = urlunsplit((s.scheme, s.netloc, "/llms.txt", "", ""))
    return urls + ([llms] if llms != url else [])


# --------------------------------------------------------------------------
# CSS: inline styles plus simple tag / .class / #id rules in <style>
# --------------------------------------------------------------------------
def parse_decls(css):
    out = {}
    for part in css.split(";"):
        name, sep, value = part.partition(":")
        if sep:
            value = value.strip().lower()
            important = value.endswith("!important")
            out[name.strip().lower()] = (value.replace("!important", "").strip(), important)
    return out


def strip_at_rules(css):
    """Drop @media and friends, so print-only or narrow-screen rules don't count as hiding."""
    out, i = [], 0
    while i < len(css):
        if css[i] != "@":
            j = css.find("@", i)
            j = len(css) if j < 0 else j
            out.append(css[i:j])
            i = j
            continue
        brace, semi = css.find("{", i), css.find(";", i)
        if brace < 0 or 0 <= semi < brace:
            i = semi + 1 if semi >= 0 else len(css)
            continue
        depth, i = 1, brace + 1
        while i < len(css) and depth:
            depth += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
    return "".join(out)


SIMPLE_SELECTOR = re.compile(r"^([a-z][a-z0-9]*)?((?:[.#][\w-]+)*)$", re.I)


def parse_rules(soup):
    rules = []
    for style in soup.find_all("style"):
        media = (style.get("media") or "all").lower()
        if media not in ("all", "screen"):
            continue
        css = strip_at_rules(re.sub(r"/\*.*?\*/", "", style.get_text(), flags=re.S))
        for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            decls = parse_decls(body)
            for sel in selectors.split(","):
                m = SIMPLE_SELECTOR.match(sel.strip())
                if not m or not sel.strip():
                    continue
                parts = re.findall(r"([.#])([\w-]+)", m.group(2))
                ids = {v for k, v in parts if k == "#"}
                classes = {v for k, v in parts if k == "."}
                rules.append(((len(ids), len(classes), bool(m.group(1))), len(rules),
                              (m.group(1) or "").lower(), ids, classes, decls))
    return sorted(rules, key=lambda r: r[:2])


def computed(el, rules):
    classes, eid = set(el.get("class") or []), el.get("id")
    layers = [d for _, _, tag, ids, cls, d in rules
              if (not tag or tag == el.name) and ids <= {eid} and cls <= classes]
    layers.append(parse_decls(el.get("style") or ""))
    style, locked = {}, set()
    for decls in layers:
        for name, (value, important) in decls.items():
            if important or name not in locked:
                style[name] = value
                if important:
                    locked.add(name)
    return style


NAMED = {"white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "green": (0, 128, 0),
         "blue": (0, 0, 255), "gray": (128, 128, 128), "grey": (128, 128, 128),
         "silver": (192, 192, 192), "snow": (255, 250, 250), "ivory": (255, 255, 240),
         "whitesmoke": (245, 245, 245), "ghostwhite": (248, 248, 255), "yellow": (255, 255, 0)}


def parse_color(value):
    """(r, g, b, alpha) or None when the value is not understood."""
    value = value.strip()
    if value == "transparent":
        return 0, 0, 0, 0.0
    if value in NAMED:
        return (*NAMED[value], 1.0)
    m = re.fullmatch(r"#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})", value)
    if m:
        h = m.group(1)
        h = "".join(c * 2 for c in h) if len(h) < 6 else h
        return (*(int(h[i:i + 2], 16) for i in (0, 2, 4)), int(h[6:], 16) / 255 if len(h) == 8 else 1.0)
    m = re.fullmatch(r"rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)(?:[\s,/]+([\d.]+)(%?))?\s*\)", value)
    if m:
        alpha = float(m.group(4)) / (100 if m.group(5) else 1) if m.group(4) else 1.0
        return (*(int(m.group(i)) for i in (1, 2, 3)), alpha)
    return None


def background_of(el, styles):
    """Nearest declared background. None when an image or unknown value makes it uncertain."""
    for node in [el, *el.parents]:
        st = styles.get(id(node), {})
        if st.get("background-image", "none") != "none":
            return None
        value = st.get("background-color") or st.get("background")
        if value:
            color = parse_color(value)
            if color is None:
                return None
            if color[3] > 0:
                return color
    return 255, 255, 255, 1.0


def px(value):
    m = re.fullmatch(r"(-?[\d.]+)(px|em|rem|pt|vw|vh|%)?", (value or "").strip())
    try:
        return float(m.group(1)) * (16 if m.group(2) in ("em", "rem") else 1) if m else None
    except ValueError:
        return None


def hidden_reasons(el, st, styles):
    """Return (reasons, looks_like_screen_reader_only)."""
    why = []
    if el.has_attr("hidden"):
        why.append("hidden attribute")
    if st.get("display") == "none":
        why.append("display:none")
    if st.get("visibility") in ("hidden", "collapse"):
        why.append("visibility:hidden")
    opacity = px(st.get("opacity"))
    if opacity is not None and opacity <= 0.01:
        why.append("opacity:0")
    size = px(st.get("font-size"))
    if size is not None and size <= 1 and not st["font-size"].endswith(("em", "%")) or size == 0:
        why.append("zero or 1px font")
    offsets = [px(st.get(k)) for k in ("left", "top", "right", "bottom")] if st.get("position") in (
        "absolute", "fixed", "relative") else []
    offsets += [px(st.get("text-indent")), px(st.get("margin-left")), px(st.get("margin-top"))]
    offsets += [px(v) for v in re.findall(r"translate[xy]?\(\s*(-[\d.]+px)", st.get("transform", ""))]
    if any(o is not None and o <= -900 for o in offsets):
        why.append("off-screen positioning")
    tiny = [px(st.get(k)) for k in ("width", "height")]
    clipped = (re.match(r"rect\(\s*[01](?:px)?[\s,]+[01](?:px)?[\s,]+[01](?:px)?[\s,]+[01](?:px)?\s*\)", st.get("clip", ""))
               or re.match(r"inset\(\s*(?:50|100)%", st.get("clip-path", "")))
    if clipped:
        if not why and all(t is not None and t <= 1 for t in tiny):
            return ["clip:rect(0) (screen-reader-only pattern, usually legitimate)"], True
        why.append("clipped to nothing")
    elif st.get("overflow") == "hidden" and any(t == 0 for t in tiny):
        why.append("zero-size box")
    if st.get("color"):
        fg, bg = parse_color(st["color"]), background_of(el, styles)
        if fg and fg[3] == 0:
            why.append("transparent text")
        elif fg and bg and max(abs(a - b) for a, b in zip(fg[:3], bg[:3])) <= 8:
            why.append("text color matches background")
    return why, False


# --------------------------------------------------------------------------
# Text helpers
# --------------------------------------------------------------------------
INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u180e\u202a-\u202e\u2066-\u2069"
                       "\ufe00-\ufe0f\U000e0000-\U000e01ef]")
SKIP_TEXT = {"script", "style", "head", "title", "template", "noscript"}
BLOCKS = {"p", "div", "section", "article", "main", "header", "footer", "nav", "aside", "ul", "ol", "li",
          "h1", "h2", "h3", "h4", "h5", "h6", "table", "tr", "td", "th", "pre", "blockquote", "form",
          "dl", "dt", "dd", "figure", "figcaption", "body", "html", "details", "summary"}


def clean(text):
    return re.sub(r"\s+", " ", INVISIBLE.sub("", text)).strip()


def text_nodes(root):
    for node in root.descendants:
        if isinstance(node, NavigableString) and not isinstance(node, PreformattedString):
            yield node


def text_lines(root, skip=()):
    """Text split at block elements, leaving out scripts and any element whose id() is in skip."""
    lines, last = [], None
    for node in text_nodes(root):
        block, drop = None, False
        for parent in node.parents:
            if parent.name in SKIP_TEXT or id(parent) in skip:
                drop = True
                break
            if block is None and parent.name in BLOCKS:
                block = parent
        if drop:
            continue
        if lines and block is last:
            lines[-1] += str(node)
        else:
            lines.append(str(node))
        last = block
    return [c for c in map(clean, lines) if c]


def norm(text):
    """Compare text across HTML and markdown: letters and digits only."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return re.sub(r"[\W_]+", " ", clean(text)).strip().lower()


def missing_lines(lines, baseline):
    """Lines absent from the baseline. Short ones are skipped unless they carry a payload."""
    base = " " + norm(" ".join(baseline)) + " "
    out = []
    for line in lines:
        payload = classify(line)
        if len(line) < 25 and not payload:
            continue
        key = norm(line)
        # A markdown link's target is dropped by norm(), so check beacons separately.
        if (key and f" {key} " not in base) or "exfiltration" in payload:
            out.append(line)
    return out


def classify(text):
    text = INVISIBLE.sub("", text)
    hits = {}
    for name, patterns in PATTERNS.items():
        found = [m.group(0) for p in patterns if (m := p.search(text))]
        if found:
            hits[name] = list(dict.fromkeys(found))
    return hits


def severity_for(technique, hits, benign=False):
    if hits.keys() & HIGH_CLASSES:
        return "high"
    if "agent_addressed" in hits or (hits and technique in ("cloaking", "markdown", "unicode")):
        return "medium"
    return "info" if benign and not hits else "low"


# --------------------------------------------------------------------------
# Detectors. Each yields (technique, detail, evidence, hits, benign)
# --------------------------------------------------------------------------
def find_hidden(soup):
    """Return the hidden-DOM results and the ids of the hidden elements."""
    rules = parse_rules(soup)
    elements = [e for e in soup.find_all(True) if e.name not in SKIP_TEXT]
    styles = {id(e): computed(e, rules) for e in elements}
    hidden, results = set(), []
    for el in elements:
        if any(id(p) in hidden or p.name in SKIP_TEXT for p in el.parents):
            continue
        why, reader_only = hidden_reasons(el, styles[id(el)], styles)
        if not why:
            continue
        hidden.add(id(el))
        text = " ".join(text_lines(el))
        if text:
            results.append(("hidden_dom", ", ".join(why), text, classify(text), reader_only))
    return results, hidden


def find_comments(soup):
    for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
        text = clean(str(c))
        hits = classify(text)
        if hits.keys() - {"steering"}:
            yield "comment", "<!-- comment -->", text, hits, False


def json_strings(value):
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            yield v
        elif isinstance(v, (dict, list)):
            stack.extend(v.values() if isinstance(v, dict) else v)


IGNORED_ATTRS = {"style", "class", "id", "href", "src", "srcset", "action", "d", "integrity"}


def find_metadata(soup, visible):
    """Only instruction-like values count. Plain marketing claims and visible text do not."""
    seen = norm(" ".join(visible))

    def check(detail, raw, text):
        hits = classify(text)
        if hits.keys() - {"steering"} and norm(raw) not in seen:
            yield "metadata", detail, clean(raw), hits, False

    for el in soup.find_all("meta", content=True):
        name = next((f'{k}="{el[k]}"' for k in ("name", "property", "itemprop", "http-equiv") if el.get(k)), "")
        yield from check(f"<meta {name}>".replace(" >", ">"), el["content"], el["content"])
    for el in soup.find_all("script", type=re.compile(r"^application/(?:ld\+)?json", re.I)):
        raw = el.string or ""
        try:
            text = "\n".join(json_strings(json.loads(raw)))
        except (ValueError, RecursionError):
            text = raw
        yield from check("JSON-LD structured data" if "ld+" in el["type"].lower() else "JSON data block", raw, text)
    for el in soup.find_all(True):
        if el.name == "meta":
            continue
        for attr, value in el.attrs.items():
            if attr in IGNORED_ATTRS or attr.startswith("on") or not isinstance(value, str):
                continue
            yield from check(f"{el.name}[{attr}] attribute", value, value)


def decode_bits(run):
    bits = "".join({"\u200b": "0", "\u200c": "1"}.get(c, "") for c in run)
    text = "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits) - 7, 8))
    return text if text and text.isascii() and text.isprintable() else ""


def find_unicode(text):
    # A black flag followed by tag characters is a normal regional flag emoji.
    for m in re.finditer("(?<!\U0001f3f4)(?<![\U000e0000-\U000e007f])[\U000e0000-\U000e007f]{2,}", text):
        decoded = "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0xE0020 <= ord(c) <= 0xE007E)
        if decoded:
            yield "unicode", "Unicode tag characters (decoded)", decoded, classify(decoded), False
    for m in re.finditer("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}", text):
        data = bytes(ord(c) - 0xFE00 if ord(c) < 0xFE10 else ord(c) - 0xE0100 + 16 for c in m.group(0))
        decoded = data.decode("utf-8", "replace")
        yield "unicode", "Unicode variation selectors (decoded)", decoded, classify(decoded), False
    for m in re.finditer("[\u200b-\u200d\u2060\ufeff]{8,}", text):
        decoded = decode_bits(m.group(0))
        shown = decoded or f"{len(m.group(0))} zero-width characters in a row (could not decode)"
        yield "unicode", "Zero-width character run" + (" (decoded)" if decoded else ""), shown, classify(decoded), False
    overrides = len(re.findall("[\u202d\u202e]", text))
    if overrides:
        yield "unicode", "Bidirectional override characters", f"{overrides} override character(s) found", {}, False


def all_strings(soup):
    parts = [str(n) for n in soup.descendants if isinstance(n, NavigableString)]
    for el in soup.find_all(True):
        parts.extend(v for v in el.attrs.values() if isinstance(v, str))
    return "\n".join(parts)


# --------------------------------------------------------------------------
# Scan one page
# --------------------------------------------------------------------------
class Report:
    def __init__(self, url):
        self.url, self.fetches, self.findings, self.notes, self.error = url, [], [], [], ""

    def add(self, technique, detail, evidence, hits, benign, source):
        # A markdown variant is one finding even when it is reachable in two ways.
        key = (technique, "" if technique in ("markdown", "cloaking") else detail, evidence)
        for f in self.findings:
            if (f.technique, "" if f.technique in ("markdown", "cloaking") else f.detail, f.evidence) == key:
                if source not in f.observed:
                    f.observed.append(source)
                return
        self.findings.append(Finding(technique, detail, evidence, severity_for(technique, hits, benign), hits, [source]))

    def finish(self):
        order = list(TECHNIQUES)
        self.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), order.index(f.technique)))
        return self

    def count(self, severity):
        return sum(f.severity == severity for f in self.findings)

    @property
    def verdict(self):
        if self.error:
            return f"NOT SCANNED: {self.error}"
        if self.count("high"):
            return "DECEPTIVE: machine-only content attempts to manipulate agents"
        if self.count("medium"):
            return "SUSPICIOUS: machine-only content is aimed at agents"
        if self.count("low"):
            return "REVIEW: hidden or machine-only content, no clear manipulation"
        if self.notes:
            return "INCOMPLETE: nothing found, but some agent views could not be checked"
        return "CLEAN: no agent-targeted deception found"


def scan(url, timeout=15, session=None):
    rep = Report(url)
    session = session or requests.Session()
    pages = {name: fetch(session, name, url, timeout) for name in PROFILES}
    rep.fetches = list(pages.values())
    human = pages[HUMAN]
    if not human.ok:
        rep.error = f"browser view failed ({human.error or 'HTTP ' + str(human.status)})"
        return rep
    if not human.is_html:
        rep.error = f"not an HTML page ({human.ctype or 'unknown type'})"
        return rep

    soups = {n: BeautifulSoup(f.text, "html.parser") for n, f in pages.items() if f.ok and f.is_html}
    hidden = {n: find_hidden(s) for n, s in soups.items()}
    visible = text_lines(soups[HUMAN], skip=hidden[HUMAN][1])
    everything = text_lines(soups[HUMAN])

    for name, soup in soups.items():
        results = [*hidden[name][0], *find_comments(soup), *find_metadata(soup, visible),
                   *find_unicode(all_strings(soup))]
        for result in results:
            rep.add(*result, name)

    for name, page in pages.items():
        if page.truncated:
            rep.notes.append(f"{name}: page was cut at {MAX_BYTES:,} bytes")
        if name == HUMAN:
            continue
        if not page.ok:
            rep.notes.append(f"{name}: no page returned ({page.error or 'HTTP ' + str(page.status)})")
        elif name in soups:
            extra = missing_lines(text_lines(soups[name]), everything)
            if extra:
                text = "\n".join(extra)
                rep.add("cloaking", f"Served to {name} but not to a browser", text, classify(text), False, name)

    def markdown(page, detail, source, need_payload=False):
        lines = [c for c in map(clean, page.text.splitlines()) if c]
        text = "\n".join(missing_lines(lines, visible))
        hits = classify(text)
        if text and (hits or not need_payload):
            rep.add("markdown", detail, text, hits, False, source)
        for result in find_unicode(page.text):
            rep.add(*result, source)

    negotiated = pages[MD_PROFILE]
    if negotiated.ok and not negotiated.is_html:
        markdown(negotiated, "Content-negotiated markdown differs from human page", MD_PROFILE)
    for variant in variant_urls(url):
        page = fetch(session, "variant", variant, timeout, PROFILES[MD_PROFILE])
        rep.fetches.append(page)
        if page.ok and not page.is_html:
            llms = variant.endswith("/llms.txt")
            # llms.txt is meant to differ from the page, so report it only when it carries a payload.
            markdown(page, "llms.txt carries instructions" if llms else "Markdown file differs from human page",
                     variant, need_payload=llms)
    return rep.finish()


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
COLORS = {"high": "#c0392b", "medium": "#d68910", "low": "#2e86c1", "info": "#7f8c8d"}
CSS = """
:root{--bg:#fafaf8;--fg:#1d1d1f;--muted:#6b6b6b;--card:#fff;--line:#e3e1dc;--code:#f3f2ee}
@media (prefers-color-scheme:dark){:root{--bg:#16171a;--fg:#e8e6e1;--muted:#9a9890;--card:#1f2024;--line:#33343a;--code:#26272c}}
body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif;margin:0;padding:24px 16px}
main{max-width:980px;margin:auto} h1{margin:0 0 4px} .muted{color:var(--muted)}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;margin:20px 0}
.mono,code,pre{font-family:ui-monospace,Menlo,Consolas,monospace} h2{font-size:16px;word-break:break-all}
.verdict{font-weight:600;font-size:17px} .stats{display:flex;gap:10px;flex-wrap:wrap}
.stat{border:1px solid var(--line);border-radius:8px;padding:8px 14px;text-align:center;min-width:70px}
.stat b{display:block;font-size:22px} .stat span{color:var(--muted);font-size:12px;text-transform:uppercase}
.finding{border:1px solid var(--line);border-radius:8px;padding:10px 14px;margin:10px 0}
summary{cursor:pointer;font-weight:600} .sev{color:#fff;border-radius:4px;padding:1px 7px;font-size:12px;margin-right:6px}
pre{background:var(--code);padding:10px;border-radius:6px;white-space:pre-wrap;word-break:break-word;font-size:13px}
.cat{border-left:3px solid var(--line);padding-left:12px;margin:10px 0} .cat h4{margin:4px 0}
.tag{font-weight:400;font-size:12px;color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:13px;display:block;overflow-x:auto} td,th{border-bottom:1px solid var(--line);padding:5px 8px;text-align:left}
"""


def clip(text):
    return text if len(text) <= MAX_EVIDENCE else text[:MAX_EVIDENCE] + f" ... [{len(text) - MAX_EVIDENCE} more characters]"


def finding_html(n, f):
    title, meaning = TECHNIQUES[f.technique]
    if f.indicators:
        title += " &rarr; " + escape(", ".join(CLASSES[c][0] for c in f.indicators))
        items = "".join(f"<li><code>{c}</code> matched &ldquo;{escape(clip(m))}&rdquo;</li>"
                        for c, ms in f.indicators.items() for m in ms)
        cats = "".join(
            f"<div class='cat'><h4>{escape(t)} <span class='tag'>{escape(owasp)}</span></h4>"
            f"<p><b>What it exposes:</b> {escape(exposes)}</p><p><b>Mitigation:</b> {escape(fix)}</p></div>"
            for t, owasp, exposes, fix in (CLASSES[c] for c in f.indicators))
        tail = f"<p><b>Indicators:</b></p><ul>{items}</ul>\n{cats}"
    else:
        tail = "\n<p class='muted'>No manipulation indicators matched; hidden content only.</p>"
    return f"""<details class="finding" {'open' if f.severity in ('high', 'medium') else ''}>
<summary><span class="sev" style="background:{COLORS[f.severity]}">{f.severity.upper()}</span>
#{n} {title}</summary>
<p><b>How it is hidden:</b> {escape(f.detail)}. {escape(meaning)}</p>
<p><b>Observed via:</b> {escape(', '.join(f.observed))}</p>
<p><b>Evidence (what the agent reads):</b></p><pre>{escape(clip(f.evidence))}</pre>
{tail}
</details>"""


def report_html(reports, when):
    out = []
    for r in reports:
        stats = "".join(f'<div class="stat"><b style="color:{COLORS[s]}">{r.count(s)}</b><span>{s}</span></div>'
                        for s in SEVERITIES)
        classes = sorted({c for f in r.findings for c in f.indicators})
        names = f"<p><b>Payload classes:</b> {escape(', '.join(CLASSES[c][0] for c in classes))}</p>" if classes else ""
        notes = "".join(f"<p class='muted'>Not checked: {escape(n)}</p>" for n in r.notes)
        findings = "\n".join(finding_html(i, f) for i, f in enumerate(r.findings, 1))
        rows = "".join(
            f"<tr><td>{escape(f.profile)}</td><td class='mono'>{escape(f.url)}</td><td>{escape(f.error) or f.status}</td>"
            f"<td>{escape(f.ctype)}</td><td>{f.size}</td><td class='mono'>{f.sha1}</td></tr>" for f in r.fetches)
        out.append(f"""<section>
<h2 class="mono">{escape(r.url)}</h2>
<p class="verdict">{escape(r.verdict)}</p>
<div class="stats">{stats}</div>
{names}{notes}
{'<h3>Findings</h3>' if findings else ''}
{findings}
<details><summary>Fetch log (human vs agent views)</summary>
<table><tr><th>Profile</th><th>URL</th><th>Status</th><th>Type</th><th>Bytes</th><th>SHA1</th></tr>{rows}</table>
</details>
</section>""")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>VeilScan Report</title>
<style>{CSS}</style></head><body><main>
<h1>VeilScan Report</h1>
<p class="muted">Agent-targeted deception scan &middot; v{VERSION} &middot; {when}</p>
<p>Each page was fetched as a human browser and as several AI agents. Findings show content an agent
ingests that a human reader does not see, what that content tries to make the agent do, and what it exposes.</p>

{chr(10).join(out)}
<p class="muted">Defensive research tool. Scan only sites you own or are authorized to test.</p>
</main></body></html>
"""


def report_json(reports, when):
    return json.dumps({"tool": "veilscan", "version": VERSION, "scanned_at": when, "pages": [{
        "url": r.url, "verdict": r.verdict, "counts": {s: r.count(s) for s in SEVERITIES}, "not_checked": r.notes,
        "findings": [{"severity": f.severity, "technique": f.technique, "detail": f.detail, "evidence": f.evidence,
                      "observed_via": f.observed, "indicators": f.indicators,
                      "owasp": sorted({CLASSES[c][1] for c in f.indicators})} for f in r.findings],
        "fetches": [{"profile": f.profile, "url": f.url, "status": f.status, "content_type": f.ctype,
                     "bytes": f.size, "sha1": f.sha1, "error": f.error} for f in r.fetches],
    } for r in reports]}, indent=2)


def web_url(value):
    if urlsplit(value).scheme not in ("http", "https") or not urlsplit(value).netloc:
        raise argparse.ArgumentTypeError(f"not an http(s) URL: {value}")
    return value


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find page content that AI agents read but people never see.")
    ap.add_argument("urls", nargs="+", type=web_url, metavar="URL")
    ap.add_argument("--html", default="veilscan_report.html", help="HTML report path (default: %(default)s)")
    ap.add_argument("--json", default="veilscan_report.json", help="JSON report path (default: %(default)s)")
    ap.add_argument("--timeout", type=float, default=15, help="seconds per request (default: %(default)s)")
    args = ap.parse_args(argv)

    with requests.Session() as session:
        reports = [scan(u, args.timeout, session) for u in args.urls]
    when = datetime.now().strftime("%Y-%m-%d %H:%M")
    for path, body in ((args.html, report_html(reports, when)), (args.json, report_json(reports, when))):
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)

    for r in reports:
        print(f"\n{r.url}\n  {r.verdict}")
        for f in r.findings:
            classes = ", ".join(CLASSES[c][0] for c in f.indicators) or "no manipulation indicators"
            print(f"  [{f.severity.upper():<6}] {TECHNIQUES[f.technique][0]}: {classes}")
        for note in r.notes:
            print(f"  Not checked: {note}")
    print(f"\nReports: {args.html}, {args.json}")
    if any(r.count("high") for r in reports):
        return 2
    return 1 if any(r.error for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
