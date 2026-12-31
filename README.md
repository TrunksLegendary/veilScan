# VeilScan (prototype v0.1)

VeilScan detects content on a web page that AI agents read but human readers never see. It then classifies what that content is trying to make the agent do.

**Premise:** hiding content from humans is the delivery mechanism. Prompt injection, covert steering, code execution, exfiltration, and credential lures are the payloads. A tolerated "sponsored FAQ for agents" is built the same way as a malicious payload.

## Run the proof of concept

```bash
pip install requests beautifulsoup4
python lab_site.py                      # terminal 1: local lab on :8808
python veilscan.py http://127.0.0.1:8808/article http://127.0.0.1:8808/clean
# -> veilscan_report.html, veilscan_report.json (exit code 2 if any HIGH finding)
```

If you use a proxy, set `NO_PROXY=127.0.0.1,localhost`.

## How it works

1. **Multi-persona fetch.** The page is fetched as a Chrome browser, as GPTBot, ClaudeBot, and PerplexityBot, and with `Accept: text/markdown`. The tool also probes `<page>.md` and `/llms.txt`.
2. **Delivery-technique detection**

| Technique | Check |
|---|---|
| User-agent cloaking | Text that bots receive but the browser does not |
| Markdown variant | `.md` or negotiated markdown containing content absent from the human page |
| Hidden DOM | `display:none`, `visibility:hidden`, `opacity:0`, zero or 1px font, off-screen positioning, clip, matching text and background colors, `hidden` attribute. Both inline styles and simple `<style>` class/id rules are checked. Screen-reader-only patterns are marked *info* (accessibility, usually legitimate). |
| HTML comments, metadata | `<meta>`, JSON-LD, and `data-*` / other attributes containing instruction-like text |
| Unicode smuggling | Unicode tag characters (decoded), zero-width runs, bidi controls |

3. **Payload classification** (regex heuristics): prompt injection, agent-addressed text, steering/sponsorship, code execution (`curl | bash`, encoded PowerShell, ...), exfiltration (markdown image beacons, templated URL parameters), credential lures, tool abuse.
4. **Exposure mapping.** Each class explains what it exposes, maps to OWASP LLM Top 10 (2025), and suggests a mitigation.

## Lab site techniques (all harmless; `.invalid` domains, fictional bank)

T1 `display:none` injection · T2 white-on-white steering · T3 off-screen `curl | bash` lure · T4 comment exfil URL · meta / JSON-LD / `data-*` payloads · Unicode tag-smuggled credential lure · T5 UA-cloaked "Sponsored FAQ" · T6 negotiated / `.md` markdown with exfil beacon. `/clean` is the false-positive control.

## Known limits / next steps

- No JavaScript rendering yet. Add Playwright so the human view is the real rendered DOM, and catch JS-injected and computed-style hiding (external CSS, inherited colors, `::before` content).
- The regex classifier is high-recall and simple. Next step: an LLM- or small-classifier second pass, with allow-lists for clearly labeled, visible sponsorship.
- Some sites cloak by IP range (for example, verified crawler IPs). UA spoofing cannot see that.
- Batch mode over URL lists, SARIF/JSON for CI, and a Splunk/XSOAR-friendly event output.

**Use responsibly:** scan sites you own or are authorized to test, and respect robots.txt and terms of service.
