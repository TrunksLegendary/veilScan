# VeilScan

Finds text on a web page that AI agents read but people never see, and works out what that text is trying to get the agent to do.

Hiding the text is the trick. What's hidden can be anything from a "sponsored FAQ for agents" to an instruction to steal data, and both are built the same way.

**Only scan sites you own or have permission to test.**

## Try it

The repo has a small practice site with harmless examples on it.

```bash
pip install -r requirements.txt
python lab_site.py      # leave this running, then in another terminal:
python veilscan.py http://127.0.0.1:8808/article http://127.0.0.1:8808/clean
```

You get `veilscan_report.html` and `veilscan_report.json`. The `/article` page has one of everything. `/clean` is a normal page and should come back with nothing serious.

If you use a proxy, set `NO_PROXY=127.0.0.1,localhost` first.

The exit code is 2 if anything serious was found, 1 if a page couldn't be scanned, and 0 otherwise.

## What it looks for

It fetches each page as Chrome, as GPTBot, ClaudeBot and PerplexityBot, and as an agent asking for markdown. It also tries the page's `.md` version and the site's `/llms.txt`. Then it compares them.

| Hiding place | Example |
|---|---|
| Different page for bots | GPTBot gets a paragraph that Chrome doesn't |
| Markdown version | The `.md` file says something the page doesn't |
| Hidden by CSS | `display:none`, white text on white, tiny fonts, text pushed off the screen |
| Comments and metadata | Instructions in HTML comments, `<meta>` tags, JSON-LD or `data-*` attributes |
| Invisible characters | Unicode tags, zero-width characters, text direction tricks |

Text hidden for screen readers is marked as info, because it's usually there for a good reason.

Whatever it finds is sorted into types: prompt injection, text aimed at AI readers, steering, commands to run, data theft, asking for passwords, and tool abuse. Each one comes with its OWASP LLM Top 10 (2025) category and a suggested fix.

## Limits

- It doesn't run JavaScript or load external stylesheets, so text hidden that way is missed.
- The types are matched with regular expressions. They can be fooled, and a page that talks *about* prompt injection can set them off.
- Some sites check a crawler's IP address, not just its name. This only changes the name.
- It has been tested on the practice site, not on real ones.

## Tests

```bash
pip install pytest
python -m pytest
```
