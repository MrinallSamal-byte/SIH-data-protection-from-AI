# GenAI DLP — Browser Extension (Manifest V3)

A safety net that catches use of AI tools in the browser.

## What it does

1. **Blocks unsanctioned AI domains** via `declarativeNetRequest` → redirect to the sanctioned gateway.
2. **Intercepts prompt submission** on allowed AI sites (ChatGPT, Gemini, Claude.ai, Copilot) via a MAIN-world content script → calls the local detection service → shows a coaching banner if sensitive data is found.
3. **Shows a coaching banner** with a link to the sanctioned assistant when blocked.

## Install (development)

1. Open `chrome://extensions`
2. Enable "Developer mode"
3. "Load unpacked" → select this `extension/` directory

## Enterprise force-install

Group Policy (Windows):
```
HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist
  1 = <extension-id-here>;<update-url>
```
Or via `managed_policies.json` for Chromium-based browsers.

## Honest bypass documentation

This extension is a **safety net**, not a primary control. It can be bypassed by:

| Bypass | Mitigation |
|--------|-----------|
| Unmanaged/personal devices | Policy enforcement + endpoint DLP |
| Other browsers (Firefox, Safari) | Separate extension or DNS blocking |
| Desktop AI apps (ChatGPT desktop, etc.) | App-level DLP or network proxy |
| Mobile devices | MDM policy |
| Certificate-pinned apps | Network inspection proxy |
| Retyping/paraphrasing content | Awareness training |
| Screenshots | Screen DLP |
| Disabling extension | Enterprise managed policy (cannot be removed) |

**The primary control is the sanctioned gateway.** This extension is a coaching layer for users who accidentally try public AI sites.

## Blocked domains (rules.json)

- perplexity.ai
- poe.com
- character.ai
- you.com

Add more domains by adding entries to `rules.json` (max 30,000 rules in MV3).

## Allowed AI sites (content script)

- chat.openai.com / chatgpt.com
- gemini.google.com
- claude.ai
- copilot.microsoft.com

The content script intercepts prompt submission and calls `http://localhost:8000/detect` before the prompt is sent.
