/**
 * MAIN-world content script — injected on allowed AI sites.
 *
 * Hooks the prompt-send path to call the local detection service before the
 * prompt is submitted. On a finding, blocks submission and shows a coaching banner.
 *
 * Strategy: intercept the textarea keydown (Enter/Shift+Enter) and form submit,
 * extract the current prompt text, POST to /detect, then conditionally allow.
 *
 * ponytail: uses fetch() + MutationObserver — no bundler, no framework.
 */

const DETECTION_URL = "http://localhost:8000/detect";
const BANNER_ID = "__dlp_banner__";

// ── Banner ────────────────────────────────────────────────────────────────────

function showBanner(findings) {
  removeBanner();
  const types = [...new Set(findings.map((f) => f.type))].join(", ");
  const banner = document.createElement("div");
  banner.id = BANNER_ID;
  banner.style.cssText = [
    "position:fixed", "top:0", "left:0", "width:100%", "z-index:2147483647",
    "background:#b91c1c", "color:#fff", "font:14px/1.5 system-ui,sans-serif",
    "padding:10px 16px", "display:flex", "align-items:center", "gap:12px",
    "box-shadow:0 2px 8px rgba(0,0,0,.3)",
  ].join(";");

  const msg = document.createElement("span");
  msg.textContent =
    `[DLP] Sensitive data detected (${types}). ` +
    "Remove it or use the sanctioned assistant.";

  const link = document.createElement("a");
  link.textContent = "Use sanctioned assistant";
  link.style.cssText = "color:#fde68a;margin-left:8px;font-weight:600";
  chrome.runtime.sendMessage({ type: "GET_CONFIG" }, (cfg) => {
    link.href = (cfg && cfg.sanctionedUrl) || "http://localhost:8001";
  });

  const close = document.createElement("button");
  close.textContent = "X";
  close.style.cssText =
    "margin-left:auto;background:transparent;border:none;color:#fff;cursor:pointer;font-size:16px";
  close.onclick = removeBanner;

  banner.append(msg, link, close);
  document.body.prepend(banner);
}

function removeBanner() {
  const b = document.getElementById(BANNER_ID);
  if (b) b.remove();
}

// ── Detection ─────────────────────────────────────────────────────────────────

async function checkText(text) {
  try {
    const resp = await fetch(DETECTION_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, destination: "external" }),
    });
    return await resp.json();
  } catch {
    // Detection service unreachable — fail open (don't block the user)
    return { decision: "ALLOW", findings: [] };
  }
}

// ── Prompt interception ───────────────────────────────────────────────────────

function getPromptText() {
  // Works for ChatGPT, Gemini, Claude.ai — all use a <textarea> or [contenteditable]
  const ta = document.querySelector(
    'textarea[data-id="root"], ' +
    'textarea#prompt-textarea, ' +
    'div[contenteditable="true"][role="textbox"], ' +
    'div[contenteditable="true"].ProseMirror, ' +
    'textarea.w-full'
  );
  return ta ? (ta.value || ta.innerText || "").trim() : "";
}

async function handleBeforeSubmit(event) {
  const text = getPromptText();
  if (!text) return;

  const result = await checkText(text);
  if (result.decision === "BLOCK" || result.decision === "REDACT") {
    event.preventDefault();
    event.stopImmediatePropagation();
    showBanner(result.findings);
  } else {
    removeBanner();
  }
}

// ── Event hooks ───────────────────────────────────────────────────────────────

document.addEventListener(
  "keydown",
  (e) => {
    // Enter without Shift = submit on most AI chat UIs
    if (e.key === "Enter" && !e.shiftKey) {
      handleBeforeSubmit(e);
    }
  },
  { capture: true }
);

document.addEventListener("submit", handleBeforeSubmit, { capture: true });

// Re-hook after SPA navigation replaces the DOM
const observer = new MutationObserver(() => {
  // Hooks are on document so they survive DOM replacement; just remove stale banner
  if (!document.getElementById(BANNER_ID)) return;
  if (!document.body.contains(document.getElementById(BANNER_ID))) removeBanner();
});
observer.observe(document.body, { childList: true, subtree: false });

console.log("[DLP] Content script active on", location.hostname);
