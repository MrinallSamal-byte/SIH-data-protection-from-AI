/**
 * MAIN-world content script — injected on allowed AI sites.
 *
 * Hooks the prompt-send path to call the local detection service before the
 * prompt is submitted. On a finding, blocks submission and shows a coaching
 * banner; otherwise lets the original send action through.
 *
 * Strategy: intercept keydown (Enter/Shift+Enter), the native form submit
 * event, AND a click on the send button — block synchronously right away,
 * run the async detection check, then either show the banner or replay the
 * original action. Blocking must happen BEFORE the await: an async listener
 * doesn't pause event dispatch, so calling preventDefault() only after an
 * awaited fetch() resolves is too late — the page's own handler (or the
 * browser's default action) has already run by then.
 *
 * ponytail: uses fetch() + MutationObserver — no bundler, no framework.
 */

let DETECTION_URL = "http://localhost:8000/detect";
const BANNER_ID = "__dlp_banner__";

chrome.runtime.sendMessage({ type: "GET_CONFIG" }, (cfg) => {
  if (cfg && cfg.detectionUrl) DETECTION_URL = cfg.detectionUrl;
});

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
    // Detection service unreachable — fail open (don't block the user).
    // The popup's status dot is the only visible signal this happened.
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

// ponytail: per-site selector heuristic, same brittleness caveat as
// getPromptText() above — these four products redesign their send buttons
// periodically; expect this list to need updates over time.
function getSendButton() {
  return document.querySelector(
    'button[data-testid="send-button"], ' +
    'button[aria-label="Send message" i], ' +
    'button[aria-label*="Send" i], ' +
    'form button[type="submit"]'
  );
}

let _bypassing = false; // true while replaying an approved action

async function handleBeforeSubmit(event) {
  if (_bypassing) return;
  const text = getPromptText();
  if (!text) return;

  // Block FIRST, synchronously — see file header for why this must happen
  // before the async checkText() call, not after.
  event.preventDefault();
  event.stopImmediatePropagation();

  const result = await checkText(text);
  if (result.decision === "BLOCK" || result.decision === "REDACT") {
    showBanner(result.findings);
    return;
  }
  removeBanner();
  resubmit(event);
}

function resubmit(originalEvent) {
  _bypassing = true;
  try {
    if (originalEvent.type === "keydown") {
      originalEvent.target.dispatchEvent(new KeyboardEvent("keydown", {
        key: "Enter", code: "Enter", keyCode: 13, which: 13,
        bubbles: true, cancelable: true,
      }));
    } else if (originalEvent.type === "submit") {
      const form = originalEvent.target;
      if (typeof form.requestSubmit === "function") form.requestSubmit();
      else form.submit();
    } else {
      // Click-to-send path — replay a click on the actual send button.
      (getSendButton() || originalEvent.target).click();
    }
  } finally {
    _bypassing = false;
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

// Mouse-clicking a Send button often bypasses native form submission entirely
// on React SPAs (an onClick handler calls fetch/XHR directly) — intercept
// that path too, not just keydown/submit.
document.addEventListener(
  "click",
  (e) => {
    const btn = getSendButton();
    if (btn && (e.target === btn || btn.contains(e.target))) {
      handleBeforeSubmit(e);
    }
  },
  { capture: true }
);

// Re-hook after SPA navigation replaces the DOM
const observer = new MutationObserver(() => {
  // Hooks are on document so they survive DOM replacement; just remove stale banner
  if (!document.getElementById(BANNER_ID)) return;
  if (!document.body.contains(document.getElementById(BANNER_ID))) removeBanner();
});
observer.observe(document.body, { childList: true, subtree: false });

console.log("[DLP] Content script active on", location.hostname);
