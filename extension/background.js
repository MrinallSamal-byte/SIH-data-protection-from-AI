// Service worker — manages dynamic rules and extension state.
// Static domain blocks are in rules.json (declarativeNetRequest).
// This script handles runtime config updates (admin can change the block list).

const SANCTIONED_URL = "http://localhost:8001";
const DETECTION_URL = "http://localhost:8000/detect";

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.set({
    sanctionedUrl: SANCTIONED_URL,
    detectionUrl: DETECTION_URL,
    enabled: true,
  });
  console.log("[DLP] Extension installed. Sanctioned URL:", SANCTIONED_URL);
});

// Allow popup / content script to read config. Centralizing detectionUrl here
// (rather than a hardcoded const in content.js) is what makes it possible to
// point every employee's browser at a different detection host without
// re-shipping the extension — e.g. via chrome.storage.managed enterprise policy.
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg.type === "GET_CONFIG") {
    chrome.storage.sync.get(["sanctionedUrl", "detectionUrl", "enabled"], reply);
    return true; // async reply
  }
});
