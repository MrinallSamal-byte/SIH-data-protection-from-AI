// Service worker — manages dynamic rules and extension state.
// Static domain blocks are in rules.json (declarativeNetRequest).
// This script handles runtime config updates (admin can change the block list).

const SANCTIONED_URL = "http://localhost:8001";

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.set({
    sanctionedUrl: SANCTIONED_URL,
    enabled: true,
  });
  console.log("[DLP] Extension installed. Sanctioned URL:", SANCTIONED_URL);
});

// Allow popup / content script to read config
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg.type === "GET_CONFIG") {
    chrome.storage.sync.get(["sanctionedUrl", "enabled"], reply);
    return true; // async reply
  }
});
