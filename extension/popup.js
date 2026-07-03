chrome.runtime.sendMessage({ type: "GET_CONFIG" }, (cfg) => {
  const enabled = cfg && cfg.enabled !== false;
  const sanctionedUrl = (cfg && cfg.sanctionedUrl) || "http://localhost:8001";
  const detectionUrl = (cfg && cfg.detectionUrl) || "http://localhost:8000/detect";

  document.getElementById("dot").className = "dot" + (enabled ? "" : " off");
  document.getElementById("statusText").textContent = enabled ? "Active" : "Disabled";
  const link = document.getElementById("sanctionedLink");
  link.href = sanctionedUrl;
  link.textContent = sanctionedUrl;

  checkDetectionReachable(detectionUrl);
});

// Live reachability check — the content script fails open silently on a
// detection outage, so the popup is the only place a user can see "am I
// actually protected right now?"
async function checkDetectionReachable(detectionUrl) {
  const dot = document.getElementById("detectionDot");
  const text = document.getElementById("detectionStatusText");
  try {
    const base = detectionUrl.replace(/\/detect\/?$/, "");
    const resp = await fetch(`${base}/docs`, { method: "GET" });
    if (!resp.ok) throw new Error(`status ${resp.status}`);
    dot.className = "dot";
    text.textContent = "Detection service reachable";
  } catch {
    dot.className = "dot warn";
    text.textContent = "Detection unreachable — you are unprotected";
  }
}
