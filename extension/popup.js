chrome.runtime.sendMessage({ type: "GET_CONFIG" }, (cfg) => {
  const enabled = cfg && cfg.enabled !== false;
  const url = (cfg && cfg.sanctionedUrl) || "http://localhost:8001";

  document.getElementById("dot").className = "dot" + (enabled ? "" : " off");
  document.getElementById("statusText").textContent = enabled ? "Active" : "Disabled";
  const link = document.getElementById("sanctionedLink");
  link.href = url;
  link.textContent = url;
});
