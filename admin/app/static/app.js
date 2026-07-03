// Small polish layer on top of HTMX — no framework needed for a dashboard this size.

// Flash the event-feed panel border whenever HTMX swaps in fresh rows, so a
// poll that actually changed something reads as "live" rather than static.
document.body.addEventListener("htmx:afterSwap", (evt) => {
  if (evt.detail.target && evt.detail.target.id === "event-feed") {
    evt.detail.target.classList.remove("flash");
    // restart the animation even if it's already mid-flash
    void evt.detail.target.offsetWidth;
    evt.detail.target.classList.add("flash");
  }
});

// Local clock in the top bar — a still dashboard with a ticking clock reads
// as monitoring; one that's frozen reads as broken.
const clockEl = document.getElementById("clock");
if (clockEl) {
  const tick = () => {
    clockEl.textContent = new Date().toLocaleTimeString([], { hour12: false });
  };
  tick();
  setInterval(tick, 1000);
}
