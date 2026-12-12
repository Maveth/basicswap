// The test page talks to this script. The page never receives the keys.

window.addEventListener("message", (event) => {
  if (event.source !== window || !event.data || event.data.source !== "riptide-dexlive") return;
  if (event.data.op === "ping") {
    window.postMessage({ source: "riptide-signer", op: "pong" }, "*");
    return;
  }
  if (event.data.op === "buy" && event.data.offer) {
    chrome.runtime.sendMessage({ op: "stage", offer: event.data.offer });
    window.postMessage({ source: "riptide-signer", op: "staged" }, "*");
  }
});
