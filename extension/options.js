const out = document.querySelector("#out");
const form = document.querySelector("#pair");

const stored = await chrome.storage.local.get(["relay", "paired"]);
if (stored.relay) form.relay.value = stored.relay;
out.textContent = stored.paired ? "Paired with the relay. Open the toolbar icon when it asks for a signature." : "";

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  await chrome.storage.local.set({
    relay: form.relay.value.trim(),
    code: form.code.value.trim(),
  });
  const reply = await chrome.runtime.sendMessage({ op: "pair" });
  out.textContent = reply.ok ? "Paired. The relay has no wallet of its own." : reply.error;
});
