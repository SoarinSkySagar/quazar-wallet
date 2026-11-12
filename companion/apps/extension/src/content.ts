// Isolated-world relay between the page provider (inpage.ts) and the background worker.
window.addEventListener("message", (e) => {
  if (e.source !== window || e.data?.target !== "quazar-content") return;
  const { id, payload } = e.data;
  chrome.runtime.sendMessage({ type: "rpc", payload }, (resp) => {
    const err = chrome.runtime.lastError;
    window.postMessage(
      err
        ? { target: "quazar-inpage", id, error: { code: -32603, message: err.message } }
        : { target: "quazar-inpage", id, ...resp },
      window.location.origin,
    );
  });
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === "event") window.postMessage({ target: "quazar-inpage", event: msg.event, data: msg.data }, window.location.origin);
});
