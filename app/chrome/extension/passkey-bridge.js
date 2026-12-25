(() => {
  let busy = false;
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id === chrome.runtime.id && message?.type === "passkey-active") respond(busy);
  });
  window.addEventListener("message", async event => {
    if (event.source !== window || event.origin !== location.origin
        || !["sifra-get-passkey", "sifra-create-passkey"].includes(event.data?.type) || event.ports.length !== 1) return;
    const [port] = event.ports;
    if (busy || !isSecureContext || !navigator.userActivation.isActive || document.visibilityState !== "visible") {
      port.postMessage({ state: "unavailable" });
      port.close();
      return;
    }

    busy = true;
    let cancelled = false;
    let id;
    const cancel = () => {
      cancelled = true;
      if (id) void send({ type: "cancel-passkey", id }).catch(() => {});
    };
    port.onmessage = ({ data }) => { if (data === "cancel") cancel(); };
    window.addEventListener("pagehide", cancel, { once: true });
    port.postMessage({ state: "received" });
    async function send(message) {
      const reply = await chrome.runtime.sendMessage(message);
      return reply?.ok ? reply.data : null;
    }
    try {
      const { type, rpId, challenge, allowed, excluded, userHandle, userName } = event.data;
      const request = type === "sifra-create-passkey"
        ? { type: "start-passkey-registration", rpId, challenge, excluded, userHandle, userName }
        : { type: "start-passkey", rpId, challenge, allowed };
      let result = await send(request);
      if (!result?.id || result.state !== "pending") {
        port.postMessage({ state: "unavailable" });
        return;
      }
      id = result.id;
      while (!cancelled && result?.state === "pending") {
        await new Promise(resolve => setTimeout(resolve, 750));
        if (!cancelled) result = await send({ type: "passkey-status", id });
      }
      if (!cancelled) port.postMessage(["complete", "unavailable", "excluded"].includes(result?.state) ? result : { state: "cancelled" });
    } catch {
      if (!cancelled) port.postMessage({ state: id ? "cancelled" : "unavailable" });
    } finally {
      if (id) void send({ type: "cancel-passkey", id }).catch(() => {});
      window.removeEventListener("pagehide", cancel);
      port.close();
      busy = false;
    }
  });
})();
