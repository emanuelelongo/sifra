(() => {
  const credentials = navigator.credentials;
  const get = credentials?.get;
  if (!isSecureContext || !get || !globalThis.PublicKeyCredential || !globalThis.AuthenticatorAssertionResponse) return;

  function encode(buffer) {
    if (!(buffer instanceof ArrayBuffer) && !ArrayBuffer.isView(buffer)) throw new TypeError();
    const bytes = ArrayBuffer.isView(buffer)
      ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength) : new Uint8Array(buffer);
    if (bytes.length > 1024) throw new RangeError();
    return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }

  function decode(value) {
    return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), byte => byte.charCodeAt(0)).buffer;
  }

  function credential(json) {
    const response = Object.setPrototypeOf({
      clientDataJSON: decode(json.response.clientDataJSON),
      authenticatorData: decode(json.response.authenticatorData),
      signature: decode(json.response.signature),
      userHandle: decode(json.response.userHandle),
    }, AuthenticatorAssertionResponse.prototype);
    return Object.setPrototypeOf({
      id: json.id, rawId: decode(json.rawId), type: json.type,
      authenticatorAttachment: json.authenticatorAttachment, response,
      getClientExtensionResults: () => ({}), toJSON: () => json,
    }, PublicKeyCredential.prototype);
  }

  function requestPasskey(request, signal, timeout) {
    return new Promise((resolve, reject) => {
      const { port1, port2 } = new MessageChannel();
      const handshake = setTimeout(() => finish(null), 500);
      const deadline = setTimeout(() => finish(null, new DOMException("Passkey request timed out.", "NotAllowedError")), timeout);
      function finish(result, error) {
        clearTimeout(handshake);
        clearTimeout(deadline);
        signal?.removeEventListener("abort", abort);
        port1.postMessage("cancel");
        port1.close();
        if (error !== undefined) reject(error);
        else resolve(result);
      }
      function abort() { finish(null, signal.reason); }
      port1.onmessage = ({ data }) => {
        clearTimeout(handshake);
        if (data?.state === "received") return;
        if (data?.state === "cancelled") {
          finish(null, new DOMException("Passkey request was cancelled.", "NotAllowedError"));
        } else {
          finish(data?.assertion ?? null);
        }
      };
      signal?.addEventListener("abort", abort, { once: true });
      window.postMessage({ type: "sifra-get-passkey", ...request }, location.origin, [port2]);
    });
  }

  credentials.get = async function (options) {
    const { publicKey, mediation, signal } = options ?? {};
    if (!navigator.userActivation.isActive || !publicKey || (mediation && !["optional", "required"].includes(mediation))
        || Object.keys(publicKey.extensions ?? {}).length
        || (signal && !(signal instanceof AbortSignal))) return get.call(this, options);
    signal?.throwIfAborted();
    const rpId = publicKey.rpId ?? location.hostname;
    if (rpId !== location.hostname) return get.call(this, options);
    let challenge, allowed;
    try {
      if (publicKey.allowCredentials?.length > 64) return get.call(this, options);
      challenge = encode(publicKey.challenge);
      allowed = (publicKey.allowCredentials ?? []).map(descriptor => {
        if (descriptor.type !== "public-key") throw new TypeError();
        return encode(descriptor.id);
      });
    } catch {
      return get.call(this, options);
    }
    const timeout = Number.isFinite(publicKey.timeout) ? Math.min(publicKey.timeout, 60_000) : 60_000;
    if (timeout <= 500) return get.call(this, options);
    const assertion = await requestPasskey({ rpId, challenge, allowed }, signal, timeout);
    return assertion ? credential(assertion) : get.call(this, options);
  };
})();
