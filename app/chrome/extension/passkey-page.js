(() => {
  const credentials = navigator.credentials;
  const get = credentials?.get;
  const create = credentials?.create;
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

  function credential(json, registration = false) {
    const data = {
      clientDataJSON: decode(json.response.clientDataJSON),
    };
    const response = registration ? Object.setPrototypeOf({
      ...data,
      attestationObject: decode(json.response.attestationObject),
      getAuthenticatorData: () => decode(json.response.authenticatorData),
      getPublicKey: () => decode(json.response.publicKey),
      getPublicKeyAlgorithm: () => json.response.publicKeyAlgorithm,
      getTransports: () => [...json.response.transports],
    }, AuthenticatorAttestationResponse.prototype) : Object.setPrototypeOf({
      ...data,
      authenticatorData: decode(json.response.authenticatorData),
      signature: decode(json.response.signature),
      userHandle: decode(json.response.userHandle),
    }, AuthenticatorAssertionResponse.prototype);
    return Object.setPrototypeOf({
      id: json.id, rawId: decode(json.rawId), type: json.type,
      authenticatorAttachment: json.authenticatorAttachment, response,
      getClientExtensionResults: () => json.clientExtensionResults, toJSON: () => json,
    }, PublicKeyCredential.prototype);
  }

  function requestPasskey(type, request, signal, timeout) {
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
        } else if (data?.state === "excluded") {
          finish(null, new DOMException("A passkey for this account is already saved.", "InvalidStateError"));
        } else {
          finish(data?.assertion ?? data?.registration ?? null);
        }
      };
      signal?.addEventListener("abort", abort, { once: true });
      window.postMessage({ type, ...request }, location.origin, [port2]);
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
    const assertion = await requestPasskey("sifra-get-passkey", { rpId, challenge, allowed }, signal, timeout);
    return assertion ? credential(assertion) : get.call(this, options);
  };

  if (!create || !globalThis.AuthenticatorAttestationResponse) return;
  credentials.create = async function (options) {
    const { publicKey, mediation, signal } = options ?? {};
    const fallback = () => create.call(this, options);
    const policy = document.permissionsPolicy ?? document.featurePolicy;
    if (!navigator.userActivation.isActive || !publicKey || (mediation && !["optional", "required"].includes(mediation))
        || policy?.allowsFeature("publickey-credentials-create") === false
        || (signal && !(signal instanceof AbortSignal))) return fallback();
    signal?.throwIfAborted();
    const { rp, user, authenticatorSelection: selection, attestation, pubKeyCredParams, hints, extensions } = publicKey;
    const rpId = rp?.id ?? location.hostname;
    if (rpId !== location.hostname || typeof rp?.name !== "string"
        || (attestation && attestation !== "none")
        || publicKey.attestationFormats?.length
        || (selection?.authenticatorAttachment && selection.authenticatorAttachment !== "platform")
        || (selection?.residentKey && !["preferred", "required"].includes(selection.residentKey))
        || (selection?.userVerification && !["required", "preferred", "discouraged"].includes(selection.userVerification))
        || (hints && (!Array.isArray(hints) || hints.some(hint => hint !== "client-device")))
        || Object.keys(extensions ?? {}).some(key => key !== "credProps")
        || (extensions?.credProps !== undefined && typeof extensions.credProps !== "boolean")
        || !Array.isArray(pubKeyCredParams) || !pubKeyCredParams.some(param => param?.type === "public-key" && param.alg === -7)
        || typeof user?.name !== "string" || typeof user.displayName !== "string") return fallback();
    let challenge, userHandle, excluded;
    try {
      if (publicKey.excludeCredentials?.length > 64) return fallback();
      challenge = encode(publicKey.challenge);
      userHandle = encode(user.id);
      excluded = (publicKey.excludeCredentials ?? []).map(descriptor => {
        if (descriptor.type !== "public-key") throw new TypeError();
        return encode(descriptor.id);
      });
    } catch {
      return fallback();
    }
    const timeout = Number.isFinite(publicKey.timeout) ? Math.min(publicKey.timeout, 60_000) : 60_000;
    if (timeout <= 500) return fallback();
    const registration = await requestPasskey("sifra-create-passkey", { rpId, challenge, excluded, userHandle, userName: user.name }, signal, timeout);
    if (!registration) return fallback();
    if (extensions?.credProps === true) registration.clientExtensionResults = { credProps: { rk: true } };
    return credential(registration, true);
  };
})();
