import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const script = await readFile(new URL("../../app/chrome/extension/passkey-page.js", import.meta.url), "utf8");

function setup(reply, allowsRegistration = true) {
  const requests = [];
  const nativeCalls = [];
  const credentials = {
    get: async () => "native assertion",
    create: async options => {
      nativeCalls.push(options);
      return "native registration";
    },
  };
  class PublicKeyCredential {}
  class AuthenticatorAttestationResponse {}
  const location = new URL("https://login.example.test/account");
  vm.runInNewContext(script, {
    navigator: { credentials, userActivation: { isActive: true } }, isSecureContext: true,
    PublicKeyCredential, AuthenticatorAttestationResponse, AuthenticatorAssertionResponse: class {},
    document: { featurePolicy: { allowsFeature: () => allowsRegistration } },
    location, ArrayBuffer, Uint8Array, atob, btoa, MessageChannel, DOMException, AbortSignal,
    setTimeout, clearTimeout,
    window: { postMessage(message, origin, [port]) {
      assert.equal(origin, location.origin);
      requests.push(structuredClone(message));
      port.postMessage(reply);
      port.close();
    } },
  });
  const options = {
    publicKey: {
      rp: { id: location.hostname, name: "Example" },
      user: { id: new Uint8Array([5]), name: "alex", displayName: "Alex" },
      challenge: new Uint8Array(32),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      extensions: { credProps: true },
    },
  };
  return { credentials, options, requests, nativeCalls, PublicKeyCredential, AuthenticatorAttestationResponse };
}

test("the browser receives a registration credential after Sifra saves it", async () => {
  const registration = {
    id: "BA", rawId: "BA", type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {},
    response: {
      clientDataJSON: "e30", attestationObject: "oA", authenticatorData: "BQ", publicKey: "Bg",
      publicKeyAlgorithm: -7, transports: ["internal"],
    },
  };
  const { credentials, options, requests, nativeCalls, PublicKeyCredential, AuthenticatorAttestationResponse } =
    setup({ state: "complete", registration });
  const result = await credentials.create(options);
  assert.equal(requests[0].type, "sifra-create-passkey");
  assert.equal(requests[0].userHandle, "BQ");
  assert.equal(requests[0].userName, "alex");
  assert.ok(result instanceof PublicKeyCredential);
  assert.ok(result.response instanceof AuthenticatorAttestationResponse);
  assert.deepEqual([...new Uint8Array(result.response.getPublicKey())], [6]);
  assert.equal(result.response.getPublicKeyAlgorithm(), -7);
  assert.equal(result.getClientExtensionResults().credProps.rk, true);
  assert.deepEqual(nativeCalls, []);
});

test("unsupported registration goes straight to the native picker", async () => {
  const { credentials, options, requests, nativeCalls } = setup();
  for (const override of [{ attestation: "direct" }, { authenticatorSelection: { authenticatorAttachment: "cross-platform" } },
    { rp: { id: "example.test", name: "Example" } }, { extensions: { largeBlob: { support: "required" } } },
    { pubKeyCredParams: [{ type: "public-key", alg: -257 }] }]) {
    const changed = { publicKey: { ...options.publicKey, ...override } };
    assert.equal(await credentials.create(changed), "native registration");
    assert.equal(nativeCalls.at(-1), changed);
  }
  assert.deepEqual(requests, []);
  const restricted = setup(undefined, false);
  assert.equal(await restricted.credentials.create(restricted.options), "native registration");
  assert.deepEqual(restricted.requests, []);
});

test("the registration can fall back or report a verified exclusion", async () => {
  const fallback = setup({ state: "unavailable" });
  assert.equal(await fallback.credentials.create(fallback.options), "native registration");
  const excluded = setup({ state: "excluded" });
  await assert.rejects(excluded.credentials.create(excluded.options), { name: "InvalidStateError" });
  assert.deepEqual(excluded.nativeCalls, []);
});
