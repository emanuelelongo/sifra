import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const markup = await readFile(new URL("index.html", import.meta.url), "utf8");
const script = await readFile(new URL("../../app/chrome/extension/page.js", import.meta.url), "utf8");
const loginForm = vm.runInNewContext(script + "\nsifraLoginForm");

function fixture(id) {
  const tag = markup.match(new RegExp(`<input id="${id}"[^>]*>`))[0];
  return Object.fromEntries([...tag.matchAll(/([\w-]+)="([^"]*)"/g)].map(([, key, value]) => [key, value]));
}

function detect(fields, { url = "https://example.test/flow", title = "Sign in", action, property = "fillMode" } = {}) {
  const location = new URL(url);
  return vm.runInNewContext(`
    const Node = { DOCUMENT_POSITION_FOLLOWING: 4 };
    class HTMLInputElement {
      compareDocumentPosition(other) {
        return inputs.indexOf(this) < inputs.indexOf(other) ? Node.DOCUMENT_POSITION_FOLLOWING : 0;
      }
    }
    class HTMLButtonElement {
      type = "submit";
      innerText = "Continue";
      matches() { return false; }
      getAttribute() { return null; }
    }
    class HTMLFormElement {
      get action() { return new URL(action, location.href).href; }
      get elements() { return [...inputs, new HTMLButtonElement()]; }
      getAttribute(name) { return name === "action" ? action : null; }
    }
    const form = action ? new HTMLFormElement() : null;
    const inputs = fields.map(attributes => Object.assign(new HTMLInputElement(), {
      name: "", id: "", type: "text", form,
      inputMode: attributes.inputmode || "",
      matches: () => false,
      closest: () => null,
      checkVisibility: () => !attributes.hidden,
      getBoundingClientRect: () => ({ left: 0, top: 0, right: 100, bottom: 40 }),
      getAttribute: name => attributes[name] ?? null,
    }, attributes));
    const document = { title, baseURI: location.href, querySelectorAll: selector => selector === "input" ? inputs : [] };
    (${loginForm.toString()})("inspect", null, null)?.[property] ?? null;
  `, { fields, location, title, action, property, URL });
}

test("form-less username and TOTP fixtures work regardless of origin and path", () => {
  for (const url of ["https://accounts.google.com/v3/signin/identifier", "https://localhost:8443/?flow=google", "https://example.test/flow"]) {
    assert.equal(detect([fixture("identifierId")], { url }), "username");
    assert.equal(detect([fixture("totpPin")], { url }), "code");
  }
  assert.equal(detect([{ ...fixture("totpPin"), type: "text" }]), "code");
});

test("phone and text fields without OTP signals remain unclassified", () => {
  assert.equal(detect([{ name: "phone", type: "tel", inputmode: "numeric" }]), null);
  const otp = { ...fixture("totpPin"), type: "text", inputmode: "" };
  assert.equal(detect([otp]), null);
  assert.equal(detect([{ ...otp, autocomplete: "one-time-code" }]), "code");
  assert.equal(detect([{ ...otp, name: "otp", id: "otp" }], { action: "/" }), "code");
});

test("hidden and ambiguous candidates do not receive credentials", () => {
  for (const field of [fixture("identifierId"), fixture("totpPin")]) {
    assert.equal(detect([{ ...field, hidden: true }]), null);
    assert.equal(detect([field, { ...field }]), null);
    assert.equal(detect([field], { action: "https://other.example.test/receive" }), null);
    assert.equal(detect([field], { url: "http://localhost:8443/" }), null);
  }
  assert.equal(detect([{ name: "otp", type: "tel", autocomplete: "username" }]), "username");
  assert.equal(detect([{ name: "otp", type: "password", autocomplete: "current-password" }], { action: "/" }), "password");
});

test("generic first steps use form markup and sign-in text", () => {
  const email = { name: "email", type: "email", autocomplete: "email" };
  assert.equal(detect([email], { action: "/" }), "username");
  assert.equal(detect([email], { action: "/login", title: "Continue" }), "username");
  assert.equal(detect([email], { action: "/subscribe", title: "Newsletter", url: "https://example.test/login" }), null);
});

test("password-step inspection reports a username only when it can be filled", () => {
  const password = fixture("password-input");
  const username = fixture("username");
  const options = { action: "/", property: "canFillUsername" };
  assert.equal(detect([username, password], options), true);
  assert.equal(detect([{ ...username, autocomplete: "" }, password], options), true);
  assert.equal(detect([password], options), false);
  assert.equal(detect([{ ...username, type: "hidden" }, password], options), false);
  assert.equal(detect([username, { ...username }, password], options), false);
});
