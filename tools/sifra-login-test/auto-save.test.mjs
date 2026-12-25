import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const worker = await readFile(new URL("../../app/chrome/extension/worker.js", import.meta.url), "utf8");
const origin = "https://example.test";
const popupUrl = "chrome-extension://test/popup.html";

function setup({ review, passkey, enabled = true, preferences = {}, registered = new Map(), session = {}, badges = new Map(), now = Date.now }) {
  const calls = [];
  let receive;
  let onInstalled;
  let onStartup;
  let onAlarm;
  const event = { addListener() {} };
  const tab = { id: 1, active: true, url: origin + "/account", windowId: 1 };
  const config = {
    chrome: {
      tabs: {
        get: async () => tab, query: async () => [], onUpdated: event, onRemoved: event,
        sendMessage: async (_, { type }) => type === "passkey-active",
      },
      windows: { get: async () => ({ focused: true }) },
      permissions: { contains: async () => enabled, onAdded: event, onRemoved: event },
      storage: {
        local: {
          get: async defaults => ({ ...defaults, ...preferences }),
          set: async value => Object.assign(preferences, value),
        },
        session: {
          get: async key => structuredClone(key === null ? session : { [key]: session[key] }),
          set: async value => Object.assign(session, structuredClone(value)),
          remove: async key => { delete session[key]; },
        },
      },
      alarms: {
        create: async () => {},
        clear: async () => {},
        onAlarm: { addListener: fn => { onAlarm = fn; } },
      },
      scripting: {
        getRegisteredContentScripts: async ({ ids }) => ids.flatMap(id => registered.has(id) ? [registered.get(id)] : []),
        registerContentScripts: async scripts => { for (const script of scripts) registered.set(script.id, script); },
        updateContentScripts: async scripts => { for (const script of scripts) registered.set(script.id, script); },
        unregisterContentScripts: async ({ ids }) => { for (const id of ids) registered.delete(id); },
      },
      action: {
        setBadgeText: async ({ tabId, text }) => badges.set(tabId, text),
        openPopup: async () => calls.push({ type: "popup" }),
      },
      runtime: {
        id: "test",
        getURL: () => popupUrl,
        getManifest: () => ({ background: { service_worker: "worker.js" } }),
        onInstalled: { addListener: fn => { onInstalled = fn; } },
        onStartup: { addListener: fn => { onStartup = fn; } },
        onMessage: { addListener: fn => { receive = fn; } },
        async sendNativeMessage(_, request) {
          calls.push(request);
          if (["start-passkey", "start-passkey-registration"].includes(request.type)) return { ok: true, data: passkey };
          if (request.type === "approve-passkey") return { ok: true, data: { state: "pending" } };
          if (request.type === "search-passkey-entries") return { ok: true, data: {
            entries: [{ index: 111, title: "Example", vaultName: "Personal" }], more: false,
          } };
          return { ok: true, data: request.type === "review-login" ? review : { state: "ready" } };
        },
      },
    },
    URL, crypto, Date: { now }, setTimeout: () => 1, clearTimeout() {},
  };
  vm.runInNewContext(worker.replace(/^import .*\n/, ""), config);
  function message(type, data, sender) {
    return new Promise(resolve => {
      if (!receive({ type, ...data }, { id: "test", ...sender }, resolve)) resolve();
    });
  }
  return {
    calls, tab, installed: onInstalled, startup: onStartup, alarm: onAlarm,
    page: (type, data, extra) => message(type, data, { tab, frameId: 0, url: tab.url, ...extra }),
    popup: (type, data) => message(type, { tabId: tab.id, ...data }, { url: popupUrl }),
  };
}

test("automatic saving defaults on and disabling it survives an extension update", async () => {
  const preferences = {};
  const registered = new Map();
  let extension = setup({ preferences, registered });
  extension.installed();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await extension.popup("auto-save-settings")).data, true);
  assert.equal(registered.get("sifra-auto-save").js.join(), "page.js,auto-save.js");
  assert.equal((await extension.popup("auto-save-configure", { enabled: false })).data, false);
  assert.equal(registered.size, 0);
  extension = setup({ preferences, registered });
  extension.installed();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await extension.popup("auto-save-settings")).data, false);
  assert.equal(registered.size, 0);
  assert.equal((await extension.popup("auto-save-configure", { enabled: true })).data, true);
  assert.ok(registered.has("sifra-auto-save"));
});

test("a save prompt survives a worker restart, then expires with its badge", async () => {
  let clock = 0;
  const session = {};
  const badges = new Map();
  const settings = { session, badges, now: () => clock, review: { newLogin: { vault: "personal", vaultName: "Personal" } } };
  let extension = setup(settings);
  await extension.page("auto-save-submission", { username: "test@example.test", password: "test-password" });
  await extension.page("auto-save-success");
  assert.equal(badges.get(1), "!");
  const { data: preview } = await extension.popup("auto-save-preview");
  assert.ok(preview.nonce);
  clock = 35000;
  extension = setup(settings);
  assert.equal((await extension.popup("auto-save-preview")).data.nonce, preview.nonce);
  clock = 60000;
  extension.alarm({ name: Object.keys(session)[0] });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(session, {});
  assert.equal(badges.get(1), "");
  assert.equal((await extension.popup("auto-save-preview")).data, undefined);
});

test("extension reload updates the old single-file content script registration", async () => {
  const id = "sifra-auto-save";
  const registered = new Map([[id, { id, js: ["auto-save.js"] }]]);
  const extension = setup({ registered });
  extension.installed();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(registered.get(id).js.join(), "page.js,auto-save.js");
});

test("browser startup restores a missing autosave content script registration", async () => {
  const registered = new Map();
  const extension = setup({ registered });
  extension.startup();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(registered.get("sifra-auto-save").js.join(), "page.js,auto-save.js");
});

test("browser startup restores opted-in passkey scripts and updates stale registrations", async () => {
  const registered = new Map([
    ["sifra-passkey-page", { id: "sifra-passkey-page", js: ["passkey-page.js"], world: "ISOLATED" }],
  ]);
  const extension = setup({ preferences: { passkeysEnabled: true }, registered });
  extension.startup();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(registered.get("sifra-passkey-page").world, "MAIN");
  assert.equal(registered.get("sifra-passkey-page").runAt, "document_start");
  assert.equal(registered.get("sifra-passkey-bridge").world, "ISOLATED");
  assert.deepEqual(Array.from(registered.get("sifra-passkey-bridge").matches), ["https://*/*"]);
});

test("only the extension popup can request password or system unlock", async () => {
  const session = {};
  const { calls, page, popup } = setup({ session });
  assert.equal(await page("unlock", { password: "site-password" }), undefined);
  assert.equal(calls.length, 0);
  assert.equal((await popup("unlock", { password: "test-master-password" })).data.state, "ready");
  assert.equal((await popup("unlock")).data.state, "ready");
  assert.deepEqual(calls.map(({ type, password }) => ({ type, password })), [
    { type: "unlock", password: "test-master-password" },
    { type: "unlock", password: null },
  ]);
  assert.match(calls[0].session_id, /^[0-9a-f-]{36}$/);
  assert.match(calls[1].session_id, /^[0-9a-f-]{36}$/);
  assert.notEqual(calls[0].session_id, calls[1].session_id);
  assert.equal(session["sifra-browser-session"], calls[1].session_id);
});

test("an unlocked desktop offers its matching passkey in the extension", async () => {
  const passkey = { state: "pending", id: "desktop-request", choices: ["Test passkey"] };
  const { page, popup, calls } = setup({ preferences: { passkeysEnabled: true }, passkey });
  const result = await page("start-passkey", { rpId: "example.test", challenge: "test-challenge", allowed: [] }, {
    origin, documentId: "sign-in-document", documentLifecycle: "active",
  });
  assert.equal(result.data.state, "pending");
  assert.deepEqual(structuredClone((await popup("passkey-preview")).data), {
    id: result.data.id, origin, choices: passkey.choices,
  });
  assert.deepEqual(calls.map(({ type }) => type), ["start-passkey", "popup"]);
});

test("passkey registration and entry search stay bound to the active same-origin request", async () => {
  const passkey = { state: "pending", id: "desktop-registration", choices: [{ vault: "personal", vaultName: "Personal" }] };
  const { page, popup, calls } = setup({ preferences: { passkeysEnabled: true }, passkey });
  const sender = { origin, documentId: "register-document", documentLifecycle: "active" };
  const request = { rpId: "example.test", challenge: "test-challenge", excluded: [], userHandle: "dGVzdA", userName: "alex" };
  assert.equal((await page("start-passkey-registration", request, { ...sender, frameId: 1 })).data, undefined);
  assert.equal((await page("start-passkey-registration", { ...request, rpId: "another.test" }, sender)).data, undefined);
  assert.equal(calls.length, 0);
  const { data: { id } } = await page("start-passkey-registration", request, sender);
  const preview = (await popup("passkey-preview")).data;
  assert.equal(preview.registration, true);
  assert.equal(preview.userName, "alex");
  assert.equal((await page("passkey-status", { id }, { ...sender, documentId: "other-document" })).data.state, "cancelled");
  const search = { id, vault: "personal", query: "example", offset: 100 };
  assert.equal(await page("passkey-entries", search, sender), undefined);
  assert.equal((await popup("passkey-entries", { ...search, vault: "other-vault" })).data, undefined);
  assert.equal((await popup("passkey-entries", search)).data.entries[0].index, 111);
  assert.equal((await popup("passkey-approve", { id, choice: 111 })).data, true);
  assert.deepEqual(calls.map(({ type }) => type), ["start-passkey-registration", "popup", "search-passkey-entries", "approve-passkey"]);
});

test("automatic save waits for success, then previews and commits the exact reviewed update", async () => {
  const { calls, page, popup } = setup({ review: {
    state: "ready", updates: [{ id: "row", title: "Work login", revision: 42, vault: "work", vaultName: "Work" }],
    newLogins: [{ vault: "personal", vaultName: "Personal" }],
  } });
  await page("auto-save-submission", { username: "test@example.test", password: "" });
  await page("auto-save-submission", { username: "", password: "wrong-password" });
  await page("auto-save-submission", { username: "", password: "new-password" });
  assert.equal((await page("auto-save-watch")).data, true);
  assert.equal((await popup("auto-save-preview")).data, undefined);
  assert.equal(calls.length, 0);
  await page("auto-save-success");
  const { data: preview } = await popup("auto-save-preview");
  assert.equal(preview.username, "test@example.test");
  assert.equal(preview.updates, 1);
  assert.equal(preview.choices[1].vaultName, "Work");
  assert.equal(JSON.stringify(preview).includes("new-password"), false);
  assert.equal((await popup("auto-save-confirm", { nonce: "wrong", choice: 0 })).ok, false);
  const saved = await popup("auto-save-confirm", { nonce: preview.nonce, choice: 1 });
  assert.equal(saved.data.updated, true);
  const request = calls.find(call => call.type === "save-reviewed-login");
  assert.equal(request.vault, "work");
  assert.equal(request.id, "row");
  assert.equal(request.revision, 42);
  assert.equal(request.password, "new-password");
  assert.equal((await popup("auto-save-preview")).data, undefined);
});

test("the user can save a new login to a different vault", async () => {
  const { calls, page, popup } = setup({ review: {
    newLogins: [{ vault: "personal", vaultName: "Personal" }, { vault: "work", vaultName: "Work" }],
  } });
  await page("auto-save-submission", { username: "test@example.test", password: "new-password" });
  await page("auto-save-success");
  const { data: preview } = await popup("auto-save-preview");
  assert.equal(preview.choices[1].vault, "work");
  const saved = await popup("auto-save-confirm", { nonce: preview.nonce, choice: 1 });
  assert.equal(saved.data.updated, false);
  const request = calls.find(call => call.type === "save-reviewed-login");
  assert.equal(request.vault, "work");
  assert.equal(request.id, null);
});

test("identical logins, denied permissions and other origins never open a prompt", async () => {
  const credentials = { username: "test@example.test", password: "test-password" };
  const denied = setup({ enabled: false });
  await denied.page("auto-save-submission", credentials);
  await denied.page("auto-save-success");
  assert.equal(denied.calls.length, 0);
  const identical = setup({ review: { state: "ready", updates: [] } });
  await identical.page("auto-save-submission", credentials, { frameId: 1 });
  await identical.page("auto-save-success");
  assert.equal(identical.calls.length, 0);
  await identical.page("auto-save-submission", credentials);
  await identical.page("auto-save-success", {}, { url: "https://elsewhere.test/account" });
  assert.equal(identical.calls.length, 0);
  await identical.page("auto-save-submission", credentials);
  await identical.page("auto-save-success");
  assert.equal(identical.calls.length, 1);
  assert.equal(identical.calls[0].type, "review-login");
  assert.equal((await identical.popup("auto-save-preview")).data, undefined);
});
