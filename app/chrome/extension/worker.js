import "./page.js";

const extensionApi = globalThis.browser ?? chrome;
const loginForm = globalThis.sifraLoginForm;
const host = "com.sifra.browser";
let pendingCapture;
let pendingPasskey;
const browserSessionKey = "sifra-browser-session";
const autoSaveHosts = { origins: ["https://*/*"] };
const autoSaveScript = { id: "sifra-auto-save", matches: autoSaveHosts.origins, js: ["page.js", "auto-save.js"] };
const chromium = Boolean(extensionApi.runtime.getManifest().background.service_worker);
const passkeyScripts = [
  { id: "sifra-passkey-page", js: ["passkey-page.js"], world: "MAIN" },
  { id: "sifra-passkey-bridge", js: ["passkey-bridge.js"], world: "ISOLATED" },
].map(script => ({ ...script, matches: autoSaveHosts.origins, runAt: "document_start" }));
const submittedLogins = new Map();
const reviewPrefix = "sifra-login-review-";
let reviewQueue = Promise.resolve();
let autoSaveConfiguration = Promise.resolve();
let passkeyConfiguration = Promise.resolve();

function clearSubmission(tabId) {
  const pending = submittedLogins.get(tabId);
  if (!pending) return;
  clearTimeout(pending.timer);
  submittedLogins.delete(tabId);
}

function keepSubmission(tabId, pending) {
  clearSubmission(tabId);
  while (submittedLogins.size >= 32) clearSubmission(submittedLogins.keys().next().value);
  pending.expires = Date.now() + 120000;
  pending.timer = setTimeout(() => clearSubmission(tabId), 120000);
  submittedLogins.set(tabId, pending);
}

function submission(tabId, origin) {
  const pending = submittedLogins.get(tabId);
  if (pending && (pending.origin !== origin || pending.expires <= Date.now())) {
    clearSubmission(tabId);
    return;
  }
  return pending;
}

function reviewOperation(operation) {
  const result = reviewQueue.then(operation);
  reviewQueue = result.catch(() => {});
  return result;
}

async function loginReview(tabId) {
  const key = reviewPrefix + tabId;
  return (await extensionApi.storage.session.get(key))[key];
}

async function clearReview(tabId) {
  const key = reviewPrefix + tabId;
  await extensionApi.storage.session.remove(key);
  await extensionApi.alarms.clear(key);
  if (pendingPasskey?.tabId !== tabId) {
    await extensionApi.action.setBadgeText({ tabId, text: "" }).catch(() => {});
  }
}

async function autoSaveEnabled() {
  const { autoSaveEnabled: enabled } = await extensionApi.storage.local.get({ autoSaveEnabled: true });
  return enabled;
}

async function passkeysEnabled() {
  if (!chromium) return false;
  const { passkeysEnabled: enabled } = await extensionApi.storage.local.get({ passkeysEnabled: false });
  return enabled === true;
}

function configurePasskeys(enabled) {
  const configured = passkeyConfiguration.then(() => syncPasskeyScripts(enabled));
  passkeyConfiguration = configured.catch(() => {});
  return configured;
}

async function syncPasskeyScripts(enabled) {
  if (!chromium) return false;
  const active = typeof enabled === "boolean" ? enabled : await passkeysEnabled();
  if (enabled === false) await extensionApi.storage.local.set({ passkeysEnabled: false });
  const ids = passkeyScripts.map(({ id }) => id);
  const registered = await extensionApi.scripting.getRegisteredContentScripts({ ids });
  if (active) {
    const missing = passkeyScripts.filter(script => !registered.some(({ id }) => id === script.id));
    const outdated = passkeyScripts.filter(script => registered.some(existing => existing.id === script.id
      && (existing.js.join() !== script.js.join() || existing.world !== script.world
        || existing.runAt !== script.runAt || existing.matches.join() !== script.matches.join())));
    if (outdated.length) await extensionApi.scripting.updateContentScripts(outdated);
    if (missing.length) await extensionApi.scripting.registerContentScripts(missing);
    if (enabled === true) await extensionApi.storage.local.set({ passkeysEnabled: true });
  } else if (registered.length) {
    await extensionApi.scripting.unregisterContentScripts({ ids: registered.map(({ id }) => id) });
  }
  return active;
}

async function clearPasskey(pending) {
  if (pendingPasskey !== pending) return;
  pendingPasskey = undefined;
  if (!await loginReview(pending.tabId) && pendingPasskey?.tabId !== pending.tabId) {
    await extensionApi.action.setBadgeText({ tabId: pending.tabId, text: "" }).catch(() => {});
  }
}

async function cancelPasskey(pending) {
  await clearPasskey(pending);
  if (pending.nativeId) return native({ type: "cancel-passkey", origin: pending.origin, id: pending.nativeId });
}

function passkeyPageIsActive({ tabId, documentId }) {
  return extensionApi.tabs.sendMessage(tabId, { type: "passkey-active" }, { documentId }).catch(() => false);
}

async function openActionPopup(tab) {
  if (tab.active && extensionApi.action.openPopup && (await extensionApi.windows.get(tab.windowId)).focused) {
    await extensionApi.action.openPopup({ windowId: tab.windowId }).catch(() => {});
  }
}

async function passkeyPage(message, sender) {
  if (sender.frameId !== 0 || !sender.documentId || sender.documentLifecycle !== "active"
      || !sender.url?.startsWith("https://") || !Number.isInteger(sender.tab?.id)) return;
  const url = new URL(sender.url);
  if (sender.origin !== url.origin) return;
  const pending = pendingPasskey;
  const matches = pending && pending.id === message.id && pending.tabId === sender.tab.id
    && pending.documentId === sender.documentId && pending.origin === url.origin;
  if (message.type === "cancel-passkey") {
    if (matches) return cancelPasskey(pending);
    return;
  }
  if (!await passkeysEnabled()) return;
  if (message.type === "passkey-status") {
    if (!matches) return { state: "cancelled" };
    if (pending.unavailable) {
      await clearPasskey(pending);
      return { state: "unavailable" };
    }
    if (!pending.nativeId) return { state: "pending" };
    const result = await native({ type: message.type, origin: url.origin, id: pending.nativeId });
    if (pendingPasskey !== pending) return { state: "cancelled" };
    if (result.state !== "pending") await clearPasskey(pending);
    return result;
  }
  const registration = message.type === "start-passkey-registration";
  if ((!registration && message.type !== "start-passkey") || !sender.tab.active) return;
  const { rpId, challenge } = message;
  const credentials = registration ? message.excluded : message.allowed;
  if (rpId !== url.hostname || typeof challenge !== "string" || challenge.length > 1366
      || !Array.isArray(credentials) || credentials.length > 64
      || !credentials.every(id => typeof id === "string" && id.length <= 1364)) return;
  if (registration && (typeof message.userHandle !== "string" || message.userHandle.length > 86
      || typeof message.userName !== "string" || message.userName.length > 256)) return;
  if (pendingPasskey) return;
  const request = { type: message.type, origin: url.origin, rp_id: url.hostname, challenge,
    ...(registration ? { excluded: credentials, user_handle: message.userHandle, user_name: message.userName }
      : { allowed: credentials }) };
  const prompt = {
    id: crypto.randomUUID(), origin: url.origin, tabId: sender.tab.id, documentId: sender.documentId,
    registration, userName: registration ? message.userName : undefined, starting: true, request,
  };
  pendingPasskey = prompt;
  try {
    const result = await native(request);
    prompt.nativeId = result.id;
    prompt.choices = result.choices;
    if (pendingPasskey !== prompt || !await passkeyPageIsActive(prompt)
        || pendingPasskey !== prompt || (result.state !== "locked" && !(result.state === "pending" && result.choices?.length))) {
      await cancelPasskey(prompt);
      return;
    }
    prompt.starting = false;
  } catch (error) {
    await cancelPasskey(prompt);
    throw error;
  }
  await extensionApi.action.setBadgeText({ tabId: prompt.tabId, text: "!" }).catch(() => {});
  void openActionPopup(sender.tab).catch(() => {});
  return { state: "pending", id: prompt.id };
}

async function passkeyPopup(message) {
  const pending = pendingPasskey;
  if (!pending || pending.starting || pending.unavailable || message.tabId !== pending.tabId || !await passkeysEnabled()) return;
  const tab = await extensionApi.tabs.get(pending.tabId);
  if (!tab.active || !tab.url || new URL(tab.url).origin !== pending.origin
      || !await passkeyPageIsActive(pending) || pending !== pendingPasskey) return;
  if (message.type === "passkey-preview") {
    const preview = { id: pending.id, origin: pending.origin,
      ...(pending.registration ? { registration: true, userName: pending.userName } : {}) };
    if (!pending.nativeId) {
      const desktop = await native({ type: "status" });
      if (desktop.state === "locked") return { ...preview, needsUnlock: true };
      pending.resuming ??= native(pending.request).finally(() => { pending.resuming = undefined; });
      const result = await pending.resuming;
      if (pendingPasskey !== pending || pending.unavailable) {
        if (result.id) await native({ type: "cancel-passkey", origin: pending.origin, id: result.id });
        return;
      }
      if (result.state === "locked") return { ...preview, needsUnlock: true };
      if (result.state !== "pending" || !result.choices?.length) {
        pending.unavailable = true;
        return;
      }
      pending.nativeId = result.id;
      pending.choices = result.choices;
      delete pending.request;
    }
    return { ...preview, choices: pending.choices };
  }
  if (message.id !== pending.id) throw "Start the passkey request again.";
  if (message.type === "passkey-dismiss") return cancelPasskey(pending);
  if (pending.approving) throw "Finish the macOS confirmation first.";
  if (message.type === "passkey-entries") {
    const { vault, query, offset } = message;
    if (!pending.registration || !pending.nativeId
        || (vault !== "" && !pending.choices.some(choice => choice.vault === vault))
        || typeof query !== "string" || query.length > 256
        || !Number.isSafeInteger(offset) || offset < 0) return;
    const result = await native({ type: "search-passkey-entries", origin: pending.origin, id: pending.nativeId, vault, query, offset });
    if (pendingPasskey === pending) return result;
    return;
  }
  if (!pending.nativeId || !Number.isSafeInteger(message.choice) || message.choice < 0
      || (!pending.registration && !pending.choices?.[message.choice])) throw "Choose a passkey.";
  pending.approving = true;
  try {
    const result = await native({
      type: "approve-passkey", origin: pending.origin, id: pending.nativeId, choice: message.choice,
    });
    if (result.state !== "pending") throw "Unlock Sifra Desktop and start the passkey request again.";
  } catch (error) {
    pending.approving = false;
    throw error;
  }
  return true;
}

async function autoSaveAvailable() {
  return await autoSaveEnabled() && extensionApi.permissions.contains(autoSaveHosts);
}

function configureAutoSave(preference) {
  const configured = autoSaveConfiguration.then(async () => {
    if (typeof preference === "boolean") {
      await extensionApi.storage.local.set({ autoSaveEnabled: preference });
    }
    await applyAutoSavePermission();
    return autoSaveEnabled();
  });
  autoSaveConfiguration = configured.catch(() => {});
  return configured;
}

async function applyAutoSavePermission() {
  const { id } = autoSaveScript;
  const enabled = await autoSaveAvailable();
  const [registered] = await extensionApi.scripting.getRegisteredContentScripts({ ids: [id] });
  if (enabled && !registered) await extensionApi.scripting.registerContentScripts([autoSaveScript]);
  if (enabled && registered && registered.js.join() !== autoSaveScript.js.join()) {
    await extensionApi.scripting.updateContentScripts([autoSaveScript]);
  }
  if (!enabled) {
    if (registered) await extensionApi.scripting.unregisterContentScripts({ ids: [id] });
    for (const tabId of submittedLogins.keys()) clearSubmission(tabId);
    await reviewOperation(async () => {
      for (const key of Object.keys(await extensionApi.storage.session.get(null))) {
        if (key.startsWith(reviewPrefix)) await clearReview(Number(key.slice(reviewPrefix.length)));
      }
    });
    for (const tab of await extensionApi.tabs.query({})) {
      void extensionApi.tabs.sendMessage(tab.id, { type: "disable-auto-save" }).catch(() => {});
    }
  }
}

extensionApi.runtime.onInstalled.addListener(() => {
  void configureAutoSave().catch(() => {});
  void configurePasskeys().catch(() => {});
});
extensionApi.runtime.onStartup.addListener(() => {
  void configureAutoSave().catch(() => {});
  void configurePasskeys().catch(() => {});
});
extensionApi.permissions.onAdded.addListener(() => { void configureAutoSave().catch(() => {}); });
extensionApi.permissions.onRemoved.addListener(() => { void configureAutoSave().catch(() => {}); });
extensionApi.alarms.onAlarm.addListener(({ name }) => {
  if (!name.startsWith(reviewPrefix)) return;
  const tabId = Number(name.slice(reviewPrefix.length));
  void reviewOperation(async () => {
    const pending = await loginReview(tabId);
    if (!pending || pending.expires <= Date.now()) await clearReview(tabId);
  }).catch(() => {});
});
extensionApi.tabs.onRemoved.addListener(tabId => {
  if (pendingPasskey?.tabId === tabId) void cancelPasskey(pendingPasskey).catch(() => {});
  clearSubmission(tabId);
  void reviewOperation(() => clearReview(tabId)).catch(() => {});
});
extensionApi.tabs.onUpdated.addListener((tabId, change) => {
  if (pendingPasskey?.tabId === tabId && (change.status === "loading" || change.url)) {
    void cancelPasskey(pendingPasskey).catch(() => {});
  }
  const pending = submittedLogins.get(tabId);
  if (pending && change.url && new URL(change.url).origin !== pending.origin) {
    clearSubmission(tabId);
  }
  if (change.status === "loading" || change.url) {
    void reviewOperation(async () => {
      const review = await loginReview(tabId);
      if (review && (change.status === "loading" || change.url !== review.url)) await clearReview(tabId);
    }).catch(() => {});
  }
});

async function autoSavePage(message, sender) {
  if (sender.frameId !== 0 || !sender.tab || !sender.url?.startsWith("https://")) return;
  if (!await autoSaveAvailable()) return;
  const tabId = sender.tab.id;
  const origin = new URL(sender.url).origin;
  const pending = submission(tabId, origin);
  if (message.type === "auto-save-watch") return Boolean(pending?.password);
  if (message.type === "auto-save-submission") {
    const { username, password } = message;
    if (typeof username !== "string" || typeof password !== "string" || username.length > 4096 || password.length > 65536) return;
    const identity = username.trim() ? username : (password ? pending?.username : "");
    if (!identity?.trim()) return;
    keepSubmission(tabId, { origin, username: identity, password });
    await reviewOperation(async () => {
      if (await loginReview(tabId)) await clearReview(tabId);
    });
    return Boolean(password);
  }
  if (message.type !== "auto-save-success" || !pending?.password || pending.checking) return;
  pending.checking = true;
  try {
    const { username, password } = pending;
    const data = await native({ type: "review-login", origin, username, password });
    if (pending !== submission(tabId, origin)) return;
    const review = loginChoices(data);
    if (review && !review.choices.length) return clearSubmission(tabId);
    const tab = await reviewOperation(async () => {
      const current = await extensionApi.tabs.get(tabId);
      if (pending !== submission(tabId, origin)) return;
      clearSubmission(tabId);
      if (current.url !== sender.url) return;
      const reviews = Object.entries(await extensionApi.storage.session.get(null))
        .filter(([key]) => key.startsWith(reviewPrefix) && key !== reviewPrefix + tabId);
      if (reviews.length >= 32) {
        const [oldest] = reviews.sort((a, b) => a[1].expires - b[1].expires)[0];
        await clearReview(Number(oldest.slice(reviewPrefix.length)));
      }
      const key = reviewPrefix + tabId;
      const expires = Date.now() + 60000;
      await extensionApi.alarms.create(key, { when: expires });
      await extensionApi.storage.session.set({ [key]: {
        origin, username, password, expires, nonce: crypto.randomUUID(), url: sender.url, review,
      } });
      await extensionApi.action.setBadgeText({ tabId, text: "!" });
      return current;
    });
    if (tab) await openActionPopup(tab);
  } catch {
    if (pending === submittedLogins.get(tabId)) clearSubmission(tabId);
  }
}

function loginChoices(data) {
  if (data.state === "locked") return null;
  const updates = data.updates ?? [];
  return { choices: [...(data.newLogins ?? (data.newLogin ? [data.newLogin] : [])), ...updates], updates: updates.length };
}

async function autoSavePopup(message) {
  if (message.type === "auto-save-settings") return autoSaveEnabled();
  if (message.type === "auto-save-configure") return configureAutoSave(message.enabled);
  if (!Number.isInteger(message.tabId) || !await autoSaveAvailable()) return;
  return reviewOperation(async () => {
    const tab = await extensionApi.tabs.get(message.tabId);
    if (!tab.active || !tab.url?.startsWith("https://")) return;
    const pending = await loginReview(tab.id);
    if (!pending || pending.url !== tab.url || pending.expires <= Date.now()) return clearReview(tab.id);
    const { nonce } = pending;
    if (message.type === "auto-save-preview") {
      if (!pending.review) {
        const { origin, username, password } = pending;
        const data = await native({ type: "review-login", origin, username, password });
        if (data.state === "locked") return { nonce, origin, needsUnlock: true };
        pending.review = loginChoices(data);
        if (!pending.review.choices.length) return clearReview(tab.id);
        const current = await extensionApi.tabs.get(tab.id);
        if (current.url !== pending.url || pending.expires <= Date.now()) return clearReview(tab.id);
        await extensionApi.storage.session.set({ [reviewPrefix + tab.id]: pending });
      }
      const { choices, updates } = pending.review;
      return { nonce, choices: choices.map(({ id, title, vault, vaultName }) => ({ id, title, vault, vaultName })), updates,
        origin: pending.origin, username: pending.username };
    }
    if (nonce !== message.nonce) throw "This save prompt expired. Sign in again to review the login.";
    if (message.type === "auto-save-dismiss") return clearReview(tab.id);
    const choices = pending.review?.choices ?? [];
    if (message.type !== "auto-save-confirm" || !Number.isInteger(message.choice) || !choices[message.choice]) {
      throw "Choose the login you want to save.";
    }
    const { vault, id, revision } = choices[message.choice];
    await requireUnlocked({ type: "save-reviewed-login", origin: pending.origin, vault,
      id: id ?? null, revision: revision ?? null, username: pending.username, password: pending.password });
    await clearReview(tab.id);
    return { updated: Boolean(id) };
  });
}

async function captureHash(nonce, values) {
  const bytes = new TextEncoder().encode(JSON.stringify([nonce, values.username, values.password]));
  try {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest));
  } finally {
    bytes.fill(0);
  }
}

async function native(message) {
  if (["unlock", "open"].includes(message.type)) return nativeMessage(message);
  const { [browserSessionKey]: id } = await extensionApi.storage.session.get(browserSessionKey);
  if (!id) return nativeMessage(message);
  const result = await nativeMessage({ type: "session", id, request: message });
  if (result.state !== "expired") return result;
  const current = await extensionApi.storage.session.get(browserSessionKey);
  if (current[browserSessionKey] === id) await extensionApi.storage.session.remove(browserSessionKey);
  return nativeMessage(message);
}

async function nativeMessage(message) {
  let reply;
  try {
    reply = await extensionApi.runtime.sendNativeMessage(host, message);
  } catch (error) {
    if (/not found|forbidden|no such native application/i.test(error.message)) {
      return { state: "missing" };
    }
    throw "Could not reach Sifra Desktop. Open the app and try again.";
  }
  if (!reply?.ok) throw reply?.error ?? "Sifra Desktop could not complete the request.";
  return reply.data;
}

async function inspect(tabId) {
  if (!Number.isInteger(tabId)) return null;
  try {
    const [injection] = await extensionApi.scripting.executeScript({
      target: { tabId },
      func: loginForm,
      args: ["inspect", null, null],
    });
    return injection?.result ? { tabId, documentId: injection.documentId, ...injection.result } : null;
  } catch {
    return null;
  }
}

async function page(target, operation, values = null) {
  if (!target || !Number.isInteger(target.tabId) || typeof target.documentId !== "string") {
    throw "Open Sifra on the sign-in page.";
  }
  try {
    if (!(await extensionApi.tabs.get(target.tabId)).active) throw "Inactive tab";
    const [injection] = await extensionApi.scripting.executeScript({
      target: { tabId: target.tabId, documentIds: [target.documentId] },
      func: loginForm,
      args: [operation, target.url, values],
    });
    if (injection?.result) return injection.result;
  } catch {
    // A closed or navigated document cannot receive a credential.
  }
  throw "The page or sign-in form changed. Open Sifra on the page again.";
}

function checkPage(target, current) {
  if (current.origin !== target.origin || current.url !== target.url) {
    throw "The page changed. Open Sifra again on the sign-in page.";
  }
}

async function requireUnlocked(message) {
  const result = await native(message);
  switch (result.state) {
    case "ready": return result;
    case "missing": throw "Enable browser integration in Sifra Desktop first.";
    default: throw "Unlock Sifra Desktop and reopen the extension.";
  }
}

async function fill(target, origin, vault, id) {
  const usernameOnly = target.fillMode === "username";
  const codeOnly = target.fillMode === "code";
  const request = usernameOnly ? { type: "list", origin } : { type: codeOnly ? "code" : "fill", origin, vault, id };
  let result = await native(request);
  if (["locked", "closed"].includes(result.state)) {
    const desktop = await native({ type: "status" });
    if (desktop.state === "locked" && desktop.unlockMethod) return { unlock: desktop };
    // Preserve an explicitly selected Fill through the unlock window. Every check is bound to the original document.
    await native({ type: "open" });
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 800));
      const current = await page(target, "inspect");
      checkPage(target, current);
      if (current.fillMode !== target.fillMode) throw "The sign-in step changed. Open Sifra again.";
      if ((await native({ type: "status" })).state === "ready") {
        result = await native(request);
        break;
      }
    }
  }
  if (result.state !== "ready") throw "Unlock Sifra Desktop and reopen the extension.";
  if (usernameOnly) {
    const login = result.vault === vault
      ? result.logins.find(login => login.id === id)
      : result.otherLogins?.find(login => login.vault === vault && login.id === id);
    if (!login) throw "The login is unavailable. Reopen the Sifra extension.";
    if (!login?.username) throw "This login has no username.";
    await page(target, "fill-username", { username: login.username });
  } else if (codeOnly) {
    await page(target, "fill-code", { code: result.code });
  } else {
    await page(target, "fill", result.credential);
  }
}

async function operate(message) {
  if (message.type.startsWith("auto-save-")) return autoSavePopup(message);
  if (message.type === "passkey-settings") return passkeysEnabled();
  if (message.type === "passkey-configure") return configurePasskeys(message.enabled);
  if (["passkey-preview", "passkey-approve", "passkey-dismiss", "passkey-entries"].includes(message.type)) return passkeyPopup(message);
  if (message.type === "open") return native({ type: "open" });
  if (message.type === "unlock") {
    const password = message.password ?? null;
    delete message.password;
    const id = crypto.randomUUID();
    const result = await native({ type: "unlock", session_id: id, password });
    if (result.state === "ready" || result.unlockPending) {
      await extensionApi.storage.session.set({ [browserSessionKey]: id });
    }
    return result;
  }
  if (message.type === "desktop-status") return native({ type: "status" });
  if (message.type === "choose-vault") return requireUnlocked({ type: "choose-vault", vault: message.vault });
  if (message.type === "search-entries") return requireUnlocked({ type: "search-entries", query: message.query });
  if (message.type === "manual-entry") return requireUnlocked({ type: "manual-entry", vault: message.vault, id: message.id });
  if (message.type === "cancel-save") {
    if (pendingCapture?.nonce === message.nonce) pendingCapture = undefined;
    return;
  }
  if (message.type === "context") {
    const desktop = await native({ type: "status" });
    if (desktop.state !== "ready") return desktop;
    const target = await inspect(message.tabId);
    if (!target) return { ...desktop, target, logins: [] };
    const list = await native({ type: "list", origin: target.origin });
    return { ...desktop, ...list, target: list.state === "ready" ? target : null };
  }
  const target = message.target;
  const current = await page(target, "inspect");
  checkPage(target, current);
  if (message.type === "manual-fill" || message.type === "set-entry-website") {
    const { type, vault, id, section, revision, fields } = message;
    const entry = { type, origin: current.origin, vault, id, section, revision };
    if (type === "set-entry-website") return requireUnlocked(entry);
    const username = current.fillMode === "username" || current.canFillUsername;
    const password = current.fillMode === "password";
    if (current.fillMode !== target.fillMode || !{ username, password, both: username && password }[fields]
        || !["username", "password", "both"].includes(fields)) {
      throw "The sign-in fields changed. Open Sifra again.";
    }
    const { credential } = await requireUnlocked({ ...entry, fields });
    await page(target, "fill-manual", { ...credential, fillMode: current.fillMode });
    return;
  }
  const usernameOnly = current.fillMode === "username";
  const canSave = usernameOnly || current.canSave;
  const captureOperation = usernameOnly ? "capture-username" : "capture";
  if (message.type === "capture" && canSave) {
    if (target.fillMode !== current.fillMode) throw "The sign-in step changed. Open Sifra again.";
    await requireUnlocked({ type: "status" });
    const captured = await page(target, captureOperation);
    if (usernameOnly && !captured.username.trim()) throw "Enter your email or phone number on the page first.";
    if (!usernameOnly && !captured.password) throw "Enter a password on the page first.";
    if (captured.password.length > 65536 || captured.username.length > 4096) throw "The login fields are too long.";
    const nonce = crypto.randomUUID();
    pendingCapture = {
      nonce, target, vault: message.vault, expires: Date.now() + 60000,
      hash: await captureHash(nonce, captured),
    };
    return { username: captured.username, nonce };
  }
  if (message.type === "fill" && current.canFill) {
    if (target.fillMode !== current.fillMode) throw "The sign-in step changed. Open Sifra again.";
    return fill(target, current.origin, message.vault, message.id);
  }
  if (message.type === "save" && canSave) {
    const preview = pendingCapture;
    pendingCapture = undefined;
    if (!preview || preview.nonce !== message.nonce || preview.vault !== message.vault
      || preview.expires < Date.now() || preview.target.tabId !== target.tabId
      || preview.target.documentId !== target.documentId || preview.target.url !== target.url
      || preview.target.fillMode !== current.fillMode) {
      throw "The save preview expired. Open Sifra and try again.";
    }
    const captured = await page(target, captureOperation);
    const hash = await captureHash(preview.nonce, captured);
    if (!hash.every((byte, index) => byte === preview.hash[index])) {
      throw "The login fields changed. Preview them again before saving.";
    }
    const saved = await requireUnlocked({
      type: "save", vault: message.vault, id: message.id ?? null, origin: current.origin,
      username: message.username, password: captured.password, ...(usernameOnly ? { usernameOnly } : {}),
    });
    return saved;
  }
  throw "Open a supported sign-in form to continue.";
}

extensionApi.runtime.onMessage.addListener((message, sender, respond) => {
  if (typeof message?.type !== "string" || sender.id !== extensionApi.runtime.id) return;
  const fromPopup = sender.url === extensionApi.runtime.getURL("popup.html");
  const passkey = ["start-passkey", "start-passkey-registration", "passkey-status", "cancel-passkey"].includes(message.type);
  if (!fromPopup && !passkey && !["auto-save-submission", "auto-save-watch", "auto-save-success"].includes(message.type)) return;
  (fromPopup ? operate(message) : passkey ? passkeyPage(message, sender) : autoSavePage(message, sender)).then(
    data => respond({ ok: true, data }),
    error => respond({ ok: false, error: typeof error === "string" ? error : "The action failed. Reopen Sifra and try again." }),
  );
  return true;
});
