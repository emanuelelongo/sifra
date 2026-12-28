const extensionApi = globalThis.browser ?? chrome;
const element = id => document.getElementById(id);
let context;
let captureNonce;
let autoPreview;
let passkeyPreview;
let activeTab;
let unlockMethod;
let pendingFill;
let searchTimer;
let searchSequence = 0;
let passkeySearchTimer;
let passkeySearchSequence = 0;

async function request(type, data = {}) {
  const response = await extensionApi.runtime.sendMessage({ ...data, type });
  if (!response?.ok) throw response?.error ?? "Sifra is unavailable. Reopen the extension.";
  return response.data;
}

function status(message = "", error = false) {
  element("status").textContent = message;
  element("status").dataset.error = String(error);
}

async function action(handler) {
  const main = document.querySelector("main");
  status();
  main.inert = true;
  try {
    await handler();
  } catch (error) {
    status(typeof error === "string" ? error : "Sifra could not complete this action.", true);
  } finally {
    main.inert = false;
    if (!element("connection").hidden && element("master-password").required) element("master-password").focus();
  }
}

function showMasterPassword(show) {
  const input = element("master-password");
  input.value = "";
  input.required = show;
  element("master-password-field").hidden = !show;
  element("use-master-password").hidden = show || unlockMethod !== "touch-id";
}

function showConnection({ state, unlockMethod: method }) {
  const sections = {
    missing: ["Connect to Sifra Desktop", "In Sifra Desktop, open App settings and enable Browser integration.", ""],
    closed: ["Sifra Desktop is closed", "Open Sifra Desktop, unlock a vault, then reopen the extension.", "Open Sifra"],
    setup: ["Set up a vault in Sifra", "Create or open a vault in Sifra Desktop. Then reopen the extension.", ""],
    locked: ["Sifra is locked", method ? "" : "Unlock your vault in Sifra Desktop.", method ? "Unlock" : "Open Sifra"],
  };
  const [title, info, label] = sections[state];
  element("connection-title").textContent = title;
  element("connection-info").textContent = state === "locked" && method
    ? passkeyPreview ? (passkeyPreview.registration ? "Unlock to save a passkey." : "Unlock to use your passkey.") : autoPreview ? "Unlock to review the login before saving." : info
    : info;
  element("unlock").textContent = label;
  element("unlock").hidden = !label;
  unlockMethod = state === "locked" ? method : null;
  showMasterPassword(unlockMethod === "password");
  showPanel("connection");
}

function showPanel(panel) {
  for (const id of ["connection", "site", "save", "settings", "auto-save", "global-search", "manual-entry", "passkey", "passkey-entries"]) element(id).hidden = id !== panel;
}

async function refresh() {
  const [tab] = await extensionApi.tabs.query({ active: true, currentWindow: true });
  activeTab = tab?.id;
  passkeyPreview = await request("passkey-preview", { tabId: activeTab });
  autoPreview = passkeyPreview ? null : await request("auto-save-preview", { tabId: activeTab });
  showPanel();
  const desktop = await request(passkeyPreview || autoPreview ? "desktop-status" : "context", { tabId: activeTab });
  const appearance = ["amber", "paper"].includes(desktop.appearance) ? desktop.appearance : "green";
  document.documentElement.dataset.appearance = appearance;
  document.documentElement.dataset.crtGlitch = desktop.crtGlitch === false ? "off" : "on";
  document.documentElement.dataset.typography = desktop.typography === "mono" ? "mono" : "classic";
  element("brand-icon").src = appearance === "amber" ? "icons/sifra-amber-128.png" : "icons/sifra-128.png";
  if (passkeyPreview) {
    if (desktop.state === "ready" && passkeyPreview.choices) {
      const { registration, origin, userName } = passkeyPreview;
      const title = registration ? "Save passkey" : "Use passkey";
      element("passkey-title").textContent = title;
      element("passkey-submit").textContent = registration ? "Create entry" : title;
      element("passkey-origin").textContent = origin;
      element("passkey-account").textContent = userName ?? "";
      element("passkey-account").hidden = !registration;
      element("passkey-choice-label").textContent = registration ? "Vault" : "Entry";
      element("passkey-existing-option").hidden = !registration;
      element("passkey-choice").replaceChildren(...passkeyPreview.choices.map((choice, index) =>
        new Option(registration ? choice.vaultName : choice, String(index))));
      showPanel("passkey");
    } else if (desktop.state !== "ready") {
      showConnection(desktop);
    } else {
      await refresh();
    }
    return;
  }
  if (autoPreview) {
    if (desktop.state === "ready" && autoPreview.choices) showAutoPreview();
    else if (desktop.state !== "ready") showConnection(desktop);
    else await refresh();
    return;
  }
  context = desktop;
  captureNonce = undefined;
  if (context.state !== "ready") {
    showConnection(context);
    return;
  }
  showSite();
}

function showAutoPreview() {
  element("auto-save-origin").textContent = autoPreview.origin;
  element("auto-save-username").textContent = autoPreview.username;
  const vault = element("auto-save-vault");
  const vaults = new Map(autoPreview.choices.map(({ vault, vaultName }) => [vault, vaultName]));
  vault.replaceChildren(...[...vaults].map(([id, name]) => new Option(name, id)));
  if (autoPreview.updates === 1) vault.value = autoPreview.choices.find(({ id }) => id).vault;
  showAutoEntries(autoPreview.updates > 1);
  showPanel("auto-save");
}

function showAutoEntries(ambiguous = false) {
  const vault = element("auto-save-vault").value;
  const choice = element("auto-save-choice");
  const options = autoPreview.choices.flatMap((entry, index) => entry.vault === vault ? [{ entry, index }] : []);
  const updates = options.filter(({ entry }) => entry.id);
  choice.replaceChildren(...options.map(({ entry, index }) =>
    new Option(entry.id ? `Update ${entry.title || "login"}` : "New login", String(index))));
  if (updates.length > 1 || (ambiguous && updates.length)) {
    const placeholder = new Option("Choose a login", "", false, true);
    placeholder.disabled = true;
    choice.prepend(placeholder);
    choice.value = "";
  } else {
    choice.value = String(updates[0]?.index ?? options[0].index);
  }
  element("auto-save-entry").hidden = choice.options.length <= 1;
  updateAutoChoice();
}

function updateAutoChoice() {
  const choice = element("auto-save-choice").value;
  const destination = choice === "" ? undefined : autoPreview.choices[Number(choice)];
  const updating = Boolean(destination?.id);
  element("auto-save-title").textContent = updating ? "Update login?" : "Save login?";
  element("auto-save-password-label").textContent = updating ? "New password" : "Password";
  element("auto-save-submit").textContent = updating ? "Update login" : "Save new login";
  element("auto-save-submit").disabled = !destination;
}

function showSite() {
  showPanel("site");
  const { target, canSaveUsername } = context;
  const logins = [...context.logins, ...(context.otherLogins ?? [])];
  const usernameOnly = target?.fillMode === "username";
  const visibleLogins = target?.fillMode === "password" ? logins.filter(login => login.hasPassword !== false) : logins;
  const search = element("login-search");
  search.hidden = !visibleLogins.length;
  const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matchingLogins = visibleLogins.filter(login => {
    const text = [login.title || "Login", login.username, login.vaultName ?? context.name].join(" ").toLowerCase();
    return terms.every(term => text.includes(term));
  });
  const info = visibleLogins.length && !matchingLogins.length ? "No logins match your search."
    : !target ? "Open Sifra from the toolbar on an HTTPS website."
    : !target.canFill && !target.canSave ? "Open this website’s sign-in form to fill or save a login."
    : usernameOnly && !canSaveUsername ? "Update and restart Sifra Desktop to save a username here."
    : !visibleLogins.length ? (usernameOnly
      ? "Enter your email or phone number to save a login for this site."
      : context.allVaults ? "No matching logins." : "No matching logins in this vault.")
    : target.fillMode === "code" && !logins.some(login => Object.hasOwn(login, "hasCode"))
      ? "Update and restart Sifra Desktop to fill one-time codes."
    : target.fillMode === "code" && !logins.some(login => login.hasCode)
      ? "Configure a one-time code for this login in Sifra Desktop." : "";
  element("site-info").textContent = info;
  element("site-info").hidden = !info;
  element("capture").hidden = !target?.canSave && !(usernameOnly && canSaveUsername);
  element("capture").textContent = usernameOnly ? "Save email or phone" : "Save login from page";
  element("logins").replaceChildren();
  const fillLabel = { username: "Fill username", password: "Fill password", code: "Fill code" }[target?.fillMode] ?? "Fill";
  for (const login of matchingLogins) {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.className = "secondary login";
    button.disabled = !target.canFill || (target.fillMode === "username" && !login.username)
      || (target.fillMode === "code" && !login.hasCode);
    const vaultName = context.allVaults ? login.vaultName ?? context.name : "";
    const subtitle = [login.username, vaultName].filter(Boolean).join(" · ");
    const actionLabel = target.canFillUsername && login.username ? "Fill form" : fillLabel;
    for (const [text, style] of [[login.title || "Login", "ellipsis"], [subtitle, "muted ellipsis"], [actionLabel, "fill"]]) {
      const span = document.createElement("span");
      span.className = style;
      span.textContent = text;
      button.append(span);
    }
    button.addEventListener("click", () => action(async () => {
      await fillLogin({ target, vault: login.vault ?? context.vault, id: login.id });
    }));
    row.append(button);
    element("logins").append(row);
  }
}

async function fillLogin(selection) {
  const result = await request("fill", selection);
  if (result?.unlock) {
    pendingFill = selection;
    showConnection(result.unlock);
  } else {
    window.close();
  }
}

function updateVaultSetting(desktop) {
  element("vault-setting").hidden = desktop.state !== "ready" || !desktop.vaults?.length;
  const picker = element("vault-picker");
  picker.replaceChildren(...(desktop.vaults ?? []).map(({ id, name }) => new Option(name, id)), new Option("All vaults", ""));
  picker.value = desktop.allVaults ? "" : desktop.selectedVault;
}

async function searchAll(query, sequence) {
  if (element("global-search").hidden) return;
  const info = element("global-info");
  const list = element("global-results");
  try {
    const { entries, more } = await request("search-entries", { query });
    if (sequence !== searchSequence || element("global-search").hidden) return;
    for (const entry of entries) {
      const row = document.createElement("li");
      const open = document.createElement("button");
      open.type = "button";
      open.className = "secondary login";
      const title = document.createElement("strong");
      title.textContent = entry.title || "Untitled entry";
      title.className = "ellipsis";
      const details = document.createElement("span");
      details.className = "muted ellipsis";
      details.textContent = [entry.username, entry.website && new URL(entry.website).host, entry.vaultName].filter(Boolean).join(" · ");
      open.append(title, details);
      open.addEventListener("click", () => action(() => showManualEntry(entry)));
      row.append(open);
      list.append(row);
    }
    info.textContent = more ? "More than 50 matches. Refine your search." : entries.length ? "" : "No matching entries.";
  } catch (error) {
    if (sequence === searchSequence && !element("global-search").hidden) {
      info.textContent = typeof error === "string" ? error : "Sifra could not search your vaults.";
    }
  }
}

async function showManualEntry(entry) {
  const { id, vault } = entry;
  if (!id || !vault) throw "Update and restart Sifra Desktop to open entries from search.";
  const { sections, revision, readOnly } = await request("manual-entry", { id, vault });
  const { target } = context;
  element("manual-title").textContent = entry.title || "Untitled entry";
  element("manual-target").textContent = target ? `Current site: ${target.origin}` : "Open an HTTPS page to fill or save a website.";
  const list = element("manual-sections");
  list.replaceChildren();
  for (const section of sections) {
    const row = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = section.title || section.username || (sections.length > 1 ? `Section ${list.children.length + 1}` : "");
    title.className = "ellipsis";
    if (title.textContent) row.append(title);
    const website = document.createElement("div");
    website.className = "muted";
    website.textContent = section.website ? `Saved website: ${section.website}`
      : section.hasWebsite ? "Saved website isn’t HTTPS." : "No website saved.";
    row.append(website);
    const actions = document.createElement("div");
    actions.className = "manual-actions";
    const selection = { target, id, vault, section: section.id, revision };
    const canFillUsername = section.username && (target?.fillMode === "username" || target?.canFillUsername);
    const canFillPassword = section.hasPassword && target?.fillMode === "password";
    for (const [enabled, fields, label] of [
      [canFillUsername, "username", "Fill username"],
      [canFillPassword, "password", "Fill password"],
      [canFillUsername && canFillPassword, "both", "Fill both"],
    ]) {
      if (!enabled) continue;
      const fill = document.createElement("button");
      fill.type = "button";
      fill.className = "secondary";
      fill.textContent = label;
      fill.addEventListener("click", () => action(async () => {
        await request("manual-fill", { ...selection, fields });
        window.close();
      }));
      actions.append(fill);
    }
    if (target && !readOnly && target.origin !== section.website) {
      const save = document.createElement("button");
      save.type = "button";
      save.className = "secondary";
      save.textContent = section.hasWebsite ? "Update website" : "Save current website";
      save.addEventListener("click", () => action(async () => {
        await request("set-entry-website", selection);
        await showManualEntry(entry);
        status("Website saved.");
      }));
      actions.append(save);
    }
    if (actions.children.length) row.append(actions);
    list.append(row);
  }
  showPanel("manual-entry");
  element("manual-back").focus();
}

element("manual-back").addEventListener("click", () => {
  showPanel("global-search");
  element("global-query").dispatchEvent(new Event("input"));
  element("global-query").focus();
});

element("connection").addEventListener("submit", event => {
  event.preventDefault();
  const input = element("master-password");
  const credentials = input.required ? { password: input.value } : {};
  input.value = "";
  void action(async () => {
    if (!unlockMethod) {
      const desktop = await request("open");
      if (desktop.state === "missing") showConnection(desktop);
      else window.close();
      return;
    }
    const result = request("unlock", credentials);
    delete credentials.password;
    let desktop = await result;
    const deadline = Date.now() + 60000;
    while (desktop.unlockPending && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 500));
      desktop = await request("desktop-status");
    }
    if (desktop.state === "ready") {
      const selection = pendingFill;
      pendingFill = undefined;
      await refresh();
      if (selection && selection.target.tabId === activeTab) await fillLogin(selection);
      return;
    }
    showConnection(desktop);
    if (unlockMethod === "touch-id" && !desktop.unlockPending) showMasterPassword(true);
    throw desktop.unlockPending ? "Unlock is still in progress. Try again after responding to the system prompt." : "Sifra is still locked.";
  });
});

element("use-master-password").addEventListener("click", () => {
  showMasterPassword(true);
  element("master-password").focus();
});
element("retry").addEventListener("click", () => action(refresh));
element("vault-picker").addEventListener("change", event => {
  const picker = event.currentTarget;
  const vault = picker.value || null;
  void action(async () => {
    try {
      updateVaultSetting(await request("choose-vault", { vault }));
    } catch (error) {
      updateVaultSetting(await request("desktop-status"));
      throw error;
    }
  });
});
element("login-search").addEventListener("input", showSite);
element("open-global-search").addEventListener("click", () => {
  searchSequence++;
  element("global-query").value = "";
  element("global-info").textContent = "";
  element("global-results").replaceChildren();
  showPanel("global-search");
  element("global-query").focus();
});
element("close-global-search").addEventListener("click", () => action(refresh));
element("global-query").addEventListener("input", event => {
  clearTimeout(searchTimer);
  const query = event.currentTarget.value.trim();
  const sequence = ++searchSequence;
  element("global-results").replaceChildren();
  element("global-info").textContent = query ? "Searching…" : "";
  if (query) searchTimer = setTimeout(() => { void searchAll(query, sequence); }, 200);
});
element("open-settings").addEventListener("click", () => action(async () => {
  const [enabled, desktop, passkeysEnabled] = await Promise.all([
    request("auto-save-settings"), request("desktop-status"), request("passkey-settings"),
  ]);
  element("auto-save-enabled").checked = enabled;
  const chromium = Boolean(extensionApi.runtime.getManifest().background.service_worker);
  element("passkey-setting").hidden = !chromium || (!desktop.supportsPasskeys && !passkeysEnabled);
  element("passkeys-enabled").checked = passkeysEnabled;
  updateVaultSetting(desktop);
  showPanel("settings");
}));
element("close-settings").addEventListener("click", () => action(refresh));
function approvePasskey(choice) {
  return action(async () => {
    if (!await request("passkey-approve", { tabId: activeTab, id: passkeyPreview.id, choice })) {
      throw "Start the passkey request again.";
    }
    window.close();
  });
}

async function showPasskeyEntries(sequence) {
  const list = element("passkey-entry-results");
  const info = element("passkey-entry-info");
  const more = element("passkey-entry-more");
  more.disabled = true;
  const current = () => sequence === passkeySearchSequence && !element("passkey-entries").hidden;
  try {
    const result = await request("passkey-entries", {
      tabId: activeTab, id: passkeyPreview.id, offset: list.children.length,
      vault: element("passkey-entry-vault").value, query: element("passkey-entry-search").value.trim(),
    });
    if (!current()) return;
    if (!result) throw "Start passkey registration again.";
    for (const { index, title: name, vaultName } of result.entries) {
      const row = document.createElement("li");
      const button = document.createElement("button");
      button.className = "login secondary";
      button.type = "button";
      const title = document.createElement("strong");
      title.className = "ellipsis";
      title.dir = "auto";
      title.textContent = name || "Untitled entry";
      const detail = document.createElement("span");
      detail.className = "ellipsis muted";
      detail.textContent = vaultName;
      button.append(title, detail);
      button.addEventListener("click", () => void approvePasskey(index));
      row.append(button);
      list.append(row);
    }
    more.hidden = !result.more;
    info.textContent = list.children.length ? "" : "No matching entries.";
  } catch (error) {
    if (current()) info.textContent = typeof error === "string" ? error : "Sifra could not search your vaults.";
  } finally {
    if (current()) more.disabled = false;
  }
}

function resetPasskeyEntries(delay) {
  const sequence = ++passkeySearchSequence;
  clearTimeout(passkeySearchTimer);
  element("passkey-entry-results").replaceChildren();
  element("passkey-entry-info").textContent = "";
  element("passkey-entry-more").hidden = true;
  passkeySearchTimer = setTimeout(() => void showPasskeyEntries(sequence), delay);
}

element("passkey").addEventListener("submit", event => {
  event.preventDefault();
  void approvePasskey(Number(element("passkey-choice").value));
});
element("passkey-open-entries").addEventListener("click", () => {
  element("passkey-entry-vault").replaceChildren(new Option("All vaults", ""),
    ...passkeyPreview.choices.map(choice => new Option(choice.vaultName, choice.vault)));
  element("passkey-entry-search").value = "";
  showPanel("passkey-entries");
  resetPasskeyEntries(0);
  element("passkey-entry-search").focus();
});
element("passkey-back").addEventListener("click", () => {
  showPanel("passkey");
  element("passkey-open-entries").focus();
});
element("passkey-entry-vault").addEventListener("change", () => resetPasskeyEntries(0));
element("passkey-entry-search").addEventListener("input", () => resetPasskeyEntries(150));
element("passkey-entry-more").addEventListener("click", () => void showPasskeyEntries(passkeySearchSequence));
element("passkey-dismiss").addEventListener("click", () => action(async () => {
  await request("passkey-dismiss", { tabId: activeTab, id: passkeyPreview.id });
  window.close();
}));
element("passkeys-enabled").addEventListener("change", event => {
  const checkbox = event.currentTarget;
  void action(async () => {
    try {
      checkbox.checked = await request("passkey-configure", { enabled: checkbox.checked });
    } catch (error) {
      checkbox.checked = await request("passkey-settings");
      throw error;
    }
  });
});
element("auto-save-enabled").addEventListener("change", event => {
  const checkbox = event.currentTarget;
  void action(async () => {
    try {
      checkbox.checked = await request("auto-save-configure", { enabled: checkbox.checked });
    } catch (error) {
      checkbox.checked = await request("auto-save-settings");
      throw error;
    }
  });
});
element("auto-save-vault").addEventListener("change", () => showAutoEntries());
element("auto-save-choice").addEventListener("change", updateAutoChoice);
element("auto-save-dismiss").addEventListener("click", () => action(async () => {
  await request("auto-save-dismiss", { tabId: activeTab, nonce: autoPreview.nonce });
  await refresh();
}));
element("auto-save").addEventListener("submit", event => {
  event.preventDefault();
  const choice = element("auto-save-choice").value;
  if (choice === "") return;
  void action(async () => {
    let result;
    try {
      result = await request("auto-save-confirm", { tabId: activeTab, nonce: autoPreview.nonce, choice: Number(choice) });
    } finally {
      await refresh();
    }
    if (result) status(result.updated ? "Login updated in Sifra." : "Login saved in Sifra.");
    else status("This save prompt expired. Sign in again to review the login.", true);
  });
});
function updateSaveButton() {
  const update = Boolean(element("destination").value);
  const usernameOnly = context.target.fillMode === "username";
  element("save-submit").textContent = usernameOnly
    ? (update ? "Update username" : "Save username")
    : (update ? "Update login" : "Save new login");
  element("save-title").textContent = element("save-submit").textContent;
}

element("capture").addEventListener("click", () => action(async () => {
  const { target, logins, name } = context;
  const preview = await request("capture", { target, vault: context.vault });
  captureNonce = preview.nonce;
  element("save-website").textContent = target.origin;
  element("save-vault").textContent = name;
  const usernameOnly = target.fillMode === "username";
  element("save-password-label").hidden = usernameOnly;
  element("save-password").hidden = usernameOnly;
  element("username-label").textContent = usernameOnly ? "Email or phone" : "Username";
  element("username").required = usernameOnly;
  element("username").value = preview.username;
  const destination = element("destination");
  destination.replaceChildren(new Option("New login", ""));
  element("save-entry").hidden = !logins.length;
  for (const login of logins) {
    destination.add(new Option(`Update ${login.title || "login"} · ${login.username || "No username"}`, login.id));
  }
  const matching = logins.filter(login => preview.username && login.username === preview.username);
  if (matching.length === 1) destination.value = matching[0].id;
  if (!usernameOnly && !preview.username && logins.length === 1 && logins[0].hasPassword === false) {
    destination.value = logins[0].id;
    element("username").value = logins[0].username;
  }
  updateSaveButton();
  showPanel("save");
}));
element("destination").addEventListener("change", updateSaveButton);
element("cancel").addEventListener("click", () => {
  if (captureNonce) void request("cancel-save", { nonce: captureNonce }).catch(() => {});
  captureNonce = undefined;
  element("save").reset();
  element("save").hidden = true;
  status();
  showSite();
});
element("save").addEventListener("submit", event => {
  event.preventDefault();
  void action(async () => {
    const id = element("destination").value || null;
    const usernameOnly = context.target.fillMode === "username";
    const nonce = captureNonce;
    captureNonce = undefined;
    try {
      await request("save", { target: context.target, vault: context.vault, nonce, id, username: element("username").value });
    } catch (error) {
      element("save").reset();
      element("save").hidden = true;
      showSite();
      throw error;
    }
    element("save").reset();
    await refresh();
    status(usernameOnly ? (id ? "Username updated in Sifra." : "Username saved in Sifra.")
      : id ? "Login updated in Sifra." : "Login saved in Sifra.");
  });
});
void action(refresh);
