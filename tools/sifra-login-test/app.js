const element = id => document.getElementById(id);
const flow = new URLSearchParams(location.search).get("flow");
const combined = flow !== "split" && flow !== "google";
const needsCode = flow === "otp" || flow === "google";

for (const link of document.querySelectorAll("nav a")) {
  if (link.search === location.search) link.setAttribute("aria-current", "page");
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    const status = element("copy-status");
    status.textContent = "";
    try {
      await navigator.clipboard.writeText(element(button.dataset.copy).textContent);
      status.textContent = "Copied to clipboard.";
    } catch {
      status.textContent = "Could not copy. Select the value to copy it manually.";
    }
  });
}

async function action(callback) {
  const status = element("status");
  status.textContent = "";
  try {
    await callback();
  } catch (error) {
    status.textContent = error.message;
  }
}

async function post(path, data) {
  const response = await fetch(`/api/${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

function form(id, callback) {
  element(id).addEventListener("submit", event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.currentTarget));
    void action(() => callback(data, event.submitter?.value));
  });
}

function show(kinds) {
  for (const section of document.querySelectorAll("main > section")) {
    section.hidden = !kinds.includes(section.id);
  }
}

function signedIn(username) {
  show(["account"]);
  element("register").hidden = username.trim().toLowerCase() === "demo@example.test";
  element("passkey-user").value = username;
}

function passwordStep(username) {
  if (!username.trim()) throw new Error("Enter an email or username.");
  const input = element("username");
  input.value = username;
  input.labels.forEach(label => { label.hidden = true; });
  input.type = "hidden";
  element("create-account").hidden = true;
  show(["password"]);
  element("password-input").focus();
}

form("identifier-form", ({ username }) => passwordStep(username));
element("google-next").addEventListener("click", () => action(() => passwordStep(element("identifierId").value)));
form("password-form", async ({ username, password }, submit) => {
  const result = await post(submit === "create" ? "account" : "password", { username, password, otp: needsCode });
  element("password-input").value = "";
  if (result.signedIn) signedIn(username);
  else show([flow === "google" ? "google-otp" : "otp"]);
});

async function verifyCode(code) {
  await post("otp", { code });
  signedIn(element("username").value);
}
form("otp-form", ({ code }) => verifyCode(code));
element("google-verify").addEventListener("click", () => action(() => verifyCode(element("totpPin").value)));

const registerButton = element("register");
const logoutButton = element("logout");
registerButton.addEventListener("click", () => action(async () => {
  const status = element("status");
  registerButton.disabled = logoutButton.disabled = true;
  status.textContent = "Waiting for your device to create the passkey…";
  try {
    const optionsJSON = await post("passkey/register/options", {});
    const credential = await SimpleWebAuthnBrowser.startRegistration({ optionsJSON });
    status.textContent = "Confirming the passkey with the test site…";
    await post("passkey/register/verify", credential);
    status.textContent = "Passkey registered. Sign out to test signing in with it.";
  } finally {
    registerButton.disabled = logoutButton.disabled = false;
  }
}));

form("passkey-form", async ({ username }) => {
  const optionsJSON = await post("passkey/login/options", { username });
  const credential = await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON });
  await post("passkey/login/verify", credential);
  signedIn(username);
});

logoutButton.addEventListener("click", () => action(async () => {
  await post("logout", {});
  if (flow === "passkey") {
    show(["passkey", "password"]);
    element("passkey-user").focus();
  } else {
    location.reload();
  }
}));

element("reset").addEventListener("click", () => {
  if (!confirm("Delete all test accounts and their passkey registrations, and sign everyone out?")) return;
  return action(async () => {
    await post("reset", {});
    location.reload();
  });
});

element("create-account").hidden = needsCode;
show(flow === "google" ? ["google-identifier"]
  : !combined ? ["identifier"]
    : flow === "passkey" ? ["passkey", "password"] : ["password"]);
