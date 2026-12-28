// The extension serializes this function into the page's isolated world.
function loginForm(operation, expectedUrl, values) {
  if (location.protocol !== "https:" || (expectedUrl && location.href !== expectedUrl)) return null;

  function visible(input) {
    if (input.matches(":disabled") || input.readOnly || input.closest('[inert], [aria-hidden="true"]')
      || !input.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return false;

    // Some multi-step forms leave the password mounted inside a collapsed wrapper.
    // checkVisibility still treats that input as visible because it has a layout box.
    let { left, top, right, bottom } = input.getBoundingClientRect();
    if (left >= right || top >= bottom) return false;
    const clips = /^(hidden|clip|auto|scroll)$/;
    for (let parent = input.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
      const { display, overflowX, overflowY } = getComputedStyle(parent);
      if (display === "contents" || display === "inline") continue;
      const clipX = clips.test(overflowX);
      const clipY = clips.test(overflowY);
      if (!clipX && !clipY) continue;
      const rect = parent.getBoundingClientRect();
      if (clipX) {
        left = Math.max(left, rect.left);
        right = Math.min(right, rect.right);
      }
      if (clipY) {
        top = Math.max(top, rect.top);
        bottom = Math.min(bottom, rect.bottom);
      }
      if (left >= right || top >= bottom) return false;
    }
    return true;
  }

  if (operation === "has-sign-out") {
    return [...document.querySelectorAll("a, button, [role=button]")].some(control => visible(control)
      && /^(?:sign[ -]?out|log[ -]?out|esci|disconnetti)$/i.test((control.getAttribute("aria-label") || control.innerText || "").trim()));
  }

  // Firefox can leave the DOM property empty for a one-time-code attribute.
  const hints = input => (input.autocomplete || input.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
  const isNew = input => hints(input).includes("new-password");
  const isCurrent = input => hints(input).includes("current-password");
  const inputs = [...document.querySelectorAll("input")];
  function otpInput(input) {
    if (!visible(input) || !["text", "tel", "number", "password"].includes(input.type)) return false;
    const autocomplete = hints(input);
    if (autocomplete.includes("one-time-code")) return true;
    if (autocomplete.some(hint => ["username", "current-password", "new-password"].includes(hint))) return false;
    const numeric = input.type === "tel" || input.type === "number" || input.inputMode === "numeric";
    if (!input.form && !numeric) return false;
    const identifier = /^(?:otp(?:code|token)?|totp(?:code)?|mfacode|2facode|twofactorcode|onetime(?:code|password)|verificationcode)$/i;
    return [input.name, input.id].some(value => {
      const name = value.replace(/[-_]/g, "");
      return identifier.test(name) || (numeric && /^(?:otp|totp|mfa|2fa)pin$/i.test(name));
    });
  }

  const passwords = inputs.filter(input => input.type === "password" && visible(input) && !otpInput(input));
  const current = passwords.filter(isCurrent);
  const fresh = passwords.filter(isNew);
  const forFill = current.length === 1 ? current[0]
    : passwords.length === 1 && !isNew(passwords[0]) ? passwords[0] : null;
  const forSave = fresh.length && fresh.every(input => input.form === fresh[0].form && input.value === fresh[0].value)
    ? fresh[0] : passwords.length === 1 ? passwords[0] : null;

  function formControls(form) {
    return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "elements").get.call(form);
  }

  function formAction(form) {
    const action = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form);
    return new URL(action);
  }

  function sameOriginForm(input) {
    const form = input.form;
    if (!form) return true;
    return formAction(form).origin === location.origin && [...formControls(form)].every(control => {
      const override = control.getAttribute("formaction");
      return control.matches(":disabled") || override === null
        || new URL(override || location.href, document.baseURI).origin === location.origin;
    });
  }

  function usernameInput(input) {
    return input instanceof HTMLInputElement && visible(input)
      && ["text", "email", "tel"].includes(input.type)
      && !otpInput(input)
      && !hints(input).some(hint => hint.startsWith("cc-"));
  }

  function usernameFor(password) {
    const candidates = [...(password.form ? formControls(password.form) : inputs)]
      .filter(input => input.form === password.form && usernameInput(input));
    const explicit = candidates.filter(input => hints(input).includes("username"));
    if (explicit.length === 1) return explicit[0];
    if (explicit.length > 1) return null;
    const preceding = candidates.filter(input => input.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING);
    return preceding.length === 1 ? preceding[0] : null;
  }

  function firstStepUsername() {
    // Email fields also appear in newsletters. Trust autocomplete=username directly;
    // otherwise require both an identifier field and independent sign-in context.
    const identifier = /(?:^|[-_ ])(?:user(?:name)?|login(?:fmt)?|email|identifier|phone|mobile)(?:[-_ ]|$)/i;
    const loginText = /\b(?:sign[ -]?in|log[ -]?in|logon|signon|authenticate|authentication|login|account access|accedi|accesso|entra|connexion|se connecter|anmelden|iniciar sesi[oó]n|acceder|entrar)\b/i;
    const pageContext = [
      document.title,
      ...document.querySelectorAll("h1, h2, [role=heading]"),
    ].map(value => typeof value === "string" ? value : value.innerText).join(" ");
    const candidates = inputs.filter(input => {
      if (!usernameInput(input) || !sameOriginForm(input)) return false;
      const autocomplete = hints(input);
      if (autocomplete.includes("username")) return true;
      const form = input.form;
      if (!form) return false;
      const fields = [...formControls(form)];
      if (fields.some(field => field instanceof HTMLInputElement && field.type === "password" && visible(field))) return false;
      // Submit controls are commonly disabled until a required field has a value.
      if (!fields.some(field => field instanceof HTMLButtonElement
        ? field.type === "submit"
        : ["submit", "image"].includes(field.type))) return false;
      if (fields.filter(usernameInput).length !== 1) return false;
      const fieldContext = [input.name, input.id, input.placeholder, input.getAttribute("aria-label"),
        ...[...(input.labels ?? [])].map(label => label.innerText)].filter(Boolean).join(" ");
      const formContext = [form.getAttribute("aria-label"), form.getAttribute("action"), ...fields
        .filter(field => field instanceof HTMLButtonElement || ["submit", "image"].includes(field.type))
        .map(field => `${field.innerText} ${field.getAttribute("aria-label") ?? ""}`)].join(" ");
      return (loginText.test(pageContext) || loginText.test(formContext))
        && (autocomplete.includes("email") || identifier.test(fieldContext));
    });
    return candidates.length === 1 ? candidates[0] : null;
  }

  const codeInputs = passwords.length ? [] : inputs.filter(otpInput);
  const codeInput = codeInputs.length === 1 && sameOriginForm(codeInputs[0]) ? codeInputs[0] : null;
  const firstStep = passwords.length || codeInputs.length ? null : firstStepUsername();
  const fillMode = forFill && sameOriginForm(forFill) ? "password" : codeInput ? "code" : firstStep ? "username" : null;
  if (operation === "inspect") {
    return {
      url: location.href,
      origin: location.origin,
      canFill: fillMode !== null,
      canFillUsername: fillMode === "password" && Boolean(usernameFor(forFill)),
      fillMode,
      canSave: Boolean(forSave && sameOriginForm(forSave)),
    };
  }

  function fillInputs(entries) {
    if (entries.some(([input]) => !input.isConnected || !visible(input))) return null;
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    for (const [input, value] of entries) setValue.call(input, value);
    // Set both before dispatching events, which may synchronously rerender the form.
    for (const [input] of entries) {
      if (!input.isConnected) continue;
      input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
    }
    return true;
  }

  if (operation === "fill-code") {
    if (fillMode !== "code" || typeof values?.code !== "string" || !/^\d{6,8}$/.test(values.code)) return null;
    if (codeInput.maxLength >= 0 && codeInput.maxLength < values.code.length) return null;
    return fillInputs([[codeInput, values.code]]);
  }
  if (operation === "capture-username" || operation === "submitted-username") {
    return fillMode === "username" && (operation === "capture-username" || firstStep.form === values)
      ? { username: firstStep.value, password: "" } : null;
  }
  if (operation === "fill-username") {
    return fillMode === "username" && values?.username ? fillInputs([[firstStep, values.username]]) : null;
  }
  if (operation === "fill-manual") {
    if (fillMode !== values.fillMode) return null;
    const username = fillMode === "username" ? firstStep : fillMode === "password" ? usernameFor(forFill) : null;
    const password = fillMode === "password" ? forFill : null;
    if ((values.username && !username) || (values.password && !password)) return null;
    const entries = [];
    if (values.username) entries.push([username, values.username]);
    if (values.password) entries.push([password, values.password]);
    return entries.length ? fillInputs(entries) : null;
  }
  if (!["capture", "submitted-password", "fill"].includes(operation)) return null;
  if (operation !== "capture" && fillMode !== "password") return null;

  const password = operation === "capture" ? forSave : forFill;
  if (!password || !sameOriginForm(password)) return null;
  if (operation === "submitted-password" && password.form !== values) return null;
  const username = usernameFor(password);

  if (operation !== "fill") {
    return { username: username?.value ?? "", password: password.value };
  }

  const entries = [[password, values.password]];
  if (username && values.username) entries.unshift([username, values.username]);
  return fillInputs(entries);
}

globalThis.sifraLoginForm = loginForm;
