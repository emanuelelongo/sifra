(() => {
  const api = globalThis.browser ?? chrome;
  const loginForm = globalThis.sifraLoginForm;
  if (!loginForm) return;
  let timer;
  let observer;
  let checking = false;

  function stop() {
    observer?.disconnect();
    observer = undefined;
    clearInterval(timer);
  }

  async function send(type, data) {
    return (await api.runtime.sendMessage({ type, ...data }).catch(() => null))?.data;
  }

  async function check() {
    if (checking) return;
    checking = true;
    try {
      if (loginForm("has-sign-out") && !loginForm("inspect").fillMode) {
        await send("auto-save-success");
        stop();
      } else if (!await send("auto-save-watch")) {
        stop();
      }
    } finally {
      checking = false;
    }
  }

  function watch() {
    if (observer) return;
    observer = new MutationObserver(() => {
      if (loginForm("has-sign-out")) void check();
    });
    observer.observe(document.documentElement, { subtree: true, childList: true, attributes: true,
      attributeFilter: ["hidden", "aria-hidden", "class", "style"] });
    timer = setInterval(check, 8000);
    void check();
  }

  async function submit(form) {
    if (loginForm("has-sign-out")) return;
    const captured = loginForm("submitted-password", null, form) ?? loginForm("submitted-username", null, form);
    if (!captured || (!captured.username && !captured.password)) return;
    if (await send("auto-save-submission", captured)) watch();
  }

  function submitted(event) {
    if (event.isTrusted && event.target instanceof HTMLFormElement) void submit(event.target);
  }

  function clicked(event) {
    if (!event.isTrusted || !(event.target instanceof Element)) return;
    const button = event.target.closest("button, [role=button]");
    if (button && !button.form && !button.closest("form")
      && /^(?:next|continue|sign[ -]?in|log[ -]?in|avanti|continua|accedi)$/i.test((button.getAttribute("aria-label") || button.innerText || "").trim())) {
      void submit(null);
    }
  }

  document.addEventListener("submit", submitted, true);
  document.addEventListener("click", clicked, true);
  api.runtime.onMessage.addListener(message => {
    if (message?.type !== "disable-auto-save") return;
    document.removeEventListener("submit", submitted, true);
    document.removeEventListener("click", clicked, true);
    stop();
  });
  void send("auto-save-watch").then(enabled => { if (enabled) watch(); });
})();
