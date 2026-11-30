function mountBashEditor(script, { example, copyLabel, rows = 7, enabled = true, maxBytes = 64 * 1024 }) {
  const editor = document.getElementById("bash-editor-template").content.firstElementChild.cloneNode(true);
  const fileInput = editor.querySelector("[data-bash-editor-file]");
  const numbers = editor.querySelector(".cw-bash-numbers");
  const copy = editor.querySelector("[data-copy-bash]");
  const feedback = editor.querySelector("[data-bash-editor-feedback]");
  const plainText = { placeholder: script.placeholder, rows: script.rows, wrap: script.wrap };
  let fileRevision = 0;
  copy.setAttribute("aria-label", copyLabel);

  function refresh() {
    fileRevision++;
    numbers.textContent = (script.value || example).split("\n").map((_, index) => index + 1).join("\n");
    numbers.scrollTop = script.scrollTop;
    copy.disabled = !script.value;
    feedback.textContent = "";
  }

  function setEnabled(active) {
    if (editor.contains(script) === active) return;
    if (active) {
      script.before(editor);
      editor.querySelector(".cw-bash-rows").append(script);
      script.classList.add("cw-bash-input");
      Object.assign(script, { placeholder: example, rows, wrap: "off" });
      refresh();
    } else {
      fileRevision++;
      editor.replaceWith(script);
      script.classList.remove("cw-bash-input");
      Object.assign(script, plainText);
    }
  }

  script.addEventListener("input", refresh);
  script.addEventListener("codewire:bash-script-loaded", refresh);
  script.addEventListener("scroll", () => { numbers.scrollTop = script.scrollTop; });
  editor.querySelector("[data-choose-bash-file]").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", async () => {
    const [file] = fileInput.files;
    if (!file) return;
    fileInput.value = "";
    const revision = ++fileRevision;
    if (file.size > maxBytes) {
      feedback.textContent = `Choose a file up to ${maxBytes / 1024} KB.`;
      return;
    }
    try {
      const content = await file.text();
      if (revision !== fileRevision) return;
      script.value = content;
      script.dispatchEvent(new Event("input", { bubbles: true }));
      feedback.textContent = "Script loaded.";
    } catch {
      if (revision === fileRevision) feedback.textContent = "The script could not be read.";
    }
  });
  copy.addEventListener("click", async () => {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(script.value);
      } else {
        script.select();
        const copied = document.execCommand("copy");
        copy.focus({ preventScroll: true });
        if (!copied) throw new Error("Clipboard unavailable");
      }
      feedback.textContent = "Copied.";
    } catch {
      feedback.textContent = "Copy unavailable. Select the script to copy it manually.";
    }
  });
  setEnabled(enabled);
  return { setEnabled, refresh };
}
