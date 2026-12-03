(() => {
  "use strict";

  const deviceCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ";
  const invalidPasteMessage = "That doesn't look like an 8-letter code";
  const deviceCodeWrapperEdge = /^[\s*'"`\u2018\u2019\u201c\u201d]+|[\s*'"`\u2018\u2019\u201c\u201d]+$/g;
  const deviceCodeSeparators = /[\s\-\u2010-\u2014\u2212]+/g;
  const deviceCodePattern = /(?<![A-Za-z0-9])(?<![A-Za-z0-9][\-\u2010-\u2014\u2212])([BCDFGHJKLMNPQRSTVWXZ]{4})(?:[\s\-\u2010-\u2014\u2212]+)?([BCDFGHJKLMNPQRSTVWXZ]{4})(?![A-Za-z0-9])(?![\-\u2010-\u2014\u2212][A-Za-z0-9])/gi;

  const deviceCodeCharacter = (value) => {
    if (typeof value !== "string") return null;
    const character = value.toUpperCase();
    return character.length === 1 && deviceCodeAlphabet.includes(character) ? character : null;
  };

  const isDeviceCodeAlphabet = (text) => (
    text.length === 8 && Array.from(text).every((character) => deviceCodeAlphabet.includes(character))
  );

  const normalizeDeviceCode = (value) => {
    if (typeof value !== "string") return null;
    const trimmed = value.replace(deviceCodeWrapperEdge, "").toUpperCase();
    if (!trimmed) return null;

    // Standalone code with any whitespace, hyphen, Unicode dash, or line wrap.
    const compact = trimmed.replace(deviceCodeSeparators, "");
    if (isDeviceCodeAlphabet(compact)) {
      return Array.from(compact);
    }

    // Longer text containing exactly one distinct valid code (e.g. CLI output
    // or a verification URL with ?user_code=).
    const matches = new Set();
    for (const match of value.matchAll(deviceCodePattern)) {
      matches.add((match[1] + match[2]).toUpperCase());
      if (matches.size > 1) return null;
    }
    if (matches.size === 1) {
      const [only] = matches;
      return Array.from(only);
    }
    return null;
  };

  const formatDeviceCode = (values) => {
    if (!Array.isArray(values) || values.length !== 8) return "";
    const left = values.slice(0, 4).join("");
    const right = values.slice(4, 8).join("");
    if (left.length === 4 && right.length > 0) return `${left}-${right}`;
    return `${left}${right}`;
  };

  const attachDeviceCodeField = (field) => {
    const inputs = Array.from(field.querySelectorAll("[data-device-code-slot]"))
      .filter((input) => input instanceof HTMLInputElement);
    if (inputs.length !== 8) return;

    const slotsContainer = field.querySelector("[data-device-code-slots]");
    const help = field.querySelector("[data-device-code-help]") || field.querySelector(".cw-field-help");
    const defaultHelpText = help ? help.textContent : "";

    const showHelpError = (message) => {
      if (!help) return;
      help.textContent = message;
      help.classList.add("cw-field-error");
      help.dataset.deviceCodeError = "true";
    };

    const clearHelpError = () => {
      if (!help) return;
      help.textContent = defaultHelpText;
      help.classList.remove("cw-field-error");
      delete help.dataset.deviceCodeError;
    };

    const acceptedValues = inputs.map((input) => deviceCodeCharacter(input.value) || "");
    const setSlot = (index, value) => {
      inputs[index].value = value;
      acceptedValues[index] = value;
    };
    inputs.forEach((input, index) => { input.value = acceptedValues[index]; });

    // A complete one-time-code autofill must reach the input handler so it can
    // be distributed; ordinary typing is still reduced to one character below.
    inputs[0].removeAttribute("maxlength");

    const focusAt = (index) => {
      const input = inputs[Math.max(0, Math.min(index, inputs.length - 1))];
      input.focus();
      input.select();
    };

    const writeCharacters = (characters, requestedStart) => {
      const start = characters.length === inputs.length ? 0 : requestedStart;
      if (characters.length === inputs.length) {
        inputs.forEach((_, index) => setSlot(index, ""));
      }
      let index = start;
      for (const character of characters) {
        if (index >= inputs.length) break;
        setSlot(index, character);
        index += 1;
      }
      focusAt(index < inputs.length ? index : inputs.length - 1);
    };

    const handlePaste = (event) => {
      if (event.defaultPrevented) return;
      const raw = event.clipboardData?.getData("text/plain")
        || event.clipboardData?.getData("text")
        || "";
      event.preventDefault();
      const characters = normalizeDeviceCode(raw);
      if (characters) {
        writeCharacters(characters, 0);
        clearHelpError();
      } else {
        showHelpError(invalidPasteMessage);
      }
    };

    const handleCopy = (event) => {
      if (event.defaultPrevented) return;
      const code = formatDeviceCode(acceptedValues);
      if (!code || !event.clipboardData) return;
      event.clipboardData.setData("text/plain", code);
      event.preventDefault();
    };

    field.addEventListener("paste", handlePaste);

    if (typeof document !== "undefined" && slotsContainer) {
      document.addEventListener("copy", (event) => {
        if (event.defaultPrevented) return;
        const code = formatDeviceCode(acceptedValues);
        if (!code || !event.clipboardData) return;
        const selection = typeof globalThis.getSelection === "function" ? globalThis.getSelection() : null;
        if (!selection || selection.isCollapsed || selection.rangeCount === 0) return;
        const range = selection.getRangeAt(0);
        if (typeof range.intersectsNode !== "function" || !range.intersectsNode(slotsContainer)) return;
        // Browser selections omit <input> values, so dragging across the slots
        // selects only empty text, whitespace, or the separator hyphen.
        if (/[A-Za-z0-9]/.test(selection.toString())) return;
        event.clipboardData.setData("text/plain", code);
        event.preventDefault();
      });
    }

    inputs.forEach((input, index) => {
      input.addEventListener("input", () => {
        const rawValue = input.value;
        if (rawValue === "") {
          setSlot(index, "");
          clearHelpError();
          return;
        }
        const character = deviceCodeCharacter(rawValue);
        if (character) {
          setSlot(index, "");
          writeCharacters([character], index);
          clearHelpError();
          return;
        }
        const characters = normalizeDeviceCode(rawValue);
        if (characters) {
          writeCharacters(characters, 0);
          clearHelpError();
          return;
        }
        setSlot(index, acceptedValues[index]);
      });

      input.addEventListener("paste", handlePaste);
      input.addEventListener("copy", handleCopy);

      input.addEventListener("keydown", (event) => {
        if (event.key === "-") {
          event.preventDefault();
        } else if (event.key === "Backspace" && input.value === "" && index > 0) {
          event.preventDefault();
          setSlot(index - 1, "");
          clearHelpError();
          focusAt(index - 1);
        } else if (event.key === "ArrowLeft" && index > 0) {
          event.preventDefault();
          focusAt(index - 1);
        } else if (event.key === "ArrowRight" && index < inputs.length - 1) {
          event.preventDefault();
          focusAt(index + 1);
        }
      });

      input.addEventListener("focus", () => input.select());
    });
  };

  globalThis.CodewireDeviceCode = Object.freeze({
    normalizeDeviceCode,
    formatDeviceCode,
    invalidPasteMessage,
    attachDeviceCodeField,
  });

  if (typeof document !== "undefined") {
    document.querySelectorAll("[data-device-code]").forEach(attachDeviceCodeField);
  }
})();
