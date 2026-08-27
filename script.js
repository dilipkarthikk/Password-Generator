/**
 * Vaultkey — Password Generator
 * All generation happens locally in the browser. Nothing is sent to a
 * server, stored, or logged.
 */

(() => {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* Character sets                                                     */
  /* ------------------------------------------------------------------ */
  const CHAR_SETS = {
    uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    lowercase: "abcdefghijklmnopqrstuvwxyz",
    numbers: "0123456789",
    symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?",
  };

  /* ------------------------------------------------------------------ */
  /* DOM references                                                     */
  /* ------------------------------------------------------------------ */
  const els = {
    output: document.getElementById("password-output"),
    readout: document.querySelector(".readout"),
    copyBtn: document.getElementById("copy-btn"),
    copyToast: document.getElementById("copy-toast"),

    lengthSlider: document.getElementById("length-slider"),
    lengthNumber: document.getElementById("length-number"),

    optUppercase: document.getElementById("opt-uppercase"),
    optLowercase: document.getElementById("opt-lowercase"),
    optNumbers: document.getElementById("opt-numbers"),
    optSymbols: document.getElementById("opt-symbols"),
    optionsHint: document.getElementById("options-hint"),

    generateBtn: document.getElementById("generate-btn"),

    strengthFill: document.getElementById("strength-fill"),
    strengthLabel: document.getElementById("strength-label"),
    strengthMessage: document.getElementById("strength-message"),
  };

  const optionCheckboxes = [
    els.optUppercase,
    els.optLowercase,
    els.optNumbers,
    els.optSymbols,
  ];

  const LENGTH_MIN = 6;
  const LENGTH_MAX = 64;

  let copyToastTimer = null;
  let copyStateTimer = null;
  let hintTimer = null;

  /* ------------------------------------------------------------------ */
  /* Secure random helpers                                              */
  /* ------------------------------------------------------------------ */

  /**
   * Returns a cryptographically secure random integer in [0, max).
   * Uses rejection sampling against crypto.getRandomValues so the
   * result is unbiased (a plain modulo would skew low values slightly
   * more often depending on max).
   */
  function secureRandomInt(max) {
    if (max <= 0) return 0;
    const range = 256;
    const limit = range - (range % max);
    const bytes = new Uint8Array(1);
    let value;
    do {
      crypto.getRandomValues(bytes);
      value = bytes[0];
    } while (value >= limit);
    return value % max;
  }

  /** Picks one random character from a string using secure randomness. */
  function secureRandomChar(str) {
    return str[secureRandomInt(str.length)];
  }

  /**
   * Shuffles an array in place using the Fisher–Yates algorithm driven
   * by crypto.getRandomValues, so the final character order is not
   * predictable.
   */
  function secureShuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }

  /* ------------------------------------------------------------------ */
  /* Options                                                            */
  /* ------------------------------------------------------------------ */

  /** Reads which character types are currently enabled. */
  function getEnabledSets() {
    const enabled = [];
    if (els.optUppercase.checked) enabled.push(CHAR_SETS.uppercase);
    if (els.optLowercase.checked) enabled.push(CHAR_SETS.lowercase);
    if (els.optNumbers.checked) enabled.push(CHAR_SETS.numbers);
    if (els.optSymbols.checked) enabled.push(CHAR_SETS.symbols);
    return enabled;
  }

  /** Prevents the user from switching off every character type. */
  function enforceAtLeastOneOption(changedCheckbox) {
    const checkedCount = optionCheckboxes.filter((cb) => cb.checked).length;
    if (checkedCount === 0) {
      changedCheckbox.checked = true;
      showOptionsHint("At least one character type must stay selected.");
    }
  }

  function showOptionsHint(message) {
    els.optionsHint.textContent = message;
    els.optionsHint.classList.add("visible");
    clearTimeout(hintTimer);
    hintTimer = setTimeout(() => {
      els.optionsHint.classList.remove("visible");
    }, 2200);
  }

  /* ------------------------------------------------------------------ */
  /* Password generation                                                */
  /* ------------------------------------------------------------------ */

  /**
   * Builds a random password that respects the selected character
   * types and guarantees at least one character from each selected
   * type is present (for short lengths this is capped sensibly).
   */
  function generatePassword() {
    const length = getCurrentLength();
    const enabledSets = getEnabledSets();

    if (enabledSets.length === 0) {
      return "";
    }

    const passwordChars = [];

    // Guarantee representation from every selected character set,
    // up to the total requested length.
    for (const set of enabledSets) {
      if (passwordChars.length >= length) break;
      passwordChars.push(secureRandomChar(set));
    }

    // Fill the remaining length from the combined pool of all
    // selected character sets.
    const combinedPool = enabledSets.join("");
    while (passwordChars.length < length) {
      passwordChars.push(secureRandomChar(combinedPool));
    }

    return secureShuffle(passwordChars).join("");
  }

  function getCurrentLength() {
    let value = parseInt(els.lengthSlider.value, 10);
    if (Number.isNaN(value)) value = 16;
    return Math.min(LENGTH_MAX, Math.max(LENGTH_MIN, value));
  }

  /** Regenerates the password and refreshes all dependent UI. */
  function refreshPassword({ animateButton = false } = {}) {
    const password = generatePassword();
    els.output.value = password;
    updateStrength(password);

    if (animateButton) {
      els.generateBtn.classList.remove("spin");
      // Force reflow so the animation can be re-triggered on repeat clicks.
      void els.generateBtn.offsetWidth;
      els.generateBtn.classList.add("spin");
    }
  }

  /* ------------------------------------------------------------------ */
  /* Strength calculation                                               */
  /* ------------------------------------------------------------------ */

  /**
   * Scores password strength using length and character-variety
   * heuristics, then maps the score to a weak / medium / strong tier
   * with a short, human-readable message.
   */
  function calculateStrength(password) {
    if (!password) {
      return { tier: "weak", score: 0, message: "No password generated yet" };
    }

    const length = password.length;
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasNumber = /[0-9]/.test(password);
    const hasSymbol = /[^A-Za-z0-9]/.test(password);
    const varietyCount = [hasUpper, hasLower, hasNumber, hasSymbol].filter(Boolean).length;

    let score = 0;

    // Length contributes the most to real-world crack resistance.
    if (length >= 8) score += 1;
    if (length >= 12) score += 1;
    if (length >= 16) score += 1;
    if (length >= 24) score += 1;

    // Character variety adds to the pool size the attacker must search.
    score += Math.max(0, varietyCount - 1);

    if (length < 8) {
      return { tier: "weak", score, message: "Too short" };
    }
    if (score <= 2) {
      return { tier: "weak", score, message: "Could be stronger" };
    }
    if (score <= 4) {
      return { tier: "medium", score, message: "Good password" };
    }
    return { tier: "strong", score, message: "Excellent password" };
  }

  /** Updates the strength bar, label, message, and readout glow color. */
  function updateStrength(password) {
    const { tier, score, message } = calculateStrength(password);

    const maxScore = 7; // 4 length points + up to 3 variety points
    const percent = password ? Math.min(100, Math.max(8, (score / maxScore) * 100)) : 0;

    els.strengthFill.style.width = `${percent}%`;
    els.strengthMessage.textContent = message;
    els.readout.setAttribute("data-strength", tier);

    const tierLabels = { weak: "Weak", medium: "Medium", strong: "Strong" };
    const tierColors = {
      weak: "var(--state-weak)",
      medium: "var(--state-medium)",
      strong: "var(--state-strong)",
    };

    els.strengthLabel.textContent = tierLabels[tier];
    els.strengthLabel.style.color = tierColors[tier];
    els.strengthFill.style.backgroundColor = tierColors[tier];
  }

  /* ------------------------------------------------------------------ */
  /* Length slider <-> number sync                                     */
  /* ------------------------------------------------------------------ */

  function updateSliderFillVar() {
    const min = Number(els.lengthSlider.min);
    const max = Number(els.lengthSlider.max);
    const val = Number(els.lengthSlider.value);
    const percent = ((val - min) / (max - min)) * 100;
    els.lengthSlider.style.setProperty("--fill", `${percent}%`);
  }

  function setLength(value, { fromSlider }) {
    const clamped = Math.min(LENGTH_MAX, Math.max(LENGTH_MIN, value));
    els.lengthSlider.value = clamped;
    els.lengthNumber.value = clamped;
    updateSliderFillVar();
    if (!fromSlider) {
      // no-op, kept for clarity/extensibility
    }
    refreshPassword();
  }

  /* ------------------------------------------------------------------ */
  /* Copy to clipboard                                                  */
  /* ------------------------------------------------------------------ */

  async function copyPassword() {
    const password = els.output.value;
    if (!password) return;

    try {
      await navigator.clipboard.writeText(password);
    } catch (err) {
      // Fallback for browsers/environments without Clipboard API access.
      els.output.select();
      document.execCommand("copy");
    }

    els.copyBtn.classList.add("copied");
    els.copyBtn.setAttribute("aria-label", "Password copied");
    els.copyToast.classList.add("visible");

    clearTimeout(copyStateTimer);
    clearTimeout(copyToastTimer);

    copyStateTimer = setTimeout(() => {
      els.copyBtn.classList.remove("copied");
      els.copyBtn.setAttribute("aria-label", "Copy password to clipboard");
    }, 1600);

    copyToastTimer = setTimeout(() => {
      els.copyToast.classList.remove("visible");
    }, 1800);
  }

  /* ------------------------------------------------------------------ */
  /* Event wiring                                                       */
  /* ------------------------------------------------------------------ */

  els.lengthSlider.addEventListener("input", () => {
    setLength(Number(els.lengthSlider.value), { fromSlider: true });
  });

  els.lengthNumber.addEventListener("input", () => {
    const raw = els.lengthNumber.value;
    if (raw === "") return; // let the user clear the field while typing
    setLength(Number(raw), { fromSlider: false });
  });

  els.lengthNumber.addEventListener("blur", () => {
    if (els.lengthNumber.value === "") {
      setLength(16, { fromSlider: false });
    }
  });

  optionCheckboxes.forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      enforceAtLeastOneOption(checkbox);
      refreshPassword();
    });
  });

  els.generateBtn.addEventListener("click", () => {
    refreshPassword({ animateButton: true });
  });

  els.copyBtn.addEventListener("click", copyPassword);

  /* ------------------------------------------------------------------ */
  /* Init                                                                */
  /* ------------------------------------------------------------------ */

  function init() {
    updateSliderFillVar();
    refreshPassword();
  }

  init();
})();