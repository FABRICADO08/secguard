module.exports = [
  {
    files: ["frontend/js/**/*.js"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "script",
      globals: {
        window: "readonly", document: "readonly", navigator: "readonly", location: "readonly", history: "readonly",
        localStorage: "readonly", sessionStorage: "readonly", fetch: "readonly", Headers: "readonly", Request: "readonly",
        Response: "readonly", URL: "readonly", URLSearchParams: "readonly", AbortController: "readonly", Blob: "readonly",
        File: "readonly", FileReader: "readonly", FormData: "readonly", DOMParser: "readonly", MutationObserver: "readonly",
        ResizeObserver: "readonly", IntersectionObserver: "readonly", Event: "readonly", CustomEvent: "readonly",
        HTMLElement: "readonly", HTMLInputElement: "readonly", HTMLSelectElement: "readonly", HTMLButtonElement: "readonly",
        HTMLFormElement: "readonly", HTMLAnchorElement: "readonly", HTMLTextAreaElement: "readonly", HTMLTableElement: "readonly",
        Element: "readonly", Node: "readonly", SVGElement: "readonly", console: "readonly", setTimeout: "readonly",
        clearTimeout: "readonly", setInterval: "readonly", clearInterval: "readonly", requestAnimationFrame: "readonly",
        cancelAnimationFrame: "readonly", getComputedStyle: "readonly", alert: "readonly", confirm: "readonly", prompt: "readonly",
        crypto: "readonly", atob: "readonly", btoa: "readonly", TextEncoder: "readonly", TextDecoder: "readonly", performance: "readonly",
        CSS: "readonly", structuredClone: "readonly", Intl: "readonly", Date: "readonly", JSON: "readonly", Math: "readonly",
        Promise: "readonly", Map: "readonly", Set: "readonly", WeakMap: "readonly", WeakSet: "readonly", Symbol: "readonly",
        Number: "readonly", String: "readonly", Boolean: "readonly", Array: "readonly", Object: "readonly", RegExp: "readonly",
        Error: "readonly", TypeError: "readonly", RangeError: "readonly", parseInt: "readonly", parseFloat: "readonly",
        isNaN: "readonly", isFinite: "readonly", encodeURI: "readonly", encodeURIComponent: "readonly", decodeURI: "readonly",
        decodeURIComponent: "readonly", undefined: "readonly", NaN: "readonly",
      },
    },
    rules: {
      // Classic browser scripts share declarations across separate files; no-undef cannot resolve those cross-file globals.
      "no-undef": "off", "no-unreachable": "error", "no-dupe-keys": "error",
      "no-constant-condition": ["error", { checkLoops: false }], "no-eval": "error", "no-implied-eval": "error",
      "no-new-func": "error", "no-debugger": "error", "no-redeclare": "error",
    },
  },
];
