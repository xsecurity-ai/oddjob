/// <reference types="vite/client" />

// Injected by vite.config.ts `define` at build time: the version this UI
// bundle was built from. See resolveUiVersion() there and the Health card,
// which shows it beside the server's version to reveal a stale bundle.
declare const __UI_VERSION__: string
