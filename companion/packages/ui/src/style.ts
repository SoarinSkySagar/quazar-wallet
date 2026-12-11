// Quazar companion styles. The app is drawn as an extension of the device: the same white
// QUAZAR bar, a black LCD with seven-segment digits, green for approve and red for reject,
// set in a light aluminium chassis rather than another dark crypto dashboard.
import { FONTS } from "./fonts";

export const CSS = `
${FONTS}
html, body { margin: 0; background: #e3e6ea; }
.qz {
  --chassis: #e3e6ea;
  --shell: #f3f4f6;
  --paper: #ffffff;
  --ink: #1b1e22;
  --muted: #66707c;
  --line: #d3d8de;
  --line-strong: #b9c0c8;
  --lcd: #000000;
  --lcd-ink: #eceef1;
  --lcd-muted: #868c96;
  --lcd-ghost: #16191d;
  --go: #138a4a;
  --go-bg: #e3f4ea;
  --go-lcd: #2ee07a;
  --stop: #d23a3f;
  --stop-bg: #fbe7e7;
  --stop-lcd: #ff4a4a;
  --warn: #9a6400;
  --warn-bg: #fdf1d8;
  --addr2: #5b6bb3;
  --sans: "Barlow", system-ui, sans-serif;
  --mono: "IBM Plex Mono", ui-monospace, monospace;

  font-family: var(--sans);
  font-size: 15px;
  line-height: 1.45;
  color: var(--ink);
  background: var(--chassis);
  box-sizing: border-box;
  -webkit-font-smoothing: antialiased;
}
.qz *, .qz *::before, .qz *::after { box-sizing: inherit; }
.qz :focus-visible { outline: 2px solid #3d6cf0; outline-offset: 2px; }
.qz button, .qz input, .qz textarea, .qz select { font: inherit; }
.qz input, .qz textarea, .qz select { color: var(--ink); }
.qz a { color: inherit; }

/* ---------------------------------------------------------------- shells */
.qz-web { min-height: 100vh; }
.qz-popup { width: 360px; min-height: 600px; display: flex; flex-direction: column; }
.qz-popup.qz-window { width: 100%; min-height: 100vh; }

.qz-bar {
  background: #fff;
  border-bottom: 1px solid var(--line);
  display: flex; align-items: center; gap: 12px;
  height: 52px; padding: 0 20px;
}
.qz-popup .qz-bar { height: 44px; padding: 0 14px; }
.qz-mark { font-weight: 700; font-size: 19px; letter-spacing: 0.14em; }
.qz-popup .qz-mark { font-size: 16px; }
.qz-bar-right { margin-left: auto; display: flex; align-items: center; gap: 14px; font-size: 13.5px; color: var(--muted); }
.qz-led { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; }
.qz-led::before {
  content: ""; width: 8px; height: 8px; border-radius: 50%;
  background: var(--line-strong);
}
.qz-led.on::before { background: var(--go-lcd); box-shadow: 0 0 0 3px rgba(46, 224, 122, 0.18); }
.qz-led.off::before { background: var(--stop-lcd); box-shadow: 0 0 0 3px rgba(255, 74, 74, 0.16); }
.qz-iconbtn {
  border: 1px solid var(--line); background: var(--shell); border-radius: 8px;
  width: 30px; height: 30px; cursor: pointer; display: grid; place-items: center; color: var(--muted);
}
.qz-iconbtn:hover { color: var(--ink); border-color: var(--line-strong); }

.qz-layout { max-width: 560px; margin: 0 auto; padding: 24px 16px 64px; display: flex; flex-direction: column; gap: 16px; }
.qz-popup .qz-layout { display: flex; flex-direction: column; gap: 0; padding: 0; max-width: none; flex: 1; }

/* ---------------------------------------------------------------- the device panel */
.qz-device {
  background: var(--shell);
  border: 1px solid var(--line);
  border-radius: 22px;
  padding: 16px;
  display: flex; flex-direction: column; gap: 14px;
}
.qz-popup .qz-device { border-radius: 0; border-width: 0 0 1px; padding: 12px 14px 12px; gap: 10px; }
.qz-lcd {
  background: var(--lcd); color: var(--lcd-ink);
  border-radius: 10px; padding: 14px 16px 12px;
  box-shadow: inset 0 0 0 1px #000, 0 0 0 4px #2a2e34;
}
.qz-popup .qz-lcd { padding: 10px 12px; border-radius: 8px; box-shadow: inset 0 0 0 1px #000, 0 0 0 3px #2a2e34; }
.qz-lcd-label { display: flex; justify-content: space-between; font-size: 13px; color: var(--lcd-muted); }
.qz-lcd-value { display: flex; align-items: flex-end; gap: 10px; margin: 10px 0 8px; min-height: 44px; }
.qz-popup .qz-lcd-value { margin: 6px 0 6px; min-height: 36px; }
.qz-lcd-unit { font-weight: 700; font-size: 18px; color: var(--lcd-muted); letter-spacing: 0.06em; line-height: 1; padding-bottom: 2px; }
.qz-lcd-foot { display: flex; justify-content: space-between; gap: 8px; font-size: 13px; color: var(--lcd-muted); }
.qz-lcd-foot b { color: var(--lcd-ink); font-weight: 500; }
.qz-lcd-error { color: var(--stop-lcd); font-size: 13.5px; margin-top: 6px; }

/* first launch */
.qz-welcome { max-width: 560px; margin: 0 auto; padding: 48px 24px 64px; display: flex; flex-direction: column; gap: 18px; }
.qz-popup .qz-welcome { padding: 18px 16px; gap: 14px; }
.qz-welcome .qz-lede { margin: 0; }
.qz-welcome-lcd { margin-bottom: 10px; }
.qz-steps { margin: 0; padding-left: 22px; display: flex; flex-direction: column; gap: 8px; }
.qz-steps code { font-family: var(--mono); font-size: 13px; background: var(--paper); border: 1px solid var(--line); border-radius: 6px; padding: 1px 6px; }

/* sponsorship */
.qz-check { display: flex; gap: 10px; align-items: flex-start; cursor: pointer; }
.qz-check input { width: 18px; height: 18px; margin-top: 2px; accent-color: #000; flex: none; }
.qz-check span { display: flex; flex-direction: column; gap: 2px; }
.qz-check em { font-style: normal; font-size: 13px; color: var(--muted); }
.qz-sponsor-box { display: flex; flex-direction: column; gap: 10px; border: 1px solid var(--line); border-radius: 12px; padding: 12px; background: var(--shell); }

/* key notice */
.qz-notice { border-radius: 10px; padding: 10px 12px; font-size: 13.5px; line-height: 1.45; }
.qz-notice.warn { background: var(--warn-bg); color: #5c3c00; border: 1px solid #f0d08a; }
.qz-notice.bad { background: var(--stop-bg); color: #7a1d20; border: 1px solid #f2b8ba; }

/* account switcher */
.qz-accounts { position: relative; }
.qz-account-btn {
  width: 100%; display: flex; align-items: baseline; gap: 10px; cursor: pointer;
  background: var(--paper); border: 1px solid var(--line); border-radius: 10px; padding: 9px 12px; text-align: left;
}
.qz-account-btn:hover { border-color: var(--line-strong); }
.qz-account-name { font-weight: 600; font-size: 16px; }
.qz-caret { margin-left: auto; color: var(--muted); }
.qz-account-menu {
  position: absolute; z-index: 10; left: 0; right: 0; top: calc(100% + 6px);
  background: var(--paper); border: 1px solid var(--line-strong); border-radius: 12px; padding: 6px;
  box-shadow: 0 10px 30px rgba(20, 24, 30, 0.16); display: flex; flex-direction: column;
}
.qz-account-row { display: flex; align-items: stretch; gap: 4px; }
.qz-account-opt {
  display: flex; align-items: baseline; gap: 10px; border: 0; background: transparent; cursor: pointer;
  padding: 9px 10px; border-radius: 8px; text-align: left; flex: 1; min-width: 0;
}
.qz-account-copy { width: 38px; height: auto; flex: none; border-radius: 8px; }
.qz-account-copy:hover { background: var(--shell); border-color: var(--line-strong); }
.qz-account-opt:hover { background: var(--shell); }
.qz-account-opt[aria-selected="true"] { background: var(--shell); box-shadow: inset 3px 0 0 #000; }
.qz-account-add {
  margin-top: 4px; border: 1px dashed var(--line-strong); background: transparent; cursor: pointer;
  border-radius: 8px; padding: 9px 10px; font-weight: 600; text-align: left;
}
.qz-account-add:hover:not(:disabled) { background: var(--shell); }
.qz-account-add:disabled { color: var(--muted); cursor: default; }
.qz-account-note { font-size: 12.5px; color: var(--muted); padding: 6px 10px 2px; }

.qz-address { display: flex; align-items: flex-start; gap: 10px; }
.qz-address .qz-iconbtn { flex: none; }
.qz-address code { flex: 1; font-family: var(--mono); font-size: 13.5px; line-height: 1.5; word-spacing: 0.2em; }
.qz-popup .qz-address code { font-size: 12.5px; }
.qz-hex-alt { color: var(--addr2); }
.qz-device-actions { display: flex; flex-wrap: wrap; gap: 8px; }

/* ---------------------------------------------------------------- navigation */
.qz-nav { display: flex; border-bottom: 1px solid var(--line); margin-top: 4px; }
.qz-nav button {
  flex: 1; text-align: center; border: 0; background: transparent; cursor: pointer;
  padding: 10px 4px 9px; font-size: 16px; font-weight: 500; color: var(--muted);
  border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.qz-nav button:hover { color: var(--ink); }
.qz-nav button[aria-current="page"] { color: var(--ink); border-bottom-color: var(--ink); }
.qz-popup .qz-nav { margin: 0; padding: 0 8px; background: var(--shell); }
.qz-popup .qz-nav button { font-size: 14.5px; }

/* Send / Receive / Sponsor, under the balance */
.qz-actions { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
.qz-action {
  display: flex; flex-direction: column; align-items: center; gap: 8px; cursor: pointer;
  padding: 14px 6px 12px; border-radius: 16px; border: 1px solid var(--line-strong); background: var(--paper);
  font-weight: 600; font-size: 15px; color: var(--ink);
}
.qz-popup .qz-action { padding: 10px 2px 9px; border-radius: 12px; font-size: 13.5px; }
.qz-action:hover:not(:disabled) { background: #fff; border-color: #000; }
.qz-action:disabled { opacity: 0.4; cursor: default; }
.qz-action-ico { width: 40px; height: 40px; border-radius: 50%; background: #000; color: #fff; display: grid; place-items: center; }
.qz-popup .qz-action-ico { width: 34px; height: 34px; }
.qz-flowbar { display: flex; align-items: center; gap: 12px; }
.qz-popup .qz-flowbar { padding: 10px 14px 0; }
.qz-flowbar-title { font-weight: 600; font-size: 17px; }
.qz-flowbar-bal { margin-left: auto; }
.qz-tokens { padding-top: 14px; }
.qz-popup .qz-tokens { padding-top: 0; }
.qz-addrow .qz-input { padding: 8px 12px; font-size: 13px; }
.qz-tokenlist { display: flex; flex-direction: column; gap: 2px; margin-top: 10px; }
.qz-token {
  display: grid; grid-template-columns: 28px minmax(0, 1fr) auto; align-items: center; column-gap: 10px;
  width: 100%; min-height: 40px; padding: 5px 10px; border: 0; border-radius: 10px; background: transparent;
  cursor: pointer; text-align: left; color: var(--ink);
}
.qz-token:hover { background: var(--shell); }
.qz-token[aria-pressed="true"] { background: var(--shell); box-shadow: inset 3px 0 0 #000; }
.qz-token-ico { width: 28px; height: 28px; border-radius: 50%; background: var(--shell); border: 1px solid var(--line-strong); display: grid; place-items: center; font-weight: 700; font-size: 13px; }
.qz-token-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 14.5px; }
.qz-token-name b { font-weight: 600; margin-right: 4px; }
.qz-token-bal { font-size: 14px; font-weight: 600; text-align: right; }
.qz-token-acts { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 4px 0 10px; }
.qz-token-found { display: flex; align-items: center; gap: 10px; border: 1px solid var(--line); border-radius: 12px; padding: 8px 10px; background: var(--shell); margin-top: 8px; }
.qz-token-found .qz-token-ico { flex: none; }
.qz-token-problem { display: block; color: var(--stop); font-style: normal; font-size: 13px; margin-top: 6px; }
.qz-seg { display: inline-flex; border: 1px solid var(--line-strong); border-radius: 10px; padding: 3px; background: var(--shell); align-self: flex-start; }
.qz-seg button { border: 0; background: transparent; cursor: pointer; border-radius: 7px; padding: 7px 14px; font-weight: 600; color: var(--muted); }
.qz-seg button[aria-pressed="true"] { background: #000; color: #fff; }
.qz-receive-addr { font-size: 15px; line-height: 1.6; overflow-wrap: anywhere; background: var(--shell); border: 1px solid var(--line); border-radius: 12px; padding: 14px; word-spacing: 0.2em; }

/* ---------------------------------------------------------------- work area */
.qz-main { min-width: 0; }
.qz-popup .qz-main { padding: 14px; flex: 1; }
.qz-section { background: var(--paper); border: 1px solid var(--line); border-radius: 16px; padding: 24px; }
.qz-popup .qz-section { border: 0; border-radius: 0; padding: 0; background: transparent; }
.qz-section + .qz-section { margin-top: 20px; }
.qz-popup .qz-section + .qz-section { margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--line); }
.qz-h1 { font-size: 26px; font-weight: 600; line-height: 1.15; margin: 0 0 4px; letter-spacing: -0.005em; }
.qz-h2 { font-size: 19px; font-weight: 600; margin: 0 0 4px; }
.qz-popup .qz-h1 { font-size: 21px; }
.qz-popup .qz-h2 { font-size: 17px; }
.qz-lede { color: var(--muted); margin: 0 0 20px; max-width: 60ch; }
.qz-popup .qz-lede { margin-bottom: 14px; font-size: 14px; }
.qz-muted { color: var(--muted); }
.qz-small { font-size: 13.5px; }
.qz-mono { font-family: var(--mono); font-size: 0.92em; }
.qz-stack { display: flex; flex-direction: column; gap: 14px; }
.qz-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.qz-grow { flex: 1; min-width: 0; }

.qz-field { display: flex; flex-direction: column; gap: 6px; }
.qz-field > span { font-size: 14px; font-weight: 500; }
.qz-field > em { font-style: normal; font-size: 13px; color: var(--muted); }
.qz-input, .qz-textarea, .qz-select {
  width: 100%; border: 1px solid var(--line-strong); background: var(--paper);
  border-radius: 9px; padding: 10px 12px; font-size: 15px;
}
.qz-input.mono, .qz-textarea { font-family: var(--mono); font-size: 13.5px; }
.qz-textarea { min-height: 76px; resize: vertical; }
.qz-input:focus, .qz-textarea:focus, .qz-select:focus { outline: 2px solid #3d6cf0; outline-offset: -1px; border-color: transparent; }
.qz-input[aria-invalid="true"] { border-color: var(--stop); }
.qz-amount { position: relative; }
.qz-amount .qz-input { font-size: 22px; font-weight: 600; padding-right: 84px; }
.qz-amount::after { content: attr(data-unit); position: absolute; right: 14px; top: 50%; transform: translateY(-50%); font-weight: 700; color: var(--muted); letter-spacing: 0.06em; }
.qz-details summary { cursor: pointer; color: var(--muted); font-size: 14px; }
.qz-details[open] summary { margin-bottom: 8px; }

.qz-btn {
  border: 1px solid #000; background: #000; color: #fff; cursor: pointer;
  border-radius: 10px; padding: 11px 18px; font-weight: 600; font-size: 15px;
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
}
.qz-btn:hover:not(:disabled) { background: #23272d; }
.qz-btn:disabled { opacity: 0.4; cursor: default; }
.qz-btn.ghost { background: var(--paper); color: var(--ink); border-color: var(--line-strong); }
.qz-btn.ghost:hover:not(:disabled) { background: var(--shell); }
.qz-btn.go { background: var(--go); border-color: var(--go); }
.qz-btn.go:hover:not(:disabled) { background: #0f7a40; }
.qz-btn.stop { background: var(--paper); color: var(--stop); border-color: var(--stop); }
.qz-btn.stop:hover:not(:disabled) { background: var(--stop-bg); }
.qz-btn.small { padding: 6px 12px; font-size: 14px; border-radius: 8px; }
.qz-btn.wide { width: 100%; }
.qz-device .qz-btn.ghost { background: transparent; }

/* status strip: an LCD line while the device is involved */
.qz-status { border-radius: 10px; padding: 10px 14px; font-size: 14px; display: flex; gap: 10px; align-items: baseline; }
.qz-status.info { background: var(--lcd); color: var(--lcd-ink); }
.qz-status.info::before { content: ""; width: 8px; height: 8px; flex: none; border-radius: 50%; background: var(--go-lcd); animation: qz-blink 1.1s steps(2, start) infinite; }
.qz-status.ok { background: var(--go-bg); color: var(--go); }
.qz-status.err { background: var(--stop-bg); color: var(--stop); }
@keyframes qz-blink { to { visibility: hidden; } }
.qz-signing { position: fixed; inset: 0; z-index: 100; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 14px; padding: 24px; text-align: center; background: var(--paper); color: var(--ink); }
.qz-signing-title { font-size: 20px; font-weight: 600; }
.qz-signing-text { font-size: 14px; opacity: .75; max-width: 28em; }
.qz-spinner { width: 44px; height: 44px; border-radius: 50%; border: 4px solid var(--line); border-top-color: var(--go); animation: qz-spin .9s linear infinite; }
@keyframes qz-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .qz-spinner { animation-duration: 3s; } }
@media (prefers-reduced-motion: reduce) { .qz-status.info::before { animation: none; } }

/* batched transfers */
.qz-leg { padding-bottom: 14px; border-bottom: 1px solid var(--line); }
.qz-add { align-self: flex-start; display: inline-flex; gap: 8px; align-items: center; }

/* settings menu: one row per thing to open or do */
.qz-menu { display: flex; flex-direction: column; border: 1px solid var(--line); border-radius: 10px; overflow: hidden; background: var(--paper); }
.qz-menu-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; width: 100%; padding: 14px 16px; border: 0; border-top: 1px solid var(--line); background: transparent; color: var(--ink); font: inherit; text-align: left; cursor: pointer; }
.qz-menu-row:first-child { border-top: 0; }
.qz-menu-row:hover:not(:disabled) { background: var(--shell); }
.qz-menu-row:disabled { color: var(--muted); cursor: default; }
.qz-menu-row.danger { color: var(--stop); }
.qz-menu-row:focus-visible { outline: 2px solid var(--go); outline-offset: -2px; }

/* lists */
.qz-list { display: flex; flex-direction: column; }
.qz-li { display: flex; gap: 12px; align-items: center; padding: 12px 0; border-top: 1px solid var(--line); }
.qz-li:first-child { border-top: 0; }
.qz-li-main { flex: 1; min-width: 0; }
.qz-li-title { font-weight: 500; }
.qz-li-meta { display: flex; flex-wrap: wrap; column-gap: 14px; font-size: 13px; color: var(--muted); }
.qz-mark-ok, .qz-mark-bad { width: 22px; height: 22px; border-radius: 6px; display: grid; place-items: center; flex: none; font-size: 13px; font-weight: 700; }
.qz-mark-ok { background: var(--go-bg); color: var(--go); }
.qz-mark-bad { background: var(--stop-bg); color: var(--stop); }
.qz-empty { padding: 28px 0 8px; color: var(--muted); }

.qz-kv { display: grid; grid-template-columns: max-content minmax(0, 1fr); column-gap: 20px; row-gap: 10px; }
.qz-kv > dt { color: var(--muted); }
.qz-kv > dd { margin: 0; overflow-wrap: anywhere; }
.qz-tag { font-size: 12px; font-weight: 600; border-radius: 999px; padding: 1px 8px; background: var(--shell); border: 1px solid var(--line); color: var(--muted); }
.qz-tag.you { background: #000; color: #fff; border-color: #000; }

.qz-pips { display: inline-flex; gap: 4px; vertical-align: middle; }
.qz-pips > i { width: 10px; height: 10px; border-radius: 50%; border: 1.5px solid var(--go); }
.qz-pips > i.on { background: var(--go); }

/* approval window (extension) */
.qz-approve-body { padding: 18px 16px; display: flex; flex-direction: column; gap: 16px; flex: 1; }
.qz-site { font-family: var(--mono); font-size: 13px; background: var(--shell); border: 1px solid var(--line); border-radius: 8px; padding: 6px 10px; overflow-wrap: anywhere; }
.qz-approve-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: auto; }
.qz-quote { border-left: 2px solid var(--line-strong); padding-left: 12px; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 180px; overflow: auto; }
.qz-code { font-family: var(--mono); font-size: 12.5px; white-space: pre-wrap; overflow-wrap: anywhere; background: var(--shell); border-radius: 8px; padding: 10px; max-height: 180px; overflow: auto; margin: 0; }
`;
