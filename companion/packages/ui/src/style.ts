export const CSS = `
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0f1115; color: #e6e8ee; font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }
.qz { display: flex; flex-direction: column; min-height: 100%; }
.qz-popup { width: 380px; min-height: 580px; }
.qz-web { max-width: 880px; margin: 0 auto; padding: 24px 16px; }
.qz-header { display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-bottom: 1px solid #222632; }
.qz-logo { width: 26px; height: 26px; border-radius: 8px; background: linear-gradient(135deg,#7c5cff,#26c6da); display:grid; place-items:center; font-weight:800; color:#0f1115; }
.qz-title { font-weight: 700; letter-spacing: .3px; }
.qz-chip { margin-left: auto; font-size: 12px; padding: 3px 8px; border-radius: 999px; background: #1b1f2a; color: #9aa3b5; border: 1px solid #2a2f3d; }
.qz-dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; background:#c94b4b; }
.qz-dot.ok { background:#3cbf74; }
.qz-tabs { display: flex; gap: 2px; padding: 6px 8px; border-bottom: 1px solid #222632; overflow-x: auto; }
.qz-tab { background: none; border: 0; color: #9aa3b5; padding: 8px 10px; border-radius: 8px; cursor: pointer; font: inherit; white-space: nowrap; }
.qz-tab.on { color: #e6e8ee; background: #1b1f2a; }
.qz-body { padding: 16px; display: flex; flex-direction: column; gap: 14px; }
.qz-card { background: #151924; border: 1px solid #222632; border-radius: 14px; padding: 14px; display:flex; flex-direction:column; gap:10px; }
.qz-muted { color: #8a93a6; font-size: 12px; }
.qz-big { font-size: 28px; font-weight: 700; }
.qz-addr { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; color:#c9cfdc; }
.qz-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.qz-row > .grow { flex: 1; }
.qz-btn { background: #7c5cff; color: #fff; border: 0; border-radius: 10px; padding: 9px 14px; font: inherit; font-weight: 600; cursor: pointer; }
.qz-btn:disabled { opacity: .5; cursor: default; }
.qz-btn.ghost { background: #1b1f2a; color: #e6e8ee; border: 1px solid #2a2f3d; }
.qz-btn.danger { background: #c94b4b; }
.qz-btn.ok { background: #2e9b5f; }
.qz-btn.small { padding: 5px 10px; font-size: 12px; }
.qz-input, .qz-textarea, .qz-select { width: 100%; background: #0f1115; color: #e6e8ee; border: 1px solid #2a2f3d; border-radius: 10px; padding: 9px 10px; font: inherit; }
.qz-textarea { min-height: 70px; font-family: ui-monospace, monospace; font-size: 12px; }
.qz-label { font-size: 12px; color: #9aa3b5; margin-bottom: 4px; display:block; }
.qz-status { border-radius: 10px; padding: 10px 12px; font-size: 13px; background:#1b2233; border:1px solid #2b3550; }
.qz-status.err { background:#2a1717; border-color:#5a2a2a; color:#ffb4b4; }
.qz-status.ok { background:#142a1e; border-color:#24563a; color:#a9f0c6; }
.qz-list { display:flex; flex-direction:column; gap:8px; }
.qz-item { display:flex; gap:10px; align-items:center; padding:10px; border-radius:10px; background:#11141c; border:1px solid #1f2430; }
.qz-pill { font-size: 11px; padding: 2px 7px; border-radius: 999px; background:#232838; color:#aab3c7; }
.qz-pill.ok { background:#163323; color:#8be0b0; }
.qz-pill.bad { background:#3a1b1b; color:#ffaaaa; }
.qz-kv { display:grid; grid-template-columns: 110px 1fr; gap: 6px 10px; font-size: 13px; }
.qz-kv > :nth-child(odd) { color:#8a93a6; }
a { color: #8fb4ff; }
.qz-pq { font-size: 11px; color:#26c6da; }
`;
