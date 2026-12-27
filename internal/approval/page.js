"use strict";
// Tool arguments are attacker-controlled. They are only ever written through
// textContent, never as HTML.
const token = location.hash.slice(1);
const list = document.getElementById("list");
const status = document.getElementById("status");
const cards = new Map();
let skew = 0;

const api = (path, options = {}) =>
  fetch(path, { ...options, headers: { "X-Holdpoint-Token": token, "Content-Type": "application/json" } });

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function card(req) {
  const root = el("article");
  const left = el("span", "left");
  const buttons = [["approve", "批准", true], ["deny", "拒绝", false]].map(([cls, label, approve]) => {
    const b = el("button", cls, label);
    b.onclick = async () => {
      buttons.forEach((x) => (x.disabled = true));
      try {
        const res = await api("/api/resolve", { method: "POST", body: JSON.stringify({ id: req.id, approve }) });
        if (!res.ok) left.textContent = "未生效：请求已超时、取消或处理过";
      } catch {
        left.textContent = "未生效：连接已断开";
      }
    };
    return b;
  });
  const row = el("div", "row");
  row.append(...buttons, left);
  root.append(
    el("h2", "", req.tool),
    el("p", "meta", `规则 ${req.rule}` + (req.reason ? ` · ${req.reason}` : "")),
    el("pre", "", req.args),
    row
  );
  return { root, left, buttons, deadline: Date.parse(req.deadline) };
}

async function tick() {
  try {
    const res = await api("/api/pending");
    if (res.status === 401) {
      status.textContent = "链接里的令牌无效，请使用 holdpoint 启动时打印的完整地址。";
      return;
    }
    const data = await res.json();
    skew = Date.parse(data.now) - Date.now();
    const ids = new Set(data.pending.map((r) => r.id));
    for (const [id, c] of cards) if (!ids.has(id)) { c.root.remove(); cards.delete(id); }
    for (const r of data.pending) if (!cards.has(r.id)) { const c = card(r); cards.set(r.id, c); list.append(c.root); }
    status.textContent = cards.size ? `${cards.size} 个操作在等你，超时自动拒绝。` : "现在没有需要处理的操作。";
    document.title = (cards.size ? `(${cards.size}) ` : "") + "holdpoint 审批";
    for (const c of cards.values())
      if (!c.buttons[0].disabled) c.left.textContent = `剩余 ${Math.max(0, Math.ceil((c.deadline - Date.now() - skew) / 1000))} 秒`;
  } catch {
    status.textContent = "连接已断开，holdpoint 可能已退出。";
  }
  setTimeout(tick, 1000);
}
tick();
