"use strict";
// Progressive enhancement only: every page works without this file.
const boxes = [...document.querySelectorAll('input[type=checkbox][name="name"]')];
const all = document.querySelector("[data-all]");
const selected = document.querySelector("[data-selected]");
const bulk = [...document.querySelectorAll("[data-bulk]")];
function count() {
  const n = boxes.filter((b) => b.checked).length;
  if (selected) selected.textContent = n ? `${n} selected` : "";
  bulk.forEach((b) => { b.disabled = !n; });
  if (all) { all.checked = n > 0 && n === boxes.length; all.indeterminate = n > 0 && n < boxes.length; }
  return n;
}
if (all) {
  all.addEventListener("change", () => { boxes.forEach((b) => { b.checked = all.checked; }); count(); });
  boxes.forEach((b) => b.addEventListener("change", count));
  bulk.forEach((b) => b.addEventListener("click", (e) => {
    const n = count();
    if (n > 1 && !confirm(`${b.dataset.bulk} ${n} domains?`)) e.preventDefault();
  }));
  count();
}
document.querySelectorAll("form[data-confirm]").forEach((f) => f.addEventListener("submit", (e) => {
  if (!confirm(f.dataset.confirm)) e.preventDefault();
}));

let tip;
function hide() { if (tip) { tip.remove(); tip = null; } }
document.querySelectorAll(".hour").forEach((g) => {
  const show = () => {
    hide();
    tip = document.createElement("div");
    tip.className = "tip";
    const title = document.createElement("b");
    title.textContent = `${g.dataset.title} UTC`;
    tip.append(title, g.dataset.tip);
    document.body.append(tip);
    const at = g.getBoundingClientRect();
    tip.style.left = `${Math.max(8, Math.min(at.left, innerWidth - tip.offsetWidth - 8))}px`;
    tip.style.top = `${Math.max(8, at.top - tip.offsetHeight - 4)}px`;
  };
  g.addEventListener("pointerenter", show); g.addEventListener("focus", show);
  g.addEventListener("pointerleave", hide); g.addEventListener("blur", hide);
});
