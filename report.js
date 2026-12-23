"use strict";
const all = (node, selector) => Array.from(node.querySelectorAll(selector));

function tab(group, name) {
  for (const el of all(group, "[data-tab], [data-panel]")) {
    if (el.closest("[data-group]") !== group) continue;
    if (el.hasAttribute("data-tab")) el.setAttribute("aria-pressed", el.dataset.tab === name);
    else el.classList.toggle("active", el.dataset.panel === name);
  }
}

function certificate(hop, id) {
  for (const node of all(hop, "[data-cert]")) node.setAttribute("aria-pressed", node.dataset.cert === id);
  for (const el of all(hop, "[data-detail]")) el.classList.toggle("selected", el.dataset.detail === id);
  const detail = hop.querySelector(".cert.selected");
  document.querySelector("#notice").textContent = detail.querySelector("h2").textContent;
  if (window.matchMedia("(max-width: 800px)").matches) detail.scrollIntoView({block: "start"});
}

function route(hop, index) {
  for (const el of all(hop, "[data-path]")) el.classList.toggle("selected", el.dataset.path === index);
  const chosen = hop.querySelector(".route.selected");
  if (!chosen.querySelector('[aria-pressed="true"]')) certificate(hop, "1");
}

document.addEventListener("change", event => {
  if (event.target.matches("#interface")) {
    const iface = event.target.value;
    document.querySelector(".run-options span").textContent = iface ? "TCP · " + iface : "TLS records only";
  }
  if (event.target.matches("[name=proof]")) {
    document.querySelector(".run-options span:last-child").textContent = event.target.checked ? "Online CT proofs enabled" : "Local SCT checks";
  }
  if (event.target.matches("[data-direction]")) {
    const value = event.target.value;
    for (const row of all(event.target.closest(".traffic"), "[data-dir]")) row.hidden = !!value && value !== row.dataset.dir;
  }
  const select = event.target.closest(".chain select");
  if (select) route(select.closest("[data-hop]"), select.value);
});

document.addEventListener("input", event => {
  const search = event.target.closest(".extensions input");
  if (!search) return;
  const query = search.value.trim().toLowerCase();
  const box = search.parentElement;
  const rows = all(box, ".ext");
  for (const row of rows) row.hidden = !row.textContent.toLowerCase().includes(query);
  box.querySelector(".no-results").hidden = rows.some(row => !row.hidden);
});

document.addEventListener("click", async event => {
  const button = event.target.closest("button");
  if (!button) return;
  const key = button.dataset;
  const hop = button.closest("[data-hop]");
  if ("settings" in key) {
    const expanded = document.getElementById("options").classList.toggle("open");
    button.setAttribute("aria-expanded", expanded);
  }
  if ("tab" in key) tab(button.closest("[data-group]"), key.tab);
  if ("cert" in key) certificate(hop, key.cert);
  if ("jump" in key) {
    tab(hop.querySelector(".workspace"), "chain");
    const select = hop.querySelector(".chain select");
    select.selectedIndex = select.options.length - 1;
    route(hop, select.value);
    certificate(hop, key.jump);
    hop.querySelector('.route.selected [aria-pressed="true"]').focus({preventScroll: true});
    hop.querySelector(".cert.selected").scrollIntoView({block:"nearest"});
  }
  if ("copy" in key) {
    const label = button.querySelector("span");
    const cert = button.closest(".cert");
    const pem = cert.querySelector("pre");
    try {
      await navigator.clipboard.writeText(pem.textContent);
      label.textContent = "Copied";
    } catch {
      tab(cert.querySelector("[data-group]"), "pem");
      const range = document.createRange();
      range.selectNodeContents(pem);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      label.textContent = "Text selected";
    }
    document.querySelector("#notice").textContent = label.textContent;
    setTimeout(() => {label.textContent = "Copy PEM";}, 2200);
  }
  if ("print" in key) window.print();
});

let closed = [];
window.addEventListener("beforeprint", () => {
  closed = all(document,"details:not([open])");
  for (const el of closed) el.open = true;
});
window.addEventListener("afterprint", () => {
  for (const el of closed) el.open = false;
});
const traceForm = document.querySelector("#trace");
traceForm?.addEventListener("submit", () => {
  const start = traceForm.querySelector(".start");
  start.textContent = "Tracing…";
  start.disabled = true;
});
document.documentElement.classList.add("interactive");
