import { decodeAddress } from "./decoder.js";

const input = document.getElementById("addr");
const results = document.getElementById("results");

const FORMAT_LABELS = {
  "btc-base58check": "Bitcoin · Base58Check",
  "eth-address":     "Ethereum · 0x hex",
  "bech32":          "Bitcoin · Bech32 / Bech32m",
};

const FIELD_ORDER = {
  "btc-base58check": [
    ["network", "Network"],
    ["type", "Type"],
    ["expected_prefix", "Expected prefix"],
    ["version_byte", "Version byte"],
    ["payload_hex", "Payload (hash160)"],
    ["payload_bytes", "Payload bytes"],
    ["checksum_hex", "Embedded checksum"],
    ["expected_checksum_hex", "Computed checksum"],
    ["decoded_bytes", "Total decoded bytes"],
  ],
  "eth-address": [
    ["case", "Case"],
    ["payload_hex", "Address bytes (lowercase)"],
    ["eip55_checksum", "EIP-55 checksum form"],
    ["eip55_status", "EIP-55 status"],
  ],
  "bech32": [
    ["network", "Network"],
    ["type", "Type"],
    ["hrp", "HRP"],
    ["variant", "Variant"],
    ["witness_version", "Witness version"],
    ["program_hex", "Witness program"],
    ["program_bytes", "Program bytes"],
    ["error", "Error"],
  ],
};

function el(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of [].concat(children)) {
    if (c == null) continue;
    e.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

function renderResult(r) {
  const card = el("div", { class: "result" + (r.valid ? "" : " invalid") });
  const hdr = el("div", { class: "result-header" });
  hdr.appendChild(el("span", { class: "result-format" }, FORMAT_LABELS[r.format] || r.format));

  const isNoChecksum = r.format === "eth-address" && /no checksum/.test(r.eip55_status || "");
  const badgeClass = !r.valid ? "bad" : isNoChecksum ? "note" : "ok";
  const badgeText = !r.valid ? "✗ invalid" : isNoChecksum ? "⚠ no checksum" : "✓ valid";
  hdr.appendChild(el("span", { class: "badge " + badgeClass }, badgeText));
  card.appendChild(hdr);

  const tbl = el("table", { class: "kv" });
  for (const [key, label] of FIELD_ORDER[r.format] || []) {
    const v = r[key];
    if (v === undefined || v === null) continue;
    const tr = el("tr");
    tr.appendChild(el("td", {}, label));
    tr.appendChild(el("td", {}, String(v)));
    tbl.appendChild(tr);
  }
  card.appendChild(tbl);
  return card;
}

async function update() {
  const raw = input.value;
  const items = await decodeAddress(raw);
  results.innerHTML = "";

  if (raw.trim() === "") {
    results.appendChild(el("div", { class: "empty-hint" },
      "Paste an address above, or click an example."));
    return;
  }

  if (items.length === 0) {
    results.appendChild(el("div", { class: "empty-hint no-match" },
      "Doesn't match any known address format."));
    return;
  }

  for (const r of items) results.appendChild(renderResult(r));
}

input.addEventListener("input", update);

document.querySelectorAll(".examples button").forEach((btn) => {
  btn.addEventListener("click", () => {
    input.value = btn.dataset.example;
    update();
  });
});

update();
