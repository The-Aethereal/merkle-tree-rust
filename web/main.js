// Moves text between the page and the Rust verifier. It makes no decision about
// a receipt itself, and only ever inserts text, never HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const inputs = [$("receipt"), $("log-key"), $("witness-keys")];
const EXAMPLE = {{EXAMPLE}};

const CHECKS = [
  ["format", "The receipt is complete and well formed"],
  ["signature", "The log key you trust signed the checkpoint"],
  ["witness", "Every witness you listed signed it too"],
  ["entry", "This exact entry is in the signed log, at this position"],
];

const PROBLEMS = {
  key: ["Key problem", "One of the public keys below cannot be used."],
  format: ["Not valid", "This is not a complete Counterfoil receipt."],
  signature: ["Not valid", "This does not come from the log you trust."],
  witness: ["Not valid", "A witness you require has not signed this."],
  entry: ["Not valid", "This entry is not in the signed log. The receipt was changed after it was issued."],
};

/** Text if the bytes are readable text, otherwise a hex dump. */
function display(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    text = null;
  }
  // Characters that are invisible or reorder their surroundings could make an
  // entry look like a different one.
  if (text === null || /[^\P{C}\n\t]/u.test(text)) {
    const hex = Array.from(bytes.subarray(0, 4096), (b) => b.toString(16).padStart(2, "0"));
    return ["as hexadecimal", hex.join(" ") + (bytes.length > 4096 ? " …" : "")];
  }
  return ["", text === "" ? "(empty)" : text];
}

function show(state, mark, headline, summary, outcome) {
  $("verdict").className = `ticket ${state}`;
  $("mark").textContent = mark;
  $("headline").textContent = headline;
  $("summary").textContent = summary;

  const hasClaim = Boolean(outcome?.index);
  $("claim").hidden = !hasClaim;
  if (hasClaim) {
    const [note, text] = display(outcome.entry);
    const label = outcome.failed ? "What it claims, which is not proven" : "The entry";
    $("claim-label").textContent = note ? `${label}, ${note}` : label;
    $("entry").textContent = text;
  }

  $("checks").replaceChildren();
  if (!outcome || outcome.failed === "key") return;
  const wantsWitness = $("witness-keys").value.trim() !== "";
  let reached = true;
  for (const [step, label] of CHECKS) {
    const item = document.createElement("li");
    item.textContent = label;
    if (step === "witness" && !wantsWitness) {
      item.className = "skip";
      item.textContent = "No witness keys given, so none were required";
    } else if (step === outcome.failed) {
      item.className = "fail";
      item.append(`: ${outcome.message.replace(/^[^:]*: /, "")}`);
      reached = false;
    } else {
      item.className = reached ? "pass" : "skip";
      if (!reached) item.append(" (not reached)");
    }
    $("checks").append(item);
  }
}

function update() {
  let [receipt, logKey, witnessKeys] = inputs.map((input) => input.value);
  // Copying text often loses the newline at its very end.
  if (receipt && !receipt.endsWith("\n")) receipt += "\n";
  $("tamper").disabled = !/^extra /m.test(receipt);
  if (!receipt.trim()) {
    show("idle", "?", "No receipt yet", "Add a receipt and the log's public key, or load the example.");
    return;
  }
  if (!logKey.trim()) {
    show("idle", "?", "Whom do you trust?", "Add the log's public key. Without it, a receipt proves nothing.");
    return;
  }
  const outcome = wasm_bindgen.check(new TextEncoder().encode(receipt), logKey, witnessKeys);
  if (outcome.failed) {
    const [headline, summary] = PROBLEMS[outcome.failed];
    const detail = outcome.failed === "key" ? ` (${outcome.message})` : "";
    show("bad", "✕", headline, summary + detail, outcome);
  } else {
    const number = (text) => BigInt(text).toLocaleString("en");
    let summary = `Entry ${number(outcome.index)} of ${outcome.origin}, ` +
      `in the signed log of ${number(outcome.size)} entries.`;
    outcome.witnesses.forEach((name, i) => {
      const time = new Date(outcome.witness_times[i] * 1000);
      const when = Number.isNaN(time.getTime()) ? "an unknown time" : time.toISOString().slice(0, 16).replace("T", " ") + " UTC";
      summary += ` Witnessed by ${name} at ${when}.`;
    });
    show("good", "✓", "Genuine", summary, outcome);
  }
  outcome.free();
}

/** Changes one digit or letter of the entry, as a forger would. */
function tamper() {
  $("receipt").value = $("receipt").value.replace(/^extra (.*)$/m, (line, encoded) => {
    let bytes;
    try {
      bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    } catch {
      return line;
    }
    const start = "counterfoil-entry-v1\n".length + 16;
    const isDigit = (b) => b >= 0x30 && b <= 0x39;
    let at = bytes.findIndex((b, i) => i >= start && isDigit(b));
    if (at < 0) at = bytes.length - 1;
    if (at < start) return line;
    bytes[at] = isDigit(bytes[at]) ? 0x30 + ((bytes[at] - 0x30 + 8) % 10) : bytes[at] ^ 1;
    return `extra ${btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""))}`;
  });
  update();
}

async function load(file) {
  if (!file) return;
  // A text box turns CRLF into LF. What gets checked is what is shown in it.
  $("receipt").value = await file.text();
  update();
}

inputs.forEach((input) => input.addEventListener("input", update));
$("tamper").addEventListener("click", tamper);
$("example").addEventListener("click", () => {
  [$("receipt").value, $("log-key").value, $("witness-keys").value] =
    [EXAMPLE.receipt, EXAMPLE.log, EXAMPLE.witness];
  update();
});
$("clear").addEventListener("click", () => {
  inputs.forEach((input) => { input.value = ""; });
  update();
});
$("choose").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", (event) => {
  load(event.target.files[0]);
  event.target.value = "";
});
document.addEventListener("dragover", (event) => {
  event.preventDefault();
  document.body.classList.add("dropping");
});
document.addEventListener("dragleave", () => document.body.classList.remove("dropping"));
document.addEventListener("drop", (event) => {
  event.preventDefault();
  document.body.classList.remove("dropping");
  load(event.dataTransfer.files[0]);
});

const wasm = Uint8Array.from(atob("{{WASM}}"), (c) => c.charCodeAt(0));
wasm_bindgen({ module_or_path: wasm }).then(update, (error) => {
  show("bad", "✕", "Cannot check", `This browser could not start the verifier (${error}).`);
});
