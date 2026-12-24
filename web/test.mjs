// Opens the built page in Chrome and checks what a person would see.
//
//   node web/test.mjs [folder for screenshots]
//
// Set CHROME to the path of any Chromium-based browser if it is not found. Needs Node.js 22 or
// later and nothing else: it talks to Chrome's debugging port directly.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const web = import.meta.dirname;
const page = pathToFileURL(join(web, "dist", "counterfoil.html")).href;
const profile = mkdtempSync(join(tmpdir(), "counterfoil-"));
const chrome = spawn(process.env.CHROME ?? "google-chrome", [
  "--headless=new", "--remote-debugging-port=0", "--no-first-run", "--disable-gpu",
  `--user-data-dir=${profile}`, "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });

/** Connects to a DevTools address and returns a function that sends commands. */
async function connect(address) {
  const socket = new WebSocket(address);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error(`cannot connect to ${address}`));
  });
  const waiting = new Map();
  socket.onmessage = ({ data }) => {
    const { id, result, error } = JSON.parse(data);
    waiting.get(id)?.(error ? Promise.reject(new Error(error.message)) : result);
    waiting.delete(id);
  };
  let last = 0;
  return (method, params = {}) => new Promise((resolve) => {
    waiting.set(++last, resolve);
    socket.send(JSON.stringify({ id: last, method, params }));
  });
}

async function main() {
  const address = await new Promise((resolve, reject) => {
    let output = "";
    chrome.on("error", reject);
    chrome.on("exit", () => reject(new Error(`Chrome stopped: ${output}`)));
    chrome.stderr.on("data", (chunk) => {
      output += chunk;
      const match = /DevTools listening on ws:\/\/([^/]+)/.exec(output);
      if (match) resolve(match[1]);
    });
  });
  const targets = await (await fetch(`http://${address}/json/list`)).json();
  const send = await connect(targets.find((t) => t.type === "page").webSocketDebuggerUrl);

  const run = async (expression) => {
    const { result, exceptionDetails } = await send("Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description);
    return result.value;
  };
  const verdict = async () => [
    await run(`document.getElementById("headline")?.textContent`), // absent while loading
    await run(`[...document.querySelectorAll("#checks li")].map((li) => li.className).join(" ")`),
  ];
  const click = (id) => run(`document.getElementById("${id}").click()`);
  const type = (id, text) => run(`{
    const input = document.getElementById("${id}");
    input.value = ${JSON.stringify(text)};
    input.dispatchEvent(new Event("input"));
  }`);
  const screenshot = async (name) => {
    if (!process.argv[2]) return;
    const box = await run(`document.getElementById("verdict").getBoundingClientRect().toJSON()`);
    const clip = { x: box.x - 8, y: box.y - 8, width: box.width + 16, height: box.height + 16 };
    const { data } = await send("Page.captureScreenshot", { clip: { ...clip, scale: 2 } });
    writeFileSync(join(process.argv[2], `${name}.png`), Buffer.from(data, "base64"));
  };

  await send("Emulation.setDeviceMetricsOverride",
    { width: 860, height: 1000, deviceScaleFactor: 1, mobile: false });
  await send("Emulation.setEmulatedMedia",
    { features: [{ name: "prefers-color-scheme", value: "light" }] });
  await send("Page.navigate", { url: page });
  for (let i = 0; (await verdict())[0] !== "No receipt yet"; i++) {
    assert(i < 100, `the verifier did not start: ${await verdict()}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }

  await click("example");
  assert.deepEqual(await verdict(), ["Genuine", "pass pass pass pass"]);
  assert.match(await run(`document.getElementById("entry").textContent`), /"amount":1280,/);
  await screenshot("genuine");

  await click("tamper");
  assert.deepEqual(await verdict(), ["Not valid", "pass pass pass fail"]);
  assert.match(await run(`document.getElementById("entry").textContent`), /"amount":9280,/);
  await screenshot("tampered");

  const example = (name) => readFileSync(join(web, "example", name), "utf8");
  const receipt = example("receipt.tlog-proof");
  await type("receipt", receipt.replace("index 5", "index 4"));
  assert.deepEqual(await verdict(), ["Not valid", "pass pass pass fail"]);
  await type("receipt", receipt.replace("\n10\n", "\n11\n"));
  assert.deepEqual(await verdict(), ["Not valid", "pass fail skip skip"]);
  await type("receipt", receipt.slice(0, 300));
  assert.deepEqual(await verdict(), ["Not valid", "fail skip skip skip"]);
  await type("receipt", receipt.replace(/^— witness.*\n/m, ""));
  assert.deepEqual(await verdict(), ["Not valid", "pass pass fail skip"]);
  // Spoil the last signature, which is the witness's.
  await type("receipt", receipt.replace(/(witness\S* .{40})(.)/, (_, a, b) => a + (b === "A" ? "B" : "A")));
  assert.deepEqual(await verdict(), ["Not valid", "pass pass fail skip"]);
  await type("receipt", receipt.trimEnd());
  assert.deepEqual(await verdict(), ["Genuine", "pass pass pass pass"]);
  await type("receipt", receipt.replace("\n\n— ", "\n— "));
  assert.deepEqual(await verdict(), ["Not valid", "fail skip skip skip"]);
  await type("receipt", receipt);
  await type("witness-keys", "");
  assert.deepEqual(await verdict(), ["Genuine", "pass pass skip pass"]);
  await type("log-key", example("log.pub").replace("payments", "payment"));
  assert.equal((await verdict())[0], "Key problem");
  await type("log-key", "");
  assert.equal((await verdict())[0], "Whom do you trust?");

  // The page's own policy has to stop it from sending anything anywhere.
  const blocked = await run(`(async () => {
    const violations = [];
    document.addEventListener("securitypolicyviolation", (e) => violations.push(e.effectiveDirective));
    const attempt = (action) => { try { return action(); } catch { return null; } };
    await attempt(() => fetch("http://${address}/json/version").catch(() => {}));
    attempt(() => navigator.sendBeacon("http://${address}/", "x"));
    attempt(() => { new Image().src = "http://${address}/x.png"; });
    attempt(() => new WebSocket("ws://${address}/"));
    await new Promise((resolve) => setTimeout(resolve, 200));
    return violations.sort().join(" ");
  })()`);
  assert.equal(blocked, "connect-src connect-src connect-src img-src");
  console.log("the page behaves as expected");
}

try {
  await main();
} finally {
  chrome.removeAllListeners("exit");
  if (chrome.pid && chrome.exitCode === null) {
    await new Promise((resolve) => { chrome.on("exit", resolve); chrome.kill(); });
  }
  rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
