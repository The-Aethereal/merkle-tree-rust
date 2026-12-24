// Puts the page, its style, its script, the example and the WebAssembly module
// into one HTML file, with a security policy that allows exactly these.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const [built, output] = process.argv.slice(2);
const web = import.meta.dirname;
const read = (...path) => readFileSync(join(...path), "utf8");
const fill = (text, values) =>
  text.replace(/\{\{([A-Z]+)\}\}/g, (_, name) => values[name]);

const example = {
  receipt: read(web, "example", "receipt.tlog-proof"),
  log: read(web, "example", "log.pub").trim(),
  witness: read(web, "example", "witness.pub").trim(),
};
const style = read(web, "style.css");
// The generated code looks for its own URL through `document`, to fetch the
// module from there. Here the module is inline, and there may be no usable URL.
const glue = `const wasm_bindgen = (function (document) {
${read(built, "counterfoil_wasm.js")}
return wasm_bindgen; })(undefined);\n`;
const script = glue + fill(read(web, "main.js"), {
  EXAMPLE: JSON.stringify(example),
  WASM: readFileSync(join(built, "counterfoil_wasm_bg.wasm")).toString("base64"),
});
if (script.includes("</script")) throw new Error("the script would end early");

const hash = (text) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`;
const csp = [
  "default-src 'none'",
  "img-src data:",
  `style-src ${hash(style)}`,
  `script-src ${hash(script)} 'wasm-unsafe-eval'`,
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

mkdirSync(dirname(output), { recursive: true });
const page = fill(read(web, "index.html"), { CSP: csp, STYLE: style, SCRIPT: script });
writeFileSync(output, page);
console.log(`${output}: ${Math.round(page.length / 1024)} KiB`);
