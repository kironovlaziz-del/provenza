// Builds dist/provenza-verify.html: the page and its script in one file,
// nothing loaded from anywhere. The same sources and lockfile give the same
// bytes (CI rebuilds it and compares).
import { build } from "esbuild";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

const out = await build({
  entryPoints: ["src/ui.mjs"],
  bundle: true,
  write: false,
  format: "iife",
  target: ["es2020"],
  platform: "browser",
  legalComments: "inline",
  charset: "ascii",
});
const script = out.outputFiles[0].text.replace(/<\/script/gi, "<\\/script").replace(/<!--/g, "<\\!--");
const page = readFileSync("src/page.html", "utf8").replace("@SCRIPT@", () => script);
mkdirSync("dist", { recursive: true });
writeFileSync("dist/provenza-verify.html", page);
console.log(`dist/provenza-verify.html: ${page.length} bytes`);
