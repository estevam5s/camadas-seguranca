// Monta os três arquivos prontos em saida/: servidor (ESM e CommonJS) e navegador. Quem usa não precisa instalar nada.
import { build } from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";
process.chdir(import.meta.dirname);
mkdirSync("saida", { recursive: true });
const topo = { js: "/* Gerado por montar.mjs de vps/camadas/sql. Não edite aqui. */" };
const base = { absWorkingDir: import.meta.dirname, bundle: true, loader: { ".sql": "text" }, banner: topo, legalComments: "none", logLevel: "warning" };
const no = { ...base, entryPoints: ["./nucleo.mjs"], platform: "node", target: "node20", minifySyntax: true, minifyWhitespace: true };
await Promise.all([
  // no ESM, bibliotecas antigas ainda chamam require()
  build({ ...no, format: "esm", outfile: "saida/camadas.mjs", banner: { js: topo.js + '\nimport { createRequire as _cr } from "node:module"; const require = _cr(import.meta.url);' } }),
  build({ ...no, format: "cjs", outfile: "saida/camadas.cjs" }),
  build({ ...base, entryPoints: ["./tela.js"], platform: "browser", target: "es2020", format: "iife", globalName: "Camadas", minify: true, outfile: "saida/camadas.js" }),
]);
copyFileSync("./tela.css", "saida/camadas.css");
