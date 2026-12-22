// Sistema de mentira para os testes: cofre em memória e uma página com as telas.
import http from "node:http"; import fs from "node:fs";
import { criarCamadas } from "../nucleo.mjs"; import { COOKIE, passou } from "../passe.mjs";
export const segredo = "x".repeat(40), banco = new Map();
export const cofre = { async ler(u) { const r = banco.get(u); return r ? structuredClone(r) : null; }, async gravar(u, v, doc) { const r = banco.get(u); if ((r?.v ?? null) !== v) return false; banco.set(u, { v: (v ?? 0) + 1, doc: structuredClone(doc) }); return true; } };
export const versoes = [];
export const criar = (origem, extra = {}) => criarCamadas({ id: "teste", nome: "Sistema de teste", origem, segredo, cofre, conferirSenha: async (u, s) => s === "senha-certa", aoMudar: async (u, v) => versoes.push(v), unico: "ana", ...extra });
export const estado = { sessao: "s1", logado: true, entrou: 0 };
export function servir(porta) {
  const origem = `http://localhost:${porta}`, cam = criar(origem), raiz = new URL("..", import.meta.url);
  return http.createServer(async (q, s) => {
    if (q.method === "POST") {
      let t = ""; for await (const p of q) t += p;
      const passe = new RegExp(`${COOKIE}=([^;]+)`).exec(q.headers.cookie || "")?.[1];
      const r = await cam.tratar({ corpo: JSON.parse(t), usuario: estado.logado ? { id: "ana", email: "ana@exemplo.com.br", nome: "Ana" } : null, sessao: estado.logado ? estado.sessao : "", entrou: estado.entrou, passe, origem: q.headers.origin, ip: "1", abrirSessao: () => { estado.logado = true; return (estado.sessao = `s${Math.random()}`); } });
      const h = { "content-type": "application/json" }; if (r.passe !== undefined) h["set-cookie"] = `${COOKIE}=${r.passe ?? ""}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${r.passe ? 999 : 0}`;
      s.writeHead(r.status, h); return s.end(JSON.stringify(r.corpo));
    }
    if (/\.(js|css)$/.test(q.url)) { s.setHeader("content-type", q.url.endsWith("js") ? "text/javascript" : "text/css"); return s.end(fs.readFileSync(new URL("." + q.url, raiz))); }
    s.setHeader("content-type", "text/html; charset=utf-8");
    s.end(`<!doctype html><meta name=viewport content="width=device-width"><link rel=stylesheet href=/camadas.css><body style="margin:20px;font-family:system-ui;background:#f4f5f7"><div id=a></div><script type=module>import {criarTelas} from "/cliente.js"; const t=criarTelas({destino:()=>"/ok",etapa:"/etapa"}); const m=location.pathname.slice(1)||"painel"; if(t[m]) window.pronto=t[m](document.getElementById("a"));</script>`);
  }).listen(porta);
}
export { passou, COOKIE };
