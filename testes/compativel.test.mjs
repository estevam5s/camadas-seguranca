// O que a versão antiga gravou precisa abrir na nova, e o contrário (se for preciso voltar). Rodar com ANTES=pasta das versões antigas.
import test from "node:test"; import assert from "node:assert/strict"; import { randomBytes } from "node:crypto"; import { PGlite } from "@electric-sql/pglite";
import { codigoTotp, hashCodigo, opcoesDeCadastro } from "../comum.mjs"; import * as novoDoc from "../nucleo.mjs"; import * as novoSql from "../sql/saida/camadas.mjs";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", de32 = (s) => { let b = ""; for (const c of s) b += B32.indexOf(c).toString(2).padStart(5, "0"); return Buffer.from(b.match(/.{8}/g).map((x) => parseInt(x, 2))); };
const cod = (s, d = 0) => codigoTotp(s, Math.floor(Date.now() / 30000) + d), O = "https://x.test", A = process.env.ANTES, pular = { skip: !A };
const doc = (m, banco) => m.criarCamadas({ id: "t", nome: "Teste", origem: O, segredo: "x".repeat(40), conferirSenha: async (u, s) => s === "certa", cofre: { async ler(u) { const r = banco.get(u); return r ? structuredClone(r) : null; }, async gravar(u, v, d) { const r = banco.get(u); if ((r?.v ?? null) !== v) return false; banco.set(u, { v: (v ?? 0) + 1, doc: structuredClone(d) }); return true; } } });
const u = { id: "ana", email: "a@b.c", nome: "Ana" }, pd = (c, corpo, passe = "", sessao = "s1") => c.tratar({ corpo, usuario: u, sessao, entrou: 0, passe, origem: O });
for (const [de, para] of [["antes", "agora"], ["agora", "antes"]]) test(`documento: ligado ${de}, usado ${para}`, pular, async () => {
  const velho = await import(`${A}/antesA/nucleo.mjs`), m = { antes: velho, agora: novoDoc }, banco = new Map(), a = doc(m[de], banco), b = doc(m[para], banco);
  const p = (await pd(a, { acao: "confirmar", metodo: "senha", dado: "certa" })).passe, s = de32((await pd(a, { acao: "totpIniciar" }, p)).corpo.texto), r = await pd(a, { acao: "totpAtivar", codigo: cod(s, -1) }, p);
  assert.equal(r.corpo.codigos.length, 8);
  assert.equal((await pd(b, { acao: "estado" }, r.passe)).corpo.passou, true, "o passe antigo continua valendo");
  assert.equal((await pd(b, { acao: "etapa", metodo: "autenticador", dado: cod(s) }, "", "s2")).corpo.ok, true);
  assert.equal((await pd(b, { acao: "etapa", metodo: "recuperacao", dado: r.corpo.codigos[3] }, "", "s3")).corpo.ok, true);
  const id = async (c) => { const o = (await pd(c, { acao: "cadastroOpcoes", tipo: "yubikey" }, r.passe)).corpo.opcoes; return JSON.stringify({ ...o, challenge: 0 }); };
  assert.equal(await id(a), await id(b), "o aparelho vê a mesma conta, com as mesmas opções");
});
const mestra = Buffer.alloc(32, 7), conta = { id: "42", email: "a@b.c", nome: "Ana" };
const sql = (m, db, extra) => m.criarCamadas({ consulta: async (q, p) => (await db.query(q, p)).rows, nome: "Teste", origem: O, mestra, senhaConfere: async (_, s) => s === "certa", ...extra });
const ps = async (c, rota, corpo, x = {}) => (await c.tratar(rota, corpo, { conta, sessao: "s1", etapa: null, ip: "1.1.1.1", ...x }));
async function ligar(a) { await ps(a, "confirmar", { metodo: "senha", codigo: "certa" }); const s = de32((await ps(a, "totp/iniciar", {})).corpo.texto), r = await ps(a, "totp/ativar", { codigo: cod(s, -1) }); return { s, codigos: r.corpo.codigos }; }
for (const [de, para] of [["antes", "agora"], ["agora", "antes"]]) test(`tabelas: ligado ${de}, usado ${para}`, pular, async () => {
  const velho = await import(`${A}/antesB/saida/camadas.mjs`), m = { antes: velho, agora: novoSql }, db = new PGlite(), a = sql(m[de], db), b = sql(m[para], db); await a.preparar(); await b.preparar();
  const l = await ligar(a), e = await b.depoisDaSenha("42", "1.1.1.1"); assert.deepEqual(e.formas, ["autenticador", "recuperacao"]);
  assert.equal((await ps(b, "etapa/codigo", { metodo: "autenticador", codigo: cod(l.s) }, { etapa: e.etapa })).entrar.conta, "42");
  const e2 = await b.depoisDaSenha("42", "1.1.1.1"); assert.equal((await ps(b, "etapa/codigo", { metodo: "recuperacao", codigo: l.codigos[0] }, { etapa: e2.etapa })).entrar.metodo, "recuperacao");
  const id = async (c) => JSON.stringify({ ...(await ps(c, "cadastro/opcoes", { tipo: "biometria" })).corpo.opcoes, challenge: 0 }); assert.equal(await id(a), await id(b));
});
test("tabelas: paralelo, cinco erros, sem confirmar e sem sessão", async () => {
  const db = new PGlite(), c = sql(novoSql, db); await c.preparar(); assert.equal((await ps(c, "totp/iniciar", {})).status, 409); assert.equal((await ps(c, "ver", {}, { conta: null })).status, 401);
  assert.equal((await ps(c, "confirmar", { metodo: "senha", codigo: "x" })).status, 400);
  const l = await ligar(c), certo = cod(l.s), es = await Promise.all([1, 2, 3].map(() => c.depoisDaSenha("42", "1.1.1.1")));
  const r = await Promise.all(es.map((e) => ps(c, "etapa/codigo", { metodo: "autenticador", codigo: certo }, { etapa: e.etapa }))); assert.equal(r.filter((x) => x.entrar).length, 1, "o mesmo código vale uma vez");
  await db.query("delete from cam_tentativas"); const e = await c.depoisDaSenha("42", "2.2.2.2"); for (let i = 0; i < 5; i++) await ps(c, "etapa/codigo", { metodo: "recuperacao", codigo: "ZZZZZ-ZZZZZ" }, { etapa: e.etapa, ip: "2.2.2.2" });
  assert.equal((await ps(c, "etapa/codigo", { metodo: "recuperacao", codigo: l.codigos[1] }, { etapa: e.etapa, ip: "2.2.2.2" })).status, 400);
  await db.query("delete from cam_tentativas"); assert.match((await ps(c, "exigir", { ligar: true })).corpo.error, /Confirme|YubiKey/); assert.ok(!JSON.stringify((await db.query("select * from cam_conta")).rows).includes(l.s.toString("base64url")));
  assert.equal((await ps(c, "totp/remover", {})).status, 200); assert.equal((await c.estado("42")).codigos, 0); assert.equal(await c.depoisDaSenha("42", "1.1.1.1"), null);
});
test("o resumo do código de recuperação não muda de forma", () => assert.equal(hashCodigo("k", "1", "abcde-fghjk"), hashCodigo("k", "1", "ABCDEFGHJK")));
