import test from "node:test"; import assert from "node:assert/strict";
import { banco, criar, estado, passou, segredo } from "./servidor.mjs"; import { codigoTotp } from "../nucleo.mjs"; import { assinar } from "../passe.mjs";
const O = "https://x.test", cam = criar(O), usuario = { id: "ana", email: "a@b.c", nome: "Ana" };
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const de32 = (s) => { let b = ""; for (const c of s) b += B32.indexOf(c).toString(2).padStart(5, "0"); return Buffer.from(b.match(/.{8}/g).map((x) => parseInt(x, 2))); };
const pedir = async (corpo, c = {}) => cam.tratar({ corpo, usuario, sessao: "s1", entrou: 0, passe: "", origem: O, ...c });
const cod = (s, d = 0) => codigoTotp(s, Math.floor(Date.now() / 30000) + d);
async function ligar() {
  banco.clear();
  const c = await pedir({ acao: "confirmar", metodo: "senha", dado: "senha-certa" });
  const i = await pedir({ acao: "totpIniciar" }, { passe: c.passe }), s = de32(i.corpo.texto);
  const r = await pedir({ acao: "totpAtivar", codigo: cod(s, -1) }, { passe: c.passe });
  return { s, passe: r.passe, codigos: r.corpo.codigos, senha: c.passe };
}
test("sem confirmar, nada muda; senha errada não confirma", async () => {
  banco.clear();
  assert.equal((await pedir({ acao: "totpIniciar" })).corpo.confirmar, true);
  assert.match((await pedir({ acao: "confirmar", metodo: "senha", dado: "x" })).corpo.error, /não confere/);
});
test("origem errada e falta de sessão são recusadas", async () => {
  assert.equal((await pedir({ acao: "estado" }, { origem: "https://mal.test" })).status, 403);
  assert.equal((await pedir({ acao: "totpIniciar" }, { usuario: null })).status, 401);
});
test("ligar o autenticador entrega 8 códigos e fecha as outras sessões", async () => {
  const l = await ligar(); assert.equal(l.codigos.length, 8);
  const v = await cam.versao("ana");
  assert.equal(await passou(segredo, l.passe, { usuario: "ana", sessao: "s1", versao: v }), true);
  assert.equal(await passou(segredo, l.passe, { usuario: "ana", sessao: "s2", versao: v }), false, "outra sessão");
  assert.equal(await passou(segredo, l.passe, { usuario: "bia", sessao: "s1", versao: v }), false, "outra pessoa");
  assert.equal(await passou(segredo, l.senha, { usuario: "ana", sessao: "s1", versao: v }), false, "só senha");
  assert.equal((await pedir({ acao: "estado" }, { sessao: "s2" })).corpo.passou, false);
  for (const a of ["totpRemover", "formas", "codigosNovos", "remover"]) assert.equal((await pedir({ acao: a }, { sessao: "s2" })).status, 401, a);
});
test("o mesmo código não vale duas vezes e o de recuperação é de uso único, mesmo em paralelo", async () => {
  const l = await ligar(), c = cod(l.s);
  const r = await Promise.all([1, 2, 3].map((n) => pedir({ acao: "etapa", metodo: "autenticador", dado: c }, { sessao: `p${n}` })));
  assert.equal(r.filter((x) => x.corpo.ok).length, 1);
  const k = await Promise.all([1, 2, 3].map(() => pedir({ acao: "etapa", metodo: "recuperacao", dado: l.codigos[0].toLowerCase() }, { sessao: "q" })));
  assert.equal(k.filter((x) => x.corpo.ok).length, 1);
});
test("cinco erros bloqueiam, em paralelo também, e nem o código certo passa", async () => {
  const l = await ligar();
  await Promise.all(Array.from({ length: 5 }, () => pedir({ acao: "etapa", metodo: "recuperacao", dado: "ZZZZZ-ZZZZZ" }, { sessao: "z" })));
  assert.match((await pedir({ acao: "etapa", metodo: "recuperacao", dado: l.codigos[1] }, { sessao: "z" })).corpo.error, /Muitas tentativas/);
});
test("passe forjado, vencido ou de outro uso não serve", async () => {
  await ligar(); const v = await cam.versao("ana"), base = { u: "ana", s: "s1", m: "yubikey", e: v, c: 1, x: Date.now() / 1000 + 99 }, q = { usuario: "ana", sessao: "s1", versao: v };
  assert.equal(await passou(segredo, await assinar("y".repeat(40), "passe", base), q), false);
  assert.equal(await passou(segredo, await assinar(segredo, "desafio", base), q), false);
  assert.equal(await passou(segredo, await assinar(segredo, "passe", { ...base, x: 1 }), q), false);
  assert.equal(await passou(segredo, "ana", q), false);
});
test("remover a última camada limpa os códigos e devolve à senha", async () => {
  const l = await ligar(); const r = await pedir({ acao: "totpRemover" }, { passe: l.passe });
  assert.equal(r.corpo.ok, true); assert.equal(r.passe, null); assert.equal(await cam.versao("ana"), 0); assert.equal(banco.get("ana").doc.codigos.length, 0);
});
test("exigir a YubiKey pede a própria chave", async () => {
  const l = await ligar(); assert.match((await pedir({ acao: "exigir", ligar: true }, { passe: l.passe })).corpo.error, /YubiKey/);
});
test("o segredo do autenticador fica cifrado", async () => { const l = await ligar(); assert.ok(!JSON.stringify(banco.get("ana")).includes(l.s.toString("base64url"))); });
