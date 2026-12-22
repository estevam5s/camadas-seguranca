// Teste de tela com autenticador virtual do Chrome. Uso: PLAYWRIGHT=<pasta> node testes/tela.mjs
import { createRequire } from "node:module"; import assert from "node:assert/strict";
import { banco, estado, servir } from "./servidor.mjs"; import { codigoTotp } from "../nucleo.mjs";
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT);
const B = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", de32 = (s) => Buffer.from([...s].map((c) => B.indexOf(c).toString(2).padStart(5, "0")).join("").match(/.{8}/g).map((x) => parseInt(x, 2)));
const srv = servir(3812), U = "http://localhost:3812", b = await chromium.launch({ channel: "chrome" });
const p = await b.newPage({ viewport: { width: 1200, height: 900 } }); p.setDefaultTimeout(6000); p.on("pageerror", (e) => console.log("ERRO", e.message));
const cdp = await p.context().newCDPSession(p); await cdp.send("WebAuthn.enable", { enableUI: false });
const virtual = (transport) => cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport, hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } }).then((r) => r.authenticatorId);
let bio = await virtual("internal");
const passo = (t) => console.log("ok:", t);
await p.goto(U + "/painel"); await p.getByRole("button", { name: "Cadastrar este aparelho" }).click();
await p.getByLabel("Sua senha").fill("errada"); await p.getByRole("button", { name: "Confirmar" }).click(); await p.getByText("A senha não confere.").waitFor();
await p.getByLabel("Sua senha").fill("senha-certa"); await p.getByRole("button", { name: "Confirmar" }).click();
await p.locator(".cmd-codigos li").first().waitFor(); const codigos = await p.locator(".cmd-codigos li").allTextContents(); assert.equal(codigos.length, 8);
await p.screenshot({ path: "codigos.png" }); assert.equal(await p.getByRole("button", { name: "Concluir" }).isDisabled(), true);
await p.getByLabel("Guardei os códigos").check(); await p.getByRole("button", { name: "Concluir" }).click(); await p.getByText("2 de 4 camadas").waitFor(); passo("biometria cadastrada, códigos mostrados");
await p.getByRole("button", { name: "Ligar o autenticador" }).click(); const texto = (await p.locator(".cmd-quebra").textContent()).replace(/ /g, ""), s = de32(texto);
await p.screenshot({ path: "painel.png", fullPage: true });
await p.getByLabel("Código que apareceu").fill("000000"); await p.getByRole("button", { name: "Ligar", exact: true }).click(); await p.getByText("Código errado").waitFor();
await p.getByLabel("Código que apareceu").fill(codigoTotp(s, Math.floor(Date.now() / 3e4) - 1)); await p.getByRole("button", { name: "Ligar", exact: true }).click(); await p.getByText("3 de 4 camadas").waitFor(); passo("autenticador ligado");
// outra sessão: só a senha não abre
estado.sessao = "s2"; await p.goto(U + "/painel"); await p.waitForURL("**/etapa"); passo("sem a segunda prova, o painel manda para a etapa");
await p.getByRole("button", { name: "Usar a biometria" }).click(); await p.waitForURL("**/ok"); passo("etapa com biometria");
estado.sessao = "s3"; await p.goto(U + "/etapa"); await p.getByRole("button", { name: "Autenticador" }).click(); await p.getByLabel("Código de 6").fill(codigoTotp(s, Math.floor(Date.now() / 3e4))); await p.getByRole("button", { name: "Confirmar" }).click(); await p.waitForURL("**/ok"); passo("etapa com autenticador");
estado.sessao = "s4"; await p.goto(U + "/etapa"); await p.getByRole("button", { name: "Código de recuperação" }).click(); await p.screenshot({ path: "etapa.png" }); await p.getByLabel("Um dos códigos").fill(codigos[0]); await p.getByRole("button", { name: "Confirmar" }).click(); await p.waitForURL("**/ok"); passo("etapa com código de recuperação");
estado.logado = false; await p.goto(U + "/semSenha"); await p.getByRole("button", { name: "Biometria" }).click(); await p.waitForURL("**/ok"); assert.equal(estado.logado, true); passo("entrou sem senha");
// chave USB que não é da Yubico
await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: bio }); await virtual("usb");
await p.goto(U + "/painel"); await p.getByRole("button", { name: "Cadastrar YubiKey" }).click(); const erro = await p.locator("[aria-live] .cmd-erro").textContent(); assert.match(erro, /certificado de fábrica|YubiKey original/); assert.equal(banco.get("ana").doc.chaves.length, 1); passo("chave falsa recusada: " + erro.slice(0, 60));
await p.setViewportSize({ width: 375, height: 800 }); await p.goto(U + "/painel"); await p.getByText("3 de 4").waitFor(); assert.equal(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true); await p.screenshot({ path: "celular.png" }); passo("375 px sem sobra");
await b.close(); srv.close();
