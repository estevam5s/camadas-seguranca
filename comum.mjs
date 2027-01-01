// O que os dois jeitos de guardar têm em comum: regras, códigos, conferência da YubiKey e as opções do navegador.
// nucleo.mjs guarda um documento por pessoa; sql/nucleo.mjs guarda em tabelas. Mudança de segurança entra aqui e vale para os dois.
import { createHmac, randomBytes, randomInt, timingSafeEqual, X509Certificate } from "node:crypto";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { decodeAttestationObject } from "@simplewebauthn/server/helpers";
import { ANCORAS, MODELOS } from "./yubico.mjs";

export const POLITICA = { tempoMs: 60_000, desafioBytes: 32, desafioSegundos: 300, algoritmos: [-8, -7, -257], maxChaves: 5, codigos: 8, falhas: 5, janelaFalhas: 900, confirmacao: 600, etapaMinutos: 10 };
export class Recusa extends Error { constructor(m, extra) { super(m); this.extra = extra; } }
export const TIPOS = ["yubikey", "biometria"];
export const b64 = (b) => Buffer.from(b).toString("base64url");
export const MUITAS = "Muitas tentativas. Espere 15 minutos.", CONFIRME = "Confirme que é você para continuar.";

// ---------------- autenticador (TOTP, RFC 6238) ----------------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export function base32(b) {
  let bits = "", s = "";
  for (const x of b) bits += x.toString(2).padStart(8, "0");
  for (let i = 0; i < bits.length; i += 5) s += B32[parseInt(bits.slice(i, i + 5).padEnd(5, "0"), 2)];
  return s;
}
export function codigoTotp(segredo, passo) {
  const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(passo));
  const h = createHmac("sha1", segredo).update(m).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
/** Aceita um passo para cada lado e só o que vier depois do último usado. */
export function acharPasso(segredo, codigo, depoisDe) {
  const c = String(codigo).replace(/\D/g, ""), p0 = Math.floor(Date.now() / 30_000);
  if (c.length !== 6) return null;
  for (const p of [p0, p0 - 1, p0 + 1]) if (p > depoisDe && timingSafeEqual(Buffer.from(codigoTotp(segredo, p)), Buffer.from(c))) return p;
  return null;
}
export const uriTotp = (nome, email, texto) => `otpauth://totp/${encodeURIComponent(`${nome}:${email}`)}?secret=${texto}&issuer=${encodeURIComponent(nome)}&algorithm=SHA1&digits=6&period=30`;

// ---------------- códigos de recuperação ----------------
const ALFABETO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // sem 0/O e 1/I
export const sortearCodigos = () => Array.from({ length: POLITICA.codigos }, () => { const s = Array.from({ length: 10 }, () => ALFABETO[randomInt(ALFABETO.length)]).join(""); return `${s.slice(0, 5)}-${s.slice(5)}`; });
export const hashCodigo = (chave, conta, c) => createHmac("sha256", chave).update(`${conta}:${String(c).toUpperCase().replace(/[^A-Z0-9]/g, "")}`).digest("hex");

// ---------------- chaves (YubiKey e biometria) ----------------
/** O certificado de fábrica precisa levar a uma raiz da Yubico, e o modelo precisa estar na lista oficial. */
export function conferirFabrica(attestationObject, aaguid) {
  const att = decodeAttestationObject(new Uint8Array(attestationObject)), x5c = att.get("attStmt").get("x5c") ?? [];
  if (att.get("fmt") !== "packed" || !x5c.length) throw new Recusa("O navegador não mostrou o certificado de fábrica da chave. Na janela dele, permita ver a marca e o modelo da chave e tente de novo.");
  const ancoras = ANCORAS.map((p) => new X509Certificate(p)), fixas = new Set(ancoras.map((a) => a.fingerprint256));
  const cadeia = [...x5c.slice(1).map((c) => new X509Certificate(Buffer.from(c))), ...ancoras];
  let atual = new X509Certificate(Buffer.from(x5c[0])), original = false;
  for (let i = 0; i < 5 && !original; i++) {
    const pai = cadeia.find((c) => c.fingerprint256 !== atual.fingerprint256 && atual.checkIssued(c) && atual.verify(c.publicKey));
    if (!pai) break;
    original = fixas.has(pai.fingerprint256); atual = pai;
  }
  if (!original) throw new Recusa("Esta chave não é uma YubiKey original: o certificado de fábrica dela não foi emitido pela Yubico.");
  if (!MODELOS[aaguid]) throw new Recusa("Modelo de chave não reconhecido como YubiKey.");
  return MODELOS[aaguid];
}
const sortearDesafio = () => new Uint8Array(randomBytes(POLITICA.desafioBytes));
export const LIMITE = `Limite de ${POLITICA.maxChaves} por tipo. Remova uma antes.`;
/** userID é o resumo que o aparelho guarda: mudar a conta dele faz a mesma pessoa virar outra. */
export const opcoesDeCadastro = ({ tipo, nome, rp, email, rotulo, userID, credenciais }) => generateRegistrationOptions({
  rpName: nome, rpID: rp, userName: email, userDisplayName: rotulo, userID: new Uint8Array(userID), challenge: sortearDesafio(), timeout: POLITICA.tempoMs,
  attestationType: tipo === "yubikey" ? "direct" : "none", excludeCredentials: credenciais.map((id) => ({ id })), supportedAlgorithmIDs: [...POLITICA.algoritmos],
  authenticatorSelection: { authenticatorAttachment: tipo === "yubikey" ? "cross-platform" : "platform", residentKey: "required", userVerification: "required" },
  preferredAuthenticatorType: tipo === "yubikey" ? "securityKey" : "localDevice",
});
export async function opcoesDeUso({ tipo, rp, credenciais }) {
  if (!credenciais.length) throw new Recusa(tipo === "yubikey" ? "Nenhuma YubiKey cadastrada." : "Nenhuma biometria cadastrada.");
  const o = await generateAuthenticationOptions({
    rpID: rp, timeout: POLITICA.tempoMs, userVerification: "required", challenge: sortearDesafio(),
    // sem a lista com USB/NFC o navegador oferece o Touch ID antes da chave física
    allowCredentials: credenciais.map((id) => ({ id, transports: tipo === "yubikey" ? ["usb", "nfc"] : ["internal"] })),
  });
  return { ...o, hints: [tipo === "yubikey" ? "security-key" : "client-device"] };
}
/** Confere o cadastro e devolve o que guardar. recusada(motivo) avisa quando a fábrica não confere. */
export async function conferirCadastro({ tipo, resposta, desafio, origem, rp, recusada }) {
  if (tipo === "yubikey" && resposta?.authenticatorAttachment === "platform") throw new Recusa("Essa é a biometria do aparelho, não uma chave física. Use o cartão Biometria.");
  if (tipo === "biometria" && resposta?.authenticatorAttachment === "cross-platform") throw new Recusa("Essa é uma chave física, não a biometria do aparelho. Use o cartão YubiKey.");
  let v;
  try { v = await verifyRegistrationResponse({ response: resposta, expectedChallenge: desafio, expectedOrigin: origem, expectedRPID: rp, requireUserVerification: true, supportedAlgorithmIDs: [...POLITICA.algoritmos] }); }
  catch { throw new Recusa("O aparelho respondeu, mas a conferência falhou. Tente de novo."); }
  if (!v.verified) throw new Recusa("O aparelho não foi confirmado.");
  const i = v.registrationInfo; let modelo = null;
  if (tipo === "yubikey") try { modelo = conferirFabrica(i.attestationObject, i.aaguid); } catch (e) { await recusada?.(e.message); throw e; }
  return { id: i.credential.id, publica: b64(i.credential.publicKey), contador: i.credential.counter, transportes: i.credential.transports ?? [], aaguid: i.aaguid, modelo, rotulo: modelo || "Biometria deste aparelho" };
}
export const COPIA = "A chave respondeu com um contador antigo, sinal de cópia. Ela foi recusada.";
/** Confere a resposta da chave e devolve o contador novo. Gravar o contador é de quem guarda. */
export async function conferirUso({ chave, resposta, desafio, origem, rp }) {
  let v;
  try {
    v = await verifyAuthenticationResponse({ response: resposta, expectedChallenge: desafio, expectedOrigin: origem, expectedRPID: rp, requireUserVerification: true,
      credential: { id: chave.id, publicKey: new Uint8Array(Buffer.from(chave.publica, "base64url")), counter: Number(chave.contador), transports: chave.transportes } });
  } catch (e) { throw new Recusa(/counter/i.test(String(e?.message)) ? COPIA : "A chave não foi confirmada."); }
  if (!v.verified) throw new Recusa("A chave não foi confirmada.");
  return v.authenticationInfo.newCounter;
}

// ---------------- quais formas valem ----------------
/** e: { yubikeys, biometrias, totp, codigos, exige } */
export const temSegunda = (e) => e.yubikeys + e.biometrias > 0 || !!e.totp;
export function formasAceitas(e, comSenha = true) {
  if (!temSegunda(e)) return comSenha ? ["senha"] : [];
  return [e.yubikeys && "yubikey", !e.exige && e.biometrias && "biometria", !e.exige && e.totp && "autenticador", e.codigos && "recuperacao"].filter(Boolean);
}
