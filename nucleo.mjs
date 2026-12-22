// Camadas de segurança: YubiKey (só original, com PIN), biometria, autenticador (TOTP) e códigos de recuperação.
// Mesmas regras do Zynio e do yubico.json. Não depende de framework nem de banco: cada sistema entrega um "cofre"
//   cofre.ler(usuario)                 -> { v, doc } | null
//   cofre.gravar(usuario, v, doc)      -> true só se a versão guardada ainda for v (null = ainda não existe)
import { createCipheriv, createDecipheriv, createHmac, randomBytes, randomInt, timingSafeEqual, X509Certificate } from "node:crypto";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { decodeAttestationObject } from "@simplewebauthn/server/helpers";
import QRCode from "qrcode";
import { ANCORAS, MODELOS } from "./yubico.mjs";
import { abrir, assinar, PASSE_SEGUNDOS } from "./passe.mjs";

export const POLITICA = { tempoMs: 60_000, desafioSegundos: 300, algoritmos: [-8, -7, -257], maxChaves: 5, codigos: 8, confirmacao: 600, falhas: 5, janelaFalhas: 900 };
export class Recusa extends Error { constructor(m, extra) { super(m); this.extra = extra; } }
const CONFIRME = { error: "Confirme que é você para continuar.", confirmar: true };
const agora = () => Math.floor(Date.now() / 1000);
const b64 = (b) => Buffer.from(b).toString("base64url");
const NOVO = () => ({ e: 1, chaves: [], totp: null, novo: null, codigos: [], exige: false, falhas: [], usados: [] });

// ---------------- autenticador (RFC 6238) ----------------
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
function acharPasso(segredo, codigo, depoisDe) {
  const c = String(codigo).replace(/\D/g, ""), p0 = Math.floor(Date.now() / 30_000);
  if (c.length !== 6) return null;
  for (const p of [p0, p0 - 1, p0 + 1]) if (p > depoisDe && timingSafeEqual(Buffer.from(codigoTotp(segredo, p)), Buffer.from(c))) return p;
  return null;
}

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

/**
 * sistema: { id, nome, origem, segredo, cofre, conferirSenha?(usuario, senha), registrar?(acao, detalhe, ctx), aoMudar?(usuarioId, versao|0),
 *            aoPassar?(usuarioId, sessao, versao, ateSegundos), unico? }
 * unico: id do único dono, nos sistemas em que a chave também entra sem senha.
 */
export function criarCamadas(sistema) {
  const { cofre, nome, segredo } = sistema, ORIGEM = sistema.origem.replace(/\/+$/, ""), RP = new URL(ORIGEM).hostname;
  if (!segredo || segredo.length < 32) throw new Error("Segredo das camadas ausente ou curto");
  const derivada = (uso) => createHmac("sha256", segredo).update(uso).digest();
  const cifrar = (b) => { const iv = randomBytes(12), c = createCipheriv("aes-256-gcm", derivada("camadas-totp"), iv), x = Buffer.concat([c.update(b), c.final()]); return b64(Buffer.concat([iv, c.getAuthTag(), x])); };
  const decifrar = (t) => { const b = Buffer.from(t, "base64url"), d = createDecipheriv("aes-256-gcm", derivada("camadas-totp"), b.subarray(0, 12)); d.setAuthTag(b.subarray(12, 28)); return Buffer.concat([d.update(b.subarray(28)), d.final()]); };
  const hashCodigo = (u, c) => createHmac("sha256", derivada("camadas-codigos")).update(`${u}:${String(c).toUpperCase().replace(/[^A-Z0-9]/g, "")}`).digest("hex");
  const registrar = async (acao, detalhe, ctx) => { try { await sistema.registrar?.(acao, detalhe ?? "", ctx); } catch { /* o registro nunca derruba a ação */ } };

  const ler = async (u) => { const r = await cofre.ler(String(u)); return { v: r?.v ?? null, doc: { ...NOVO(), ...(r?.doc ?? {}) } }; };
  /** Lê, muda e grava só se ninguém mudou no meio. fn pode ser repetida: não deve ter efeito fora do doc. */
  async function mudar(u, fn) {
    for (let i = 0; i < 12; i++) {
      const { v, doc } = await ler(u), t = agora();
      doc.falhas = doc.falhas.filter((x) => x > t - POLITICA.janelaFalhas); doc.usados = doc.usados.filter((x) => x[1] > t);
      const r = await fn(doc);
      if (await cofre.gravar(String(u), v, doc)) return r;
      await new Promise((ok) => setTimeout(ok, 5 + Math.random() * 30));
    }
    throw new Recusa("O servidor está ocupado. Tente de novo.");
  }
  const ativo = (d) => d.chaves.length > 0 || !!d.totp;
  const conta = (d, tipo) => d.chaves.filter((c) => c.tipo === tipo).length;
  function formas(d) {
    if (!ativo(d)) return sistema.conferirSenha ? ["senha"] : [];
    return [conta(d, "yubikey") && "yubikey", !d.exige && conta(d, "biometria") && "biometria", !d.exige && d.totp && "autenticador", d.codigos.length && "recuperacao"].filter(Boolean);
  }
  const novosCodigos = (u, d) => {
    const ALFABETO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // sem 0/O e 1/I
    const l = Array.from({ length: POLITICA.codigos }, () => { const s = Array.from({ length: 10 }, () => ALFABETO[randomInt(ALFABETO.length)]).join(""); return `${s.slice(0, 5)}-${s.slice(5)}`; });
    d.codigos = l.map((c) => hashCodigo(u, c)); return l;
  };
  const publico = (d) => ({
    yubikeys: conta(d, "yubikey"), biometrias: conta(d, "biometria"), totp: !!d.totp, totpDesde: d.totp?.desde ?? null, codigos: d.codigos.length, exige: d.exige,
    chaves: d.chaves.map(({ id, tipo, nome: n, modelo, criada, usada }) => ({ id: createHmac("sha256", derivada("camadas-id")).update(id).digest("hex").slice(0, 24), tipo, nome: n, modelo, criada, usada })),
  });
  const achar = (d, id) => d.chaves.find((c) => createHmac("sha256", derivada("camadas-id")).update(c.id).digest("hex").slice(0, 24) === id);

  // ---------------- desafios: assinados, valem 5 minutos e uma vez só ----------------
  const novoDesafio = (uso, u, c) => assinar(segredo, "desafio", { i: b64(randomBytes(9)), p: uso, u: u === null ? null : String(u), c, x: agora() + POLITICA.desafioSegundos });
  async function lerDesafio(t, uso, u) {
    const d = await abrir(segredo, "desafio", t);
    if (!d || d.p !== uso || d.u !== (u === null ? null : String(u))) throw new Recusa("O pedido venceu ou já foi usado. Tente de novo.");
    return d;
  }
  const gastar = (doc, d) => { if (doc.usados.some((x) => x[0] === d.i)) throw new Recusa("O pedido venceu ou já foi usado. Tente de novo."); doc.usados.push([d.i, d.x]); };

  async function opcoesUso(d, tipo, u, uso) {
    const lista = d.chaves.filter((c) => c.tipo === tipo);
    if (!lista.length) throw new Recusa(tipo === "yubikey" ? "Nenhuma YubiKey cadastrada." : "Nenhuma biometria cadastrada.");
    const opcoes = await generateAuthenticationOptions({
      rpID: RP, timeout: POLITICA.tempoMs, userVerification: "required", challenge: new Uint8Array(randomBytes(32)),
      // sem a lista com USB/NFC o navegador oferece o Touch ID antes da chave física
      allowCredentials: lista.map((c) => ({ id: c.id, transports: tipo === "yubikey" ? ["usb", "nfc"] : ["internal"] })),
    });
    return { ok: true, desafio: await novoDesafio(`${uso}:${tipo}`, u, opcoes.challenge), opcoes: { ...opcoes, hints: [tipo === "yubikey" ? "security-key" : "client-device"] } };
  }
  /** Confere a resposta da chave e já avança o contador no doc. */
  async function usarChave(doc, tipo, d, resposta) {
    gastar(doc, d);
    const k = doc.chaves.find((c) => c.id === String(resposta?.id ?? "") && c.tipo === tipo);
    if (!k) throw new Recusa("Essa chave não está cadastrada aqui.");
    let v;
    try {
      v = await verifyAuthenticationResponse({
        response: resposta, expectedChallenge: d.c, expectedOrigin: ORIGEM, expectedRPID: RP, requireUserVerification: true,
        credential: { id: k.id, publicKey: new Uint8Array(Buffer.from(k.publica, "base64url")), counter: k.contador, transports: k.transportes },
      });
    } catch (e) { throw new Recusa(/counter/i.test(String(e?.message)) ? "A chave respondeu com um contador antigo, sinal de cópia. Ela foi recusada." : "A chave não foi confirmada."); }
    if (!v.verified) throw new Recusa("A chave não foi confirmada.");
    k.contador = v.authenticationInfo.newCounter; k.usada = new Date().toISOString();
  }

  const emitir = async (u, sessao, metodo, e) => {
    if (metodo !== "senha") await sistema.aoPassar?.(String(u), String(sessao), e, agora() + PASSE_SEGUNDOS);
    return assinarPasse(u, sessao, metodo, e);
  };
  const assinarPasse = (u, sessao, metodo, e) => assinar(segredo, "passe", { u: String(u), s: String(sessao), m: metodo, e, c: agora(), x: agora() + PASSE_SEGUNDOS });

  /** Uma tentativa de provar quem é. Conta o erro no mesmo passo em que confere: pedidos em paralelo não ganham chances extras. */
  async function provar(u, metodo, dado, uso, ctx) {
    const senhaCerta = metodo === "senha" ? !!(await sistema.conferirSenha?.(ctx.usuario, String(dado ?? "").slice(0, 200))) : false;
    const desafio = metodo === "yubikey" || metodo === "biometria" ? await lerDesafio(dado?.desafio, `${uso}:${metodo}`, u) : null;
    const r = await mudar(u, async (d) => {
      if (d.falhas.length >= POLITICA.falhas) return { motivo: "Muitas tentativas. Espere 15 minutos.", cheio: true };
      if (!formas(d).includes(metodo)) return { motivo: "Esta forma não está liberada para a conta." };
      let certo = false, motivo = metodo === "senha" ? "A senha não confere." : "Código errado ou já usado.";
      if (metodo === "senha") certo = senhaCerta;
      else if (metodo === "autenticador") {
        const p = acharPasso(decifrar(d.totp.enc), dado, d.totp.passo);
        if (p !== null) { d.totp.passo = p; certo = true; } // o mesmo código não vale duas vezes
      } else if (metodo === "recuperacao") {
        const h = hashCodigo(u, String(dado ?? "").slice(0, 30));
        if (d.codigos.includes(h)) { d.codigos = d.codigos.filter((x) => x !== h); certo = true; }
      } else try { await usarChave(d, metodo, desafio, dado.resposta); certo = true; } catch (e) { if (!(e instanceof Recusa)) throw e; motivo = e.message; }
      if (certo) { d.falhas = []; return { certo, e: d.e }; }
      d.falhas.push(agora()); return { motivo };
    });
    await registrar(r.certo ? `${uso}_ok` : `${uso}_recusada`, metodo, ctx);
    if (!r.certo) throw new Recusa(r.motivo);
    return r.e;
  }

  const TIPO = (t) => { if (t !== "yubikey" && t !== "biometria") throw new Recusa("Tipo inválido."); return t; };

  /**
   * ctx: { corpo, usuario: {id,email,nome}|null, sessao, entrou (segundos), passe (cookie), origem, ip, abrirSessao?() -> id }
   * volta: { status, corpo, passe? (texto = gravar cookie, null = apagar) }
   */
  async function tratar(ctx) {
    try {
      if (ctx.origem !== ORIGEM && !(sistema.outrasOrigens ?? []).includes(ctx.origem)) return { status: 403, corpo: { error: "Origem inválida." } };
      return await acao(ctx);
    } catch (e) {
      if (e instanceof Recusa) return { status: 200, corpo: { error: e.message, ...e.extra } };
      if (e?.semTabela) return { status: 200, corpo: { indisponivel: true, error: "Falta criar a tabela das camadas no banco deste sistema." } };
      console.error("camadas:", e?.message); return { status: 500, corpo: { error: "O servidor falhou. Tente de novo." } };
    }
  }

  async function acao(ctx) {
    const c = ctx.corpo ?? {}, a = String(c.acao ?? ""), u = ctx.usuario?.id ?? null;
    const ok = (corpo = {}, extra = {}) => ({ status: 200, corpo: { ok: true, ...corpo }, ...extra });

    // ---- entrar sem senha ----
    if (a === "entrarOpcoes" || a === "entrarChave") {
      if (!sistema.unico || !ctx.abrirSessao) throw new Recusa("Entre com a senha.");
      const tipo = TIPO(c.tipo), dono = sistema.unico;
      if (a === "entrarOpcoes") return { status: 200, corpo: await opcoesUso((await ler(dono)).doc, tipo, null, "entrar") };
      const d = await lerDesafio(c.desafio, `entrar:${tipo}`, null);
      let e;
      try {
        e = await mudar(dono, async (doc) => { if (tipo !== "yubikey" && doc.exige) throw new Recusa("Esta conta só entra com a YubiKey."); await usarChave(doc, tipo, d, c.resposta); return doc.e; });
      } catch (x) { if (x instanceof Recusa) await registrar("entrada_recusada", tipo, ctx); throw x; }
      const sessao = await ctx.abrirSessao();
      await registrar("entrada_sem_senha", tipo, ctx);
      return ok({}, { passe: await emitir(dono, sessao, tipo, e) });
    }
    if (a === "estado" && !u) {
      const d = sistema.unico ? (await ler(sistema.unico)).doc : NOVO();
      return ok({ logado: false, nome, tipos: ["yubikey", !d.exige && "biometria"].filter((t) => t && conta(d, t)) });
    }
    if (!u || !ctx.sessao) return { status: 401, corpo: { error: "Entre para continuar." } };

    const { doc } = await ler(u), p = await abrir(segredo, "passe", ctx.passe);
    const meu = p && p.u === String(u) && p.s === String(ctx.sessao) && p.e === doc.e ? p : null;
    const liberado = !ativo(doc) || (!!meu && meu.m !== "senha");
    if (a === "estado") {
      if (sistema.aoMudar && ctx.marca !== undefined && Number(ctx.marca || 0) !== (ativo(doc) ? doc.e : 0)) await sistema.aoMudar(u, ativo(doc) ? doc.e : 0);
      return ok(liberado ? { logado: true, nome, id: sistema.id, ativo: ativo(doc), passou: true, ...publico(doc) } : { logado: true, nome, ativo: true, passou: false, formas: formas(doc) });
    }

    // ---- segunda etapa ----
    if (a === "etapaOpcoes") return { status: 200, corpo: await opcoesUso(doc, TIPO(c.tipo), u, "etapa") };
    if (a === "etapa") {
      if (!ativo(doc)) return ok();
      const e = await provar(u, String(c.metodo), c.dado, "etapa", ctx);
      return ok({}, { passe: await emitir(u, ctx.sessao, c.metodo, e) });
    }
    if (!liberado) return { status: 401, corpo: { error: "Falta a segunda etapa.", etapa: true } };

    // ---- confirmar que é você ----
    if (a === "formas") return ok({ formas: formas(doc) });
    if (a === "confirmarOpcoes") return { status: 200, corpo: await opcoesUso(doc, TIPO(c.tipo), u, "confirmar") };
    if (a === "confirmar") {
      const e = await provar(u, String(c.metodo), c.dado, "confirmar", ctx);
      return ok({}, { passe: await emitir(u, ctx.sessao, c.metodo, e) });
    }
    const recente = !ativo(doc) && Number(ctx.entrou) > agora() - POLITICA.confirmacao;
    const confirmada = (so) => (so ? !!meu && meu.m === so && meu.c > agora() - POLITICA.confirmacao : recente || (!!meu && meu.c > agora() - POLITICA.confirmacao));
    if (a === "renomear") {
      const n = String(c.nome ?? "").trim().slice(0, 60); if (!n) throw new Recusa("Escreva um nome.");
      await mudar(u, (d) => { const k = achar(d, c.id); if (!k) throw new Recusa("Chave não encontrada."); k.nome = n; });
      return ok();
    }
    if (a === "exigir" && c.ligar) { if (!confirmada("yubikey")) return { status: 200, corpo: { ...CONFIRME, error: "Confirme com a YubiKey para ligar." } }; }
    else if (!confirmada()) return { status: 200, corpo: formas(doc).length ? CONFIRME : { error: "Por segurança, saia, entre de novo e ligue a camada nos primeiros 10 minutos." } };

    /** Muda as camadas e devolve um passe novo quando a versão muda (as outras sessões caem). */
    const alterar = async (fn, metodo, registro, detalhe) => {
      const r = await mudar(u, async (d) => {
        const antes = ativo(d), extra = (await fn(d)) ?? {};
        if (!ativo(d)) { d.codigos = []; d.exige = false; }
        let codigos = null;
        if (ativo(d) && !d.codigos.length && !antes) codigos = novosCodigos(u, d);
        const virou = antes !== ativo(d) || extra.derruba;
        if (virou) d.e += 1;
        return { ...extra, codigos, virou, e: d.e, ativo: ativo(d) };
      });
      if (r.virou) await sistema.aoMudar?.(u, r.ativo ? r.e : 0);
      await registrar(registro, r.detalhe ?? detalhe, ctx);
      return ok({ codigos: r.codigos, nome: r.nome }, r.virou ? { passe: r.ativo ? await emitir(u, ctx.sessao, metodo ?? meu?.m ?? "autenticador", r.e) : null } : {});
    };

    if (a === "cadastroOpcoes") {
      const tipo = TIPO(c.tipo);
      if (conta(doc, tipo) >= POLITICA.maxChaves) throw new Recusa(`Limite de ${POLITICA.maxChaves} por tipo. Remova uma antes.`);
      const opcoes = await generateRegistrationOptions({
        rpName: nome, rpID: RP, userName: ctx.usuario.email || "administrador", userDisplayName: ctx.usuario.nome || ctx.usuario.email || nome,
        userID: new Uint8Array(createHmac("sha256", derivada("camadas-usuario")).update(String(u)).digest()),
        challenge: new Uint8Array(randomBytes(32)), timeout: POLITICA.tempoMs, attestationType: tipo === "yubikey" ? "direct" : "none",
        excludeCredentials: doc.chaves.map((k) => ({ id: k.id })), supportedAlgorithmIDs: [...POLITICA.algoritmos],
        authenticatorSelection: { authenticatorAttachment: tipo === "yubikey" ? "cross-platform" : "platform", residentKey: "required", userVerification: "required" },
        preferredAuthenticatorType: tipo === "yubikey" ? "securityKey" : "localDevice",
      });
      return ok({ desafio: await novoDesafio(`cadastro:${tipo}`, u, opcoes.challenge), opcoes });
    }
    if (a === "cadastroConcluir") {
      const tipo = TIPO(c.tipo), d0 = await lerDesafio(c.desafio, `cadastro:${tipo}`, u), resposta = c.resposta;
      if (tipo === "yubikey" && resposta?.authenticatorAttachment === "platform") throw new Recusa("Essa é a biometria do aparelho, não uma chave física. Use o cartão Biometria.");
      if (tipo === "biometria" && resposta?.authenticatorAttachment === "cross-platform") throw new Recusa("Essa é uma chave física, não a biometria do aparelho. Use o cartão YubiKey.");
      let v;
      try { v = await verifyRegistrationResponse({ response: resposta, expectedChallenge: d0.c, expectedOrigin: ORIGEM, expectedRPID: RP, requireUserVerification: true, supportedAlgorithmIDs: [...POLITICA.algoritmos] }); }
      catch { throw new Recusa("O aparelho respondeu, mas a conferência falhou. Tente de novo."); }
      if (!v.verified) throw new Recusa("O aparelho não foi confirmado.");
      const i = v.registrationInfo;
      let modelo = null;
      if (tipo === "yubikey") try { modelo = conferirFabrica(i.attestationObject, i.aaguid); } catch (e) { await registrar("chave_recusada", e.message, ctx); throw e; }
      const rotulo = modelo || "Biometria deste aparelho";
      return alterar((d) => {
        gastar(d, d0);
        if (d.chaves.some((k) => k.id === i.credential.id)) throw new Recusa("Esta chave já está cadastrada.");
        if (conta(d, tipo) >= POLITICA.maxChaves) throw new Recusa("Limite de chaves atingido.");
        d.chaves.push({ id: i.credential.id, tipo, publica: b64(i.credential.publicKey), contador: i.credential.counter, transportes: i.credential.transports ?? [], nome: rotulo, modelo, criada: new Date().toISOString(), usada: null });
        return { nome: rotulo };
      }, tipo, `${tipo}_cadastrada`, rotulo);
    }
    if (a === "remover") return alterar((d) => {
      const k = achar(d, c.id); if (!k) throw new Recusa("Chave não encontrada.");
      if (d.exige && k.tipo === "yubikey" && conta(d, "yubikey") <= 1) throw new Recusa("Desligue \"Só entrar com a YubiKey\" antes de remover a última.");
      d.chaves = d.chaves.filter((x) => x !== k); return { detalhe: k.nome };
    }, null, "chave_removida");
    if (a === "totpIniciar") {
      const s = randomBytes(20), texto = base32(s);
      await mudar(u, (d) => { d.novo = { enc: cifrar(s), em: agora() }; });
      const uri = `otpauth://totp/${encodeURIComponent(`${nome}:${ctx.usuario.email || "administrador"}`)}?secret=${texto}&issuer=${encodeURIComponent(nome)}&algorithm=SHA1&digits=6&period=30`;
      return ok({ texto, qr: await QRCode.toDataURL(uri, { margin: 1, width: 400, errorCorrectionLevel: "M" }) });
    }
    if (a === "totpAtivar") {
      const r = await mudar(u, (d) => {
        if (d.falhas.length >= POLITICA.falhas) return { erro: "Muitas tentativas. Espere 15 minutos." };
        if (!d.novo || d.novo.em < agora() - 900) return { erro: "O QR Code venceu. Comece de novo." };
        const passo = acharPasso(decifrar(d.novo.enc), String(c.codigo ?? "").slice(0, 12), 0);
        if (passo === null) { d.falhas.push(agora()); return { erro: "Código errado. Confira se a hora do celular está no automático." }; }
        d.novo.passo = passo; return {};
      });
      if (r.erro) throw new Recusa(r.erro);
      return alterar((d) => { if (!d.novo?.passo) throw new Recusa("O QR Code venceu. Comece de novo."); d.totp = { enc: d.novo.enc, passo: d.novo.passo, desde: new Date().toISOString() }; d.novo = null; }, "autenticador", "autenticador_ligado");
    }
    if (a === "totpRemover") return alterar((d) => { d.totp = null; d.novo = null; }, null, "autenticador_removido");
    if (a === "codigosNovos") {
      if (!ativo(doc)) throw new Recusa("Ligue uma das camadas antes.");
      const codigos = await mudar(u, (d) => novosCodigos(u, d));
      await registrar("codigos_gerados", String(codigos.length), ctx);
      return ok({ codigos });
    }
    if (a === "exigir") return alterar((d) => {
      if (c.ligar && !conta(d, "yubikey")) throw new Recusa("Cadastre uma YubiKey antes.");
      if (c.ligar && !d.codigos.length) throw new Recusa("Gere os códigos de recuperação antes: sem eles, perder a chave tranca você fora.");
      d.exige = !!c.ligar; return { derruba: !!c.ligar };
    }, null, c.ligar ? "so_yubikey_ligado" : "so_yubikey_desligado");
    return { status: 400, corpo: { error: "Ação desconhecida." } };
  }

  return { tratar, versao: async (u) => { const { doc } = await ler(u); return ativo(doc) ? doc.e : 0; } };
}
