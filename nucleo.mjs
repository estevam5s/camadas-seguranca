// Camadas de segurança: YubiKey (só original, com PIN), biometria, autenticador (TOTP) e códigos de recuperação.
// Mesmas regras do Zynio e do yubico.json. Não depende de framework nem de banco: cada sistema entrega um "cofre"
//   cofre.ler(usuario)                 -> { v, doc } | null
//   cofre.gravar(usuario, v, doc)      -> true só se a versão guardada ainda for v (null = ainda não existe)
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import QRCode from "qrcode";
import { acharPasso, b64, base32, conferirCadastro, conferirUso, CONFIRME as CONFIRME_TEXTO, formasAceitas, hashCodigo as hashComum, LIMITE, MUITAS, opcoesDeCadastro, opcoesDeUso, POLITICA, Recusa, sortearCodigos, TIPOS, uriTotp } from "./comum.mjs";
import { abrir, assinar, PASSE_SEGUNDOS } from "./passe.mjs";

export { base32, codigoTotp, conferirFabrica, POLITICA, Recusa } from "./comum.mjs";
const CONFIRME = { error: CONFIRME_TEXTO, confirmar: true };
const agora = () => Math.floor(Date.now() / 1000);
const NOVO = () => ({ e: 1, chaves: [], totp: null, novo: null, codigos: [], exige: false, falhas: [], usados: [] });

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
  const hashCodigo = (u, c) => hashComum(derivada("camadas-codigos"), u, c);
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
  const formas = (d) => formasAceitas({ yubikeys: conta(d, "yubikey"), biometrias: conta(d, "biometria"), totp: d.totp, codigos: d.codigos.length, exige: d.exige }, !!sistema.conferirSenha);
  const novosCodigos = (u, d) => { const l = sortearCodigos(); d.codigos = l.map((c) => hashCodigo(u, c)); return l; };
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
    const opcoes = await opcoesDeUso({ tipo, rp: RP, credenciais: d.chaves.filter((c) => c.tipo === tipo).map((c) => c.id) });
    return { ok: true, desafio: await novoDesafio(`${uso}:${tipo}`, u, opcoes.challenge), opcoes };
  }
  /** Confere a resposta da chave e já avança o contador no doc. */
  async function usarChave(doc, tipo, d, resposta) {
    gastar(doc, d);
    const k = doc.chaves.find((c) => c.id === String(resposta?.id ?? "") && c.tipo === tipo);
    if (!k) throw new Recusa("Essa chave não está cadastrada aqui.");
    k.contador = await conferirUso({ chave: k, resposta, desafio: d.c, origem: ORIGEM, rp: RP }); k.usada = new Date().toISOString();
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
      if (d.falhas.length >= POLITICA.falhas) return { motivo: MUITAS, cheio: true };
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

  const TIPO = (t) => { if (!TIPOS.includes(t)) throw new Recusa("Tipo inválido."); return t; };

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
      if (conta(doc, tipo) >= POLITICA.maxChaves) throw new Recusa(LIMITE);
      const opcoes = await opcoesDeCadastro({ tipo, nome, rp: RP, email: ctx.usuario.email || "administrador", rotulo: ctx.usuario.nome || ctx.usuario.email || nome,
        userID: createHmac("sha256", derivada("camadas-usuario")).update(String(u)).digest(), credenciais: doc.chaves.map((k) => k.id) });
      return ok({ desafio: await novoDesafio(`cadastro:${tipo}`, u, opcoes.challenge), opcoes });
    }
    if (a === "cadastroConcluir") {
      const tipo = TIPO(c.tipo), d0 = await lerDesafio(c.desafio, `cadastro:${tipo}`, u);
      const n = await conferirCadastro({ tipo, resposta: c.resposta, desafio: d0.c, origem: ORIGEM, rp: RP, recusada: (m) => registrar("chave_recusada", m, ctx) });
      return alterar((d) => {
        gastar(d, d0);
        if (d.chaves.some((k) => k.id === n.id)) throw new Recusa("Esta chave já está cadastrada.");
        if (conta(d, tipo) >= POLITICA.maxChaves) throw new Recusa("Limite de chaves atingido.");
        d.chaves.push({ id: n.id, tipo, publica: n.publica, contador: n.contador, transportes: n.transportes, nome: n.rotulo, modelo: n.modelo, criada: new Date().toISOString(), usada: null });
        return { nome: n.rotulo };
      }, tipo, `${tipo}_cadastrada`, n.rotulo);
    }
    if (a === "remover") return alterar((d) => {
      const k = achar(d, c.id); if (!k) throw new Recusa("Chave não encontrada.");
      if (d.exige && k.tipo === "yubikey" && conta(d, "yubikey") <= 1) throw new Recusa("Desligue \"Só entrar com a YubiKey\" antes de remover a última.");
      d.chaves = d.chaves.filter((x) => x !== k); return { detalhe: k.nome };
    }, null, "chave_removida");
    if (a === "totpIniciar") {
      const s = randomBytes(20), texto = base32(s);
      await mudar(u, (d) => { d.novo = { enc: cifrar(s), em: agora() }; });
      const uri = uriTotp(nome, ctx.usuario.email || "administrador", texto);
      return ok({ texto, qr: await QRCode.toDataURL(uri, { margin: 1, width: 400, errorCorrectionLevel: "M" }) });
    }
    if (a === "totpAtivar") {
      const r = await mudar(u, (d) => {
        if (d.falhas.length >= POLITICA.falhas) return { erro: MUITAS };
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
