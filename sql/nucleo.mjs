// Camadas de segurança: YubiKey, biometria, autenticador (TOTP) e códigos de recuperação.
// Política do yubico.json, a mesma do Zynio e dos painéis Trilho, Nimbo, Ápice e Encaixe: PIN obrigatório e só YubiKey original.
// Sem framework: quem usa entrega as consultas, a conta e a sessão, e cuida dos cookies.
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import QRCode from "qrcode";
import { acharPasso, base32, conferirCadastro, conferirUso, CONFIRME as CONFIRME_TEXTO, COPIA, formasAceitas as formasComum, hashCodigo as hashComum, LIMITE, MUITAS, opcoesDeCadastro, opcoesDeUso, POLITICA, Recusa, sortearCodigos, temSegunda, TIPOS, uriTotp } from "../comum.mjs";
import ESQUEMA from "./camadas.sql";

const CONFIRME = { status: 409, corpo: { error: CONFIRME_TEXTO, confirmar: true } };
const sha256 = (t) => createHash("sha256").update(t).digest("hex");
const token = (n = 32) => randomBytes(n).toString("base64url");

/**
 * consulta(sql, params) devolve as linhas. mestra: Buffer de 32 bytes que só existe no servidor.
 * senhaConfere(conta, senha) confere a senha da conta. encerrarOutras(contaId, sessao) encerra as demais sessões e devolve quantas.
 */
export function criarCamadas({ consulta: q, nome, origem, mestra, senhaConfere, encerrarOutras, contarSessoes, auditar = () => {}, semSenha = true, duracao = "" }) {
  if (!Buffer.isBuffer(mestra) || mestra.length !== 32) throw new Error("camadas: a chave mestra precisa ter 32 bytes");
  const um = async (sql, p) => (await q(sql, p))[0] ?? null;
  const ORIGEM = origem.replace(/\/+$/, ""), RP = new URL(ORIGEM).hostname;
  const chave = (uso) => createHmac("sha256", mestra).update(`camadas:${uso}`).digest();
  const K = { cifra: chave("cifra"), codigos: chave("codigos"), usuario: chave("webauthn-usuario") };
  const cifrar = (buf, conta) => {
    const iv = randomBytes(12), c = createCipheriv("aes-256-gcm", K.cifra, iv); c.setAAD(Buffer.from(conta));
    const ct = Buffer.concat([c.update(buf), c.final()]); return "v1." + Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url");
  };
  const abrir = (t, conta) => {
    const b = Buffer.from(String(t).slice(3), "base64url"), d = createDecipheriv("aes-256-gcm", K.cifra, b.subarray(0, 12));
    d.setAAD(Buffer.from(conta)); d.setAuthTag(b.subarray(12, 28)); return Buffer.concat([d.update(b.subarray(28)), d.final()]);
  };

  // ---------------- estado ----------------
  async function estado(conta) {
    const r = await um(`select (select count(*)::int from cam_chaves where conta=$1 and tipo='yubikey') yubikeys, (select count(*)::int from cam_chaves where conta=$1 and tipo='biometria') biometrias,
      (select count(*)::int from cam_codigos where conta=$1 and usado_em is null) codigos, c.totp_enc is not null totp, c.totp_desde, coalesce(c.exige_chave,false) exige, coalesce(c.inatividade,0) inatividade
      from (select 1) x left join cam_conta c on c.conta=$1`, [conta]);
    return { yubikeys: r.yubikeys, biometrias: r.biometrias, codigos: r.codigos, totp: !!r.totp, totpDesde: r.totp_desde, exigeChave: r.exige, inatividade: r.inatividade };
  }
  const formasAceitas = (e) => formasComum({ ...e, exige: e.exigeChave });
  const ajustar = (conta, c) => q(`insert into cam_conta (conta, exige_chave, inatividade) values ($1, coalesce($2,false), coalesce($3,0))
    on conflict (conta) do update set exige_chave=coalesce($2,cam_conta.exige_chave), inatividade=coalesce($3,cam_conta.inatividade), mudou_em=now()`, [conta, c.exige ?? null, c.inatividade ?? null]);

  // ---------------- tentativas ----------------
  const FORA = MUITAS;
  const bloqueado = async (quem, ip) => {
    const r = await um(`select count(*) filter (where quem=$1)::int a, count(*)::int b from cam_tentativas where not certo and em > now()-interval '15 minutes' and (quem=$1 or ip=$2)`, [quem, ip]);
    return r.a >= POLITICA.falhas || r.b >= 20;
  };
  async function anotar(quem, ip, certo) {
    if (certo) await q("delete from cam_tentativas where quem=$1", [quem]); else await q("insert into cam_tentativas (quem, ip, certo) values ($1,$2,false)", [quem, ip]);
    await q("delete from cam_tentativas where em < now()-interval '30 days'");
  }

  // ---------------- desafios (uso único, 5 minutos) ----------------
  async function guardarDesafio(uso, desafio, conta, ip) {
    const id = token(18);
    await q("delete from cam_desafios where vence < now()");
    await q(`insert into cam_desafios (id,uso,desafio,conta,ip,vence) values ($1,$2,$3,$4,$5, now()+interval '${POLITICA.desafioSegundos} seconds')`, [id, uso, desafio, conta, ip]);
    return id;
  }
  async function usarDesafio(id, uso, conta) {
    const d = await um("delete from cam_desafios where id=$1 and uso=$2 and conta is not distinct from $3::text and vence > now() returning desafio", [String(id), uso, conta]);
    if (!d) throw new Recusa("O pedido venceu ou já foi usado. Tente de novo.");
    return d.desafio;
  }

  // ---------------- chaves (YubiKey e biometria) ----------------
  const chaves = (conta) => q("select id, tipo, nome, modelo, original, criada_em, usada_em from cam_chaves where conta=$1 order by criada_em", [conta]);
  async function opcoesCadastro(conta, tipo, ip) {
    const tem = await q("select credencial, tipo from cam_chaves where conta=$1", [conta.id]);
    if (tem.filter((c) => c.tipo === tipo).length >= POLITICA.maxChaves) throw new Recusa(LIMITE);
    const opcoes = await opcoesDeCadastro({ tipo, nome, rp: RP, email: conta.email, rotulo: conta.nome || conta.email, userID: createHmac("sha256", K.usuario).update(conta.id).digest(), credenciais: tem.map((c) => c.credencial) });
    return { desafio: await guardarDesafio(`cadastro:${tipo}`, opcoes.challenge, conta.id, ip), opcoes };
  }
  async function cadastrarChave(conta, tipo, desafio, resposta, rotulo) {
    const k = await conferirCadastro({ tipo, resposta, desafio: await usarDesafio(desafio, `cadastro:${tipo}`, conta), origem: ORIGEM, rp: RP });
    if ((await um("select count(*)::int n from cam_chaves where conta=$1 and tipo=$2", [conta, tipo])).n >= POLITICA.maxChaves) throw new Recusa("Limite de chaves atingido.");
    const n = String(rotulo || "").trim().slice(0, 60) || k.rotulo;
    const r = await um(`insert into cam_chaves (conta,tipo,credencial,chave_publica,contador,transportes,nome,modelo,aaguid,original) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) on conflict (credencial) do nothing returning id`,
      [conta, tipo, k.id, k.publica, k.contador, JSON.stringify(k.transportes), n, k.modelo, k.aaguid, tipo === "yubikey"]);
    if (!r) throw new Recusa("Esta chave já está cadastrada.");
    return n;
  }
  /** conta nula: entrada sem senha. Com conta: segunda etapa ou confirmação. */
  async function opcoesUso(tipo, conta, uso, ip) {
    const lista = await q("select credencial from cam_chaves where tipo=$1 and ($2::text is null or conta=$2) order by id desc limit 50", [tipo, conta]);
    const opcoes = await opcoesDeUso({ tipo, rp: RP, credenciais: lista.map((c) => c.credencial) });
    return { desafio: await guardarDesafio(`${uso}:${tipo}`, opcoes.challenge, conta, ip), opcoes };
  }
  async function usarChave(tipo, conta, uso, desafio, resposta) {
    const esperado = await usarDesafio(desafio, `${uso}:${tipo}`, conta);
    const k = await um("select * from cam_chaves where credencial=$1 and tipo=$2 and ($3::text is null or conta=$3)", [String(resposta?.id ?? ""), tipo, conta]);
    if (!k) throw new Recusa("Essa chave não está cadastrada aqui.");
    const contador = await conferirUso({ chave: { id: k.credencial, publica: k.chave_publica, contador: k.contador, transportes: k.transportes }, resposta, desafio: esperado, origem: ORIGEM, rp: RP });
    // grava só se o contador ainda não andou: duas respostas com o mesmo número não passam juntas
    if (!(await um("update cam_chaves set contador=$2::bigint, usada_em=now() where id=$1 and (contador < $2::bigint or ($2::bigint=0 and contador=0)) returning id", [k.id, contador]))) throw new Recusa(COPIA);
    return k.conta;
  }

  // ---------------- autenticador e códigos ----------------
  async function conferirTotp(conta, codigo) {
    const r = await um("select totp_enc, totp_passo from cam_conta where conta=$1", [conta]);
    if (!r?.totp_enc) return false;
    const p = acharPasso(abrir(r.totp_enc, conta), codigo, Number(r.totp_passo));
    // o mesmo código não vale duas vezes
    return p !== null && !!(await um("update cam_conta set totp_passo=$2 where conta=$1 and totp_passo < $2 returning conta", [conta, p]));
  }
  const hashCodigo = (conta, c) => hashComum(K.codigos, conta, c);
  async function gerarCodigos(conta) {
    const novos = sortearCodigos();
    await q("with fora as (delete from cam_codigos where conta=$1) insert into cam_codigos (conta, hash) select $1, unnest($2::text[])", [conta, novos.map((c) => hashCodigo(conta, c))]);
    return novos;
  }
  const usarCodigo = async (conta, c) => !!(await um("update cam_codigos set usado_em=now() where conta=$1 and hash=$2 and usado_em is null returning id", [conta, hashCodigo(conta, c)]));
  async function limparSeVazio(conta) {
    if (temSegunda(await estado(conta))) return;
    await q("delete from cam_codigos where conta=$1", [conta]); await ajustar(conta, { exige: false });
  }

  // ---------------- sessões próprias (o Guard usa as dele) ----------------
  const sessao = {
    async abrir(conta, metodo, { ip = "", navegador = "", horas = 12 } = {}) {
      const t = token();
      await q("delete from cam_sessoes where vence < now()-interval '7 days' or encerrada_em < now()-interval '7 days'");
      await q("insert into cam_sessoes (id, conta, metodo, ip, navegador, vence) values ($1,$2,$3,$4,$5, now()+make_interval(hours => $6))", [sha256(t), conta, metodo, ip, String(navegador).slice(0, 300), horas]);
      return t;
    },
    async ler(t) {
      if (!t || t.length < 40 || t.length > 100) return null;
      const s = await um(`select s.id, s.conta, s.metodo, s.vista_em < now()-interval '1 minute' velha from cam_sessoes s left join cam_conta c on c.conta=s.conta where s.id=$1 and s.encerrada_em is null and s.vence > now()
        and (coalesce(c.inatividade,0)=0 or s.vista_em > now()-make_interval(mins => c.inatividade))`, [sha256(t)]);
      if (s?.velha) q("update cam_sessoes set vista_em=now() where id=$1", [s.id]).catch(() => {});
      return s;
    },
    encerrar: (id) => q("update cam_sessoes set encerrada_em=now() where id=$1", [id]),
    encerrarOutras: async (conta, id) => (await q("update cam_sessoes set encerrada_em=now() where conta=$1 and id<>$2 and encerrada_em is null and vence > now() returning id", [conta, id])).length,
    contar: async (conta) => (await um("select count(*)::int n from cam_sessoes where conta=$1 and encerrada_em is null and vence > now()", [conta])).n,
  };
  encerrarOutras ??= sessao.encerrarOutras; contarSessoes ??= sessao.contar;

  // ---------------- confirmação recente ----------------
  const confirmada = async (s, metodo) => !!s && !!(await um(`select 1 from cam_confirmadas where sessao=$1 and em > now()-interval '${POLITICA.confirmacao} seconds' and ($2::text is null or metodo=$2)`, [s, metodo ?? null]));
  const marcarConfirmada = async (s, metodo) => {
    await q("delete from cam_confirmadas where em < now()-interval '1 day'");
    await q("insert into cam_confirmadas (sessao, metodo) values ($1,$2) on conflict (sessao) do update set metodo=$2, em=now()", [s, metodo]);
  };

  // ---------------- segunda etapa ----------------
  /** Chame com a senha já conferida. Nulo: não há camadas, pode abrir a sessão. */
  async function depoisDaSenha(conta, ip, extra = {}) {
    const e = await estado(conta);
    if (!temSegunda(e)) return null;
    const t = token();
    await q("delete from cam_etapas where vence < now()");
    await q(`insert into cam_etapas (conta, hash, ip, extra, vence) values ($1,$2,$3,$4, now()+interval '${POLITICA.etapaMinutos} minutes')`, [conta, sha256(t), ip, JSON.stringify(extra)]);
    return { etapa: t, formas: formasAceitas(e) };
  }
  async function etapaAtual(t, ip) {
    const e = t && await um("select id, conta, extra from cam_etapas where hash=$1 and vence > now() and erros < $2", [sha256(t), POLITICA.falhas]);
    if (!e) throw new Recusa("O tempo desta etapa acabou. Entre de novo com a senha.");
    if (await bloqueado(`etapa:${e.conta}`, ip)) throw new Recusa(FORA);
    return e;
  }
  async function concluirEtapa(e, metodo, ip, confere) {
    if (!formasAceitas(await estado(e.conta)).includes(metodo)) throw new Recusa("Esta forma não está liberada para a conta.");
    // conta a tentativa antes de conferir: pedidos em paralelo não ganham chances extras
    if (!(await um("update cam_etapas set erros=erros+1 where id=$1 and erros < $2 and vence > now() returning id", [e.id, POLITICA.falhas]))) throw new Recusa("Muitas tentativas. Entre de novo com a senha.");
    let certo = false, motivo = "Código errado ou já usado.";
    try { certo = await confere(); } catch (x) { if (!(x instanceof Recusa)) throw x; motivo = x.message; }
    await anotar(`etapa:${e.conta}`, ip, certo);
    if (!certo) { auditar(e.conta, "segunda_etapa_errada", metodo, ip); throw new Recusa(motivo); }
    if (!(await um("delete from cam_etapas where id=$1 returning id", [e.id]))) throw new Recusa("Esta etapa já foi concluída.");
    auditar(e.conta, "segunda_etapa_certa", metodo, ip);
    return { corpo: { ok: true }, etapa: null, entrar: { conta: e.conta, metodo, extra: e.extra } };
  }

  // ---------------- rotas ----------------
  const tipoDe = (b) => { if (!TIPOS.includes(b?.tipo)) throw new Recusa("Tipo inválido."); return b.tipo; };
  const ok = (x = {}) => ({ corpo: { ok: true, ...x } });
  const texto = (v, n) => (typeof v === "string" ? v.slice(0, n) : "");

  const publicas = {
    async formas() {
      if (!semSenha) return ok({ tipos: [] });
      const r = await q(`select distinct k.tipo from cam_chaves k left join cam_conta c on c.conta=k.conta where k.tipo='yubikey' or not coalesce(c.exige_chave,false)`);
      return ok({ tipos: TIPOS.filter((t) => r.some((x) => x.tipo === t)) });
    },
    async "entrar/opcoes"(b, { ip }) {
      if (!semSenha) throw new Recusa("Aqui a chave entra depois da senha.");
      const tipo = tipoDe(b); if (await bloqueado("(sem senha)" + ip, ip)) throw new Recusa(FORA);
      return ok(await opcoesUso(tipo, null, "entrar", ip));
    },
    async "entrar/chave"(b, { ip }) {
      if (!semSenha) throw new Recusa("Aqui a chave entra depois da senha.");
      const tipo = tipoDe(b), quem = "(sem senha)" + ip; if (await bloqueado(quem, ip)) throw new Recusa(FORA);
      let conta;
      try { conta = await usarChave(tipo, null, "entrar", b.desafio, b.resposta); } catch (e) { await anotar(quem, ip, false); auditar(null, "chave_recusada", tipo, ip); throw e; }
      if (tipo !== "yubikey" && (await estado(conta)).exigeChave) throw new Recusa("Esta conta só entra com a YubiKey.");
      return { corpo: { ok: true }, entrar: { conta, metodo: tipo, extra: {} } };
    },
    async "etapa/ver"(b, { etapa, ip }) { const e = await etapaAtual(etapa, ip); return ok({ formas: formasAceitas(await estado(e.conta)) }); },
    async "etapa/opcoes"(b, { etapa, ip }) { const tipo = tipoDe(b), e = await etapaAtual(etapa, ip); return ok(await opcoesUso(tipo, e.conta, "etapa", ip)); },
    async "etapa/chave"(b, { etapa, ip }) { const tipo = tipoDe(b), e = await etapaAtual(etapa, ip); return concluirEtapa(e, tipo, ip, async () => !!(await usarChave(tipo, e.conta, "etapa", b.desafio, b.resposta))); },
    async "etapa/codigo"(b, { etapa, ip }) {
      const e = await etapaAtual(etapa, ip), c = texto(b.codigo, 30), m = b.metodo === "recuperacao" ? "recuperacao" : "autenticador";
      return concluirEtapa(e, m, ip, () => (m === "recuperacao" ? usarCodigo(e.conta, c) : conferirTotp(e.conta, c)));
    },
    async "etapa/sair"(b, { etapa }) { if (etapa) await q("delete from cam_etapas where hash=$1", [sha256(etapa)]); return { corpo: { ok: true }, etapa: null }; },
  };

  /** Depois da primeira camada: códigos de recuperação e fim das sessões que entraram só com a senha. */
  async function depoisDeLigar(conta, s, primeira, ip) {
    if (primeira) await encerrarOutras(conta, s);
    if ((await estado(conta)).codigos) return null;
    auditar(conta, "codigos_gerados", String(POLITICA.codigos), ip);
    return gerarCodigos(conta);
  }
  // [precisa ter confirmado há pouco?, função]
  const privadas = {
    ver: [false, async (b, { conta, sessao: s }) => {
      const e = await estado(conta.id);
      return ok({ nome, estado: e, segunda: temSegunda(e), formas: formasAceitas(e), chaves: await chaves(conta.id), sessoes: await contarSessoes(conta.id, s), duracao });
    }],
    vivo: [false, async () => ok()],
    "confirmar/opcoes": [false, async (b, { conta, ip }) => ok(await opcoesUso(tipoDe(b), conta.id, "confirmar", ip))],
    confirmar: [false, async (b, { conta, sessao: s, ip }) => {
      const quem = `confirmar:${conta.id}`, m = b.metodo; if (await bloqueado(quem, ip)) throw new Recusa(FORA);
      if (!formasAceitas(await estado(conta.id)).includes(m)) throw new Recusa("Esta forma não está liberada para a conta.");
      let certo = false, motivo = m === "senha" ? "A senha não confere." : "Código errado ou já usado.";
      try {
        if (m === "senha") certo = await senhaConfere(conta, texto(b.codigo, 200));
        else if (m === "autenticador") certo = await conferirTotp(conta.id, texto(b.codigo, 12));
        else if (m === "recuperacao") certo = await usarCodigo(conta.id, texto(b.codigo, 30));
        else certo = !!(await usarChave(m, conta.id, "confirmar", b.desafio, b.resposta));
      } catch (x) { if (!(x instanceof Recusa)) throw x; motivo = x.message; }
      await anotar(quem, ip, certo);
      if (!certo) { auditar(conta.id, "confirmacao_errada", m, ip); throw new Recusa(motivo); }
      await marcarConfirmada(s, m); auditar(conta.id, "identidade_confirmada", m, ip);
      return ok();
    }],
    "cadastro/opcoes": [true, async (b, { conta, ip }) => ok(await opcoesCadastro(conta, tipoDe(b), ip))],
    "cadastro/concluir": [true, async (b, { conta, sessao: s, ip }) => {
      const tipo = tipoDe(b), primeira = !temSegunda(await estado(conta.id));
      let n;
      try { n = await cadastrarChave(conta.id, tipo, b.desafio, b.resposta, texto(b.nome, 60)); } catch (e) { if (e instanceof Recusa) auditar(conta.id, "chave_recusada", `${tipo}: ${e.message}`.slice(0, 200), ip); throw e; }
      auditar(conta.id, `${tipo}_cadastrada`, n, ip);
      return ok({ nome: n, codigos: await depoisDeLigar(conta.id, s, primeira, ip) });
    }],
    "chave/remover": [true, async (b, { conta, ip }) => {
      const e = await estado(conta.id), id = Number(b.id) || 0, alvo = await um("select tipo from cam_chaves where id=$1 and conta=$2", [id, conta.id]);
      if (e.exigeChave && alvo?.tipo === "yubikey" && e.yubikeys <= 1) throw new Recusa("Desligue \"Só entrar com a YubiKey\" antes de remover a última.");
      const r = await um("delete from cam_chaves where id=$1 and conta=$2 returning nome, tipo", [id, conta.id]);
      if (!r) throw new Recusa("Chave não encontrada.");
      await limparSeVazio(conta.id); auditar(conta.id, `${r.tipo}_removida`, r.nome, ip); return ok();
    }],
    "chave/renomear": [false, async (b, { conta }) => {
      const n = texto(b.nome, 60).trim(); if (!n) throw new Recusa("Escreva um nome.");
      await q("update cam_chaves set nome=$3 where id=$1 and conta=$2", [Number(b.id) || 0, conta.id, n]); return ok();
    }],
    "totp/iniciar": [true, async (b, { conta }) => {
      const segredo = randomBytes(20), t = base32(segredo);
      await q("insert into cam_conta (conta, totp_novo_enc, totp_novo_em) values ($1,$2,now()) on conflict (conta) do update set totp_novo_enc=excluded.totp_novo_enc, totp_novo_em=now()", [conta.id, cifrar(segredo, conta.id)]);
      const uri = uriTotp(nome, conta.email, t);
      return ok({ texto: t, qr: "data:image/svg+xml;base64," + Buffer.from(await QRCode.toString(uri, { type: "svg", margin: 1, errorCorrectionLevel: "M" })).toString("base64") });
    }],
    "totp/ativar": [true, async (b, { conta, sessao: s, ip }) => {
      const quem = `ativar:${conta.id}`; if (await bloqueado(quem, ip)) throw new Recusa(FORA);
      const r = await um("select totp_novo_enc from cam_conta where conta=$1 and totp_novo_em > now()-interval '15 minutes'", [conta.id]);
      if (!r?.totp_novo_enc) throw new Recusa("O QR Code venceu. Comece de novo.");
      const primeira = !temSegunda(await estado(conta.id)), p = acharPasso(abrir(r.totp_novo_enc, conta.id), texto(b.codigo, 12), 0);
      if (p === null) { await anotar(quem, ip, false); throw new Recusa("Código errado. Confira se a hora do celular está no automático."); }
      await q("update cam_conta set totp_enc=totp_novo_enc, totp_novo_enc=null, totp_novo_em=null, totp_desde=now(), totp_passo=$2, mudou_em=now() where conta=$1", [conta.id, p]);
      auditar(conta.id, "autenticador_ligado", "", ip); return ok({ codigos: await depoisDeLigar(conta.id, s, primeira, ip) });
    }],
    "totp/remover": [true, async (b, { conta, ip }) => {
      await q("update cam_conta set totp_enc=null, totp_desde=null, totp_passo=0, totp_novo_enc=null, mudou_em=now() where conta=$1", [conta.id]);
      await limparSeVazio(conta.id); auditar(conta.id, "autenticador_removido", "", ip); return ok();
    }],
    codigos: [true, async (b, { conta, ip }) => {
      if (!temSegunda(await estado(conta.id))) throw new Recusa("Ligue uma das camadas antes.");
      auditar(conta.id, "codigos_gerados", String(POLITICA.codigos), ip); return ok({ codigos: await gerarCodigos(conta.id) });
    }],
    exigir: [false, async (b, { conta, sessao: s, ip }) => {
      const ligar = b.ligar === true;
      // ligar pede a própria YubiKey nesta sessão: prova que ela funciona antes de fechar as outras portas
      if (!(await confirmada(s, ligar ? "yubikey" : undefined))) return CONFIRME;
      const e = await estado(conta.id);
      if (ligar && !e.yubikeys) throw new Recusa("Cadastre uma YubiKey antes.");
      if (ligar && !e.codigos) throw new Recusa("Gere os códigos de recuperação antes: sem eles, perder a chave tranca você fora.");
      await ajustar(conta.id, { exige: ligar }); auditar(conta.id, ligar ? "so_yubikey_ligado" : "so_yubikey_desligado", "", ip); return ok();
    }],
    inatividade: [true, async (b, { conta, ip }) => {
      if (![0, 15, 30, 60, 120].includes(b.minutos)) throw new Recusa("Valor inválido.");
      await ajustar(conta.id, { inatividade: b.minutos }); auditar(conta.id, "inatividade_alterada", String(b.minutos), ip); return ok();
    }],
    "sessoes/encerrar": [false, async (b, { conta, sessao: s, ip }) => { const n = await encerrarOutras(conta.id, s); auditar(conta.id, "outras_sessoes_encerradas", String(n), ip); return ok({ n }); }],
  };

  /** ctx: { conta: {id,email,nome} | null, sessao: id | null, etapa: passe | null, ip }. Devolve { status, corpo, etapa?, entrar? }. */
  async function tratar(rota, corpo, ctx) {
    const b = corpo && typeof corpo === "object" ? corpo : {};
    try {
      if (Object.hasOwn(publicas, rota)) return { status: 200, ...(await publicas[rota](b, ctx)) };
      if (!Object.hasOwn(privadas, rota)) return { status: 404, corpo: { error: "Rota não encontrada." } };
      if (!ctx.conta || !ctx.sessao) return { status: 401, corpo: { error: "Entre para continuar." } };
      const [sensivel, fn] = privadas[rota];
      if (sensivel && !(await confirmada(ctx.sessao))) return CONFIRME;
      return { status: 200, ...(await fn(b, ctx)) };
    } catch (e) {
      if (e instanceof Recusa) return { status: 400, corpo: { error: e.message } };
      throw e;
    }
  }
  /** Emergência: perdeu a chave, o celular e os códigos. Só por linha de comando no servidor. */
  async function tirarTudo(conta) {
    for (const t of ["cam_chaves", "cam_codigos", "cam_conta", "cam_etapas"]) await q(`delete from ${t} where conta=$1`, [conta]);
    await encerrarOutras(conta, ""); auditar(conta, "camadas_removidas_no_servidor", "", "servidor");
  }
  return { preparar: async () => { for (const c of ESQUEMA.split(/;\s*\n/)) if (c.trim()) await q(c); }, tratar, depoisDaSenha, estado, temSegunda, confirmada, CONFIRME, sessao, tirarTudo };
}
