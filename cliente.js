// Telas das camadas de segurança, sem framework: a mesma em todos os sistemas. Todo texto entra por textContent.
const ICONE = {
  yubikey: "M2.6 17.4A2 2 0 0 0 2 18.8V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1h1a1 1 0 0 0 1-1v-1h1a1 1 0 0 0 .7-.3l1-1a6.5 6.5 0 1 0-4-4z M16.5 7.5h.01",
  biometria: "M12 10a2 2 0 0 0-2 2c0 1 0 2.6-.26 4 M14 13.12c0 2.38 0 6.38-1 8.88 M17.29 21.02c.12-.6.43-2.3.5-3.02 M2 12a10 10 0 0 1 18-6 M2 16h.01 M21.8 16c.2-2 .131-5.354 0-6 M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2 M8.65 22c.21-.66.45-1.32.57-2 M9 6.8a6 6 0 0 1 9 5.2v2",
  autenticador: "M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z M12 18h.01",
  recuperacao: "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M4.93 4.93l4.24 4.24 M14.83 9.17l4.24-4.24 M14.83 14.83l4.24 4.24 M9.17 14.83l-4.24 4.24",
  senha: "M7 11V7a5 5 0 0 1 10 0v4 M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z",
  escudo: "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z M9 12l2 2 4-4",
};
const NOMES = { yubikey: "YubiKey", biometria: "Biometria", autenticador: "Autenticador", recuperacao: "Código de recuperação", senha: "Senha" };

function el(tag, attrs, ...filhos) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked") n[k] = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...filhos.flat(3).filter((f) => f != null && f !== false).map((f) => (f.nodeType ? f : document.createTextNode(String(f)))));
  return n;
}
function icone(nome) {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"), p = document.createElementNS(NS, "path");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", class: "cmd-i", "aria-hidden": "true" })) s.setAttribute(k, v);
  p.setAttribute("d", ICONE[nome]); s.append(p); return s;
}
const dia = (s) => (s ? new Date(s).toLocaleDateString("pt-BR", { timeZone: "America/Sao_Paulo" }) : "nunca");

// ---------------- navegador <-> chave ----------------
const deB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const paraB64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function amigavel(e, tipo) {
  if (e?.name === "NotAllowedError" || e?.name === "AbortError") return tipo === "yubikey" ? "A chave não foi tocada a tempo ou o pedido foi cancelado. Encoste o dedo no disco dourado quando ela piscar." : "A biometria foi cancelada ou o tempo acabou.";
  if (e?.name === "InvalidStateError") return "Este aparelho ou chave já está cadastrado.";
  if (e?.name === "SecurityError") return "Isto só funciona no endereço oficial do sistema.";
  if (e?.name === "NotSupportedError") return "Este navegador ou aparelho não aceita esta forma de entrar.";
  return "O navegador não concluiu o pedido. Tente de novo.";
}
async function comChave(tipo, o, criar) {
  if (!window.PublicKeyCredential) return { error: "Este navegador não aceita chaves de segurança. Use Chrome, Edge, Firefox ou Safari atualizados." };
  const p = o.opcoes, lista = (l) => (l || []).map((c) => ({ ...c, type: "public-key", id: deB64(c.id) }));
  try {
    const c = criar
      ? await navigator.credentials.create({ publicKey: { ...p, challenge: deB64(p.challenge), user: { ...p.user, id: deB64(p.user.id) }, excludeCredentials: lista(p.excludeCredentials) } })
      : await navigator.credentials.get({ publicKey: { ...p, challenge: deB64(p.challenge), allowCredentials: lista(p.allowCredentials) } });
    const r = c.response, response = { clientDataJSON: paraB64(r.clientDataJSON) };
    if (criar) Object.assign(response, { attestationObject: paraB64(r.attestationObject), transports: r.getTransports?.() ?? [] });
    else Object.assign(response, { authenticatorData: paraB64(r.authenticatorData), signature: paraB64(r.signature), userHandle: r.userHandle ? paraB64(r.userHandle) : undefined });
    return { resposta: { id: c.id, rawId: paraB64(c.rawId), type: c.type, response, clientExtensionResults: c.getClientExtensionResults(), authenticatorAttachment: c.authenticatorAttachment ?? undefined } };
  } catch (e) { return { error: amigavel(e, tipo) }; }
}

/** opcoes: { url, cabecalhos?() -> objeto, destino, sair?() } */
export function criarTelas(opcoes = {}) {
  const url = opcoes.url || "/api/camadas";
  async function api(acao, dados = {}) {
    try {
      const r = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", ...((await opcoes.cabecalhos?.()) || {}) }, body: JSON.stringify({ acao, ...dados }) });
      return await r.json();
    } catch { return { error: "Sem resposta do servidor. Tente de novo." }; }
  }
  const usarChave = async (tipo, pedido, entrega) => {
    const o = await api(pedido, { tipo }); if (!o.ok) return o;
    const x = await comChave(tipo, o, false); if (x.error) return x;
    return entrega({ desafio: o.desafio, resposta: x.resposta });
  };

  /** Bloco com as formas aceitas: usado na segunda etapa e na janela de confirmar. */
  function blocoFormas(formas, uso, feito) {
    const caixa = el("div", { class: "cmd-formas" }); let atual = formas[0];
    const desenhar = (erro) => {
      const aviso = el("p", { class: "cmd-erro", role: "alert", hidden: !erro }, erro || "");
      const entregar = async (metodo, dado, botao) => {
        botao.disabled = true;
        const r = await api(uso, { metodo, dado });
        if (r.ok) return feito();
        desenhar(r.error);
      };
      let corpo;
      if (atual === "yubikey" || atual === "biometria") {
        const b = el("button", { type: "button", class: "cmd-b cmd-b1 cmd-largo", onclick: async () => {
          b.disabled = true; aviso.hidden = true;
          const r = await usarChave(atual, `${uso}Opcoes`, (dado) => api(uso, { metodo: atual, dado }));
          if (r.ok) feito(); else desenhar(r.error);
        } }, icone(atual), atual === "yubikey" ? "Usar a YubiKey" : "Usar a biometria");
        corpo = el("div", {}, el("p", { class: "cmd-suave" }, atual === "yubikey" ? "Conecte a chave, digite o PIN dela e toque no disco dourado." : "Confirme com a digital ou o rosto neste aparelho."), b);
      } else {
        const id = `cmd-${uso}-${atual}`, b = el("button", { class: "cmd-b cmd-b1 cmd-largo" }, "Confirmar");
        const campo = el("input", atual === "senha" ? { id, type: "password", autocomplete: "current-password", required: true, class: "cmd-campo" }
          : atual === "autenticador" ? { id, inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7, required: true, class: "cmd-campo cmd-mono" }
          : { id, autocomplete: "off", autocapitalize: "characters", maxlength: 14, placeholder: "XXXXX-XXXXX", required: true, class: "cmd-campo cmd-mono" });
        corpo = el("form", { onsubmit: (e) => { e.preventDefault(); entregar(atual, campo.value, b); } },
          el("label", { class: "cmd-rotulo", for: id }, atual === "senha" ? "Sua senha" : atual === "autenticador" ? "Código de 6 números do aplicativo" : "Um dos códigos que você guardou"), campo, b);
        setTimeout(() => campo.focus(), 30);
      }
      const outras = formas.filter((f) => f !== atual);
      caixa.replaceChildren(corpo, aviso, ...(outras.length ? [el("div", { class: "cmd-outras" }, el("p", { class: "cmd-suave" }, "Ou use outra forma"), el("div", { class: "cmd-linha" }, outras.map((f) => el("button", { type: "button", class: "cmd-b", onclick: () => { atual = f; desenhar(); } }, icone(f), NOMES[f]))))] : []));
    };
    desenhar(); return caixa;
  }

  function janela(titulo, texto, corpo, fechavel) {
    const d = el("dialog", { class: `cmd cmd-janela ${opcoes.classe || ""}`, "aria-label": titulo }, el("h2", {}, titulo), el("p", { class: "cmd-suave" }, texto), corpo);
    d.addEventListener("cancel", (e) => { if (!fechavel) e.preventDefault(); });
    d.addEventListener("close", () => d.remove());
    document.body.append(d); d.showModal(); return d;
  }
  /** Faz a ação; se o servidor pedir, abre "Confirme que é você" e repete uma vez. */
  async function comConfirmacao(fn, so) {
    const r = await fn(); if (!r.confirmar) return r;
    const f = await api("formas"); if (!f.ok) return f;
    const formas = so ? f.formas.filter((x) => x === so) : f.formas;
    if (!formas.length) return { error: r.error };
    const certo = await new Promise((fim) => {
      let ok = false;
      const cancelar = el("button", { type: "button", class: "cmd-b", onclick: () => d.close() }, "Cancelar");
      const d = janela("Confirme que é você", "Vale por 10 minutos nesta sessão.", el("div", {}, blocoFormas(formas, "confirmar", () => { ok = true; d.close(); }), el("div", { class: "cmd-linha cmd-fim" }, cancelar)), true);
      d.addEventListener("close", () => fim(ok));
    });
    return certo ? fn() : { error: "Você cancelou a confirmação." };
  }

  function mostrarCodigos(nome, id, lista) {
    const texto = `Códigos de recuperação: ${nome}\n\n${lista.join("\n")}\n\nCada código vale uma vez.\n`;
    return new Promise((fim) => {
      const concluir = el("button", { type: "button", class: "cmd-b cmd-b1 cmd-largo", disabled: true, onclick: () => d.close() }, "Concluir");
      const copiar = el("button", { type: "button", class: "cmd-b", onclick: async () => { try { await navigator.clipboard.writeText(texto); copiar.textContent = "Copiado"; } catch { copiar.textContent = "Não copiou"; } } }, "Copiar");
      const d = janela(`Códigos de recuperação do ${nome}`, "Cada um vale uma vez e entra no lugar da segunda etapa se você perder a chave ou o celular. Eles não aparecem de novo.", el("div", {},
        el("ol", { class: "cmd-codigos" }, lista.map((c) => el("li", {}, c))),
        el("div", { class: "cmd-linha" }, copiar, el("button", { type: "button", class: "cmd-b", onclick: () => { const u = URL.createObjectURL(new Blob([texto], { type: "text/plain" })); const a = el("a", { href: u, download: `codigos-${id}.txt` }); a.click(); setTimeout(() => URL.revokeObjectURL(u), 1000); } }, "Baixar")),
        el("label", { class: "cmd-marca" }, el("input", { type: "checkbox", onchange: (e) => { concluir.disabled = !e.target.checked; } }), "Guardei os códigos em um lugar seguro"), concluir), false);
      d.addEventListener("close", fim);
    });
  }

  /** Painel com as quatro camadas. */
  async function painel(alvo) {
    alvo.classList.add("cmd"); let aviso = null, qr = null, tirando = null, renomeando = null;
    const carregar = async () => { const e = await api("estado"); desenhar(e); };
    const rodar = async (botao, fn, certo) => {
      if (botao) botao.disabled = true;
      const r = await fn(); aviso = r.ok ? certo && { ok: certo } : { erro: r.error }; tirando = null;
      if (r.ok && r.codigos) await mostrarCodigos(dados.nome, dados.id, r.codigos);
      await carregar(); return r;
    };
    let dados = {};
    const nova = (tipo) => async () => {
      const o = await comConfirmacao(() => api("cadastroOpcoes", { tipo })); if (!o.ok) return o;
      const x = await comChave(tipo, o, true); if (x.error) return x;
      return api("cadastroConcluir", { tipo, desafio: o.desafio, resposta: x.resposta });
    };
    const botao = (texto, fn, certo, cls = "") => { const b = el("button", { type: "button", class: `cmd-b ${cls}`, onclick: () => rodar(b, fn, certo) }, texto); return b; };
    const troca = (texto, fn, cls = "") => el("button", { type: "button", class: `cmd-b ${cls}`, onclick: () => { fn(); desenhar(dados); } }, texto);
    const cartao = (nome, titulo, ligada, resumo, ...corpo) => el("section", { class: "cmd-cartao", "aria-label": titulo },
      el("header", {}, icone(nome), el("h3", {}, titulo), el("span", { class: ligada ? "cmd-selo on" : "cmd-selo" }, ligada ? "Ligada" : "Desligada")), el("p", { class: "cmd-suave" }, resumo), ...corpo);
    const linhaChave = (c) => el("li", {}, renomeando === c.id
      ? el("form", { class: "cmd-linha", onsubmit: (e) => { e.preventDefault(); const nome = e.target.querySelector("input").value; renomeando = null; rodar(null, () => api("renomear", { id: c.id, nome })); } }, el("input", { class: "cmd-campo cmd-cresce", "aria-label": "Nome", maxlength: 60, value: c.nome }), el("button", { class: "cmd-b" }, "Salvar"))
      : [el("div", { class: "cmd-cresce" }, el("b", {}, c.nome), el("span", { class: "cmd-suave cmd-mini" }, `${c.modelo ? "Original da Yubico. " : ""}Desde ${dia(c.criada)}, último uso ${dia(c.usada)}`)),
        el("div", { class: "cmd-linha" }, tirando === c.id
          ? [botao("Confirmar", () => comConfirmacao(() => api("remover", { id: c.id })), "Removida.", "cmd-perigo"), troca("Cancelar", () => { tirando = null; })]
          : [troca("Renomear", () => { renomeando = c.id; }), troca("Remover", () => { tirando = c.id; })])]);

    function desenhar(e) {
      dados = e;
      if (!e.ok) { alvo.replaceChildren(el("p", { class: "cmd-erro", role: "alert" }, e.error || "Não foi possível carregar as camadas.")); return; }
      if (!e.passou) { location.assign(opcoes.etapa || "/login"); return; }
      const yk = e.chaves.filter((c) => c.tipo === "yubikey"), bio = e.chaves.filter((c) => c.tipo === "biometria"), n = [yk.length, bio.length, e.totp, e.codigos].filter(Boolean).length;
      const exigir = el("input", { type: "checkbox", checked: e.exige, onchange: (x) => { const v = x.target.checked; rodar(null, () => comConfirmacao(() => api("exigir", { ligar: v }), v ? "yubikey" : undefined), v ? "Agora só a YubiKey abre." : "Exigência desligada."); } });
      let codTotp;
      alvo.replaceChildren(
        el("div", { class: "cmd-cartao cmd-topo" }, icone("escudo"), el("div", { class: "cmd-cresce" }, el("b", {}, `${n} de 4 camadas ligadas`), el("p", { class: "cmd-suave" }, !e.ativo ? "Hoje a senha sozinha abre a conta. Ligue pelo menos uma camada." : e.exige ? "A conta só abre com a YubiKey ou com um código de recuperação." : "Depois da senha, o sistema pede uma segunda prova.")),
          el("div", { class: "cmd-barras", "aria-hidden": "true" }, [0, 1, 2, 3].map((i) => el("i", { class: i < n ? "on" : "" })))),
        el("div", { "aria-live": "polite" }, aviso && el("p", { class: aviso.erro ? "cmd-erro" : "cmd-certo", role: aviso.erro ? "alert" : "status" }, aviso.erro || aviso.ok)),
        el("div", { class: "cmd-grade" },
          cartao("yubikey", "YubiKey", yk.length > 0, "Chave física. Só chaves originais da Yubico são aceitas, sempre com PIN. Protege até contra página falsa.",
            yk.length > 0 && el("ul", {}, yk.map(linhaChave)),
            yk.length < 5 && el("div", { class: "cmd-linha" }, botao(yk.length ? "Cadastrar outra" : "Cadastrar YubiKey", nova("yubikey"), "YubiKey cadastrada.", yk.length ? "" : "cmd-b1"), yk.length === 1 && el("span", { class: "cmd-suave cmd-mini" }, "Uma segunda chave serve de reserva.")),
            yk.length > 0 && el("label", { class: "cmd-marca" }, exigir, el("span", {}, el("b", {}, "Só entrar com a YubiKey"), el("span", { class: "cmd-suave cmd-mini" }, "O autenticador e a biometria deixam de abrir. Os códigos de recuperação continuam valendo.")))),
          cartao("biometria", "Biometria", bio.length > 0, "Touch ID, Face ID ou Windows Hello. A digital e o rosto ficam no aparelho; o servidor guarda só uma chave pública.",
            bio.length > 0 && el("ul", {}, bio.map(linhaChave)),
            bio.length < 5 && el("div", { class: "cmd-linha" }, botao(bio.length ? "Cadastrar este aparelho também" : "Cadastrar este aparelho", nova("biometria"), "Biometria cadastrada.", bio.length ? "" : "cmd-b1"))),
          cartao("autenticador", "Google Authenticator", e.totp, e.totp ? `Ligado em ${dia(e.totpDesde)}. O aplicativo gera um código novo a cada 30 segundos.` : "Um código de 6 números que muda a cada 30 segundos. Também funciona no Authy, no 1Password e em outros aplicativos.",
            qr ? el("form", { onsubmit: (x) => { x.preventDefault(); const codigo = codTotp.value; rodar(x.target.querySelector("button"), async () => { const r = await comConfirmacao(() => api("totpAtivar", { codigo })); if (r.ok) qr = null; return r; }, "Autenticador ligado."); } },
              el("div", { class: "cmd-qr" }, el("img", { src: qr.qr, alt: "QR Code para o aplicativo autenticador", width: 164, height: 164 }), el("div", {}, el("p", { class: "cmd-suave" }, "Leia o QR Code no aplicativo. Sem câmera, digite esta chave:"), el("p", { class: "cmd-mono cmd-quebra" }, qr.texto.match(/.{1,4}/g).join(" ")))),
              el("label", { class: "cmd-rotulo", for: "cmd-totp" }, "Código que apareceu no aplicativo"), (codTotp = el("input", { id: "cmd-totp", class: "cmd-campo cmd-mono", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7, required: true })),
              el("div", { class: "cmd-linha" }, el("button", { class: "cmd-b cmd-b1" }, "Ligar"), troca("Cancelar", () => { qr = null; })))
              : el("div", { class: "cmd-linha" }, botao(e.totp ? "Trocar de celular" : "Ligar o autenticador", async () => { const r = await comConfirmacao(() => api("totpIniciar")); if (r.ok) qr = r; return r; }, "", e.totp ? "" : "cmd-b1"),
                e.totp && (tirando === "totp" ? [botao("Confirmar remoção", () => comConfirmacao(() => api("totpRemover")), "Autenticador removido.", "cmd-perigo"), troca("Cancelar", () => { tirando = null; })] : troca("Remover", () => { tirando = "totp"; })))),
          cartao("recuperacao", "Códigos de recuperação", e.codigos > 0, e.codigos ? `Restam ${e.codigos} de 8. Cada um vale uma vez, para quando você perder a chave ou o celular.` : e.ativo ? "Os códigos acabaram. Gere outros para não ficar trancado fora." : "Oito códigos de uso único. São criados sozinhos quando você liga a primeira camada.",
            e.ativo && el("div", { class: "cmd-linha" }, botao("Gerar códigos novos", () => comConfirmacao(() => api("codigosNovos")), "Códigos novos prontos. Os antigos não valem mais.", e.codigos ? "" : "cmd-b1")))));
    }
    alvo.replaceChildren(el("p", { class: "cmd-suave" }, "Carregando"));
    await carregar();
  }

  /** Segunda etapa, depois da senha. Volta false quando a conta não tem camadas (o sistema segue como antes). */
  async function etapa(alvo) {
    const e = await api("estado");
    if (!e.ok || !e.logado || e.passou) return false;
    alvo.classList.add("cmd");
    alvo.replaceChildren(blocoFormas(e.formas, "etapa", () => location.assign(opcoes.destino?.() ?? "/")),
      ...(opcoes.sair ? [el("button", { type: "button", class: "cmd-sair", onclick: () => opcoes.sair() }, "Voltar e usar outra conta")] : []));
    return true;
  }

  /** Entrar sem senha: só aparece o que já está cadastrado. */
  async function semSenha(alvo) {
    const e = await api("estado"); if (!e.ok || e.logado || !e.tipos?.length) return;
    alvo.classList.add("cmd");
    const erro = el("p", { class: "cmd-erro", role: "alert", hidden: true });
    alvo.replaceChildren(el("p", { class: "cmd-suave cmd-ou" }, "Ou entre sem senha"), el("div", { class: "cmd-linha" }, e.tipos.map((tipo) => {
      const b = el("button", { type: "button", class: "cmd-b cmd-cresce", onclick: async () => {
        b.disabled = true; erro.hidden = true;
        const r = await usarChave(tipo, "entrarOpcoes", (d) => api("entrarChave", { tipo, ...d }));
        if (r.ok) return location.assign(opcoes.destino?.() ?? "/");
        b.disabled = false; erro.hidden = false; erro.textContent = r.error;
      } }, icone(tipo), NOMES[tipo]); return b;
    })), erro);
  }
  return { painel, etapa, semSenha, api };
}
