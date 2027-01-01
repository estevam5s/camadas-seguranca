// Tela das camadas de segurança, sem framework. Todo texto entra por textContent.
import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";

const NOMES = { senha: "Senha", autenticador: "Autenticador", yubikey: "YubiKey", biometria: "Biometria", recuperacao: "Código de recuperação" };
const TRACOS = {
  yubikey: ["M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z", "M16.5 7.5h.01"],
  biometria: ["M7 4.5A9 9 0 0 1 21 12c0 1.6-.2 3-.5 4.3", "M4.6 7A9 9 0 0 0 3 12v2", "M12 8a4 4 0 0 1 4 4c0 3-.5 5.6-1.6 8", "M8 12a4 4 0 0 1 1.2-2.8", "M8 14.5c-.1 1.7-.5 3.2-1.2 4.6", "M12 12c0 3.2-.6 6-1.9 8.5"],
  autenticador: ["M7 3h10a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z", "M11 18h2"],
  recuperacao: ["M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z", "M12 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8z", "m5.6 5.6 3.6 3.6M14.8 14.8l3.6 3.6M18.4 5.6l-3.6 3.6M9.2 14.8l-3.6 3.6"],
  senha: ["M6 11h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1z", "M8 11V7a4 4 0 0 1 8 0v4"],
  escudo: ["M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6z", "m9 12 2 2 4-4"],
  fechar: ["M6 6l12 12M18 6 6 18"],
};
function h(tag, a = {}, ...f) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(a || {})) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v; else if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else if (k in n && typeof v === "boolean") n[k] = v; else n.setAttribute(k, v === true ? "" : v);
  }
  for (const x of f.flat(4)) if (x != null && x !== false) n.append(x.nodeType ? x : document.createTextNode(String(x)));
  return n;
}
function icone(nome) {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", class: "cam-i", fill: "none", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) s.setAttribute(k, v);
  for (const d of TRACOS[nome]) { const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); s.append(p); }
  return s;
}
const dia = (s) => (s ? new Date(s).toLocaleDateString("pt-BR", { timeZone: "America/Sao_Paulo" }) : "nunca");
function amigavel(e, tipo) {
  const n = e?.name;
  if (n === "NotAllowedError" || n === "AbortError") return tipo === "yubikey" ? "A chave não foi tocada a tempo ou o pedido foi cancelado. Encoste o dedo no disco dourado quando ela piscar." : "A biometria foi cancelada ou o tempo acabou.";
  if (n === "InvalidStateError") return "Este aparelho ou chave já está cadastrado.";
  if (n === "SecurityError") return "Isto só funciona no endereço oficial do sistema.";
  if (n === "NotSupportedError") return "Este navegador ou aparelho não aceita esta forma de entrar.";
  return "O navegador não concluiu o pedido. Tente de novo.";
}
const SEM_REDE = { error: "Sem resposta do servidor. Tente de novo." };

/** base: endereço das rotas. cabecalhos(): o que mandar em cada pedido. aoPerder(): a sessão acabou. */
export function ligar({ base = "/api/camadas", cabecalhos = () => ({}), aoPerder } = {}) {
  async function chamar(rota, corpo = {}) {
    try {
      const r = await fetch(`${base}/${rota}`, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", ...(await cabecalhos()) }, body: JSON.stringify(corpo) });
      const d = await r.json().catch(() => null);
      if (r.status === 401) aoPerder?.();
      return d ?? SEM_REDE;
    } catch { return SEM_REDE; }
  }
  /** Pede a chave (ou a biometria) e entrega a resposta para o servidor conferir. */
  async function comAparelho(tipo, rotaOpcoes, rotaFim, cadastro = false) {
    if (!browserSupportsWebAuthn()) return { error: "Este navegador não aceita chaves de segurança. Use Chrome, Edge, Firefox ou Safari atualizados." };
    const o = cadastro ? await comConfirmacao(() => chamar(rotaOpcoes, { tipo })) : await chamar(rotaOpcoes, { tipo });
    if (!o.ok) return o;
    let resposta;
    try { resposta = await (cadastro ? startRegistration : startAuthentication)({ optionsJSON: o.opcoes }); } catch (e) { return { error: amigavel(e, tipo) }; }
    return chamar(rotaFim, { tipo, metodo: tipo, desafio: o.desafio, resposta });
  }

  // ---------------- escolher a forma e conferir ----------------
  function formas(lista, { opcoes, chave, codigo, feito }) {
    const raiz = h("form", { class: "cam-formas", novalidate: true });
    let m = lista[0], indo = false;
    function desenhar(erro) {
      const fisica = m === "yubikey" || m === "biometria";
      const campo = !fisica && h("input", { id: "cam-codigo", class: "cam-campo" + (m === "senha" ? "" : " cam-mono"), required: true, type: m === "senha" ? "password" : "text",
        autocomplete: m === "senha" ? "current-password" : m === "autenticador" ? "one-time-code" : "off", inputmode: m === "autenticador" ? "numeric" : null,
        maxlength: m === "autenticador" ? 7 : m === "recuperacao" ? 14 : 200, placeholder: m === "recuperacao" ? "ABCDE-FGHJK" : null });
      const botao = h("button", { class: "cam-b cam-b1 cam-cheio", type: "submit" }, fisica ? `Usar ${m === "yubikey" ? "a YubiKey" : "a biometria"}` : "Confirmar");
      raiz.replaceChildren(...[
        fisica ? h("p", { class: "cam-dica" }, icone(m), m === "yubikey" ? "Conecte a YubiKey (ou aproxime no celular), digite o PIN dela e toque no disco dourado." : "Use a digital, o rosto ou o PIN deste aparelho.")
          : h("div", {}, h("label", { class: "cam-rot", for: "cam-codigo" }, m === "senha" ? "Sua senha" : m === "autenticador" ? "Código de 6 números do aplicativo" : "Um dos seus códigos de recuperação"), campo),
        erro && h("p", { class: "cam-erro", role: "alert" }, erro), botao,
        lista.length > 1 && h("div", { class: "cam-outras" }, h("p", {}, "Usar outra forma"), h("div", { class: "cam-linha" }, lista.filter((x) => x !== m).map((x) => h("button", { type: "button", class: "cam-b", onclick: () => { if (!indo) { m = x; desenhar(); } } }, icone(x), NOMES[x])))),
      ].filter(Boolean));
      raiz.onsubmit = async (ev) => {
        ev.preventDefault(); if (indo) return;
        const v = campo?.value?.trim?.() ?? ""; if (campo && !v) return campo.focus();
        indo = true; botao.disabled = true; if (fisica) botao.textContent = "Aguardando";
        const r = fisica ? await comAparelho(m, opcoes, chave) : await chamar(codigo, { metodo: m, codigo: m === "senha" ? campo.value : v });
        indo = false; if (r.ok) feito(r); else desenhar(r.error || "Não foi possível confirmar.");
      };
      if (campo) queueMicrotask(() => campo.focus());
    }
    desenhar();
    return raiz;
  }

  // ---------------- janelas ----------------
  function janela(titulo, sub, corpo, aoCancelar) {
    const d = h("dialog", { class: "cam cam-janela", "aria-label": titulo },
      h("header", {}, h("div", {}, h("h2", {}, titulo), sub && h("p", { class: "cam-sub" }, sub)), aoCancelar && h("button", { type: "button", class: "cam-x", "aria-label": "Fechar", onclick: () => aoCancelar() }, icone("fechar"))), corpo);
    d.addEventListener("cancel", (e) => { e.preventDefault(); aoCancelar?.(); });
    document.body.append(d); d.showModal(); return d;
  }
  /** Abre "Confirme que é você". Devolve true quando o servidor aceitou. */
  async function confirmar(so) {
    const v = await chamar("ver"); if (!v.ok) return false;
    const lista = so ? v.formas.filter((x) => x === so) : v.formas;
    return new Promise((fim) => {
      const fechar = (r) => { d.close(); d.remove(); fim(r); };
      const corpo = lista.length ? formas(lista, { opcoes: "confirmar/opcoes", chave: "confirmar", codigo: "confirmar", feito: () => fechar(true) }) : h("p", { class: "cam-erro" }, so === "yubikey" ? "Cadastre uma YubiKey antes." : "Nenhuma forma de confirmar disponível. Entre de novo.");
      const d = janela("Confirme que é você", "Vale por 10 minutos nesta sessão.", corpo, () => fechar(false));
    });
  }
  /** Roda a ação; se o servidor pedir confirmação, abre a janela e repete a ação uma vez. */
  async function comConfirmacao(fn, so) { const r = await fn(); return r?.confirmar && (await confirmar(so)) ? fn() : r; }
  function mostrarCodigos(lista, nome) {
    const texto = `Códigos de recuperação: ${nome}\n\n${lista.join("\n")}\n\nCada código vale uma vez.\n`;
    return new Promise((fim) => {
      const concluir = h("button", { type: "button", class: "cam-b cam-b1 cam-cheio cam-nao", disabled: true, onclick: () => { d.close(); d.remove(); fim(); } }, "Concluir");
      const copiar = h("button", { type: "button", class: "cam-b", onclick: async () => { try { await navigator.clipboard.writeText(texto); copiar.textContent = "Copiado"; } catch { copiar.textContent = "Selecione e copie"; } } }, "Copiar");
      const d = janela(`Códigos de recuperação do ${nome}`, "Cada um vale uma vez e entra no lugar da segunda etapa se você perder a chave ou o celular. Eles não aparecem de novo.", h("div", {},
        h("ol", { class: "cam-codigos" }, lista.map((c) => h("li", {}, c))),
        h("div", { class: "cam-linha cam-nao" }, copiar,
          h("button", { type: "button", class: "cam-b", onclick: () => { const u = URL.createObjectURL(new Blob([texto], { type: "text/plain" })), a = h("a", { href: u, download: "codigos-de-recuperacao.txt" }); a.click(); URL.revokeObjectURL(u); } }, "Baixar"),
          h("button", { type: "button", class: "cam-b", onclick: () => print() }, "Imprimir")),
        h("label", { class: "cam-marca cam-nao" }, h("input", { type: "checkbox", onchange: (e) => { concluir.disabled = !e.target.checked; } }), "Guardei os códigos em um lugar seguro"), concluir));
      d.classList.add("cam-imprimir");
    });
  }

  // ---------------- página de gestão ----------------
  async function pagina(alvo) {
    alvo.classList.add("cam");
    const aviso = h("div", { "aria-live": "polite" }), miolo = h("div", {}, h("p", { class: "cam-sub" }, "Carregando as camadas"));
    alvo.replaceChildren(aviso, miolo);
    let v, ocupado = false, qr = null;
    const dizer = (r, certo) => aviso.replaceChildren(...(r?.error ? [h("p", { class: "cam-erro", role: "alert" }, r.error)] : r?.ok && certo ? [h("p", { class: "cam-certo" }, certo)] : []));
    async function rodar(fn, certo) {
      if (ocupado) return; ocupado = true; dizer(); miolo.setAttribute("aria-busy", "true");
      const r = await fn(); ocupado = false; miolo.removeAttribute("aria-busy"); dizer(r, certo);
      if (r?.ok && Array.isArray(r.codigos)) await mostrarCodigos(r.codigos, v.nome);
      await recarregar(); return r;
    }
    const recarregar = async () => { const n = await chamar("ver"); if (n.ok) { v = n; desenhar(); } else { dizer(n); if (!v) miolo.replaceChildren(h("button", { class: "cam-b", type: "button", onclick: recarregar }, "Tentar de novo")); } };
    const pedir = (rota, corpo, certo, so) => rodar(() => comConfirmacao(() => chamar(rota, corpo), so), certo);

    const cartao = (ic, titulo, ligada, resumo, ...corpo) => h("section", { class: "cam-cartao", "aria-label": titulo },
      h("header", {}, icone(ic), h("h3", {}, titulo), h("span", { class: "cam-selo" + (ligada ? " on" : "") }, ligada ? "Ligada" : "Desligada")), h("p", { class: "cam-sub" }, resumo), h("div", { class: "cam-corpo" }, corpo));
    function linhaChave(c) {
      const li = h("li", {});
      const normal = () => li.replaceChildren(h("span", { class: "cam-n" }, h("b", {}, c.nome), h("small", {}, `${c.original ? (c.modelo && c.modelo !== c.nome ? `${c.modelo}, original. ` : "Original da Yubico. ") : ""}Desde ${dia(c.criada_em)}, último uso ${dia(c.usada_em)}`)),
        h("span", { class: "cam-linha" }, h("button", { type: "button", class: "cam-b cam-p", onclick: renomear }, "Renomear"), h("button", { type: "button", class: "cam-b cam-p", onclick: tirar }, "Remover")));
      const tirar = () => li.replaceChildren(h("span", { class: "cam-n" }, h("b", {}, `Remover ${c.nome}?`)), h("button", { type: "button", class: "cam-b cam-p cam-ruim", onclick: () => pedir("chave/remover", { id: c.id }, "Removida.") }, "Confirmar"), h("button", { type: "button", class: "cam-b cam-p", onclick: normal }, "Cancelar"));
      const renomear = () => {
        const i = h("input", { class: "cam-campo", maxlength: 60, "aria-label": "Nome da chave" }); i.value = c.nome;
        li.replaceChildren(h("form", { class: "cam-linha cam-n", onsubmit: (e) => { e.preventDefault(); if (i.value.trim()) pedir("chave/renomear", { id: c.id, nome: i.value }, "Nome salvo."); } }, i, h("button", { class: "cam-b cam-p" }, "Salvar"), h("button", { type: "button", class: "cam-b cam-p", onclick: normal }, "Cancelar"))); i.focus();
      };
      normal(); return li;
    }
    function cartaoTotp(e) {
      if (qr) {
        const i = h("input", { id: "cam-totp", class: "cam-campo cam-mono", required: true, inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7 });
        return h("form", { onsubmit: (x) => { x.preventDefault(); if (i.value.trim()) rodar(async () => { const r = await comConfirmacao(() => chamar("totp/ativar", { codigo: i.value })); if (r.ok) qr = null; return r; }, "Autenticador ligado."); } },
          h("div", { class: "cam-qr" }, h("img", { src: qr.qr, alt: "QR Code para o aplicativo autenticador", width: 168, height: 168 }), h("div", {}, h("p", { class: "cam-sub" }, "Leia o QR Code no aplicativo. Sem câmera, digite esta chave:"), h("p", { class: "cam-chave" }, qr.texto.match(/.{1,4}/g).join(" ")))),
          h("label", { class: "cam-rot", for: "cam-totp" }, "Código que apareceu no aplicativo"), i, h("div", { class: "cam-linha" }, h("button", { class: "cam-b cam-b1" }, "Ligar"), h("button", { type: "button", class: "cam-b", onclick: () => { qr = null; desenhar(); } }, "Cancelar")));
      }
      const caixa = h("div", { class: "cam-linha" });
      const comecar = h("button", { type: "button", class: "cam-b" + (e.totp ? "" : " cam-b1"), onclick: () => rodar(async () => { const r = await comConfirmacao(() => chamar("totp/iniciar")); if (r.ok) qr = r; return r; }) }, e.totp ? "Trocar de celular" : "Ligar o autenticador");
      caixa.append(comecar);
      if (e.totp) caixa.append(h("button", { type: "button", class: "cam-b", onclick: () => caixa.replaceChildren(h("button", { type: "button", class: "cam-b cam-ruim", onclick: () => pedir("totp/remover", {}, "Autenticador removido.") }, "Confirmar remoção"), h("button", { type: "button", class: "cam-b", onclick: desenhar }, "Cancelar")) }, "Remover"));
      return caixa;
    }
    function desenhar() {
      const e = v.estado, yk = v.chaves.filter((c) => c.tipo === "yubikey"), bio = v.chaves.filter((c) => c.tipo === "biometria");
      const n = [yk.length > 0, bio.length > 0, e.totp, e.codigos > 0].filter(Boolean).length;
      const nova = (tipo) => rodar(() => comAparelho(tipo, "cadastro/opcoes", "cadastro/concluir", true), tipo === "yubikey" ? "YubiKey cadastrada." : "Biometria cadastrada.");
      const exige = h("input", { type: "checkbox", onchange: async (x) => { const l = x.target.checked; await pedir("exigir", { ligar: l }, l ? "Agora só a YubiKey abre o painel." : "Exigência desligada.", l ? "yubikey" : undefined); } }); exige.checked = e.exigeChave;
      const tempo = h("select", { id: "cam-tempo", class: "cam-campo", onchange: () => pedir("inatividade", { minutos: Number(tempo.value) }, "Tempo salvo.") }, [[0, "Desligado"], [15, "15 minutos"], [30, "30 minutos"], [60, "1 hora"], [120, "2 horas"]].map(([k, t]) => h("option", { value: k }, t))); tempo.value = String(e.inatividade);
      miolo.replaceChildren(
        h("div", { class: "cam-cartao cam-topo" }, icone("escudo"), h("div", { class: "cam-n" }, h("p", { class: "cam-grande" }, `${n} de 4 camadas ligadas`), h("p", { class: "cam-sub" }, !v.segunda ? "Hoje a senha sozinha abre o painel. Ligue pelo menos uma camada." : e.exigeChave ? "O painel só abre com a YubiKey ou com um código de recuperação." : "Depois da senha, o painel pede uma segunda prova.")),
          h("div", { class: "cam-barras", "aria-hidden": "true" }, [0, 1, 2, 3].map((i) => h("i", { class: i < n ? "on" : "" })))),
        h("div", { class: "cam-grade" },
          cartao("yubikey", "YubiKey", yk.length > 0, "Chave física. Só chaves originais da Yubico são aceitas, sempre com PIN. Protege até contra página falsa.",
            yk.length > 0 && h("ul", {}, yk.map(linhaChave)), yk.length < 5 && h("div", { class: "cam-linha cam-pe" }, h("button", { type: "button", class: "cam-b" + (yk.length ? "" : " cam-b1"), onclick: () => nova("yubikey") }, yk.length ? "Cadastrar outra" : "Cadastrar YubiKey"), yk.length === 1 && h("small", {}, "Uma segunda chave serve de reserva.")),
            yk.length > 0 && h("label", { class: "cam-marca cam-sep" }, exige, h("span", {}, h("b", {}, "Só entrar com a YubiKey"), h("small", {}, "O autenticador e a biometria deixam de abrir o painel. Os códigos de recuperação continuam valendo.")))),
          cartao("biometria", "Biometria", bio.length > 0, "Touch ID, Face ID ou Windows Hello. A digital e o rosto ficam no aparelho; o servidor guarda só uma chave pública.",
            bio.length > 0 && h("ul", {}, bio.map(linhaChave)), bio.length < 5 && h("div", { class: "cam-pe" }, h("button", { type: "button", class: "cam-b" + (bio.length ? "" : " cam-b1"), onclick: () => nova("biometria") }, bio.length ? "Cadastrar este aparelho também" : "Cadastrar este aparelho"))),
          cartao("autenticador", "Google Authenticator", e.totp, e.totp ? `Ligado em ${dia(e.totpDesde)}. O aplicativo gera um código novo a cada 30 segundos.` : "Um código de 6 números que muda a cada 30 segundos. Também funciona no Authy, no 1Password e em outros aplicativos.", h("div", { class: "cam-pe" }, cartaoTotp(e))),
          cartao("recuperacao", "Códigos de recuperação", e.codigos > 0, e.codigos ? `Restam ${e.codigos} de 8. Cada um vale uma vez, para quando você perder a chave ou o celular.` : v.segunda ? "Os códigos acabaram. Gere outros para não ficar trancado fora." : "Oito códigos de uso único. São criados sozinhos quando você liga a primeira camada.",
            v.segunda && h("div", { class: "cam-pe" }, h("button", { type: "button", class: "cam-b" + (e.codigos ? "" : " cam-b1"), onclick: () => pedir("codigos", {}) }, "Gerar códigos novos"), e.codigos > 0 && h("small", {}, "Os antigos deixam de valer.")))),
        h("div", { class: "cam-cartao cam-topo" }, h("label", { class: "cam-n", for: "cam-tempo" }, h("b", {}, "Sair sozinho quando parado"), h("small", {}, `A sessão termina depois deste tempo sem uso.${v.duracao ? ` ${v.duracao}` : ""}`)), tempo),
        h("div", { class: "cam-cartao cam-topo" }, h("div", { class: "cam-n" }, h("b", {}, "Sessões abertas"), h("small", {}, v.sessoes > 1 ? `${v.sessoes} no total, contando esta.` : "Só esta.")), v.sessoes > 1 && h("button", { type: "button", class: "cam-b", onclick: () => pedir("sessoes/encerrar", {}, "As outras sessões foram encerradas.") }, "Encerrar as outras")));
    }
    await recarregar();
  }

  /** Segunda etapa, depois da senha certa. feito(resposta) abre o painel; voltar() recomeça. */
  function segundaEtapa(alvo, lista, { feito, voltar }) {
    alvo.classList.add("cam");
    alvo.replaceChildren(h("h2", { class: "cam-tit" }, "Falta uma etapa"), h("p", { class: "cam-sub" }, "A senha está certa. Agora prove que é você."),
      formas(lista, { opcoes: "etapa/opcoes", chave: "etapa/chave", codigo: "etapa/codigo", feito }), !voltar ? "" : h("button", { type: "button", class: "cam-volta", onclick: async () => { await chamar("etapa/sair"); voltar(); } }, "Voltar para a senha"));
  }
  /** Botões para entrar sem senha. Só aparece o que já está cadastrado. */
  async function semSenha(alvo, feito) {
    const r = await chamar("formas"); if (!r.ok || !r.tipos.length) return;
    alvo.classList.add("cam"); const erro = h("div", { "aria-live": "polite" }); let indo = false;
    alvo.replaceChildren(h("p", { class: "cam-sub" }, "Ou entre sem senha"), h("div", { class: "cam-linha cam-iguais" }, r.tipos.map((t) => h("button", { type: "button", class: "cam-b", onclick: async () => {
      if (indo) return; indo = true; erro.replaceChildren();
      const x = await comAparelho(t, "entrar/opcoes", "entrar/chave"); indo = false;
      if (x.ok) feito(x); else erro.replaceChildren(h("p", { class: "cam-erro", role: "alert" }, x.error));
    } }, icone(t), NOMES[t]))), erro);
  }
  return { chamar, pagina, segundaEtapa, semSenha, confirmar, comConfirmacao };
}
