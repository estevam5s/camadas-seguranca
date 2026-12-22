// Passe da segunda etapa: cookie assinado e preso à sessão. Só Web Crypto, para rodar também no middleware (edge).
const T = new TextEncoder();
const paraB64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const deB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const chaveHmac = (segredo, uso) => crypto.subtle.importKey("raw", T.encode(`${uso}:${segredo}`), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

export const COOKIE = "camadas_passe";
export const PASSE_SEGUNDOS = 12 * 3600;

export async function assinar(segredo, uso, dados) {
  if (!segredo || segredo.length < 32) throw new Error("Segredo das camadas ausente ou curto");
  const corpo = paraB64(T.encode(JSON.stringify(dados)));
  return `${corpo}.${paraB64(await crypto.subtle.sign("HMAC", await chaveHmac(segredo, uso), T.encode(corpo)))}`;
}
export async function abrir(segredo, uso, texto) {
  try {
    const [corpo, sig, sobra] = String(texto || "").split(".");
    if (!corpo || !sig || sobra !== undefined || !segredo || segredo.length < 32) return null;
    if (!(await crypto.subtle.verify("HMAC", await chaveHmac(segredo, uso), deB64(sig), T.encode(corpo)))) return null;
    const d = JSON.parse(new TextDecoder().decode(deB64(corpo)));
    return d.x > Date.now() / 1000 ? d : null;
  } catch { return null; }
}
/** Verdadeiro só para um passe desta pessoa, desta sessão e da versão atual das camadas, dado por uma segunda prova. */
export async function passou(segredo, cookie, { usuario, sessao, versao }) {
  const p = await abrir(segredo, "passe", cookie);
  return !!p && p.u === String(usuario) && !!sessao && p.s === String(sessao) && p.e === Number(versao) && p.m !== "senha";
}
/** Lê a identificação da sessão num token do Supabase JÁ conferido por getUser(). */
export function lerToken(jwt) {
  try {
    const d = JSON.parse(new TextDecoder().decode(deB64(String(jwt).split(".")[1])));
    return { sessao: d.session_id || "", entrou: Math.max(0, ...(d.amr || []).map((a) => Number(a.timestamp) || 0)) };
  } catch { return { sessao: "", entrou: 0 }; }
}
