// Camadas em sistemas com login do Supabase. db: cliente com a chave de serviço. Tabelas em supabase.sql.
// A versão das camadas vai em app_metadata.camadas (só o servidor grava): o middleware e o banco leem dali.
import { criarCamadas } from "./nucleo.mjs";
import { lerToken, passou } from "./passe.mjs";

const erroDe = (e) => Object.assign(new Error(e.message), { semTabela: /PGRST205|42P01/.test(e.code) || /find the table|does not exist/i.test(e.message) });

export const versaoDe = (usuario) => Number(usuario?.app_metadata?.camadas) || 0;
/** Falta a segunda prova? usuario precisa ter vindo de auth.getUser(token). */
export async function faltaEtapa(segredo, usuario, token, passe) {
  const versao = versaoDe(usuario);
  return versao > 0 && !(await passou(segredo, passe, { usuario: usuario.id, sessao: lerToken(token).sessao, versao }));
}

export function camadasSupabase({ id, nome, origem, outrasOrigens, segredo, db, url, anon }) {
  const cam = criarCamadas({
    id, nome, origem, outrasOrigens, segredo,
    cofre: {
      async ler(u) { const { data, error } = await db.from("camadas").select("v,doc").eq("usuario", u).maybeSingle(); if (error) throw erroDe(error); return data; },
      async gravar(u, v, doc) {
        const r = v === null ? await db.from("camadas").insert({ usuario: u, v: 1, doc }).select("v")
          : await db.from("camadas").update({ v: v + 1, doc, atualizado: new Date().toISOString() }).eq("usuario", u).eq("v", v).select("v");
        if (r.error?.code === "23505") return false;
        if (r.error) throw erroDe(r.error);
        return r.data.length === 1;
      },
    },
    async conferirSenha(usuario, senha) {
      const r = await fetch(`${url}/auth/v1/token?grant_type=password`, { method: "POST", headers: { apikey: anon, "content-type": "application/json" }, body: JSON.stringify({ email: usuario.email, password: senha }) });
      if (!r.ok) return false;
      const d = await r.json();
      // a sessão aberta só para conferir é encerrada na hora
      await fetch(`${url}/auth/v1/logout?scope=local`, { method: "POST", headers: { apikey: anon, authorization: `Bearer ${d.access_token}` } }).catch(() => null);
      return d.user?.id === usuario.id;
    },
    async aoMudar(u, versao) { const { error } = await db.auth.admin.updateUserById(u, { app_metadata: { camadas: versao || null } }); if (error) throw error; },
    async aoPassar(u, sessao, v, ate) {
      await db.from("camadas_sessoes").delete().lt("ate", new Date().toISOString());
      const { error } = await db.from("camadas_sessoes").upsert({ sessao, usuario: u, v, ate: new Date(ate * 1000).toISOString() }); if (error) throw erroDe(error);
    },
  });
  return {
    /** usuario vindo de auth.getUser(token) */
    tratar: ({ corpo, usuario, token, passe, origem, ip }) => {
      const t = token ? lerToken(token) : { sessao: "", entrou: 0 };
      return cam.tratar({ corpo, passe, origem, ip, sessao: usuario ? t.sessao : "", entrou: t.entrou, marca: usuario ? versaoDe(usuario) : undefined,
        usuario: usuario ? { id: usuario.id, email: usuario.email, nome: usuario.user_metadata?.full_name || usuario.user_metadata?.name || usuario.email } : null });
    },
  };
}
