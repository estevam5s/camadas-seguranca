# Camadas de segurança

YubiKey (só original, com PIN), biometria, autenticador e códigos de recuperação. Um módulo só, com duas formas de guardar:

| Arquivo | O que é | Quem usa |
|---|---|---|
| `comum.mjs`, `yubico.mjs` | Regras, códigos e conferência da YubiKey. **Mudança de segurança entra aqui e vale para todos** | todos |
| `nucleo.mjs`, `passe.mjs`, `cliente.js`, `supabase.mjs` | Um documento por pessoa | Domínios, VPS Dashboard, Kindel e Zentrya |
| `sql/` | Tabelas `cam_*`, montado em um arquivo | Portal, Supabase Guard e Aft |

- Testes: `npm test`. Na tela, com biometria virtual: `PLAYWRIGHT=<pasta> node testes/tela.mjs` e `testes/sql-servidor.mjs`.
- `testes/compativel.test.mjs` confere que o que já está gravado abre na versão nova e na antiga (`ANTES=<pasta>` com as versões antigas).
- Levar aos sistemas: `./instalar.sh [sistema]`, e publicar um por vez.
- Não mudar: nomes das chaves derivadas, formato da cifra, resumo dos códigos, `rpID` e `userID`. Qualquer um deles invalida os cadastros.
