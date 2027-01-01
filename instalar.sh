#!/bin/bash
# Leva o módulo para os sistemas que o usam. Mudou aqui: npm test, ./instalar.sh e publicar um sistema por vez.
# Rodar de uma cópia fora do HD, com node_modules (npm i).   Uso: ./instalar.sh [dominios|vps|kindel|zentrya|portal|guard|aft|tudo]
set -euo pipefail
cd "$(dirname "$0")"; B=/Volumes/Sistemas/Document-macos/sistemas; QUAL="${1:-tudo}"; quer() { [ "$QUAL" = tudo ] || [ "$QUAL" = "$1" ]; }
# guarda um documento por pessoa
por() { mkdir -p "$1" "$2"; cp comum.mjs nucleo.mjs passe.mjs yubico.mjs "$1/"; cp cliente.js "$2/${3:-cliente.js}"; cp camadas.css "$2/"; }
quer dominios && por $B/vps/dominios/camadas $B/vps/dominios/public camadas.js
quer vps && por $B/vps/vps-dashboard/src/lib/camadas $B/vps/vps-dashboard/src/components/camadas
quer kindel && { por $B/saas/kindle/src/lib/camadas $B/saas/kindle/src/components/camadas; cp supabase.mjs $B/saas/kindle/src/lib/camadas/; cp supabase.sql $B/saas/kindle/scripts/camadas.sql; }
quer zentrya && { por $B/saas/crm/src/camadas $B/saas/crm/src/camadas; cp supabase.mjs $B/saas/crm/src/camadas/; cp supabase.sql $B/saas/crm/database/sql/zentrya-08-camadas.sql; }
# guarda em tabelas: vai montado, com tudo dentro
if quer portal || quer guard || quer aft; then npm run -s montar; fi
sql() { cp "sql/saida/$1" "$2"; cp sql/saida/camadas.js sql/saida/camadas.css "$3/"; }
quer portal && sql camadas.mjs $B/vps/portal-sistemas/camadas.mjs $B/vps/portal-sistemas/public
quer guard && sql camadas.cjs $B/vps/web-auditoria-defensiva/lib/camadas.cjs $B/vps/web-auditoria-defensiva/public
quer aft && sql camadas.mjs ~/obra-aft/aft/deploy/camadas/camadas.mjs ~/obra-aft/aft/site/public/camadas
true
