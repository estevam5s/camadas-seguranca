#!/bin/bash
# Copia o módulo para os sistemas que o usam. Mudou aqui, rode isto e publique cada um.
set -euo pipefail
cd "$(dirname "$0")"; B=/Volumes/Sistemas/Document-macos/sistemas
por() { mkdir -p "$1" "$2"; cp nucleo.mjs passe.mjs yubico.mjs "$1/"; cp cliente.js "$2/${3:-cliente.js}"; cp camadas.css "$2/"; }
por $B/vps/dominios/camadas $B/vps/dominios/public camadas.js
por $B/vps/vps-dashboard/src/lib/camadas $B/vps/vps-dashboard/src/components/camadas
sb() { cp supabase.mjs "$1/"; cp supabase.sql "$2"; }
por $B/saas/kindle/src/lib/camadas $B/saas/kindle/src/components/camadas
por $B/saas/crm/src/camadas $B/saas/crm/src/camadas
sb $B/saas/kindle/src/lib/camadas $B/saas/kindle/scripts/camadas.sql
sb $B/saas/crm/src/camadas $B/saas/crm/database/sql/zentrya-08-camadas.sql
