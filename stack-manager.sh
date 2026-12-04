#!/usr/bin/env bash
# PROJECT_VERSION=2.9.10-test-domain-to-ip
# 3x-ui setup v2: preserve panel credentials, paths, and all VPN identities.
# Maintains the Nginx SNI routes and HTTPS certificates for the imported database.
set -Eeuo pipefail
umask 077
export LANG=C.UTF-8 LC_ALL=C.UTF-8

PROJECT_VERSION='2.9.10-test-domain-to-ip'
STATE=/etc/3x-ui-setup/bootstrap.env
LIVE_DB=/etc/x-ui/x-ui.db
DB_TOOL=/usr/local/lib/3x-ui-setup/db_tool.py
STREAM_BOOT=/etc/nginx/stream.conf.d/00-3x-ui-bootstrap.conf
STREAM_FINAL=/etc/nginx/stream.conf.d/3x-ui.conf
HTTP_CONF=/etc/nginx/sites-available/3x-ui.conf
HTTP_BOOT=/etc/nginx/sites-available/3x-ui-bootstrap.conf
HTTP_BOOT_LINK=/etc/nginx/sites-enabled/3x-ui-bootstrap.conf
HTTP_LINK=/etc/nginx/sites-enabled/3x-ui.conf
NGINX_MAIN=/etc/nginx/nginx.conf
ACME=/root/.acme.sh/acme.sh
BACKUP_DIR=''
CURRENT_STEP='Проверка'
OLD_HOST=''
TARGET_HOST=''
TARGET_MODE=''
TARGET_CERT=''
TARGET_KEY=''
TARGET_NAMES=()
ACME_ECC_ARGS=()
SSL_EMAIL=''
PUBLIC_IPV4=''
PUBLIC_IPV6=''
BACKUP_READY=0
SERVICE_STOPPED=0
DB_REPLACED=0
NGINX_CHANGED=0
COMMITTED=0
SNI_PREVIEW_DIR=''
PREFLIGHT_DIR=''
SNI_PREVIEW=''
SNI_CHANGE_ARGS=()
IP_AUTO_SNI=0
IP_AUTO_CANDIDATES=()
IP_SNI_SEED=''
IP_EXPECTED_ROUTES=''
PREVIOUS_HTTP_PORT=''
SUB_DOMAIN_OVERRIDE=''

say() { printf '\n[3x-ui] %s\n' "$*"; }
warn() { printf '\n[Внимание] %s\n' "$*" >&2; }
die() { printf '\n[Ошибка] (%s) %s\n' "$CURRENT_STEP" "$*" >&2; exit 1; }

# Snapshot ONLY the files we may touch, preserving symlinks, ownership and mode.
TARGETS=("$NGINX_MAIN" "$STREAM_BOOT" "$STREAM_FINAL" "$HTTP_CONF" "$HTTP_LINK" "$HTTP_BOOT" "$HTTP_BOOT_LINK" "$STATE")
snapshot_configs() {
  mkdir -p "$BACKUP_DIR/original"
  local path
  for path in "${TARGETS[@]}"; do
    if [[ -e "$path" || -L "$path" ]]; then
      cp -a --parents "$path" "$BACKUP_DIR/original/"
    fi
  done
}
restore_configs() {
  local path
  for path in "${TARGETS[@]}"; do
    rm -f -- "$path"
    if [[ -e "$BACKUP_DIR/original$path" || -L "$BACKUP_DIR/original$path" ]]; then
      mkdir -p "$(dirname "$path")"
      cp -a -- "$BACKUP_DIR/original$path" "$path"
    fi
  done
}
rollback() {
  local status=$?
  trap - EXIT
  if [[ -n "$PREFLIGHT_DIR" ]]; then rm -rf -- "$PREFLIGHT_DIR"; fi
  if (( status != 0 && BACKUP_READY && ! COMMITTED )); then
    warn "Откат после ошибки на этапе '${CURRENT_STEP}'. Копии: $BACKUP_DIR"
    if (( DB_REPLACED )); then
      systemctl stop x-ui >/dev/null 2>&1 || true
      cp -a "$BACKUP_DIR/live-before.db" "$LIVE_DB" || true
      rm -f "${LIVE_DB}-wal" "${LIVE_DB}-shm"
    fi
    if (( NGINX_CHANGED )); then
      restore_configs || warn 'Не удалось вернуть некоторые файлы Nginx/состояния.'
      if nginx -t >/dev/null 2>&1; then
        systemctl reload nginx >/dev/null 2>&1 || systemctl restart nginx >/dev/null 2>&1 || true
      else
        warn 'Возвращённая конфигурация Nginx требует ручной проверки.'
      fi
    fi
    if (( SERVICE_STOPPED )); then systemctl start x-ui >/dev/null 2>&1 || warn 'x-ui не запустилась после отката'; fi
  elif (( status != 0 )); then
    warn "Остановлено на этапе '${CURRENT_STEP}'. База и Nginx не изменены."
  fi
  [[ -z "$SNI_PREVIEW_DIR" ]] || rm -rf -- "$SNI_PREVIEW_DIR" || true
  exit "$status"
}
trap rollback EXIT
usage() {
  cat <<'HELP'
Команды (от root):
  3x-ui-after-import                 После восстановления базы через панель.
  3x-ui-after-import --auto-sni
      Подбор проверенных SNI при восстановлении старой доменной базы на VPS без домена.
  3x-ui-after-import --auto-sni --candidate www.example.org
  3x-ui-after-import --sub-domain subscriptions.example.org
  3x-ui-after-import --previous-http-port 14005
  3x-ui-change-domain                Меню: домен, IP, сертификат, проверка.
      Пункт 2 при переходе с домена на IP включает auto-sni в одной операции.
  3x-ui-change-sni                   Вывести список и выбрать inbound/SNI.
  3x-ui-change-sni --set 4=top2.example.com
  3x-ui-change-sni --set 2=top1.example.com --set 4=top2.example.com
  3x-ui-change-sni --dry-run --set 4=top2.example.com
  3x-ui-prepare-import /path/to/db    СНАЧАЛА создаёт копию для импорта, исправляя пути TLS.

Никакие логины/пароли, пути панели и UUID не меняются.
После смены публичного адреса старые ссылки подписок потребуется заменить.
HELP
}

if [[ ${1:-} == '--help' || ${1:-} == '-h' ]]; then usage; exit 0; fi
[[ $EUID -eq 0 ]] || die 'Нужны права root (sudo).'
[[ -r "$STATE" && -f "$DB_TOOL" && -f "$NGINX_MAIN" && -f "$LIVE_DB" ]] || die 'Нет состояния установки, панели или базы.'
# No hardcoded project/panel version gate: the DB helper validates actual schema.
python3 -m py_compile "$DB_TOOL" || die 'db_tool.py содержит синтаксическую ошибку.' 
[[ -x "$ACME" ]] || die 'Не установлен acme.sh (официальная установка 3x-ui должна его создать).'
command -v flock >/dev/null || die 'Нет команды flock.'
exec 9>/run/3x-ui-stack-manager.lock
flock -n 9 || die 'Другая операция настройки уже выполняется.'
# Root-owned state is written by our installer with Bash %q escaping.
# shellcheck disable=SC1090
source "$STATE"
OLD_HOST=${SSL_HOST:-}
SSL_EMAIL=${SSL_EMAIL:-}
PUBLIC_IPV4=${PUBLIC_IPV4:-}
PUBLIC_IPV6=${PUBLIC_IPV6:-}
DUAL_STACK_REQUIRED=${DUAL_STACK_REQUIRED:-0}  # Old installs remain unchanged until explicitly enabled
[[ -n "$OLD_HOST" && -n "$SSL_CERT" && -n "$SSL_KEY" ]] || die 'Не заполнены сведения SSL в bootstrap.env.'

is_ip() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
validate_host() {
  python3 - "$1" <<'PY'
import ipaddress,re,sys
name=sys.argv[1].lower()
try:
    ip=ipaddress.ip_address(name)
    ok=ip.version==4 and ip.is_global
except ValueError:
    ok=bool(len(name)<=253 and re.fullmatch(r'([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',name))
sys.exit(0 if ok else 1)
PY
}
get_ip() {
  local current
  current=$(curl -4fsS --retry 2 --connect-timeout 5 --max-time 10 https://api.ipify.org | tr -d '[:space:]') || return 1
  is_ip "$current" && validate_host "$current" || return 1
  printf '%s\n' "$current"
}
check_dns() {
  python3 - "$1" "$2" <<'PY'
import socket,sys
try:
    records={x[4][0] for x in socket.getaddrinfo(sys.argv[1],None,family=socket.AF_INET)}
    sys.exit(0 if sys.argv[2] in records else 1)
except OSError: sys.exit(1)
PY
}
validate_cert() {
  local host=$1 cert=$2 key=$3
  [[ -s "$cert" && -s "$key" ]] || return 1
  openssl x509 -in "$cert" -noout -checkend 86400 >/dev/null 2>&1 || return 1
  if is_ip "$host"; then
    openssl x509 -in "$cert" -noout -checkip "$host" 2>/dev/null | grep -q 'does match' || return 1
  else
    openssl x509 -in "$cert" -noout -checkhost "$host" 2>/dev/null | grep -q 'does match' || return 1
  fi
  local certpub keypub
  certpub=$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1) || return 1
  keypub=$(openssl pkey -in "$key" -pubout -outform DER | sha256sum | cut -d' ' -f1) || return 1
  [[ "$certpub" == "$keypub" ]]
}
# Require SAN coverage for every own-domain SNI in the imported database.
# External third-party REALITY cover names never enter our ACME order.
cert_covers_names() {
  local name
  validate_cert "$1" "$2" "$3" || return 1
  for name in "${TARGET_NAMES[@]}"; do
    if is_ip "$name" || [[ "$name" == *:* ]]; then
      openssl x509 -in "$2" -noout -checkip "$name" 2>/dev/null | grep -q 'does match' || return 1
    else
      openssl x509 -in "$2" -noout -checkhost "$name" 2>/dev/null | grep -q 'does match' || return 1
    fi
  done
}

acme_select_lineage() {
  ACME_ECC_ARGS=()
  [[ -f "/root/.acme.sh/${1}_ecc/${1}.conf" ]] && ACME_ECC_ARGS=(--ecc)
  return 0
}

# Preflight ALL SAN names before issuing; fail before database/nginx mutation.
plan_cert_names() {
  local domain=$1 phase=$2 ip=$3 old=$4 plan_db=${5:-$LIVE_DB} name cert_list
  TARGET_NAMES=()
  local opts=(cert-names --db "$plan_db" --domain "$domain")
  if [[ "$phase" == change && "$old" != "$domain" ]]; then opts+=(--old-host "$old"); fi
  cert_list=$(python3 "$DB_TOOL" "${opts[@]}") || die 'Не удалось прочитать SAN-имена из базы.'
  mapfile -t TARGET_NAMES <<< "$cert_list"
  ((${#TARGET_NAMES[@]})) || die 'Не удалось определить SAN-имена сертификата.'
  for name in "${TARGET_NAMES[@]}"; do
    validate_host "$name" || die "Недопустимый SNI в сертификате: $name"
    check_dns "$name" "$ip" || die "DNS A для $name должен указывать на новый сервер $ip. Ничего не меняем."
    if [[ "${DUAL_STACK_REQUIRED:-0}" == 1 ]]; then
      python3 "$DB_TOOL" dualstack --domain "$name" --ipv4 "$ip" --no-egress >/dev/null ||
        die "DNS AAAA/локальный IPv6 для $name не готов. Сертификат не выпускаем."
    else
      python3 "$DB_TOOL" dns-ipv4 --domain "$name" --ipv4 "$ip" >/dev/null ||
        die "DNS для $name содержит неверную A/лишнюю AAAA: IPv4-only установка запрещена."
    fi
  done
  say "Сертификат должен включать (${#TARGET_NAMES[@]}): ${TARGET_NAMES[*]}"
}

# acme.sh retains the SAN order and installed-file renewal hook.
ensure_cert() {
  CURRENT_STEP='Проверка/выпуск TLS SAN-сертификата'
  local host=$1 mode=$2 email=$3 name ip cert_backup='' args=()
  local reload_cmd='nginx -t && systemctl reload nginx && systemctl restart x-ui'
  # The prospective IP certificate is not used by the running domain stack.
  # Do not restart the domain services before the SQLite/config backup.
  if [[ "$mode" == ip && "${SSL_MODE:-ip}" == domain ]]; then reload_cmd=':'; fi
  if [[ "$mode" == ip ]]; then
    TARGET_CERT=/root/cert/ip/fullchain.pem
    TARGET_KEY=/root/cert/ip/privkey.pem
    TARGET_NAMES=("$host")
    if [[ "${DUAL_STACK_REQUIRED:-0}" == 1 ]]; then
      [[ -n "$PUBLIC_IPV6" ]] || die 'В режиме IP Dual Stack не задан PUBLIC_IPV6.'
      TARGET_NAMES+=("$PUBLIC_IPV6")
    fi
  else
    TARGET_CERT="/root/cert/$host/fullchain.pem"
    TARGET_KEY="/root/cert/$host/privkey.pem"
    ((${#TARGET_NAMES[@]})) || die 'Отсутствует список SAN-имён.'
  fi
  if cert_covers_names "$host" "$TARGET_CERT" "$TARGET_KEY"; then
    say "Существующий сертификат покрывает все ${#TARGET_NAMES[@]} SAN-имён."
    return 0
  fi
  [[ "$email" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || die 'Нужен email для выпуска сертификата.'
  command -v ss >/dev/null || die 'Не найдена команда ss.'
  if ss -H -ltn '( sport = :80 )' | grep -q .; then
    die 'TCP 80 занят; для ACME HTTP-01 нужен свободный порт.'
  fi
  if [[ "$mode" == domain ]]; then
    ip=$(get_ip) || die 'Не удалось определить публичный IPv4.'
    for name in "${TARGET_NAMES[@]}"; do
      check_dns "$name" "$ip" || die "DNS A не готов для $name ($ip)."
      if [[ "$DUAL_STACK_REQUIRED" == 0 ]]; then
        python3 "$DB_TOOL" dns-ipv4 --domain "$name" --ipv4 "$ip" >/dev/null ||
          die "DNS $name не годится для IPv4-only: убери AAAA или включи Dual Stack."
      fi
    done
  fi
  cert_backup="/root/3x-ui-cert-before-$(date +%Y%m%d-%H%M%S)-$$"
  install -d -m 700 "$cert_backup" "$(dirname "$TARGET_CERT")"
  if [[ -s "$TARGET_CERT" ]]; then cp -a "$TARGET_CERT" "$cert_backup/fullchain.pem"; fi
  if [[ -s "$TARGET_KEY" ]]; then cp -a "$TARGET_KEY" "$cert_backup/privkey.pem"; fi
  say "ACME SAN: ${TARGET_NAMES[*]} (TCP 80 должен быть открыт извне)."
  "$ACME" --set-default-ca --server letsencrypt >/dev/null
  "$ACME" --register-account --server letsencrypt -m "$email" >/dev/null 2>&1 || true
  args=(--issue --standalone --server letsencrypt --httpport 80)
  for name in "${TARGET_NAMES[@]}"; do args+=(-d "$name"); done
  if [[ "$mode" == ip ]]; then
    args+=(--certificate-profile shortlived --days 3)
  else
    args+=(--keylength ec-256)
  fi
  if [[ -s "$TARGET_CERT" ]]; then args+=(--force); fi
  "$ACME" "${args[@]}" || die 'ACME не выпустил сертификат. Проверь DNS (если есть), внешний TCP 80 и доступность IP/IPv6.'
  acme_select_lineage "$host"
  if [[ "$mode" == domain ]]; then ACME_ECC_ARGS=(--ecc); fi
  if ! "$ACME" --install-cert -d "$host" "${ACME_ECC_ARGS[@]}" \
       --key-file "$TARGET_KEY" --fullchain-file "$TARGET_CERT" \
       --reloadcmd "$reload_cmd"; then
    warn "acme.sh сообщил ошибку установки/перезапуска. Проверяю файлы. Backup: $cert_backup"
  fi
  if ! cert_covers_names "$host" "$TARGET_CERT" "$TARGET_KEY"; then
    if [[ -s "$cert_backup/fullchain.pem" ]]; then cp -a "$cert_backup/fullchain.pem" "$TARGET_CERT"; fi
    if [[ -s "$cert_backup/privkey.pem" ]]; then cp -a "$cert_backup/privkey.pem" "$TARGET_KEY"; fi
    die "Новый сертификат не покрывает все SAN или ключ не совпадает. Старые файлы возвращены (при наличии). Backup: $cert_backup"
  fi
  say "SAN-сертификат установлен; резервная копия прежних файлов: $cert_backup"
}

# Verify real HTTP responses; allow the panel to finish starting after systemd
# reports active. acme.sh --installcert may restart x-ui immediately beforehand.
# Keep probes on loopback, bypass inherited HTTP(S)_PROXY settings and never
# print private panel/subscription URLs or credentials in diagnostics.
healthcheck() {
  CURRENT_STEP='Проверка веб-панели'
  local db=$1 host=$2 port base code status start ready=0 attempt=0 web_host
  web_host=$(python3 "$DB_TOOL" inspect --db "$db" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("web_domain",""))') || return 1
  [[ -n "$web_host" ]] || web_host=$host
  port=$(python3 "$DB_TOOL" inspect --db "$db" | python3 -c 'import json,sys; print(json.load(sys.stdin)["web_port"])') || return 1
  base=$(python3 "$DB_TOOL" inspect --db "$db" | python3 -c 'import json,sys; print(json.load(sys.stdin)["web_path"])') || return 1

  # The web server often binds 1-3 seconds after systemctl start/restart.
  # The certificate hook above can restart it once more. Limit this wait to
  # approximately 12 seconds (individual curl calls have a 2-second cap).
  start=$SECONDS
  code='соединение не установлено'
  while :; do
    attempt=$((attempt+1))
    if status=$(curl --noproxy '*' -ksS -o /dev/null -w '%{http_code}' \
        --connect-timeout 1 --max-time 2 "https://127.0.0.1:${port}${base}" 2>/dev/null); then
      code=$status
      if [[ "$code" =~ ^(2[0-9][0-9]|3[0-9][0-9]|401|403)$ ]]; then
        ready=1
        break
      fi
    else
      code='нет HTTPS-соединения'
    fi
    (( SECONDS - start < 12 )) || break
    sleep 1
  done
  if (( ! ready )); then
    warn "Локальная панель не ответила ожидаемым HTTP-кодом на порту ${port} (последний результат: ${code}; попыток: ${attempt})."
    warn 'Проверь, совпадает ли порт в восстановленной SQLite-базе с фактическим портом процесса x-ui.'
    return 1
  fi

  # Validate the full path through the Nginx TCP/SNI router to this panel.
  # --noproxy is important if the server has HTTPS_PROXY set in its environment.
  if ! code=$(curl --noproxy '*' -ksS -o /dev/null -w '%{http_code}' \
      --connect-timeout 2 --max-time 5 --resolve "${web_host}:443:127.0.0.1" \
      "https://${web_host}${base}" 2>/dev/null); then
    warn 'Не удалось соединиться с панелью через Nginx/TCP 443.'
    return 1
  fi
  [[ "$code" =~ ^(2[0-9][0-9]|3[0-9][0-9]|401|403)$ ]] || { warn "Через Nginx панель ответила HTTP ${code}."; return 1; }

  if ! code=$(curl --noproxy '*' -ksS -o /dev/null -w '%{http_code}' \
      --connect-timeout 2 --max-time 5 --resolve "${host}:443:127.0.0.1" \
      "https://${host}/" 2>/dev/null); then
    warn 'Не удалось открыть главную страницу через Nginx.'
    return 1
  fi
  [[ "$code" == 200 ]] || { warn "Сайт-заглушка ответил HTTP ${code} вместо 200."; return 1; }

  if ! code=$(curl --noproxy '*' -ksS -o /dev/null -w '%{http_code}' \
      --connect-timeout 2 --max-time 5 --resolve "${host}:443:127.0.0.1" \
      "https://${host}/__missing_nature_page_3xui__" 2>/dev/null); then
    warn 'Не удалось проверить страницу 404 через Nginx.'
    return 1
  fi
  [[ "$code" == 404 ]] || { warn "Несуществующая страница ответила HTTP ${code} вместо 404."; return 1; }
  # Local HTTPS uses -k intentionally (loopback). Check the PUBLIC certificate
  # separately with system CAs, without aborting a reachable production panel.
  if ! curl --noproxy '*' -sS -o /dev/null --connect-timeout 2 --max-time 5 \
      --resolve "${host}:443:127.0.0.1" "https://${host}/" 2>/dev/null; then
    warn 'Внешний сертификат не прошёл проверку доверия системным хранилищем CA; проверь цепочку SSL отдельно.'
  fi
  if [[ "${DUAL_STACK_REQUIRED:-0}" == 1 ]]; then
    local code6
    if ! code6=$(curl --noproxy '*' -6ksS -o /dev/null -w '%{http_code}' \
        --connect-timeout 2 --max-time 5 --resolve "${host}:443:[::1]" \
        "https://${host}/" 2>/dev/null); then
      warn 'Nginx недоступен по IPv6 на TCP 443.'
      return 1
    fi
    [[ "$code6" == 200 ]] || { warn "IPv6 HTTPS вернул HTTP ${code6} вместо 200."; return 1; }
  fi
  say 'Панель отвечает через Nginx; сайт-заглушка HTTP 200 и страница 404 проверены.'
}

subscription_check() {
  local db=$1 host=$2 sub_host sub_port path code plan
  plan=$(python3 "$DB_TOOL" inspect --db "$db") || return 1
  sub_port=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("sub_port") or "")' <<< "$plan") || return 1
  [[ -n "$sub_port" ]] || { say 'Подписки: порт не настроен.'; return 0; }
  sub_host=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("sub_domain") or "")' <<< "$plan") || return 1
  [[ -n "$sub_host" ]] || sub_host=$host
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    if code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 5 \
        --resolve "${sub_host}:443:127.0.0.1" "https://${sub_host}${path}" 2>/dev/null); then
      say "Подписки: HTTPS HTTP $code (запрос без клиентского токена, не тест выдачи подписки)."
      if [[ "$code" =~ ^5 ]]; then warn 'Подписки: ошибка upstream; проверь службу.'; fi
    else
      warn 'Подписки: HTTPS не ответил или сертификат не прошёл проверку.'
    fi
  done < <(python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin).get("sub_paths",[])))' <<< "$plan")
}

apply_stack() {
  local phase=$1 new_host=$2 new_mode=$3 email=$4
  CURRENT_STEP='Проверка базы и Nginx'
  [[ -t 0 ]] || die 'Требуется интерактивный терминал.'
  validate_host "$new_host" || die 'Некорректный домен или IPv4.'
  local checked_ipv4
  checked_ipv4=$(get_ip) || die 'Не удалось определить публичный IPv4.'
  # Returning from a managed domain to IP is the same staged migration
  # as after-import --auto-sni, not a second operation after committing IP.
  if [[ "$phase" == change && "$new_mode" == ip ]]; then
    [[ "$new_host" == "$checked_ipv4" ]] || die 'Публичный IPv4 изменился во время проверки; повтори операцию.'
    if [[ "${SSL_MODE:-ip}" == domain ]]; then
      IP_AUTO_SNI=1
      IP_SNI_SEED=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
    fi
  fi
  if [[ "$DUAL_STACK_REQUIRED" == 1 ]]; then
    if [[ -z "$PUBLIC_IPV6" ]]; then
      PUBLIC_IPV6=$(curl --noproxy '*' -6fsS --connect-timeout 4 --max-time 10 https://api6.ipify.org | tr -d '[:space:]') ||
        die 'Dual Stack включён, но не удалось определить публичный IPv6.'
      say 'PUBLIC_IPV6 определён для старой конфигурации 2.9.2; запишу его в состояние только после успешного применения.'
    fi
    python3 "$DB_TOOL" ip-check --ipv4 "$checked_ipv4" --ipv6 "$PUBLIC_IPV6" \
      || die 'IPv6 проверку не пройдено. Работающая база и Nginx не изменены.'
    if [[ "$new_mode" == domain ]]; then
      python3 "$DB_TOOL" dualstack --domain "$new_host" --ipv4 "$checked_ipv4" \
        || die 'Домен не прошёл A/AAAA проверку; база и Nginx не изменены.'
    fi
  fi
  [[ "$new_host" != dl.google.com && "$new_host" != apple.com && "$new_host" != www.amazon.com && "$new_host" != www.samsung.com ]] || die 'Нельзя использовать домен-маскировку как публичный адрес.'
  python3 "$DB_TOOL" inspect --db "$LIVE_DB" > /dev/null || die 'Не удалось прочитать настройки панели (webPort/webBasePath) из активной базы. Проверь, завершился ли импорт.'
  # Refuse to issue certificates before we know the imported SNI set has
  # no ambiguous routes. Additional checks also run against prepared.db.
  if [[ "$IP_AUTO_SNI" != 1 ]]; then
  python3 "$DB_TOOL" inspect --db "${SNI_PREVIEW:-$LIVE_DB}" | python3 -c '
import sys,json
notes=json.load(sys.stdin)["notes"]
bad=[x for x in notes if "конфликт маршрутов" in x or "пересечение путей" in x]
if bad:
    print("Маршруты импортированной базы конфликтуют: " + "; ".join(bad),file=sys.stderr)
    sys.exit(1)
' || die 'Исправь конфликты inbound до выпуска сертификатов и изменения Nginx.'
  fi
  [[ -s /var/www/3x-ui-landing/index.html ]] || die 'Не найдена страница-заглушка. Проверь файлы установки.' 
  [[ -s /var/www/3x-ui-landing/404.html ]] || die 'Не найдена страница 404. Проверь файлы установки.' 
  if [[ "$phase" == after-import || ( "$phase" == change && ( "$new_mode" == domain || "$IP_AUTO_SNI" == 1 ) ) ]]; then
    # A domain can be activated directly from our managed bootstrap.
    if [[ ! -f "$STREAM_FINAL" || ! -f "$HTTP_CONF" ]]; then
      [[ -f "$STREAM_BOOT" && -L "$HTTP_BOOT_LINK" ]] || die 'Нет ни управляемой, ни временной конфигурации Nginx; чужую конфигурацию не перезаписываем.'
    fi
  else
    [[ -f "$STREAM_FINAL" && -f "$HTTP_CONF" ]] || die 'Сначала выполни sudo 3x-ui-after-import.'
  fi
  if [[ "$phase" == change && "$new_host" == "$OLD_HOST" && "$new_mode" == "${SSL_MODE:-}" ]]; then
    say 'Этот адрес уже используется. Никаких изменений не требуется.'
    return 0
  fi
  TARGET_HOST=$new_host
  TARGET_MODE=$new_mode
  local previous_port_args=() managed_port
  if [[ -z "$PREVIOUS_HTTP_PORT" && -f "$STREAM_FINAL" ]]; then
    managed_port=$(sed -nE 's/^[[:space:]]*default 127\.0\.0\.1:([0-9]+);[[:space:]]*$/\1/p' "$STREAM_FINAL")
    if [[ "$managed_port" =~ ^[0-9]+$ ]]; then PREVIOUS_HTTP_PORT=$managed_port; fi
  fi
  if [[ -n "$PREVIOUS_HTTP_PORT" ]]; then previous_port_args+=(--previous-http-port "$PREVIOUS_HTTP_PORT"); fi
  TARGET_NAMES=("$TARGET_HOST") # actual SAN is derived from the validated prepared copy below
  [[ "$TARGET_HOST" != "$OLD_HOST" ]] && say "Адрес изменится: $OLD_HOST -> $TARGET_HOST"
  if [[ "$phase" == after-import ]]; then
    warn 'Сейчас будут настроены адреса подписок, хосты и Nginx. Логин, пароль и пути панели сохранятся.'
    [[ -z "$SUB_DOMAIN_OVERRIDE" ]] || say "Новый адрес подписок: $SUB_DOMAIN_OVERRIDE (адрес панели не меняется принудительно)."
  elif [[ "$phase" == sni ]]; then
    warn 'Будут изменены выбранные SNI, связанные хосты и Nginx.'
  else
    warn 'Сейчас будут обновлены адреса в подписках/хостах, SSL и Nginx. Существующие VPN-ключи не меняются.'
  fi
  if [[ "$IP_AUTO_SNI" == 1 ]]; then
    warn 'IP-AUTO-SNI: несовместимые локальные REALITY SNI/target и связанные хосты будут согласованы в копии базы. После смены адреса потребуются новые ссылки подписок.'
  fi
  read -r -p 'Подтвердить изменения (YES): ' ack
  [[ "$ack" == YES ]] || { say 'Отменено.'; return 0; }

  # Dry-run a complete database migration against a temporary private file
  # BEFORE certificate issuance/service stop. This prevents hazardous IP-mode
  # domain SNI carryovers from silently making VPN profiles unusable.
  local preflight_dir
  preflight_dir=$(mktemp -d /root/.3x-ui-preflight.XXXXXXXX)
  PREFLIGHT_DIR=$preflight_dir
  local preflight_args=(prepare --db "${SNI_PREVIEW:-$LIVE_DB}" \
    --out "$preflight_dir/prepared.db" --domain "$TARGET_HOST" \
    --cert "$SSL_CERT" --key "$SSL_KEY")
  if [[ "$IP_AUTO_SNI" == 1 ]]; then
    preflight_args+=(--auto-sni --sni-seed "$IP_SNI_SEED")
    local candidate
    for candidate in "${IP_AUTO_CANDIDATES[@]}"; do preflight_args+=(--candidate "$candidate"); done
  fi
  if [[ "$phase" == change ]]; then preflight_args+=(--old-host "$OLD_HOST"); fi
  preflight_args+=("${previous_port_args[@]}")
  if [[ -n "$SUB_DOMAIN_OVERRIDE" ]]; then preflight_args+=(--sub-domain "$SUB_DOMAIN_OVERRIDE"); fi
  if ! python3 "$DB_TOOL" "${preflight_args[@]}" >/dev/null; then
    rm -rf -- "$preflight_dir"
    die 'Предварительная проверка восстановления базы не пройдена. Сертификат, база, nginx и службы не изменены.'
  fi
  if [[ "$IP_AUTO_SNI" == 1 ]]; then
    IP_EXPECTED_ROUTES=$(python3 "$DB_TOOL" inspect --db "$preflight_dir/prepared.db" | python3 -c '
import sys,json
x=json.load(sys.stdin)
print("\n".join("%s:%s:%s:%s" % (r["id"],r["sni"],r["port"],r["relay"])
                for r in sorted(x["sni_routes"],key=lambda r:r["id"])))
') || die 'Не удалось сохранить предварительный план SNI.'
    say 'Предварительные SNI-маршруты:'
    printf '%s\n' "$IP_EXPECTED_ROUTES"
  fi
  if [[ "$TARGET_MODE" == domain ]]; then
    # Recalculate from the prepared copy: actual service aliases, not just imported SNI.
    plan_cert_names "$TARGET_HOST" after-import "$checked_ipv4" "$OLD_HOST" "$preflight_dir/prepared.db"
  fi
  rm -rf -- "$preflight_dir"
  PREFLIGHT_DIR=''
  # ACME may expand the public certificate, but does not touch the live database.
  ensure_cert "$TARGET_HOST" "$TARGET_MODE" "$email"

  BACKUP_DIR="/root/3x-ui-stack-backup-$(date +%Y%m%d-%H%M%S)-$$"
  install -d -m 700 "$BACKUP_DIR"
  snapshot_configs
  BACKUP_READY=1
  CURRENT_STEP='Согласованная копия SQLite'
  systemctl stop x-ui
  SERVICE_STOPPED=1
  python3 - "$LIVE_DB" "$BACKUP_DIR/live-before.db" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as src,sqlite3.connect(sys.argv[2]) as dst:
    src.backup(dst)
    assert dst.execute('pragma integrity_check').fetchone()[0]=='ok'
PY
  chmod 600 "$BACKUP_DIR/live-before.db"
  CURRENT_STEP='Подготовка копии базы'
  local prepared_source="$BACKUP_DIR/live-before.db"
  if [[ "$phase" == sni ]]; then
    python3 "$DB_TOOL" change-sni --db "$BACKUP_DIR/live-before.db" \
      --out "$BACKUP_DIR/sni-changed.db" --domain "$TARGET_HOST" "${SNI_CHANGE_ARGS[@]}" \
      || die 'Не удалось применить SNI к свежей копии базы.'
    prepared_source="$BACKUP_DIR/sni-changed.db"
  fi
  local prep_args=(prepare --db "$prepared_source" --out "$BACKUP_DIR/prepared.db" \
    --domain "$TARGET_HOST" --cert "$TARGET_CERT" --key "$TARGET_KEY")
  if [[ "$IP_AUTO_SNI" == 1 ]]; then
    prep_args+=(--auto-sni --sni-seed "$IP_SNI_SEED")
    local candidate
    for candidate in "${IP_AUTO_CANDIDATES[@]}"; do prep_args+=(--candidate "$candidate"); done
  fi
  if [[ "$phase" == change ]]; then prep_args+=(--old-host "$OLD_HOST"); fi
  prep_args+=("${previous_port_args[@]}")
  if [[ -n "$SUB_DOMAIN_OVERRIDE" ]]; then prep_args+=(--sub-domain "$SUB_DOMAIN_OVERRIDE"); fi
  python3 "$DB_TOOL" "${prep_args[@]}"
  python3 "$DB_TOOL" inspect --db "$BACKUP_DIR/prepared.db" >/dev/null
  if [[ "$IP_AUTO_SNI" == 1 ]]; then
    local current_routes
    current_routes=$(python3 "$DB_TOOL" inspect --db "$BACKUP_DIR/prepared.db" | python3 -c '
import sys,json
x=json.load(sys.stdin)
print("\n".join("%s:%s:%s:%s" % (r["id"],r["sni"],r["port"],r["relay"])
                for r in sorted(x["sni_routes"],key=lambda r:r["id"])))
') || die 'Ошибка проверки итоговых маршрутов.'
    [[ "$current_routes" == "$IP_EXPECTED_ROUTES" ]] ||
      die 'Проверенные SNI изменились между предварительной и рабочей копией. Откат.'
  fi
  if [[ "$TARGET_MODE" == domain ]]; then
    # Guard against new/removed service names while ACME was being issued.
    local actual_cert_names
    actual_cert_names=$(python3 "$DB_TOOL" cert-names --db "$BACKUP_DIR/prepared.db" --domain "$TARGET_HOST")
    [[ "$(printf '%s\n' "$actual_cert_names" | sort -u)" == "$(printf '%s\n' "${TARGET_NAMES[@]}" | sort -u)" ]] ||
      die 'SAN-набор изменился после проверки. Выполняю откат, сертификат сохранён.'
  fi
  local nginx_args=(nginx --db "$BACKUP_DIR/prepared.db" --domain "$TARGET_HOST" \
    --cert "$TARGET_CERT" --key "$TARGET_KEY" \
    --http-out "$BACKUP_DIR/http.conf" --stream-out "$BACKUP_DIR/stream.conf")
  [[ "$DUAL_STACK_REQUIRED" == 1 ]] || nginx_args+=(--no-ipv6-listener)
  python3 "$DB_TOOL" "${nginx_args[@]}"
  # Defend against accidentally regressing to the original 502 failure.
  if grep -q 'proxy_ssl_verify on;' "$BACKUP_DIR/http.conf"; then die 'Отказ: конфиг Nginx содержит прежнюю ошибочную проверку локального SSL.'; fi

  CURRENT_STEP='Применение конфигурации'
  install -d -m 755 /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/stream.conf.d
  NGINX_CHANGED=1
  install -m 644 "$BACKUP_DIR/http.conf" "$HTTP_CONF"
  install -m 644 "$BACKUP_DIR/stream.conf" "$STREAM_FINAL"
  ln -sfn "$HTTP_CONF" "$HTTP_LINK"
  rm -f "$STREAM_BOOT" "$HTTP_BOOT_LINK"
  # setup.sh already includes the top-level stream.conf.d directive.
  grep -Fq 'include /etc/nginx/stream.conf.d/*.conf;' "$NGINX_MAIN" || die 'Nginx не подключает stream.conf.d.'
  nginx -t || die 'Ошибка синтаксиса Nginx.'
  install -m 600 -o root -g root "$BACKUP_DIR/prepared.db" "$LIVE_DB"
  rm -f "${LIVE_DB}-wal" "${LIVE_DB}-shm"
  DB_REPLACED=1
  systemctl start x-ui || die 'Не удалось запустить x-ui.'
  systemctl reload nginx || die 'Не удалось перечитать Nginx.'
  # Refresh acme.sh reload hook, including for certificates originally issued
  # by the official 3x-ui installer. Do not fail a working panel on hook errors.
  acme_select_lineage "$TARGET_HOST"
  if ! "$ACME" --install-cert -d "$TARGET_HOST" "${ACME_ECC_ARGS[@]}" \
      --key-file "$TARGET_KEY" --fullchain-file "$TARGET_CERT" \
      --reloadcmd 'nginx -t && systemctl reload nginx && systemctl restart x-ui' >/dev/null 2>&1; then
    warn 'Не удалось обновить команду автопродления сертификата в acme.sh. Проверь вручную.'
  fi
  healthcheck "$LIVE_DB" "$TARGET_HOST" || die 'Панель недоступна после изменений; выполняю откат.'
  # A 200 on the landing page is insufficient: make sure all expected
  # nginx SNI routes are present. Actual VPN authentication still requires
  # client-side tests on the new server.
  python3 "$DB_TOOL" inspect --db "$LIVE_DB" > "$BACKUP_DIR/final-route-plan.json" ||
    die 'Нельзя проверить итоговую SNI-маршрутизацию.'
  python3 - "$BACKUP_DIR/final-route-plan.json" "$STREAM_FINAL" <<'PYROUTECHECK'
import json,sys
from pathlib import Path
plan=json.loads(Path(sys.argv[1]).read_text())
conf=Path(sys.argv[2]).read_text()
for route in plan['sni_routes']:
    dest=route['relay'] or route['port']
    rule=f"{route['sni']} 127.0.0.1:{dest};"
    if rule not in conf:
        raise SystemExit('Missing nginx SNI route for inbound ID '+str(route['id']))
PYROUTECHECK

  # Dynamically allow externally bound UDP VPN inbounds without opening arbitrary
  # TCP ports or removing existing firewall rules. Done ONLY after healthcheck.
  CURRENT_STEP='Обновление UDP firewall'
  while IFS= read -r udp_port; do
    [[ -n "$udp_port" ]] || continue
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
      ufw allow "${udp_port}/udp" comment '3x-ui imported UDP inbound' >/dev/null \
        || warn "Не удалось разрешить UDP ${udp_port} в UFW; проверь вручную."
    fi
  done < <(python3 "$DB_TOOL" inspect --db "$LIVE_DB" | python3 -c \
    'import json,sys; d=json.load(sys.stdin); print("\n".join(str(x) for x in d.get("udp_ports", [])))')

  CURRENT_STEP='Диагностика локальных подключений'
  local diagnostic_args=(diagnose --db "$LIVE_DB" --domain "$TARGET_HOST" --cert "$TARGET_CERT")
  [[ -z "$PUBLIC_IPV6" ]] || diagnostic_args+=(--ipv6 "$PUBLIC_IPV6")
  [[ "$DUAL_STACK_REQUIRED" == 1 ]] || diagnostic_args+=(--no-ipv6-listener)
  python3 "$DB_TOOL" "${diagnostic_args[@]}" || warn 'Диагностика сокетов недоступна; проверь вручную.'
  subscription_check "$LIVE_DB" "$TARGET_HOST" || warn 'Диагностика подписок не завершилась; проверь вручную.'

  CURRENT_STEP='Сохранение SSL-состояния'
  {
    printf 'SSL_MODE=%q\n' "$TARGET_MODE"
    printf 'SSL_HOST=%q\n' "$TARGET_HOST"
    printf 'SSL_CERT=%q\n' "$TARGET_CERT"
    printf 'SSL_KEY=%q\n' "$TARGET_KEY"
    printf 'SSL_EMAIL=%q\n' "$email"
    printf 'PUBLIC_IPV4=%q\n' "$PUBLIC_IPV4"
    printf 'PUBLIC_IPV6=%q\n' "$PUBLIC_IPV6"
    printf 'DUAL_STACK_REQUIRED=%q\n' "$DUAL_STACK_REQUIRED"
  } > "${STATE}.new"
  chmod 600 "${STATE}.new"
  mv -f "${STATE}.new" "$STATE"
  # Everything including healthcheck is OK. No credential changes, ever.
  COMMITTED=1
  say "Готово! https://${TARGET_HOST}/ (сохранён прежний путь веб-панели)."
  say "Резервная копия базы: $BACKUP_DIR/live-before.db"
  if [[ "$IP_AUTO_SNI" == 1 ]]; then
    warn 'После автоматического SNI-переноса обязательно обнови VPN-подписки. Проверка TLS цели не заменяет тест авторизованных клиентов.'
  fi
  if [[ "$phase" == sni ]]; then
    warn 'Обнови VPN-подписки.'
  else
    say 'При изменении адреса обнови подписки в клиентских приложениях.'
  fi
}

# Opt-in on an existing VPS is READ-ONLY until all connectivity checks pass.
# Switching the flag never restarts Nginx, Xray, WireGuard or changes client data.
toggle_dualstack() {
  local desired=$1 check_ipv4 code backup
  CURRENT_STEP='Проверка экспериментального IPv4+IPv6'
  if [[ "$desired" == 1 ]]; then
    check_ipv4=$(get_ip) || die 'Не удалось определить публичный IPv4.'
    [[ -n "$PUBLIC_IPV6" ]] || die 'В состоянии не задан PUBLIC_IPV6; переключение потребует перевыпуска IP-сертификата. Используй установщик на новом VPS.'
    python3 "$DB_TOOL" ip-check --ipv4 "$check_ipv4" --ipv6 "$PUBLIC_IPV6" \
      || die 'IPv4+IPv6 проверку не прошёл. Изменений нет.'
    if [[ "${SSL_MODE:-ip}" == domain ]]; then
      python3 "$DB_TOOL" dualstack --domain "$OLD_HOST" --ipv4 "$check_ipv4" \
        || die 'DNS A/AAAA не готов. Изменений нет.'
    else
      openssl x509 -in "$SSL_CERT" -noout -checkip "$PUBLIC_IPV6" 2>/dev/null | grep -q 'does match' ||
        die 'IP-сертификат не покрывает IPv6. Нельзя включать Dual Stack без перевыпуска сертификата.'
    fi
    if ! code=$(curl --noproxy '*' -6ksS -o /dev/null -w '%{http_code}' \
        --connect-timeout 3 --max-time 8 --resolve "${OLD_HOST}:443:[::1]" \
        "https://${OLD_HOST}/" 2>/dev/null); then
      die 'Локальный Nginx недоступен по IPv6 TCP 443. Ничего не меняем.'
    fi
    [[ "$code" == 200 ]] || die "Nginx по IPv6 вернул HTTP $code вместо 200. Изменений нет."
    say 'Проверены DNS, IPv6 адрес, маршрут, исходящий IPv6 и HTTPS Nginx.'
  fi
  [[ "$desired" != "$DUAL_STACK_REQUIRED" ]] || { say 'Режим уже установлен; изменений нет.'; return 0; }
  read -r -p "Подтвердить DUAL_STACK_REQUIRED=${desired} (YES): " answer
  [[ "$answer" == YES ]] || { say 'Отменено.'; return 0; }
  backup="${STATE}.bak-$(date +%Y%m%d-%H%M%S)-$$"
  cp -a "$STATE" "$backup"
  # The root-controlled state file contains shell-escaped values from our installer.
  # Keep all old entries and replace only this explicit mode flag.
  sed '/^DUAL_STACK_REQUIRED=/d' "$STATE" > "${STATE}.new"
  printf 'DUAL_STACK_REQUIRED=%s\n' "$desired" >> "${STATE}.new"
  chmod 600 "${STATE}.new"
  mv -f "${STATE}.new" "$STATE"
  DUAL_STACK_REQUIRED=$desired
  say "Тестовый обязательный IPv4+IPv6: $([[ $desired == 1 ]] && echo ВКЛЮЧЁН || echo ВЫКЛЮЧЕН)."
  say "Резервная копия состояния: $backup"
  say 'Службы, firewall и конфигурация VPN не перезапускались.'
}

change_sni_menu() {
  CURRENT_STEP='Подготовка смены SNI'
  if [[ "${SSL_MODE:-ip}" != domain ]]; then
    say 'Активные доменные SNI (IP-сертификат не покрывает их):'
    python3 "$DB_TOOL" sni-list --db "$LIVE_DB"
    die 'Без собственного домена нельзя автоматически менять REALITY на IP как SNI. Сначала добавь домен через 3x-ui-change-domain; хосты IP и HTTP-маршруты при этом поддерживаются.'
  fi
  [[ -t 0 ]] || die 'Для смены SNI нужен интерактивный терминал.'
  local dry_run=0 item id domain
  SNI_CHANGE_ARGS=()
  shift # discard manager subcommand name
  while (( $# )); do
    case "$1" in
      --set)
        (( $#>=2 )) || die 'После --set укажи ID=поддомен.'
        SNI_CHANGE_ARGS+=(--set "$2")
        shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      -h|--help) usage; return 0 ;;
      *) die "Неизвестный параметр смены SNI: $1" ;;
    esac
  done
  say 'Существующие REALITY SNI:'
  python3 "$DB_TOOL" sni-list --db "$LIVE_DB"
  if ((${#SNI_CHANGE_ARGS[@]}==0)); then
    printf '\nПример: 4=top2.%s\n' "$OLD_HOST"
    read -r -p 'Введите ID=новый-SNI: ' item
    [[ -n "$item" ]] || { say 'Отменено.'; return 0; }
    SNI_CHANGE_ARGS=(--set "$item")
  fi
  SNI_PREVIEW_DIR=$(mktemp -d /root/.3x-ui-sni-preview.XXXXXXXX)
  chmod 700 "$SNI_PREVIEW_DIR"
  SNI_PREVIEW="$SNI_PREVIEW_DIR/prepared-sni.db"
  python3 "$DB_TOOL" change-sni --db "$LIVE_DB" --out "$SNI_PREVIEW" \
    --domain "$OLD_HOST" "${SNI_CHANGE_ARGS[@]}" || die 'Ошибка проверки смены SNI; рабочая база не изменена.'
  say 'Предпросмотр маршрутов:'
  python3 "$DB_TOOL" inspect --db "$SNI_PREVIEW" | python3 -c '
import json,sys
p=json.load(sys.stdin)
for r in p["sni_routes"]:
    print("ID %s: %s -> %s%s" % (r["id"],r["sni"],"relay " if r["relay"] else "port ",r["relay"] or r["port"]))
for note in p["notes"]:
    print("Предупреждение:",note)
'
  if ((dry_run)); then
    say 'РЕЖИМ ПРОВЕРКИ: база, сертификаты и Nginx не менялись.'
    say 'SAN-имена (проверяются по DNS при реальном применении):'
    python3 "$DB_TOOL" cert-names --db "$SNI_PREVIEW" --domain "$OLD_HOST"
  else
    apply_stack sni "$OLD_HOST" domain "$SSL_EMAIL"
  fi
}

cmd=${1:-}
case "$cmd" in
  after-import)
    shift
    while (($#)); do
      case "$1" in
        --auto-sni) IP_AUTO_SNI=1; shift ;;
        --sub-domain)
          (($# >= 2)) || die 'Нужен домен после --sub-domain'
          SUB_DOMAIN_OVERRIDE=${2,,}; shift 2 ;;
        --previous-http-port)
          (($# >= 2)) || die 'Нужен порт после --previous-http-port'
          [[ "$2" =~ ^[0-9]+$ ]] || die 'Некорректный прежний порт'
          PREVIOUS_HTTP_PORT=$2; shift 2 ;;
        --candidate)
          (($# >= 2)) || die 'Нужен домен после --candidate' 
          IP_AUTO_CANDIDATES+=("$2"); shift 2 ;;
        *) die "Неизвестный параметр after-import: $1" ;;
      esac
    done
    if [[ "$IP_AUTO_SNI" == 1 ]]; then
      [[ "${SSL_MODE:-ip}" == ip ]] || die '--auto-sni возможен только в режиме SSL по IP.'
      IP_SNI_SEED=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
    elif [[ ${#IP_AUTO_CANDIDATES[@]} -gt 0 ]]; then
      die 'Для --candidate требуется --auto-sni.'
    fi
    apply_stack after-import "$OLD_HOST" "${SSL_MODE:-ip}" "$SSL_EMAIL"
    ;;
  change-sni)
    change_sni_menu "$@"
    ;;
  change-domain)
    (($#==1)) || die 'Лишние аргументы.'
    [[ -t 0 ]] || die 'Нужен интерактивный терминал.'
    printf '\n3x-ui — Управление адресом\nТекущий адрес: %s\n\n' "$OLD_HOST"
    cat <<'MENU'
1. Добавить или изменить домен
2. Удалить домен и вернуться на SSL по IP (автоадаптация SNI)
3. Перевыпустить SSL-сертификат текущего адреса
4. Проверить доступность панели
5. Проверить и включить обязательный IPv4+IPv6 (тест)
6. Отключить обязательный IPv4+IPv6
7. Диагностика подписок и локальных TCP/UDP-сокетов
0. Выход
MENU
    read -r -p 'Выбор: ' choice
    case "$choice" in
      0) exit 0 ;;
      1)
        read -r -p 'Новый домен (A-запись на этот VPS): ' target
        target=${target,,}
        if [[ -z "$SSL_EMAIL" ]]; then read -r -p 'Email для сертификата: ' SSL_EMAIL; fi
        apply_stack change "$target" domain "$SSL_EMAIL" ;;
      2)
        target=$(get_ip) || die 'Не удалось определить публичный IP.'
        if [[ -z "$SSL_EMAIL" ]]; then read -r -p 'Email для сертификата: ' SSL_EMAIL; fi
        apply_stack change "$target" ip "$SSL_EMAIL" ;;
      3)
        CURRENT_STEP='Принудительное продление сертификата'
        validate_host "$OLD_HOST" || die 'Неверный текущий адрес.'
        read -r -p 'Принудительно перевыпустить действующий сертификат? (YES): ' ack
        [[ "$ack" == YES ]] || { say 'Отменено.'; exit 0; }
        [[ -s "$SSL_CERT" && -s "$SSL_KEY" ]] || die 'Не найдены текущие сертификат и ключ.'
        BACKUP_DIR="/root/3x-ui-cert-backup-$(date +%Y%m%d-%H%M%S)-$$"
        install -d -m 700 "$BACKUP_DIR"
        cp -a "$SSL_CERT" "$BACKUP_DIR/fullchain.pem"
        cp -a "$SSL_KEY" "$BACKUP_DIR/privkey.pem"
        if ! "$ACME" --renew -d "$OLD_HOST" --force; then
          warn 'Сертификат не перевыпущен. Проверяю прежний рабочий комплект.'
        fi
        if ! validate_cert "$OLD_HOST" "$SSL_CERT" "$SSL_KEY" || ! healthcheck "$LIVE_DB" "$OLD_HOST"; then
          cp -a "$BACKUP_DIR/fullchain.pem" "$SSL_CERT"
          cp -a "$BACKUP_DIR/privkey.pem" "$SSL_KEY"
          systemctl reload nginx || true
          systemctl restart x-ui || true
          die "Сертификат или доступ к панели не прошли проверку. Восстановлена копия: $BACKUP_DIR"
        fi
        say 'Сертификат и доступность панели проверены.' ;;
      4)
        healthcheck "$LIVE_DB" "$OLD_HOST" || die 'Панель не прошла проверку.' ;;
      5) toggle_dualstack 1 ;;
      6) toggle_dualstack 0 ;;
      7)
        opts=(diagnose --db "$LIVE_DB" --domain "$OLD_HOST" --cert "$SSL_CERT")
        [[ -z "$PUBLIC_IPV6" ]] || opts+=(--ipv6 "$PUBLIC_IPV6")
        [[ "$DUAL_STACK_REQUIRED" == 1 ]] || opts+=(--no-ipv6-listener)
        python3 "$DB_TOOL" "${opts[@]}"
        subscription_check "$LIVE_DB" "$OLD_HOST" ;;
      *) die 'Неизвестный пункт меню.' ;;
    esac
    ;;
  *) usage; die 'Неизвестная команда.' ;;
esac
