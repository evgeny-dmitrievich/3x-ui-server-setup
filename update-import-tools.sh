#!/usr/bin/env bash
# Upgrade import/SNI and WireGuard profile helpers only; NEVER touches the live DB, nginx or services.
set -Eeuo pipefail
umask 077
export LANG=C.UTF-8 LC_ALL=C.UTF-8
[[ $EUID -eq 0 ]] || { echo 'Требуется sudo/root.' >&2; exit 1; }
BASE='https://raw.githubusercontent.com/evgeny-dmitrievich/3x-ui-server-setup/main'
SRC_DIR=''
case "${1:-}" in
  --local)
    (($# <= 2)) || { echo 'Используй: sudo ./update-import-tools.sh --local [путь]' >&2; exit 1; }
    SRC_DIR=${2:-$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")}
    [[ -d "$SRC_DIR" ]] || { echo "Нет каталога $SRC_DIR" >&2; exit 1; }
    ;;
  '') ;;
  *) echo 'Используй: sudo ./update-import-tools.sh --local [путь]' >&2; exit 1 ;;
esac
STAGE=$(mktemp -d /tmp/3x-ui-update.XXXXXXXX)
BACKUP="/root/3x-ui-import-tools-before-$(date +%Y%m%d-%H%M%S)-$$"
trap 'rm -rf -- "$STAGE"' EXIT
names=(db_tool.py stack-manager.sh prepare-import.sh change-sni.sh wireguard/setup.sh wireguard/manage.sh)
paths=(/usr/local/lib/3x-ui-setup/db_tool.py /usr/local/sbin/3x-ui-stack-manager /usr/local/sbin/3x-ui-prepare-import /usr/local/sbin/3x-ui-change-sni /usr/local/sbin/3x-ui-wg-setup /usr/local/sbin/3x-ui-wg)
for i in "${!names[@]}"; do
  mkdir -p "$STAGE/$(dirname "${names[$i]}")"
  if [[ -n "$SRC_DIR" ]]; then
    [[ -s "$SRC_DIR/${names[$i]}" ]] || { echo "Отсутствует ${names[$i]}" >&2; exit 1; }
    cp "$SRC_DIR/${names[$i]}" "$STAGE/${names[$i]}"
  else
    curl --fail --location --silent --show-error --retry 2 --connect-timeout 8 --max-time 30 \
      "$BASE/${names[$i]}" -o "$STAGE/${names[$i]}"
  fi
  [[ -s "$STAGE/${names[$i]}" ]] || { echo "Пустой файл: ${names[$i]}" >&2; exit 1; }
  if [[ ${names[$i]} == *.sh ]]; then
    bash -n "$STAGE/${names[$i]}"
  else
    python3 - "$STAGE/${names[$i]}" <<'PY'
import ast,sys
ast.parse(open(sys.argv[1],encoding='utf-8').read())
PY
  fi
done
# Matching versions protect against partially published GitHub uploads.
python3 - "$STAGE" <<'PY'
from pathlib import Path
import re,sys
p=Path(sys.argv[1])
version=re.search(r"^PROJECT_VERSION = '([^']+)'",(p/'db_tool.py').read_text(),re.M)
manager=re.search(r"^PROJECT_VERSION='([^']+)'",(p/'stack-manager.sh').read_text(),re.M)
wrapper=re.search(r'^# PROJECT_VERSION=(\S+)',(p/'change-sni.sh').read_text(),re.M)
if not(version and manager and wrapper and version.group(1)==manager.group(1)==wrapper.group(1)):
    raise SystemExit('Версии загруженных помощников различаются. Отменено.')
for name in ('wireguard/setup.sh','wireguard/manage.sh'):
    marker=re.search(r'^# PROJECT_VERSION=(\S+)',(p/name).read_text(),re.M)
    if not marker or marker.group(1)!=version.group(1):
        raise SystemExit('Версия WireGuard-помощника отличается: '+name)
print('Версия инструментов:',version.group(1))
PY
mkdir -m 700 -p "$BACKUP"
for i in "${!paths[@]}"; do
  if [[ -f "${paths[$i]}" ]]; then
    mkdir -p "$BACKUP/$(dirname "${names[$i]}")"
    cp -a "${paths[$i]}" "$BACKUP/${names[$i]}"
  elif [[ "${names[$i]}" != change-sni.sh && "${names[$i]}" != wireguard/* ]]; then
    echo "Не найден установленный помощник: ${paths[$i]}" >&2
    exit 1
  fi
done
failed=0
for i in "${!names[@]}"; do
  if ! install -o root -g root -m 755 "$STAGE/${names[$i]}" "${paths[$i]}"; then
    failed=1
    break
  fi
done
if (( failed )); then
  for i in "${!names[@]}"; do
    if [[ -f "$BACKUP/${names[$i]}" ]]; then
      cp -a "$BACKUP/${names[$i]}" "${paths[$i]}" || true
    else
      rm -f "${paths[$i]}"
    fi
  done
  echo "Обновление не удалось; восстановлены прежние скрипты. Копии: $BACKUP" >&2
  exit 1
fi
printf '[3x-ui] Помощники обновлены. Резервная копия: %s\n' "$BACKUP"
printf '[3x-ui] База, Nginx, версия панели, ключи и службы НЕ изменены.\n'
printf '[3x-ui] Для смены SNI: sudo 3x-ui-change-sni --help\n'
