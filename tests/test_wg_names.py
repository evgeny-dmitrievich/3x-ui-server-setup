#!/usr/bin/env python3
"""Exercise the actual Bash name guard without touching system files or peers."""
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
source = (root / 'wireguard/manage.sh').read_text()
locale = next(x for x in source.splitlines() if x.startswith('export LANG='))
pattern = next(x for x in source.splitlines() if x.strip().startswith('name_pattern='))
guard = next(x for x in source.splitlines() if 'Недопустимое имя' in x)
script = '\n'.join(['set -eu', locale, 'err() { exit 1; }', 'name=$1', pattern, guard])
valid = ['test', 'Тест', 'Дополнительный роутер', 'Роутер (Катя)', 'Router-01', 'Ёжик', 'Роутер_2', 'router.v2', 'A'*60, 'Я'*60, '123']
invalid = ['', ' ', '___', '()--', '.', '..', '.hidden', 'all', 'a/b', 'a\\b', 'a\nb', 'a\tb', 'a;id', '$(id)', 'a"b', 'a'*61, 'Я'*61]
for expected, cases in [(0, valid), (1, invalid)]:
    for name in cases:
        got = subprocess.run(['bash','-c',script,'test_wg_names',name], capture_output=True)
        assert got.returncode == expected, (repr(name), got.returncode, got.stderr)
print(f'PASS: actual Bash name guard ({len(valid)} valid, {len(invalid)} invalid names)')
