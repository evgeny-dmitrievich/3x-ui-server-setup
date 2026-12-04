#!/usr/bin/env python3
"""Exercise the actual domain->IP shell preparation path, offline.
External services, DNS/TLS probes and ACME are mocked. Stop before live apply.
"""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
manager = (root/'stack-manager.sh').read_text()
assert 'apply_stack change "$target" ip "$SSL_EMAIL"' in manager
start = manager.index('apply_stack() {')
end = manager.index("  CURRENT_STEP='Применение конфигурации'", start)
body = manager[start:end] + '\n}\n'
# No interactive terminal or real service/ACME access in this test.
body = body.replace('[[ -t 0 ]]', 'true')
body = body.replace('/root/', '$TESTDIR/')
body = body.replace('/var/www/3x-ui-landing/', '$LANDING/')
# Paths were unquoted in the original; test temp paths contain no spaces.
old='example.net'; ip='93.184.216.34'
subprocess.run([sys.executable,str(root/'tests/make_fixture.py')],check=True,capture_output=True)
with tempfile.TemporaryDirectory() as td:
    w=Path(td); src=w/'source.db'
    with sqlite3.connect(root/'tests/fixture.db') as a, sqlite3.connect(src) as b: a.backup(b)
    with sqlite3.connect(src) as c:
        c.execute('ALTER TABLE inbounds ADD COLUMN node_id INTEGER')
        c.execute('ALTER TABLE hosts ADD COLUMN snis TEXT')
        c.execute('ALTER TABLE hosts ADD COLUMN override_sni_from_address INTEGER')
        c.execute('ALTER TABLE hosts ADD COLUMN keep_sni_blank INTEGER')
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(old,))
        c.execute('UPDATE hosts SET address=?',(old,))
        c.execute('INSERT INTO hosts(id,inbound_id,address,port,remark,sni,security,group_id,updated_at,created_at) VALUES (6,4,?,443,\'reserve\',NULL,\'same\',\'g6\',0,0)',(old,))
        for i in (2,4):
            name=f'top{i}.{old}'
            st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0]); st['realitySettings']['serverNames']=[name]; st['realitySettings']['target']='127.0.0.1:10446'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(st),i))
            c.execute('UPDATE hosts SET address=?,sni=?,snis=?,override_sni_from_address=1,keep_sni_blank=1 WHERE inbound_id=?',(name,name,json.dumps([name]),i))
        c.execute('INSERT INTO inbounds SELECT 12,protocol,port,enable,listen,remark,settings,stream_settings,up,down,2 FROM inbounds WHERE id=2')
        c.execute('INSERT INTO hosts SELECT 12,12,address,port,remark,sni,security,group_id,updated_at,created_at,snis,override_sni_from_address,keep_sni_blank FROM hosts WHERE inbound_id=2')
    checksum=hashlib.sha256(src.read_bytes()).hexdigest()
    shim=w/'shim.py'; shim.write_text('''import json,os,sys
sys.path.insert(0,os.environ['ROOT'])
import db_tool as m
if sys.argv[1]=='prepare':
    with open(os.environ['LOG'],'a') as f: f.write('prepare '+json.dumps(sys.argv[2:])+'\\n')
m.verify_cover_tls=lambda *a,**k: os.environ.get('PROBE_FAIL')!='1'
m.main()
''')
    # Inspect/prepare/nginx are the real Python helper, with only network probes mocked.
    script=w/'run.sh'
    script.write_text('''set -Eeuo pipefail
CURRENT_STEP=''; OLD_HOST=example.net; SSL_MODE=domain; SSL_EMAIL=a@example.net
SSL_CERT=/tmp/old-cert.pem; SSL_KEY=/tmp/old-key.pem
DUAL_STACK_REQUIRED=0; PUBLIC_IPV6=''; PUBLIC_IPV4=93.184.216.34
IP_AUTO_SNI=0; IP_AUTO_CANDIDATES=(); IP_SNI_SEED=''; IP_EXPECTED_ROUTES=''
PREVIOUS_HTTP_PORT=''; SUB_DOMAIN_OVERRIDE=''; SNI_PREVIEW=''; PREFLIGHT_DIR=''
LIVE_DB="$SOURCE"; DB_TOOL="$SHIM"
STREAM_FINAL="$TESTDIR/stream.conf"; HTTP_CONF="$TESTDIR/http.conf"
STREAM_BOOT="$TESTDIR/boot.conf"; HTTP_BOOT_LINK="$TESTDIR/boot-link"
validate_host() { return 0; }
get_ip() { echo 93.184.216.34; }
say() { echo "$*"; }
warn() { echo "$*" >&2; }
die() { echo "$*" >&2; exit 1; }
ensure_cert() { echo cert >> "$LOG"; TARGET_CERT=/tmp/ip-cert.pem; TARGET_KEY=/tmp/ip-key.pem; }
snapshot_configs() { :; }
systemctl() { echo "systemctl $*" >> "$LOG"; }
'''+body+'''\napply_stack change 93.184.216.34 ip "$SSL_EMAIL"\n''')
    (w/'stream.conf').write_text('default 127.0.0.1:10446;\n'); (w/'http.conf').touch()
    def run(name, answer, fail=False):
        testdir=w/name; testdir.mkdir(); (testdir/'stream.conf').write_text('default 127.0.0.1:10446;\n'); (testdir/'http.conf').touch()
        log=testdir/'events'; log.touch()
        env=dict(os.environ,ROOT=str(root),SOURCE=str(src),SHIM=str(shim),TESTDIR=str(testdir),LANDING=str(root/'landing'),LOG=str(log),PROBE_FAIL='1' if fail else '0')
        p=subprocess.run(['bash',str(script)],input=answer+'\n',text=True,capture_output=True,env=env,timeout=25)
        assert hashlib.sha256(src.read_bytes()).hexdigest()==checksum
        return p,log.read_text().splitlines(),testdir
    p,events,d=run('cancel','NO'); assert p.returncode==0 and not events,(p.stdout,p.stderr,events)
    p,events,d=run('fail','YES',True); assert p.returncode!=0 and len(events)==1 and events[0].startswith('prepare '),(p.stdout,p.stderr,events)
    p,events,d=run('ok','YES'); assert p.returncode==0,(p.stdout,p.stderr,events)
    assert len(events)==4 and events[1:3]==['cert','systemctl stop x-ui'],events
    args=[json.loads(events[i][8:]) for i in (0,3)]
    assert all('--auto-sni' in a and a[a.index('--old-host')+1]==old for a in args),args
    assert args[0][args[0].index('--sni-seed')+1]==args[1][args[1].index('--sni-seed')+1]
    result=next(d.glob('3x-ui-stack-backup-*/prepared.db'))
    with sqlite3.connect(src) as a,sqlite3.connect(result) as b:
        assert b.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        for t in ('inbounds','hosts'):
            assert a.execute(f'SELECT * FROM {t} WHERE id=12').fetchall()==b.execute(f'SELECT * FROM {t} WHERE id=12').fetchall()
        assert a.execute('SELECT * FROM clients').fetchall()==b.execute('SELECT * FROM clients').fetchall()
        for i in (2,4):
            s=json.loads(b.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0])['realitySettings']; n=s['serverNames'][0]
            assert not n.endswith(old) and s['target']==n+':443'
            assert b.execute('SELECT address,sni,snis,override_sni_from_address,keep_sni_blank FROM hosts WHERE inbound_id=?',(i,)).fetchone()==(ip,n,json.dumps([n]),0,0)
        assert b.execute('SELECT value FROM settings WHERE key="webDomain"').fetchone()[0]==ip
        assert b.execute('SELECT value FROM settings WHERE key="subDomain"').fetchone()[0]==ip
print('PASS: domain->IP Bash preparation, cancel/failure before ACME, same seed, remote and host protection.')
