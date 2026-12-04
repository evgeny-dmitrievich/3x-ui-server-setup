#!/usr/bin/env python3
"""Regression: current 3x-ui host SNI scalar + JSON pool, including already migrated databases."""
import json, sqlite3, subprocess, sys, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
import db_tool as m
subprocess.run([sys.executable,str(root/'tests/make_fixture.py')],check=True,capture_output=True)
old='example.net'; ip='93.184.216.34'; cert='/tmp/cert.pem'; key='/tmp/key.pem'
def copy(a,b):
    with sqlite3.connect(a) as src,sqlite3.connect(b) as dst: src.backup(dst)
def get(c,i):
    return c.execute('SELECT address,sni,snis,override_sni_from_address,keep_sni_blank,sni_shared_random FROM hosts WHERE inbound_id=?',(i,)).fetchone()
def prepare(a,b,public=ip,auto=False):
    m.prepare(a,b,public,cert,key,auto_sni=auto,candidates=['www.example.org','www.example.com'],cover_probe=lambda *a,**k:True,sni_seed='test')
with tempfile.TemporaryDirectory() as td:
    w=Path(td); src=w/'source.db'; copy(root/'tests/fixture.db',src)
    with sqlite3.connect(src) as c:
        c.execute('ALTER TABLE inbounds ADD COLUMN node_id INTEGER')
        for field,typ in [('snis','TEXT'),('override_sni_from_address','INTEGER'),('keep_sni_blank','INTEGER'),('sni_shared_random','INTEGER')]:
            c.execute(f'ALTER TABLE hosts ADD COLUMN {field} {typ}')
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(old,))
        c.execute('UPDATE hosts SET address=?',(old,))
        c.execute('INSERT INTO hosts(id,inbound_id,address,port,remark,sni,security,group_id,updated_at,created_at) VALUES (6,4,?,443,\'reserve\',NULL,\'same\',\'g6\',0,0)',(old,))
        for i,n in ((2,'top1.'+old),(4,'top2.'+old)):
            st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0]); st['realitySettings']['serverNames']=[n]; st['realitySettings']['target']='127.0.0.1:10446'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(st),i))
            c.execute('UPDATE hosts SET address=?,sni=?,snis=?,override_sni_from_address=1,keep_sni_blank=1,sni_shared_random=1 WHERE inbound_id=?',(n,n,json.dumps([n]),i))
        c.execute('UPDATE hosts SET sni=?,snis=? WHERE inbound_id=3',('ws.'+old,json.dumps(['ws.'+old,'other.'+old])))
        c.execute('INSERT INTO inbounds SELECT 12,protocol,port,enable,listen,remark,settings,stream_settings,up,down,2 FROM inbounds WHERE id=2')
        c.execute('INSERT INTO hosts SELECT 12,12,address,port,remark,sni,security,group_id,updated_at,created_at,snis,override_sni_from_address,keep_sni_blank,sni_shared_random FROM hosts WHERE inbound_id=2')
        remote=get(c,12)
    dst=w/'ip.db';prepare(src,dst,auto=True)
    with sqlite3.connect(dst) as c:
        for i in (2,4):
            st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0]); n=st['realitySettings']['serverNames'][0]
            assert get(c,i)==(ip,n,json.dumps([n]),0,0,0)
        assert get(c,3)[1:3]==('', '[]')
        assert get(c,12)==remote
    # Reproduce the reported issue: scalar migrated, JSON pool still old.
    stale=w/'stale.db';copy(dst,stale)
    with sqlite3.connect(stale) as c:
        c.execute('UPDATE hosts SET snis=?,override_sni_from_address=1,keep_sni_blank=1 WHERE inbound_id=4',(json.dumps(['top2.'+old]),))
    repaired=w/'repaired.db';prepare(stale,repaired)
    with sqlite3.connect(dst) as a,sqlite3.connect(repaired) as b:
        assert get(a,4)==get(b,4)
        assert a.execute('SELECT * FROM inbounds').fetchall()==b.execute('SELECT * FROM inbounds').fetchall()
        assert a.execute('SELECT * FROM clients').fetchall()==b.execute('SELECT * FROM clients').fetchall()
        assert get(b,12)==remote
    again=w/'again.db';prepare(repaired,again,auto=True)
    with sqlite3.connect(repaired) as a,sqlite3.connect(again) as b:
        for t in ('hosts','inbounds','clients'):
            assert a.execute('SELECT * FROM '+t).fetchall()==b.execute('SELECT * FROM '+t).fetchall(),t
    # Domain migration also synchronizes the pool; ordinary TLS aliases retain both names.
    dom=w/'domain.db';prepare(src,dom,'new.example.com')
    with sqlite3.connect(dom) as c:
        n='top2.new.example.com'; assert get(c,4)==(n,n,json.dumps([n]),0,0,0)
        assert json.loads(get(c,3)[2])==['ws.new.example.com','other.new.example.com']
        assert get(c,12)==remote
    changed=w/'changed.db';m.change_snis(dom,changed,'new.example.com',['4=alt.new.example.com'])
    with sqlite3.connect(changed) as c:
        n='alt.new.example.com';assert get(c,4)==(n,n,json.dumps([n]),0,0,0)
        assert get(c,12)==remote
print('PASS: modern host SNI pool, overrides, old stale pool repair, domain migration, remote protection, idempotency.')
