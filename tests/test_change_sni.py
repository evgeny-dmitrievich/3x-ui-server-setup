#!/usr/bin/env python3
"""Offline change-sni regression: only copies, complete hosts, MTProto, rollback guard."""
from collections import Counter
from pathlib import Path
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile

root=Path(__file__).resolve().parents[1]
tool=root/'db_tool.py'
subprocess.run([sys.executable,str(root/'tests/make_fixture.py')],check=True,capture_output=True)
fixture=root/'tests/fixture.db'
base='kovalenko-family.top'

def run(*args, fail=False):
    p=subprocess.run([sys.executable,str(tool),*map(str,args)],capture_output=True,text=True)
    if fail:
        assert p.returncode!=0,(p.stdout,p.stderr)
    else:
        assert p.returncode==0,(p.stdout,p.stderr)
    return p

def copy(src,dst):
    with sqlite3.connect(src) as a, sqlite3.connect(dst) as b: a.backup(b)

def secret(dom,prefix):
    return 'ee'+f'{prefix:02x}'*16+dom.encode().hex()

with tempfile.TemporaryDirectory() as td:
    wd=Path(td)
    db=wd/'live.db';copy(fixture,db)
    with sqlite3.connect(db) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(base,))
        c.execute('UPDATE hosts SET address=?',(base,))
        c.execute('INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?)',
                  (6,4,base,443,'reserve','example.org','same','g6',0,0))
        c.execute('ALTER TABLE clients ADD COLUMN secret TEXT')
        c.execute('CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER)')
        all_clients=[]
        for i in range(1,13):
            v=secret('www.samsung.com',i)
            all_clients.append({'secret':v,'email':f'example-{i}'})
            c.execute('UPDATE clients SET secret=? WHERE id=?',(v,i))
            c.execute('INSERT INTO client_inbounds VALUES (?,9)',(i,))
        conf={'fakeTlsDomain':'www.samsung.com','clients':all_clients,
              'proxyProtocolListener':True,'domainFronting':{}}
        c.execute('UPDATE inbounds SET settings=? WHERE id=9',(json.dumps(conf),))
    livehash=hashlib.sha256(db.read_bytes()).hexdigest()
    run('sni-list','--db',db)
    out=wd/'changed.db'
    flags=['--domain',base,'--set','2=top1.'+base,
           '--set','4=top2.'+base,'--set','9=top3.'+base]
    result=run('change-sni','--db',db,'--out',out,*flags)
    assert '12' in result.stdout
    assert hashlib.sha256(db.read_bytes()).hexdigest()==livehash
    with sqlite3.connect(db) as orig, sqlite3.connect(out) as c:
        assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert orig.execute('SELECT id,up,down FROM inbounds').fetchall()==c.execute('SELECT id,up,down FROM inbounds').fetchall()
        assert orig.execute('SELECT id,email,up,down FROM clients').fetchall()==c.execute('SELECT id,email,up,down FROM clients').fetchall()
        for i,domain in [(2,'top1.'+base),(4,'top2.'+base)]:
            a=json.loads(orig.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0])
            b=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0])
            assert a['realitySettings']['privateKey']==b['realitySettings']['privateKey']
            assert b['realitySettings']['serverNames']==[domain]
            assert b['realitySettings']['target']=='127.0.0.1:10446'
        assert c.execute('SELECT address,sni FROM hosts WHERE id=2').fetchone()==('top1.'+base,'top1.'+base)
        assert c.execute('SELECT address,sni FROM hosts WHERE id=6').fetchone()==('top2.'+base,'top2.'+base)
        assert c.execute('SELECT address,sni FROM hosts WHERE id=9').fetchone()==('top3.'+base,None)
        cfg=json.loads(c.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()[0])
        assert cfg['fakeTlsDomain']=='top3.'+base
        assert cfg['domainFronting']=={'ip':'127.0.0.1','port':10446,'proxyProtocol':False}
        old=[x[0] for x in orig.execute('SELECT secret FROM clients ORDER BY id')]
        new=[x[0] for x in c.execute('SELECT secret FROM clients ORDER BY id')]
        assert len(new)==12
        assert all(o[:34]==n[:34] for o,n in zip(old,new))
        assert all(bytes.fromhex(n[34:]).decode()=='top3.'+base for n in new)
        assert Counter(x['secret'] for x in cfg['clients'])==Counter(new)
    names=run('cert-names','--db',out,'--domain',base).stdout.strip().splitlines()
    assert names == [base,'top1.'+base,'top2.'+base,'top3.'+base]
    prepared=wd/'prepared.db'
    args=['--domain',base,'--cert','/root/cert/example/fullchain.pem','--key','/root/cert/example/privkey.pem']
    run('prepare','--db',out,'--out',prepared,*args)
    with sqlite3.connect(prepared) as c:
        assert c.execute('SELECT address,sni FROM hosts WHERE id=6').fetchone()==('top2.'+base,'top2.'+base)
    conf=wd/'stream.conf';http=wd/'http.conf'
    run('nginx','--db',prepared,*args,'--stream-out',conf,'--http-out',http)
    s=conf.read_text()
    for i in (1,2,3): assert 'top'+str(i)+'.'+base in s
    assert 'top1.'+base+' 127.0.0.1:14000' in s
    assert 'top2.'+base+' 127.0.0.1:13133' in s
    assert 'top3.'+base+' 127.0.0.1:14001' in s
    # Idempotency: stage the same request again without rotating prefixes.
    idem=wd/'idempotent.db'
    run('change-sni','--db',out,'--out',idem,*flags)
    with sqlite3.connect(idem) as c, sqlite3.connect(out) as o:
        for table in ('inbounds','hosts','clients'):
            assert c.execute(f'SELECT * FROM {table} ORDER BY id').fetchall()==o.execute(f'SELECT * FROM {table} ORDER BY id').fetchall()
    # Reject same requested names / conflicts with other inbounds.
    for suffix,flags2 in [
        ('collision',['--set','2=top2.'+base,'--set','4=top2.'+base]),
        ('external',['--set','2=www.amazon.com']),
        ('reserved',['--set','2='+base]),
        ('unknown',['--set','21=top9.'+base]),
        ('duplicate',['--set','2=top1.'+base,'--set','2=top2.'+base]),
    ]:
        bad=wd/(suffix+'.db')
        run('change-sni','--db',db,'--out',bad,'--domain',base,*flags2,fail=True)
        assert not bad.exists(),suffix
    broken=wd/'bad-host.db';copy(db,broken)
    with sqlite3.connect(broken) as c: c.execute("UPDATE hosts SET address='other-site.net' WHERE id=6")
    bad=wd/'broken-out.db'
    run('change-sni','--db',broken,'--out',bad,'--domain',base,'--set','4=top2.'+base,fail=True)
    assert not bad.exists()
    malformed=wd/'bad-secret.db';copy(db,malformed)
    with sqlite3.connect(malformed) as c: c.execute("UPDATE clients SET secret='not-real' WHERE id=1")
    bad=wd/'malformed-out.db'
    run('change-sni','--db',malformed,'--out',bad,'--domain',base,'--set','9=top3.'+base,fail=True)
    assert not bad.exists()
    # A single REALITY can be updated while other identities remain unchanged.
    single=wd/'only-id4.db'
    run('change-sni','--db',db,'--out',single,'--domain',base,'--set','4=top2.'+base)
    with sqlite3.connect(single) as c, sqlite3.connect(db) as o:
        assert c.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()==o.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()
        assert c.execute('SELECT stream_settings FROM inbounds WHERE id=2').fetchone()==o.execute('SELECT stream_settings FROM inbounds WHERE id=2').fetchone()
print('PASS: change-sni staging, 3 SNI/hosts, 12 MTProto clients, certificates, nginx, idempotency, safeguards.')
