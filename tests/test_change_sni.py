#!/usr/bin/env python3
"""Offline change-sni regression: only copies, complete hosts, rollback guard."""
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

with tempfile.TemporaryDirectory() as td:
    wd=Path(td)
    db=wd/'live.db';copy(fixture,db)
    with sqlite3.connect(db) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(base,))
        c.execute('UPDATE hosts SET address=?',(base,))
        c.execute('INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?)',
                  (6,4,base,443,'reserve','example.org','same','g6',0,0))
    livehash=hashlib.sha256(db.read_bytes()).hexdigest()
    run('sni-list','--db',db)
    out=wd/'changed.db'
    flags=['--domain',base,'--set','2=top1.'+base,
           '--set','4=top2.'+base]
    result=run('change-sni','--db',db,'--out',out,*flags)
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
    names=run('cert-names','--db',out,'--domain',base).stdout.strip().splitlines()
    assert names == [base,'top1.'+base,'top2.'+base]
    prepared=wd/'prepared.db'
    args=['--domain',base,'--cert','/root/cert/example/fullchain.pem','--key','/root/cert/example/privkey.pem']
    run('prepare','--db',out,'--out',prepared,*args)
    with sqlite3.connect(prepared) as c:
        assert c.execute('SELECT address,sni FROM hosts WHERE id=6').fetchone()==('top2.'+base,'top2.'+base)
    conf=wd/'stream.conf';http=wd/'http.conf'
    run('nginx','--db',prepared,*args,'--stream-out',conf,'--http-out',http)
    s=conf.read_text()
    for i in (1,2): assert 'top'+str(i)+'.'+base in s
    assert 'top1.'+base+' 127.0.0.1:14000' in s
    assert 'top2.'+base+' 127.0.0.1:13133' in s
    # Idempotency: stage the same request again without changing other records.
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
    # A single REALITY can be updated while other identities remain unchanged.
    single=wd/'only-id4.db'
    run('change-sni','--db',db,'--out',single,'--domain',base,'--set','4=top2.'+base)
    with sqlite3.connect(single) as c, sqlite3.connect(db) as o:
        assert c.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()==o.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()
        assert c.execute('SELECT stream_settings FROM inbounds WHERE id=2').fetchone()==o.execute('SELECT stream_settings FROM inbounds WHERE id=2').fetchone()
print('PASS: change-sni staging, 2 SNI/hosts, certificates, nginx, idempotency, safeguards.')
