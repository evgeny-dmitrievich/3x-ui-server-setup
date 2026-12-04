#!/usr/bin/env python3
"""Offline regression for safe, explicit cover-domain migration to IP-only VPS."""
from pathlib import Path
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
import db_tool

fixture = root/'tests/fixture.db'
subprocess.run([sys.executable,str(root/'tests/make_fixture.py')],check=True,capture_output=True)
old_host='kovalenko-family.top'
ip='93.184.216.34'
cover=['www.microsoft.com','www.apple.com','www.mozilla.org','www.cloudflare.com']

def copy(src,dst):
    with sqlite3.connect(src) as a, sqlite3.connect(dst) as b: a.backup(b)

def source_data(file):
    copy(fixture,file)
    with sqlite3.connect(file) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(old_host,))
        c.execute('UPDATE hosts SET address=?',(old_host,))
        c.execute('INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?)',
                  (6,4,old_host,443,'reserve',None,'same','g6',0,0))
        for id_,name,transport in ((2,'top1.'+old_host,'xhttp'),(4,'top2.'+old_host,'tcp')):
            stream=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0])
            assert stream['network']==transport
            stream['realitySettings']['serverNames']=[name]
            stream['realitySettings']['target']='127.0.0.1:10446'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(stream),id_))
def plan(src,out, **kw):
    return db_tool.prepare(src,out,ip,'/root/cert/ip/fullchain.pem',
                           '/root/cert/ip/privkey.pem', auto_sni=True,
                           candidates=cover, cover_probe=lambda host, addr, require_h2=False: True,
                           sni_seed='repeatable-test', **kw)

with tempfile.TemporaryDirectory() as temp:
    wd=Path(temp)
    src=wd/'original.db'; source_data(src)
    before=hashlib.sha256(src.read_bytes()).hexdigest()
    dst=wd/'adapted.db'
    plan(src,dst)
    assert hashlib.sha256(src.read_bytes()).hexdigest()==before
    with sqlite3.connect(src) as old,sqlite3.connect(dst) as new:
        assert new.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert old.execute('SELECT id,up,down FROM inbounds ORDER BY id').fetchall()==new.execute('SELECT id,up,down FROM inbounds ORDER BY id').fetchall()
        assert old.execute('SELECT id,email,up,down FROM clients ORDER BY id').fetchall()==new.execute('SELECT id,email,up,down FROM clients ORDER BY id').fetchall()
        selected=[]
        for id_ in (2,4):
            a=json.loads(old.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0])
            b=json.loads(new.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0])
            sni=b['realitySettings']['serverNames'][0]
            selected.append(sni)
            assert sni in cover
            assert b['realitySettings']['target']==sni+':443'
            assert a['realitySettings']['privateKey']==b['realitySettings']['privateKey']
        for id_ in (2,4):
            host=new.execute('SELECT address,sni FROM hosts WHERE inbound_id=?',(id_,)).fetchone()
            assert host[0]==ip
            sni=json.loads(new.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0])['realitySettings']['serverNames'][0]
            assert host[1]==sni
        with db_tool.conn_open(dst) as inspect_db:
            result=db_tool.describe(inspect_db,ip)
            assert len(result['sni_routes'])==2
            db_tool.assert_routes_unambiguous(result)
        assert len(set(selected))==2
    # Idempotency: second offline preparation makes no unnecessary changes.
    idem=wd/'again.db'
    plan(dst,idem)
    with sqlite3.connect(dst) as a,sqlite3.connect(idem) as b:
        for table in ('inbounds','hosts','clients'):
            assert a.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall()==b.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall(),table
    # Collision/probe errors must never emit a partial copy.
    no_cover=wd/'bad-probe.db'
    try:
        db_tool.prepare(src,no_cover,ip,'/tmp/cert.pem','/tmp/key.pem',auto_sni=True,
                        candidates=cover,cover_probe=lambda *a,**k: False)
        raise AssertionError('Expected unavailable TLS covers failure')
    except ValueError:
        assert not no_cover.exists()
    no_candidates=wd/'one-candidate.db'
    try:
        db_tool.prepare(src,no_candidates,ip,'/tmp/cert.pem','/tmp/key.pem',auto_sni=True,
                        candidates=['www.microsoft.com'],
                        cover_probe=lambda *a,**k: True)
        raise AssertionError('Expected unique SNI failure')
    except ValueError:
        assert not no_candidates.exists()
    foreign=wd/'foreign.db';copy(src,foreign)
    with sqlite3.connect(foreign) as c:
        c.execute("UPDATE hosts SET address='example-foreign.org' WHERE inbound_id=4")
    refused=wd/'foreign-out.db'
    try:
        plan(foreign,refused)
        raise AssertionError('Expected foreign host protection')
    except ValueError:
        assert not refused.exists()
    # Public-IP/TLS metadata remain IP based, even though SNI is external.
    with db_tool.conn_open(dst) as db:
        assert db_tool.cert_names(db, ip)==[ip]
    print('PASS: IP-auto-SNI covers, host addresses, uniqueness, keys, idempotency, safeguards.')
