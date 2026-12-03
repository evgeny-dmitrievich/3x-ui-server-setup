#!/usr/bin/env python3
"""Offline regression for safe, explicit cover-domain migration to IP-only VPS."""
from collections import Counter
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

def secret(dom,num):
    return 'ee' + f'{num:02x}'*16 + dom.encode('utf-8').hex()

def source_data(file):
    copy(fixture,file)
    with sqlite3.connect(file) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(old_host,))
        c.execute('UPDATE hosts SET address=?',(old_host,))
        c.execute('INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?)',
                  (6,4,old_host,443,'reserve',None,'same','g6',0,0))
        c.execute('CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER)')
        c.execute('ALTER TABLE clients ADD COLUMN secret TEXT')
        for id_,name,transport in ((2,'top1.'+old_host,'xhttp'),(4,'top2.'+old_host,'tcp')):
            stream=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0])
            assert stream['network']==transport
            stream['realitySettings']['serverNames']=[name]
            stream['realitySettings']['target']='127.0.0.1:10446'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(stream),id_))
        clients=[]
        for i in range(1,13):
            sec=secret('top3.'+old_host,i)
            clients.append({'secret':sec,'email':f'user-{i}'})
            c.execute('UPDATE clients SET secret=? WHERE id=?',(sec,i))
            c.execute('INSERT INTO client_inbounds VALUES (?,9)',(i,))
        conf={'fakeTlsDomain':'top3.'+old_host,'clients':clients,
              'proxyProtocolListener':True,
              'domainFronting':{'ip':'127.0.0.1','port':10446,'proxyProtocol':False}}
        c.execute('UPDATE inbounds SET settings=? WHERE id=9',(json.dumps(conf),))
        c.execute('UPDATE hosts SET address=? WHERE inbound_id=9',(old_host,))

def plan(src,out, **kw):
    return db_tool.prepare(src,out,ip,'/root/cert/ip/fullchain.pem',
                           '/root/cert/ip/privkey.pem', auto_sni=True,
                           candidates=cover, cover_probe=lambda host, addr, require_h2=False: True,
                           sni_seed='repeatable-test', **kw)

with tempfile.TemporaryDirectory() as temp:
    wd=Path(temp)
    src=wd/'original.db'; source_data(src)
    before=hashlib.sha256(src.read_bytes()).hexdigest()
    error=wd/'mtproto-no-consent.db'
    try:
        plan(src,error)
        raise AssertionError('Expected MTProto consent guard')
    except ValueError as ex:
        assert '--rotate-mtproto' in str(ex)
        assert not error.exists()
    dst=wd/'adapted.db'
    plan(src,dst,rotate_mtproto=True)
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
        conf=json.loads(new.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()[0])
        assert conf['fakeTlsDomain'] in cover
        assert conf['domainFronting']=={}
        selected.append(conf['fakeTlsDomain'])
        assert len(set(selected))==3
        assert len(conf['clients'])==12
        old_secrets=dict(old.execute('SELECT id,secret FROM clients'))
        new_secrets=dict(new.execute('SELECT id,secret FROM clients'))
        for id_,new_secret in new_secrets.items():
            assert new_secret[:34]==old_secrets[id_][:34]
            assert bytes.fromhex(new_secret[34:]).decode()==conf['fakeTlsDomain']
        assert Counter(x['secret'] for x in conf['clients'])==Counter(new_secrets.values())
        for id_ in (2,4,9):
            host=new.execute('SELECT address,sni FROM hosts WHERE inbound_id=?',(id_,)).fetchone()
            assert host[0]==ip
            if id_!=9:
                sni=json.loads(new.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0])['realitySettings']['serverNames'][0]
                assert host[1]==sni
        with db_tool.conn_open(dst) as inspect_db:
            result=db_tool.describe(inspect_db,ip)
            assert len(result['sni_routes'])==3
            db_tool.assert_routes_unambiguous(result)
    # Idempotency: second offline preparation makes no unnecessary changes.
    idem=wd/'again.db'
    plan(dst,idem,rotate_mtproto=False)
    with sqlite3.connect(dst) as a,sqlite3.connect(idem) as b:
        for table in ('inbounds','hosts','clients'):
            assert a.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall()==b.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall(),table
    # Collision/probe errors must never emit a partial copy.
    no_cover=wd/'bad-probe.db'
    try:
        db_tool.prepare(src,no_cover,ip,'/tmp/cert.pem','/tmp/key.pem',auto_sni=True,
                        rotate_mtproto=True,candidates=cover,cover_probe=lambda *a,**k: False)
        raise AssertionError('Expected unavailable TLS covers failure')
    except ValueError:
        assert not no_cover.exists()
    no_candidates=wd/'one-candidate.db'
    try:
        db_tool.prepare(src,no_candidates,ip,'/tmp/cert.pem','/tmp/key.pem',auto_sni=True,
                        rotate_mtproto=True,candidates=['www.microsoft.com'],
                        cover_probe=lambda *a,**k: True)
        raise AssertionError('Expected unique SNI failure')
    except ValueError:
        assert not no_candidates.exists()
    foreign=wd/'foreign.db';copy(src,foreign)
    with sqlite3.connect(foreign) as c:
        c.execute("UPDATE hosts SET address='example-foreign.org' WHERE inbound_id=4")
    refused=wd/'foreign-out.db'
    try:
        plan(foreign,refused,rotate_mtproto=True)
        raise AssertionError('Expected foreign host protection')
    except ValueError:
        assert not refused.exists()
    # Public-IP/TLS metadata remain IP based, even though SNI is external.
    with db_tool.conn_open(dst) as db:
        assert db_tool.cert_names(db, ip)==[ip]
    print('PASS: IP-auto-SNI covers, 12 MTProto clients, host addresses, uniqueness, keys, idempotency, safeguards.')
