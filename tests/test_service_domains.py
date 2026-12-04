#!/usr/bin/env python3
"""Offline regression: separate service aliases, dynamic TLS port, safe diagnostics."""
import json, sqlite3, subprocess, sys, tempfile
from pathlib import Path
from unittest.mock import patch
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
import db_tool as m
subprocess.run([sys.executable,str(root/'tests/make_fixture.py')],check=True,capture_output=True)
base='example.net'; old='old.example.org'; cert='/tmp/cert.pem'; key='/tmp/key.pem'
with tempfile.TemporaryDirectory() as td:
    w=Path(td); src=w/'source.db'; out=w/'prepared.db'
    with sqlite3.connect(root/'tests/fixture.db') as a, sqlite3.connect(src) as b: a.backup(b)
    with m.conn_open(src,readonly=False) as c:
        m.set_setting(c,'webDomain',old)
        m.set_setting(c,'subDomain','sub.'+old)
        m.set_setting(c,'setupManagedHttpsPort',14005)
        c.execute('UPDATE hosts SET address=?',(old,))
        c.execute('UPDATE hosts SET address=?,sni=? WHERE inbound_id=3',('ws.'+old,'ws.'+old))
        # Reserve default internal HTTPS port. The old managed port differs too.
        c.execute('UPDATE inbounds SET port=10446 WHERE id=9')
        for id_,name in ((2,'top1.'+old),(4,'top2.'+old)):
            st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0]); st['realitySettings']['serverNames']=[name]; st['realitySettings']['target']='127.0.0.1:14005'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(st),id_))
        st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=1').fetchone()[0]); st['tlsSettings']['serverName']='quic.'+old
        c.execute('UPDATE inbounds SET stream_settings=? WHERE id=1',(json.dumps(st),))
        st=json.loads(c.execute('SELECT settings FROM inbounds WHERE id=6').fetchone()[0]); st['server']['sni']='tuic.'+old
        c.execute('UPDATE inbounds SET settings=? WHERE id=6',(json.dumps(st),))
    with m.conn_open(src) as c:
        expected={base,*[x+'.'+base for x in ('top1','top2','sub','quic','tuic','ws')]}
        assert set(m.cert_names(c,base,old))==expected
    m.prepare(src,out,base,cert,key,old_host=old)
    with m.conn_open(out) as c:
        sc=m.settings(c); d=m.describe(c,base)
        assert sc['webDomain']==base and sc['subDomain']=='sub.'+base
        assert sc['subURI']=='https://sub.'+base+'/sub-example/'
        assert d['http_port']==14000 and sc['setupManagedHttpsPort']=='14000'
        assert set(m.cert_names(c,base))==expected
        assert 'top3.'+base not in m.cert_names(c,base)
        for i in (2,4):
            conf=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()[0])
            assert conf['realitySettings']['target']=='127.0.0.1:14000'
        assert tuple(c.execute('SELECT address,sni FROM hosts WHERE inbound_id=3').fetchone())==('ws.'+base,'ws.'+base)
        assert json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=1').fetchone()[0])['tlsSettings']['serverName']=='quic.'+base
        assert json.loads(c.execute('SELECT settings FROM inbounds WHERE id=6').fetchone()[0])['server']['sni']=='tuic.'+base
        m.nginx(c,base,cert,key,w/'http.conf',w/'stream.conf')
        text=(w/'http.conf').read_text(); assert 'proxy_read_timeout 1h;' in text and 'grpc_send_timeout 1h;' in text
        assert 'sub.'+base in text and 'top3.'+base not in text
        from io import StringIO
        from contextlib import redirect_stdout
        def fake_ss(cmd,**kwargs):
            result='LISTEN 0 64 0.0.0.0:443 0.0.0.0:*\n' if '-ltn' in cmd and '-4' in cmd else ''
            if '-lun' in cmd and '-6' in cmd: result='UNCONN 0 0 [::]:8444 [::]:*\n'
            return subprocess.CompletedProcess(cmd,0,result,'')
        capture=StringIO()
        with patch.object(m.subprocess,'run',side_effect=fake_ss),redirect_stdout(capture):
            m.listener_diagnostics(c,base,True)
        result=capture.getvalue(); assert 'HTTPS frontend TCP:443 | IPv4 LISTEN' in result
        assert 'Inbound 6 tuic UDP:8444 | IPv4 NO LISTENER | IPv6 LISTEN' in result
        assert 'не доказывает' in result
    again=w/'again.db'; m.prepare(out,again,base,cert,key)
    with m.conn_open(out) as a,m.conn_open(again) as b:
        for table in ('inbounds','hosts','settings','clients'):
            assert a.execute('SELECT * FROM '+table).fetchall()==b.execute('SELECT * FROM '+table).fetchall(),table
    separate=w/'separate.db'; m.prepare(out,separate,base,cert,key,sub_domain='news.'+base)
    with m.conn_open(separate) as c:
        assert m.settings(c)['webDomain']==base and m.settings(c)['subDomain']=='news.'+base
        assert 'news.'+base in m.cert_names(c,base) and 'sub.'+base not in m.cert_names(c,base)
    # Ambiguous unknown loopback target requires explicit proof (no arbitrary rewrite).
    with m.conn_open(src,readonly=False) as c:
        c.execute('DELETE FROM settings WHERE key="setupManagedHttpsPort"')
    try: m.prepare(src,w/'bad.db',base,cert,key,old_host=old)
    except ValueError as ex: assert '--previous-http-port' in str(ex)
    else: raise AssertionError('Unknown loopback port accepted')
    assert not (w/'bad.db').exists()
    m.prepare(src,w/'explicit.db',base,cert,key,old_host=old,previous_http_port=14005)
    for sub in ('unrelated.example.com','top1.'+base):
        bad=w/'bad-sub.db'
        try: m.prepare(out,bad,base,cert,key,sub_domain=sub)
        except ValueError: pass
        else: raise AssertionError('Conflicting/unowned service alias accepted')
        assert not bad.exists()
print('PASS: independent service aliases, SAN for TLS, dynamic REALITY port, no forced top3, socket diagnostics, idempotency and safeguards.')
