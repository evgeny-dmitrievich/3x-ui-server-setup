#!/usr/bin/env python3
"""Offline migration: cert SAN, hosts, REALITY target, MTProto and route safety."""
import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
tool = root / 'db_tool.py'
subprocess.run([sys.executable, str(root/'tests/make_fixture.py')], check=True,
               stdout=subprocess.DEVNULL)
fixture = root / 'tests/fixture.db'
base = 'kovalenko-family.top'

def call(*args, fail=False):
    p = subprocess.run([sys.executable, str(tool), *map(str,args)],
                       capture_output=True,text=True)
    if fail:
        assert p.returncode != 0, (p.stdout,p.stderr)
    else:
        assert p.returncode == 0, (p.stdout,p.stderr)
    return p

with tempfile.TemporaryDirectory() as td:
    work = Path(td)
    src = work/'source.db'
    with sqlite3.connect(fixture) as input_db, sqlite3.connect(src) as dst:
        input_db.backup(dst)
    with sqlite3.connect(src) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")', (base,))
        c.execute('UPDATE hosts SET address=?', (base,))
        for id,domain in ((2,'top1.'+base),(4,'top2.'+base)):
            row=c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id,)).fetchone()
            settings=json.loads(row[0]);settings['realitySettings']['serverNames']=[domain]
            # This was the old dangerous loop; the preparer must localize it.
            settings['realitySettings']['target']=domain+':443'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?', (json.dumps(settings),id))
        mtproto_secret = 'ee' + 'a1'*16 + ('top3.'+base).encode().hex()
        settings={'fakeTlsDomain':'top3.'+base,'proxyProtocolListener':True,
                  'domainFronting':{},'clients':[{'secret':mtproto_secret}]}
        c.execute('UPDATE inbounds SET settings=? WHERE id=9',(json.dumps(settings),))
        c.executescript('''
            CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER);
            ALTER TABLE clients ADD COLUMN secret TEXT;
        ''')
        c.execute('UPDATE clients SET secret=? WHERE id=1',(mtproto_secret,))
        c.execute('INSERT INTO client_inbounds VALUES (1,9)')
        c.execute('INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?)', (6,4,base,443,'test top2','dl.google.com','same','6',0,0))
        c.commit()
    names = call('cert-names','--db',src,'--domain',base).stdout.strip().splitlines()
    assert names == [base,'top1.'+base,'top2.'+base,'top3.'+base], names
    prepared = work/'prepared.db'
    params = ('--domain',base,'--cert','/root/cert/example/fullchain.pem',
              '--key','/root/cert/example/privkey.pem')
    call('prepare','--db',src,'--out',prepared,*params)
    with sqlite3.connect(prepared) as c:
        hosts=dict((r[0],r[1:]) for r in c.execute('SELECT inbound_id,address,sni FROM hosts'))
        assert hosts[2] == ('top1.'+base,'top1.'+base), hosts
        assert hosts[4] == ('top2.'+base,'top2.'+base), hosts
        assert hosts[9][0] == 'top3.'+base,hosts
        for inbound_id in (2,4):
            s=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(inbound_id,)).fetchone()[0])
            assert s['realitySettings']['target'] == '127.0.0.1:10446'
        cfg=json.loads(c.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()[0])
        assert cfg['domainFronting'] == {'ip':'127.0.0.1','port':10446,'proxyProtocol':False}
        assert c.execute('SELECT secret FROM clients WHERE id=1').fetchone()[0] == mtproto_secret
        assert c.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    # Running twice must not rewrite stable host addresses or secrets.
    prepared2 = work/'prepared2.db'
    call('prepare','--db',prepared,'--out',prepared2,*params)
    with sqlite3.connect(prepared2) as c:
        hosts2=dict((r[0],r[1:]) for r in c.execute('SELECT inbound_id,address,sni FROM hosts'))
        assert hosts == hosts2
    st=work/'stream.conf';http=work/'http.conf'
    call('nginx','--db',prepared,*params,'--http-out',http,'--stream-out',st)
    stream=st.read_text()
    for name in ('top1','top2','top3'):
        assert name+'.'+base in stream
    assert 'proxy_protocol on;' in stream
    # A mismatch in stored MTProto FakeTLS secrets must fail before touching src.
    mismatch = work/'mismatch.db'
    with sqlite3.connect(src) as a, sqlite3.connect(mismatch) as b: a.backup(b)
    with sqlite3.connect(mismatch) as c:
        s=json.loads(c.execute('SELECT settings FROM inbounds WHERE id=9').fetchone()[0])
        s['fakeTlsDomain']='other.'+base
        c.execute('UPDATE inbounds SET settings=? WHERE id=9',(json.dumps(s),))
    call('prepare','--db',mismatch,'--out',work/'bad-output.db',*params,fail=True)
    assert not (work/'bad-output.db').exists()
    # Ambiguous routes must abort, not silently produce a working-looking page.
    conflict=work/'conflict.db'
    with sqlite3.connect(src) as a, sqlite3.connect(conflict) as b: a.backup(b)
    with sqlite3.connect(conflict) as c:
        s=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=4').fetchone()[0])
        s['realitySettings']['serverNames']=['top1.'+base]
        c.execute('UPDATE inbounds SET stream_settings=? WHERE id=4',(json.dumps(s),))
    call('prepare','--db',conflict,'--out',work/'bad-conflict.db',*params,fail=True)
    assert not (work/'bad-conflict.db').exists()
    # SAN names on domain switch derive new topN without touching third-party cover.
    newbase='other-example.net'
    assert call('cert-names','--db',src,'--domain',newbase,'--old-host',base).stdout.strip().splitlines() == [
        newbase,'top1.'+newbase,'top2.'+newbase,'top3.'+newbase]
print('PASS: SAN 4 domains, host SNI, local targets/fronting, idempotency, abort on conflicts and mismatched secrets.')
