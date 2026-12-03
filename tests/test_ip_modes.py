#!/usr/bin/env python3
"""Offline IP-only / IP+IPv6 migrations, fail-closed cover policy and idempotency."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
import db_tool

fixture_script = root / 'tests' / 'make_fixture.py'
subprocess.run([sys.executable, str(fixture_script)], check=True, capture_output=True)
fixture = root / 'tests' / 'fixture.db'
IP4 = '185.230.136.8'
IP6 = '2a13:7c00:10:28:f816:3eff:fea6:219e'
OLD = 'kovalenko-family.top'


def run(*args, fail=False):
    p = subprocess.run([sys.executable, str(root/'db_tool.py'), *map(str, args)],
                       capture_output=True, text=True, timeout=20)
    assert (p.returncode != 0) if fail else (p.returncode == 0), (p.stdout, p.stderr)
    return p


def clone(src, dst):
    with sqlite3.connect(src) as a, sqlite3.connect(dst) as b:
        a.backup(b)


# Domain+IPv4-only must reject stray AAAA which would route clients to a dead IPv6 server.
import socket

def dns_only4(domain, port, family):
    if family == socket.AF_INET:
        return [(None,None,None,None,(IP4,0))]
    raise socket.gaierror('no AAAA')

with patch.object(db_tool.socket,'getaddrinfo',side_effect=dns_only4):
    db_tool.check_ipv4_dns(OLD,IP4)

def dns_with6(domain, port, family):
    if family == socket.AF_INET:
        return [(None,None,None,None,(IP4,0))]
    return [(None,None,None,None,(IP6,0,0,0))]

with patch.object(db_tool.socket,'getaddrinfo',side_effect=dns_with6):
    try:
        db_tool.check_ipv4_dns(OLD,IP4)
    except ValueError as exc:
        assert 'AAAA' in str(exc)
    else:
        raise AssertionError('IPv4-only domain wrongly accepted stale AAAA')

# IPv4 mode needs neither AAAA, DNS nor external commands.
db_tool.check_ip_stack(IP4)
for invalid in ('127.0.0.1', '192.168.3.2', '999.88.1.1', '2001:db8::1'):
    try:
        db_tool.check_ip_stack(invalid)
    except ValueError:
        pass
    else:
        raise AssertionError('Private/non-IPv4 accepted: ' + invalid)


def subprocess_fake(argv, **kwargs):
    if argv[:4] == ['ip', '-j', '-6', 'addr']:
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([
            {'addr_info': [{'local': IP6, 'scope': 'global'}]}]))
    if argv[:4] == ['ip', '-6', 'route', 'show']:
        return subprocess.CompletedProcess(argv, 0, stdout='default via fe80::1 dev eth0')
    if argv[0] == 'curl':
        return subprocess.CompletedProcess(argv, 0, stdout=IP6)
    raise AssertionError(argv)

with patch.object(db_tool.subprocess, 'run', side_effect=subprocess_fake):
    assert db_tool.check_ip_stack(IP4, IP6) == IP6
with patch.object(db_tool.subprocess, 'run', side_effect=lambda argv, **kw:
                  subprocess.CompletedProcess(argv, 0, stdout='[]' if 'addr' in argv else 'default')):
    try:
        db_tool.check_ip_stack(IP4, IP6, egress=False)
    except ValueError as exc:
        assert 'нет выбранного публичного IPv6' in str(exc)
    else:
        raise AssertionError('Unassigned IPv6 accepted')

with tempfile.TemporaryDirectory() as td:
    p = Path(td)
    source = p/'original.db'
    clone(fixture, source)
    with sqlite3.connect(source) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")', (OLD,))
        c.execute('UPDATE hosts SET address=?', (OLD,))
        # New domain-bound inbounds with REALITY local TLS and MTProto local front
        for inbound, name in [(2, 'top1.' + OLD), (4, 'top2.' + OLD)]:
            raw = c.execute('SELECT stream_settings FROM inbounds WHERE id=?', (inbound,)).fetchone()[0]
            conf = json.loads(raw)
            conf['realitySettings']['serverNames'] = [name]
            conf['realitySettings']['target'] = '127.0.0.1:10446'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(conf), inbound))
        secret='ee' + '9f'*16 + ('top3.' + OLD).encode().hex()
        settings={'clients':[{'secret':secret}],'fakeTlsDomain':'top3.'+OLD,
                  'domainFronting':{'ip':'127.0.0.1','port':10446,'proxyProtocol':False},
                  'proxyProtocolListener':True}
        c.execute('UPDATE inbounds SET settings=? WHERE id=9',(json.dumps(settings),))
        c.executescript('CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER); ALTER TABLE clients ADD COLUMN secret TEXT;')
        c.execute('UPDATE clients SET secret=? WHERE id=1',(secret,))
        c.execute('INSERT INTO client_inbounds VALUES (1,9)')
        c.commit()

    original_digest = hashlib.sha256(source.read_bytes()).hexdigest()
    params = ('--domain',IP4,'--cert','/root/cert/ip/fullchain.pem','--key','/root/cert/ip/privkey.pem')
    faildb=p/'must-not-appear.db'
    result=run('prepare','--db',source,'--out',faildb,*params,fail=True)
    assert '--disable-domain-sni' in result.stderr, result.stderr
    assert not faildb.exists()
    assert hashlib.sha256(source.read_bytes()).hexdigest()==original_digest

    reduced=p/'disabled.db'
    run('prepare','--db',source,'--out',reduced,*params,'--disable-domain-sni')
    with sqlite3.connect(source) as old, sqlite3.connect(reduced) as c:
        assert set(c.execute('SELECT id FROM inbounds WHERE enable=0').fetchall()) >= {(2,), (4,), (9,)}
        assert c.execute('SELECT secret FROM clients WHERE id=1').fetchone() == old.execute('SELECT secret FROM clients WHERE id=1').fetchone()
        for inbound in (2,4,9):
            assert c.execute('SELECT settings FROM inbounds WHERE id=?',(inbound,)).fetchone() == old.execute('SELECT settings FROM inbounds WHERE id=?',(inbound,)).fetchone()
        assert c.execute('SELECT value FROM settings WHERE key="webDomain"').fetchone()[0] == IP4
        assert c.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    assert run('cert-names','--db',reduced,'--domain',IP4).stdout.strip() == IP4
    # Idempotency: repeated preparation produces same inbounds/state after disable.
    idem=p/'twice.db'
    run('prepare','--db',reduced,'--out',idem,*params)
    with sqlite3.connect(reduced) as a, sqlite3.connect(idem) as b:
        for table in ('settings','inbounds','hosts','clients'):
            assert a.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall()==b.execute('SELECT * FROM '+table+' ORDER BY 1').fetchall(),table
    http=p/'ip-http.conf';stream=p/'ip-stream.conf'
    run('nginx','--db',idem,*params,'--http-out',http,'--stream-out',stream)
    assert 'server_name '+IP4 in http.read_text()
    assert 'default 127.0.0.1:' in stream.read_text()
    # The IPv4-only nginx generator must also work if the kernel has IPv6 disabled.
    v4stream=p/'ip-v4-stream.conf';v4http=p/'ip-v4-http.conf'
    run('nginx','--db',idem,*params,'--http-out',v4http,
        '--stream-out',v4stream,'--no-ipv6-listener')
    assert 'listen [::]:443' not in v4stream.read_text()
    assert 'listen 443;' in v4stream.read_text()

    # If the foreign cover domain is not our previous own domain and target is remote,
    # an IP-only move preserves REALITY, and client profiles keep cover SNI.
    plain = p/'external-cover.db'
    clone(fixture,plain)
    with sqlite3.connect(plain) as c:
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',('old.example.com',))
        for i in (2,4):
            row=c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(i,)).fetchone()
            conf=json.loads(row[0]);conf['realitySettings']['serverNames']=['www.example.net']
            conf['realitySettings']['target']='www.example.net:443'
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',(json.dumps(conf),i))
        c.execute('UPDATE inbounds SET enable=0 WHERE id=9')
        c.commit()
    # Duplicate cover SNI is unsafe (both routes would collide); keep only one.
    with sqlite3.connect(plain) as c:
        c.execute('UPDATE inbounds SET enable=0 WHERE id=4')
    allowed=p/'external-allowed.db'
    run('prepare','--db',plain,'--out',allowed,*params)
    with sqlite3.connect(allowed) as c:
        st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=2').fetchone()[0])
        assert st['realitySettings']['serverNames']==['www.example.net']
        assert st['realitySettings']['target']=='www.example.net:443'

print('PASS: IPv4-only/no DNS, IPv4+IPv6 checks, fail-closed domain cover, explicit disable, repeatable IP migration, external cover preservation.')
