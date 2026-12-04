#!/usr/bin/env python3
"""Remote route duplication and ignored legacy protocol regression."""
import json, sqlite3, subprocess, sys, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
import db_tool as m
subprocess.run([sys.executable,str(root/'tests/make_fixture.py')],check=True,capture_output=True)
base='example.net'; old='old.example.net'; ip='93.184.216.34'
with tempfile.TemporaryDirectory() as td:
    wd=Path(td); src=wd/'source.db'; dst=wd/'prepared.db'
    with sqlite3.connect(root/'tests/fixture.db') as a, sqlite3.connect(src) as c: a.backup(c)
    with sqlite3.connect(src) as c:
        c.execute('ALTER TABLE inbounds ADD COLUMN node_id INTEGER')
        c.execute('ALTER TABLE inbounds ADD COLUMN origin_node_guid TEXT')
        c.execute('CREATE TABLE nodes (id INTEGER PRIMARY KEY, name TEXT, address TEXT)')
        c.execute('INSERT INTO nodes VALUES (2,?,?)',('remote','remote.example.net'))
        c.execute('CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER)')
        c.execute('UPDATE settings SET value=? WHERE key IN ("webDomain","subDomain")',(old,))
        c.execute('UPDATE hosts SET address=?',(old,))
        c.execute("INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?)",(6,4,old,443,"reserve",None,"same","g6",0,0))
        for id_,name in ((2,'top1.'+old),(4,'top2.'+old)):
            st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=?',(id_,)).fetchone()[0]); st['realitySettings']['serverNames']=[name]; st['realitySettings']['target']='127.0.0.1:10446'
            c.execute('UPDATE inbounds SET stream_settings=?, origin_node_guid=? WHERE id=?',(json.dumps(st),'local-origin',id_))
        c.execute("UPDATE inbounds SET protocol='mtproto',settings='not-json',stream_settings='not-json' WHERE id=9")
        c.execute('''INSERT INTO inbounds SELECT id+10,protocol,port,enable,listen,remark,settings,stream_settings,up,down,2,'remote-origin' FROM inbounds WHERE id<=10''')
        c.execute('''INSERT INTO hosts SELECT id+10,inbound_id+10,address,port,remark,sni,security,group_id,updated_at,created_at FROM hosts WHERE inbound_id<=10''')
        c.execute('INSERT INTO client_inbounds VALUES (1,9),(1,19),(2,12)')
        st=json.loads(c.execute('SELECT stream_settings FROM inbounds WHERE id=12').fetchone()[0]); st['realitySettings']['serverNames']=['remote-only.'+old]
        c.execute('UPDATE inbounds SET stream_settings=? WHERE id=12',(json.dumps(st),))
    def protected(p):
        with sqlite3.connect(p) as c:
            queries=['SELECT * FROM inbounds WHERE node_id=2 OR id=9 ORDER BY id','SELECT * FROM hosts WHERE inbound_id>=11 OR inbound_id=9 ORDER BY id','SELECT * FROM nodes','SELECT * FROM clients ORDER BY id','SELECT * FROM client_inbounds ORDER BY 1,2']
            return [c.execute(q).fetchall() for q in queries]
    before=protected(src)
    with m.conn_open(src) as c:
        assert len(m.row_data(c))==9
        d=m.describe(c,old); m.assert_routes_unambiguous(d)
        assert len(d['http_routes'])==3
        assert {r['id'] for r in d['sni_routes']}=={2,4}
        assert m.cert_names(c,base,old)==[base,'top1.'+base,'top2.'+base]
    m.prepare(src,dst,base,'/tmp/cert.pem','/tmp/key.pem',old_host=old)
    assert protected(dst)==before
    with m.conn_open(dst) as c:
        d=m.nginx(c,base,'/tmp/cert.pem','/tmp/key.pem',wd/'http.conf',wd/'stream.conf')
        assert len(d['http_routes'])==3 and len(d['sni_routes'])==2
        assert 'remote-only.' not in (wd/'stream.conf').read_text()
    for id_ in (9,12,19):
        out=wd/f'refused-{id_}.db'
        try: m.change_snis(dst,out,base,[f'{id_}=new.{base}'])
        except ValueError: assert not out.exists()
        else: raise AssertionError('unmanaged inbound accepted')
    ipdst=wd/'ip.db'
    m.prepare(src,ipdst,ip,'/tmp/cert.pem','/tmp/key.pem',old_host=old,auto_sni=True,
              candidates=['www.example.org','www.example.com'],cover_probe=lambda *a,**k:True, sni_seed='test')
    assert protected(ipdst)==before
    print('PASS: 20 inbound rows, 9 managed local, remote duplicates and legacy protocol ignored, remote data untouched, domain/IP/SNI protections.')
