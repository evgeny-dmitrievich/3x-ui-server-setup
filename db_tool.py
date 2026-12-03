#!/usr/bin/env python3
"""Version-agnostic, data-driven 3x-ui SQLite -> nginx reconciler.

Only edits a NEW SQLite copy. Unknown protocols are preserved, not guessed at.
Never prints UUIDs, private keys, passwords, tokens, or subscription URLs.
"""
import argparse
import ipaddress
import json
import random
import pathlib
import re
import secrets
import ssl
from collections import Counter
import socket
import subprocess
import sqlite3
import sys
import time
from urllib.parse import urlparse

PROJECT_VERSION = '2.9.4-test-auto-sni'
HOST_RE = re.compile(r'^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$', re.I)
PATH_RE = re.compile(r'^/[a-zA-Z0-9_./~%-]*$')
CERT_RE = re.compile(r'^/[A-Za-z0-9_.\-/]+$')
UDP_ONLY = {'hysteria', 'hysteria2', 'tuic', 'amneziawg', 'wireguard'}


def public_host(text):
    text = (text or '').strip().lower()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        if not HOST_RE.fullmatch(text) or '..' in text or '.' not in text:
            raise ValueError('Некорректный домен')
        return text
    if ip.version != 4 or not ip.is_global:
        raise ValueError('Ожидается публичный IPv4')
    return str(ip)


def conn_open(filename, readonly=True):
    path = pathlib.Path(filename).resolve()
    if not path.is_file():
        raise ValueError('SQLite-файл не найден')
    c = sqlite3.connect(f'file:{path}?mode={"ro" if readonly else "rw"}', uri=True)
    c.row_factory = sqlite3.Row
    if c.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
        c.close()
        raise ValueError('SQLite integrity_check не прошла')
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'settings', 'inbounds'}.issubset(tables):
        c.close()
        raise ValueError('Не найдены таблицы settings/inbounds панели 3x-ui')
    return c


def has_table(c, table):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())


def columns(c, table):
    return {r['name'] for r in c.execute(f'PRAGMA table_info({table})')}


def settings(c):
    return {r['key']: r['value'] for r in c.execute('SELECT key,value FROM settings')}


def set_setting(c, key, value):
    if c.execute('SELECT 1 FROM settings WHERE key=?', (key,)).fetchone():
        c.execute('UPDATE settings SET value=? WHERE key=?', (str(value), key))
    else:
        c.execute('INSERT INTO settings(key,value) VALUES(?,?)', (key, str(value)))


def check_path(value, label, *, allow_root=False):
    if not isinstance(value, str) or not value.startswith('/') or not PATH_RE.fullmatch(value) or '..' in value or '//' in value:
        raise ValueError(f'Недопустимый путь {label} в настройках панели')
    if value == '/' and not allow_root:
        raise ValueError(f'Путь {label} совпадает с главной страницей заглушки')
    return value


def port_int(value, label):
    try: result = int(value)
    except (TypeError, ValueError): raise ValueError(f'Некорректный {label}') from None
    if not 1 <= result <= 65535:
        raise ValueError(f'Некорректный {label}')
    return result


def load_obj(value, label):
    try: parsed = json.loads(value or '{}')
    except (ValueError, TypeError): raise ValueError(f'Некорректный JSON: {label}') from None
    if not isinstance(parsed, dict):
        raise ValueError(f'Ожидался JSON-объект: {label}')
    return parsed


def source_address(sc):
    """Only infer addresses explicitly configured for this server.

    Never replace a completely unrelated third-party address by assumption.
    """
    for key in ('subDomain', 'webDomain'):
        val = (sc.get(key) or '').strip()
        if val and val not in ('127.0.0.1', 'localhost'):
            return val
    for key in ('subURI', 'subJsonURI', 'subClashURI'):
        try:
            v = urlparse(sc.get(key) or '').hostname
            if v and v not in ('127.0.0.1', 'localhost'):
                return v
        except ValueError:
            pass
    return None


def row_data(c):
    fields = columns(c, 'inbounds')
    required = {'id', 'protocol', 'port', 'settings'}
    if not required.issubset(fields):
        raise ValueError('В таблице inbounds отсутствуют обязательные поля')
    rows = []
    for r in c.execute('SELECT * FROM inbounds ORDER BY id'):
        protocol = str(r['protocol'] or '').lower()
        raw_s = r['stream_settings'] if 'stream_settings' in fields else '{}'
        rows.append({
            'id': r['id'], 'protocol': protocol, 'port': port_int(r['port'], 'порт inbound'),
            'enabled': bool(r['enable']) if 'enable' in fields else True,
            'listen': (r['listen'] or '') if 'listen' in fields else '',
            'remark': (r['remark'] or '') if 'remark' in fields else '',
            'stream': load_obj(raw_s, 'stream_settings'),
            'config': load_obj(r['settings'], 'settings'),
        })
    return rows


def sni_domain(val):
    if not isinstance(val, str): return None
    v = val.strip().lower()
    if not v or not HOST_RE.fullmatch(v) or '..' in v or '.' not in v:
        return None
    return v


def get_snis(r):
    if r['protocol'] == 'mtproto':
        d = sni_domain(r['config'].get('fakeTlsDomain'))
        return [d] if d else []
    s = r['stream']
    if str(s.get('security', '')).lower() != 'reality':
        return []
    val = s.get('realitySettings', {}).get('serverNames', [])
    if not isinstance(val, list): return []
    return list(dict.fromkeys(filter(None, (sni_domain(x) for x in val))))


def owned_name(name, base):
    """Only our domain and direct/indirect subdomains are eligible for SAN."""
    return bool(name and (name == base or name.endswith('.' + base)))


def remap_owned_name(name, old, new):
    if old and old != new and owned_name(name, old):
        return name[:-len(old)] + new
    return name


def cert_names(c, domain, old_host=None):
    """Derive SAN names from imported enabled REALITY and MTProto inbounds.

    Never attempt ACME challenges for third-party cover domains.
    """
    names = [domain]
    for r in row_data(c):
        if not r['enabled']:
            continue
        for name in get_snis(r):
            name = remap_owned_name(name, old_host, domain)
            if owned_name(name, domain) and name not in names:
                names.append(name)
    if len(names) > 100:
        raise ValueError('Превышено ограничение 100 SAN-имён для одного сертификата')
    return names


def validate_mtproto_clients(c, inbound):
    """Reject divergent FakeTLS secrets rather than silently breaking Telegram links."""
    domain = sni_domain(inbound['config'].get('fakeTlsDomain'))
    if not domain:
        return
    clients = inbound['config'].get('clients', [])
    if not isinstance(clients, list):
        raise ValueError(f"MTProto ID {inbound['id']}: clients должен быть массивом")
    for client in clients:
        if not isinstance(client, dict):
            continue
        secret = client.get('secret', '')
        if not isinstance(secret, str) or not secret.lower().startswith('ee'):
            continue
        try:
            if len(secret) < 36:
                raise ValueError('short')
            embedded = bytes.fromhex(secret[34:]).decode('utf-8').lower()
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f"MTProto ID {inbound['id']}: некорректный FakeTLS-секрет клиента") from exc
        if embedded != domain:
            raise ValueError(
                f"MTProto ID {inbound['id']}: клиентский FakeTLS-домен {embedded} "
                f"не совпадает с fakeTlsDomain {domain}. "
                'Согласуй секреты и ссылки Telegram до переноса; автоматически не меняю ключи.')
    # Some panel versions store the same secret in clients.secret.
    if not (has_table(c,'clients') and has_table(c,'client_inbounds')):
        return
    if 'secret' not in columns(c,'clients'):
        return
    rows = c.execute('SELECT c.secret FROM clients c JOIN client_inbounds ci '
                     'ON ci.client_id=c.id WHERE ci.inbound_id=?', (inbound['id'],)).fetchall()
    for row in rows:
        sec = row[0]
        if isinstance(sec,str) and sec.lower().startswith('ee'):
            try:
                embedded = bytes.fromhex(sec[34:]).decode('utf-8').lower()
            except (ValueError,UnicodeError) as exc:
                raise ValueError(f"MTProto ID {inbound['id']}: некорректный secret в clients") from exc
            if embedded != domain:
                raise ValueError(f"MTProto ID {inbound['id']}: clients.secret и fakeTlsDomain различаются")


def assert_routes_unambiguous(d):
    bad = [x for x in d['notes'] if 'конфликт маршрутов' in x or 'пересечение путей' in x]
    if bad:
        raise ValueError('Маршрутизация неоднозначна; рабочий сервер не меняем: ' + '; '.join(bad))


def network(r):
    return str(r['stream'].get('network', '')).lower()


def http_route(r):
    """Return a web route when it can be proxied through a local TLS terminator."""
    if r['protocol'] in UDP_ONLY or r['protocol'] == 'mtproto': return None
    s = r['stream']; net = network(r); sec = s.get('security', 'none')
    if sec == 'reality': return None
    if net == 'ws':
        raw = (s.get('wsSettings') or {}).get('path')
        if not raw: return None
        p = check_path(raw.split('?',1)[0], 'wsSettings.path')
        return {'kind':'ws', 'path':p, 'upstream':r['port'], 'tls': sec == 'tls', 'id':r['id']}
    if net == 'grpc':
        service = (s.get('grpcSettings') or {}).get('serviceName')
        if not service: return None
        p = check_path('/'+service.lstrip('/'), 'grpcSettings.serviceName')
        return {'kind':'grpc', 'path':p.rstrip('/'), 'upstream':r['port'], 'tls':sec == 'tls', 'id':r['id']}
    if net == 'xhttp':
        raw = (s.get('xhttpSettings') or {}).get('path')
        if not raw: return None
        p = check_path(raw.split('?',1)[0], 'xhttpSettings.path')
        return {'kind':'xhttp', 'path':p, 'upstream':r['port'], 'tls':sec == 'tls', 'id':r['id']}
    return None


def describe(c, public=None):
    sc = settings(c)
    if not sc.get('webPort') or not sc.get('webBasePath'):
        raise ValueError('Не заданы webPort или webBasePath. Их необходимо указать в панели.')
    web_port = port_int(sc['webPort'], 'webPort')
    web_path = check_path(sc['webBasePath'], 'webBasePath')
    sub_port = port_int(sc['subPort'], 'subPort') if sc.get('subPort') else None
    sub_paths = []
    if sub_port:
        for k in ('subPath', 'subJsonPath', 'subClashPath'):
            if sc.get(k):
                p = check_path(sc[k], k)
                if p not in sub_paths: sub_paths.append(p)
    rows = row_data(c)
    used_ports = {web_port, 443}
    if sub_port: used_ports.add(sub_port)
    used_ports.update(x['port'] for x in rows)
    http_port = 10446 if 10446 not in used_ports else next((x for x in range(14000,16000) if x not in used_ports), None)
    if http_port is None: raise ValueError('Не найден свободный внутренний порт Nginx HTTPS')
    used_ports.add(http_port)

    stream_candidates = []
    web_routes = []
    notes = []
    for r in rows:
        if not r['enabled']: continue
        if r['protocol'] in UDP_ONLY: continue
        if r['port'] == 443:
            raise ValueError('В базе есть активный TCP inbound на 443; Nginx тоже должен слушать 443. Разреши конфликт порта вручную.')
        snis = get_snis(r)
        for name in snis:
            stream_candidates.append({'sni':name, 'port':r['port'], 'id':r['id'],
                'proxy': (r['protocol']=='mtproto' and r['config'].get('proxyProtocolListener') is True)
                or (r['stream'].get('sockopt') or {}).get('acceptProxyProtocol') is True})
        try:
            route = http_route(r)
        except ValueError:
            route = None
            notes.append(f"Inbound ID {r['id']}: неподходящий HTTP path; проверь маршрут вручную")
        if route: web_routes.append(route)
        if not snis and route is None:
            notes.append(f"Inbound ID {r['id']} ({r['protocol']}:{r['port']}) сохранён без маршрута через HTTPS 443")
    # Routes with ambiguous names are skipped, not silently misdirected.
    from collections import defaultdict
    by_sni=defaultdict(list)
    for item in stream_candidates:
        by_sni[item['sni']].append(item)
    stream=[]
    for name, items in by_sni.items():
        if (public and name==public.lower()) or len({i['id'] for i in items})>1:
            notes.append(f"SNI {name}: конфликт маршрутов; не добавлен в Nginx")
        else: stream.append(items[0])
    # Colliding HTTP path names may not be safely routed; skip those paths.
    # Prefix service names of gRPC must not consume panel/subscription URLs.
    reserved=[web_path]+sub_paths
    unique=[]
    for route in web_routes:
        p=route['path']; conflicts=[r for r in web_routes if r['path']==p]
        if len(conflicts)>1 or any(p==x or p.startswith(x.rstrip('/')+'/') or x.startswith(p.rstrip('/')+'/') for x in reserved):
            notes.append(f"HTTP-маршрут {p}: пересечение путей; сохранён без правила Nginx")
            continue
        unique.append(route)
    # The panel and subscription routes must not overlap each other.
    for i,a in enumerate(reserved):
        for b in reserved[i+1:]:
            if a==b or a.startswith(b.rstrip('/')+'/') or b.startswith(a.rstrip('/')+'/'):
                raise ValueError('Пересекаются пути панели и подписок. Исправь их в панели.')
    next_port = (x for x in range(14000,16000) if x not in used_ports)
    for route in stream:
        if route['proxy']:
            p=next(next_port)
            route['relay']=p
            used_ports.add(p)
        else: route['relay']=None
    return {
       'web_port':web_port, 'web_path':web_path,
       'sub_port':sub_port,'sub_paths':sub_paths,'http_port':http_port,
       'clients':c.execute('SELECT count(*) FROM clients').fetchone()[0] if has_table(c,'clients') else 0,
       'udp_ports': sorted({r['port'] for r in rows if r['enabled'] and r['protocol'] in UDP_ONLY and r['listen'] not in ('127.0.0.1','::1')}),
       'inbounds':len(rows),'enabled':sum(x['enabled'] for x in rows),
       'sni_routes':stream, 'http_routes':unique, 'notes':list(dict.fromkeys(notes)),
    }


def original_host_matches(value, old):
    return bool(value and old and isinstance(value,str) and
                (value.strip().lower()==old.lower() or
                 owned_name(value.strip().lower(),old.lower())))


def update_hosts(c, old, public, routes):
    """Keep client-facing hosts aligned with the actual nginx SNI routes.

    Previously we updated only hosts.address and left old hosts.sni, causing
    subscriptions to emit the wrong REALITY SNI even with healthy nginx.
    """
    if not has_table(c,'hosts'): return
    cols=columns(c,'hosts')
    if not {'id','inbound_id','address','port'}.issubset(cols): return
    proxy_ids={x['id'] for x in routes['sni_routes']} | {x['id'] for x in routes['http_routes']}
    snis={x['id']:x['sni'] for x in routes['sni_routes']}
    kinds={r['id']:r['protocol'] for r in row_data(c)}
    route_tls={x['id'] for x in routes['http_routes']}
    for r in c.execute('SELECT * FROM hosts').fetchall():
        addr=(r['address'] or '').strip().lower()
        inbound_id=r['inbound_id']
        sni=snis.get(inbound_id)
        managed=(addr in ((old or '').lower(),'',public.lower()) or
                 (old and owned_name(addr,old.lower())) or
                 owned_name(addr,public.lower()))
        # Never rewrite a host manually pointing at an unrelated destination.
        if not managed: continue
        target_address = sni if sni and owned_name(sni,public.lower()) else public
        updates={'address':target_address}
        if is_ipv4_host(public) and not sni and 'sni' in cols and original_host_matches(r['sni'],old):
            updates['sni']=''
        if inbound_id in proxy_ids:
            updates['port']=443
            if inbound_id in route_tls and 'security' in cols:
                updates['security']='tls'
            if sni and 'sni' in cols:
                # MTProto takes its FakeTLS name from each client's secret;
                # preserve a blank host SNI, but correct an existing override.
                if kinds.get(inbound_id)!='mtproto' or r['sni']:
                    updates['sni']=sni
        # Idempotency: don't touch updated_at or rewrite rows when values already match.
        updates={k:v for k,v in updates.items() if k in cols and r[k]!=v}
        if not updates:
            continue
        if 'updated_at' in cols: updates['updated_at']=int(time.time()*1000)
        assign=', '.join(f'{k}=?' for k in updates)
        c.execute(f'UPDATE hosts SET {assign} WHERE id=?', [*updates.values(),r['id']])
    for inbound_id in proxy_ids:
        if c.execute('SELECT 1 FROM hosts WHERE inbound_id=?', (inbound_id,)).fetchone(): continue
        sni=snis.get(inbound_id)
        target_address=sni if sni and owned_name(sni,public.lower()) else public
        values={'inbound_id':inbound_id,'address':target_address,'port':443}
        if 'remark' in cols: values['remark']='HTTPS 443'
        if 'group_id' in cols: values['group_id']=secrets.token_hex(8)
        if 'sni' in cols and sni and kinds.get(inbound_id)!='mtproto': values['sni']=sni
        if 'security' in cols: values['security']='tls' if inbound_id in route_tls else 'same'
        if 'created_at' in cols: values['created_at']=int(time.time()*1000)
        if 'updated_at' in cols: values['updated_at']=int(time.time()*1000)
        columns_insert=','.join(values)
        placeholders=','.join('?' for _ in values)
        c.execute(f'INSERT INTO hosts ({columns_insert}) VALUES ({placeholders})',list(values.values()))


def is_ipv4_host(host):
    try:
        return ipaddress.ip_address(host).version == 4
    except ValueError:
        return False


def incompatible_ip_sni(c, new_public, source_host):
    """Detect old own-domain cover and loopback TLS fronting in an IP-only move.

    We must not pretend an IP-address certificate authenticates a domain SNI.
    Remote third-party REALITY cover targets are not rewritten; their actual
    availability must still be verified with a client after migration.
    """
    if not is_ipv4_host(new_public):
        return []
    issues = []
    for r in row_data(c):
        if not r['enabled']:
            continue
        snis=get_snis(r)
        if not snis:
            continue
        reality=r['stream'].get('realitySettings') or {}
        target=str(reality.get('target') or reality.get('dest') or '').lower()
        front=r['config'].get('domainFronting') or {}
        local_target=target.startswith(('127.0.0.1:', '[::1]:', 'localhost:'))
        self_target=target in (f'{new_public}:443', f'{source_host}:443') if source_host else target == f'{new_public}:443'
        local_front=isinstance(front,dict) and str(front.get('ip','')).lower() in ('127.0.0.1','::1','localhost')
        old_owned=bool(source_host and not is_ipv4_host(source_host) and
                       any(owned_name(sni,source_host.lower()) for sni in snis))
        if old_owned or local_target or self_target or local_front:
            issues.append((r['id'],r['protocol'],', '.join(snis)))
    return issues



# These are only trial candidates. The tool verifies the real endpoint and
# never assumes that every network or country can access these sites.
DEFAULT_COVER_CANDIDATES = (
    'www.microsoft.com', 'www.apple.com', 'www.cloudflare.com',
    'www.wikipedia.org', 'www.mozilla.org', 'www.bing.com',
    'www.samsung.com', 'www.amazon.com', 'www.google.com',
)


def verify_cover_tls(host, own_public, *, require_h2=False, timeout=4):
    """Verify DNS is not our VPS, certificate hostname, TLS 1.3 and ALPN.

    This is only a network precheck, NOT proof of REALITY/MTProto client
    compatibility. Native client tests remain mandatory after deployment.
    """
    host = sni_domain(host)
    if not host:
        return False
    try:
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ip_addrs = {x[4][0] for x in addresses}
        if not ip_addrs or own_public in ip_addrs:
            return False
        if any(not ipaddress.ip_address(ip).is_global for ip in ip_addrs):
            return False
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(['h2', 'http/1.1'])
        # Connect to the checked public address, keeping the hostname as TLS
        # SNI and certificate-verification name. IPv4 is preferred if present.
        v4 = [x for x in addresses if x[0] == socket.AF_INET]
        for entry in v4 + [x for x in addresses if x[0] != socket.AF_INET]:
            try:
                with socket.socket(entry[0], entry[1], entry[2]) as sock:
                    sock.settimeout(timeout)
                    sock.connect(entry[4])
                    with context.wrap_socket(sock, server_hostname=host) as tls:
                        if tls.version() != 'TLSv1.3':
                            continue
                        if require_h2 and tls.selected_alpn_protocol() != 'h2':
                            continue
                        return True
            except (OSError, ssl.SSLError):
                continue
    except (OSError, ValueError, ssl.SSLError):
        pass
    return False


def replace_ip_only_snis(c, public, source_host, *, candidates=None,
                         rotate_mtproto=False, cover_probe=None, shuffle=True, seed=None):
    """On a domainless VPS replace only incompatible, still-enabled SNI.

    All work happens in a staged SQLite transaction. Existing external covers
    and unrelated inbounds are left intact; MTProto rotation requires explicit
    opt-in and synchronized global+per-inbound secrets.
    """
    issues = incompatible_ip_sni(c, public, source_host)
    if not issues:
        return []
    rows = {r['id']: r for r in row_data(c)}
    targeted = {r[0] for r in issues}
    for id_, proto, _ in issues:
        if proto != 'mtproto' and rows[id_]['stream'].get('security') != 'reality':
            raise ValueError(f'ID {id_}: нельзя автоматически подобрать SNI для {proto}')
    if any(proto == 'mtproto' for _, proto, _ in issues) and not rotate_mtproto:
        raise ValueError('MTProto требует изменения секретов всех клиентов. '
                         'Добавь --rotate-mtproto и обнови ссылки Telegram после переноса.')
    if not has_table(c, 'hosts') or not {'id','inbound_id','address','port','sni'}.issubset(columns(c,'hosts')):
        raise ValueError('Невозможно безопасно обновить адреса и SNI: структура hosts не поддерживается')
    offered = list(candidates if candidates is not None else DEFAULT_COVER_CANDIDATES)
    offered = list(dict.fromkeys(x.strip().lower() for x in offered))
    if not offered or any(not sni_domain(x) for x in offered):
        raise ValueError('Пустой или некорректный список кандидатов SNI')
    if shuffle:
        if seed is None:
            secrets.SystemRandom().shuffle(offered)
        else:
            random.Random(seed).shuffle(offered)
    reserved = {name for r in rows.values() if r['enabled'] and r['id'] not in targeted
                for name in get_snis(r)}
    checker = cover_probe or verify_cover_tls
    selected = {}
    for id_, proto, _ in issues:
        r = rows[id_]
        candidate = None
        for name in offered:
            if name in reserved:
                continue
            if checker(name, public, require_h2=(network(r) == 'xhttp')):
                candidate = name
                break
        if not candidate:
            raise ValueError(f'ID {id_}: не удалось проверить подходящий TLS 1.3 SNI; '
                             'передай другие --candidate или используй --disable-domain-sni')
        selected[id_] = candidate
        reserved.add(candidate)

    for id_, proto, old_snis in issues:
        r = rows[id_]
        new_sni = selected[id_]
        hosts = c.execute('SELECT * FROM hosts WHERE inbound_id=?', (id_,)).fetchall()
        if not hosts:
            raise ValueError(f'ID {id_}: отсутствуют хосты, безопасная смена невозможна')
        old_names = set(get_snis(r))
        for h in hosts:
            address = (h['address'] or '').strip().lower()
            host_sni = (h['sni'] or '').strip().lower()
            addresses_ok = (not address or address == public or address in old_names or
                            (source_host and owned_name(address, source_host)))
            snis_ok = (not host_sni or host_sni in old_names or
                       (source_host and owned_name(host_sni, source_host)))
            if not (addresses_ok and snis_ok):
                raise ValueError(f'Host {h["id"]}: сторонний адрес/SNI; не заменяю автоматически')
            if int(h['port']) != 443:
                raise ValueError(f'Host {h["id"]}: ожидается внешний порт 443')
            # MTProto gets the fake domain from its secret; preserve blank host SNI.
            next_sni = new_sni if proto != 'mtproto' or host_sni else h['sni']
            c.execute('UPDATE hosts SET address=?, sni=? WHERE id=?',
                      (public, next_sni, h['id']))
        if proto == 'mtproto':
            validate_mtproto_clients(c, r)
            conf = r['config']
            clients = conf.get('clients', [])
            replacements = {}
            for client in clients:
                secret = client.get('secret') if isinstance(client, dict) else None
                if not isinstance(secret, str) or not secret.lower().startswith('ee') or len(secret) < 36:
                    raise ValueError(f'ID {id_}: неизвестный MTProto secret; отменено')
                try:
                    bytes.fromhex(secret[2:34])
                    domain_in_secret = bytes.fromhex(secret[34:]).decode('utf-8').lower()
                except (ValueError, UnicodeError) as exc:
                    raise ValueError(f'ID {id_}: повреждённый MTProto secret') from exc
                if domain_in_secret not in old_names:
                    raise ValueError(f'ID {id_}: FakeTLS-секрет не совпадает с текущим SNI')
                replacements[secret] = secret[:34] + new_sni.encode().hex()
            if len(replacements) != len(clients):
                raise ValueError(f'ID {id_}: неоднозначные/дублированные секреты')
            if has_table(c, 'clients') and has_table(c, 'client_inbounds'):
                if 'secret' not in columns(c, 'clients'):
                    raise ValueError('В clients отсутствует колонка secret')
                linked = c.execute('SELECT c.id,c.secret FROM clients c JOIN client_inbounds ci '
                                   'ON ci.client_id=c.id WHERE ci.inbound_id=?',(id_,)).fetchall()
                if Counter(x['secret'] for x in linked) != Counter(replacements.keys()):
                    raise ValueError('MTProto: JSON-секреты и clients.secret не совпадают')
                for client in linked:
                    updated = c.execute('UPDATE clients SET secret=? WHERE id=? AND secret=?',
                                        (replacements[client['secret']], client['id'], client['secret']))
                    if updated.rowcount != 1:
                        raise ValueError('MTProto: не удалось обновить связанный secret')
            for client in clients:
                client['secret'] = replacements[client['secret']]
            conf['fakeTlsDomain'] = new_sni
            # Let mtg reach the external cover domain via DNS rather than
            # forwarding back to our own server or stale local HTTPS port.
            conf['domainFronting'] = {}
            c.execute('UPDATE inbounds SET settings=? WHERE id=?',
                      (json.dumps(conf, ensure_ascii=False, separators=(',',':')), id_))
            print(f'ID {id_} MTProto: cover={new_sni}; изменено секретов={len(clients)}; выдайте новые ссылки')
        else:
            stream = r['stream']
            reality = stream.get('realitySettings')
            if not isinstance(reality, dict) or not any(k in reality for k in ('target','dest')):
                raise ValueError(f'ID {id_}: нет REALITY target/dest')
            reality['serverNames'] = [new_sni]
            for field in ('target','dest'):
                if field in reality:
                    reality[field] = new_sni + ':443'
            hint = reality.get('settings')
            if isinstance(hint, dict) and 'serverName' in hint:
                hint['serverName'] = new_sni
            c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',
                      (json.dumps(stream, ensure_ascii=False, separators=(',',':')), id_))
            print(f'ID {id_} REALITY: cover={new_sni}; target={new_sni}:443')
    assert_routes_unambiguous(describe(c, public))
    return [(id_, selected[id_]) for id_,_,_ in issues]


def prepare(source, out, domain, cert, key, old_host=None, disable_tuic=False,
            disable_domain_sni=False, auto_sni=False, rotate_mtproto=False,
            candidates=None, cover_probe=None, sni_seed=None):
    src = pathlib.Path(source).resolve(); dst=pathlib.Path(out).resolve()
    if src==dst or dst.exists(): raise ValueError('Нельзя перезаписать исходную или существующую базу')
    with conn_open(src) as c, sqlite3.connect(dst) as backup:
        c.backup(backup)
    try:
        with conn_open(dst, readonly=False) as c:
            with c:
                sc=settings(c)
                original_host=old_host or source_address(sc)
                for key_name,value in {
                    'webListen':'127.0.0.1', 'subListen':'127.0.0.1',
                    'webCertFile':cert,'webKeyFile':key,
                    'subCertFile':cert,'subKeyFile':key,
                    'webDomain':domain,'subDomain':domain,
                }.items():
                    set_setting(c,key_name,value)
                for field,path_field in [('subURI','subPath'),('subJsonURI','subJsonPath'),('subClashURI','subClashPath')]:
                    if sc.get(path_field):
                        set_setting(c,field,f'https://{domain}{check_path(sc[path_field],path_field)}')
                fields=columns(c,'inbounds')
                original_rows = row_data(c)
                if auto_sni:
                    if not is_ipv4_host(domain):
                        raise ValueError('--auto-sni доступен только на сервере без домена (SSL по IP)')
                    if disable_domain_sni:
                        raise ValueError('--auto-sni и --disable-domain-sni несовместимы')
                    replace_ip_only_snis(c,domain,original_host,
                                        candidates=candidates,rotate_mtproto=rotate_mtproto,
                                        cover_probe=cover_probe,seed=sni_seed)
                    original_rows = row_data(c)
                incompatible=incompatible_ip_sni(c, domain, original_host)
                if incompatible:
                    if not disable_domain_sni:
                        details='; '.join(f'ID {i} ({proto}): {name}' for i,proto,name in incompatible)
                        raise ValueError(
                            'Перенос без домена: у этих inbound SNI привязан к прежнему '
                            'домену/локальному TLS: ' + details + '. IP-сертификат не '
                            'подходит для этих SNI. Перенеси DNS на новый сервер либо '
                            'повтори подготовку с --disable-domain-sni (сохранит '
                            'подключения и клиентов, но отключит несовместимые inbound).')
                    if 'enable' not in columns(c,'inbounds'):
                        raise ValueError('Нельзя безопасно отключить несовместимый inbound: нет столбца enable')
                    for i,_,_ in incompatible:
                        c.execute('UPDATE inbounds SET enable=0 WHERE id=?',(i,))
                    original_rows=row_data(c)
                for r in original_rows:
                    if r['enabled'] and r['protocol']=='mtproto':
                        validate_mtproto_clients(c, r)
                # The local TLS target is generated based on real port occupancy.
                # Never turn external REALITY cover domains into local targets.
                local_tls_port = describe(c, domain)['http_port']
                for r in original_rows:
                    s=r['stream']; d=r['config']; changed_s=False;changed_d=False
                    tls=s.get('tlsSettings')
                    if isinstance(tls,dict):
                        for certificate in tls.get('certificates',[]) or []:
                            if isinstance(certificate,dict):
                                certificate['certificateFile']=cert
                                certificate['keyFile']=key
                                changed_s=True
                        if tls.get('serverName') == original_host:
                            tls['serverName']='' if is_ipv4_host(domain) else domain
                            changed_s=True
                    # TUIC versions use server certificates inside settings.
                    srv=d.get('server')
                    if r['protocol']=='tuic' and isinstance(srv,dict):
                        if 'certificate' in srv: srv['certificate']=cert;changed_d=True
                        if 'private_key' in srv: srv['private_key']=key;changed_d=True
                        if original_host and srv.get('sni')==original_host and not is_ipv4_host(domain):
                            srv['sni']=domain;changed_d=True
                    # Preserve REALITY private keys and shortIds. When a target
                    # points back to our own public :443, route to local HTTPS
                    # instead of creating a loop through nginx stream.
                    reality=s.get('realitySettings')
                    if isinstance(reality,dict) and s.get('security')=='reality':
                        names=reality.get('serverNames') or []
                        if isinstance(names,list) and original_host and original_host!=domain and not is_ipv4_host(domain):
                            new_names=[remap_owned_name(n,original_host,domain) for n in names]
                            if new_names!=names:
                                reality['serverNames']=new_names;changed_s=True
                                hint=reality.get('settings')
                                if isinstance(hint,dict) and hint.get('serverName') in names:
                                    hint['serverName']=new_names[names.index(hint['serverName'])]
                        for target_field in ('target','dest'):
                            current=reality.get(target_field)
                            if not isinstance(current,str): continue
                            # New server might allocate a different nginx TLS port.
                            if current=='127.0.0.1:10446' and local_tls_port!=10446:
                                reality[target_field]=f'127.0.0.1:{local_tls_port}';changed_s=True
                            elif current.endswith(':443') and owned_name(current[:-4].lower(),domain):
                                reality[target_field]=f'127.0.0.1:{local_tls_port}';changed_s=True
                    # Do not rotate MTProto client secrets when migrating domains.
                    # Reject such a migration unless the secrets were updated first.
                    if r['enabled'] and r['protocol']=='mtproto':
                        fake=sni_domain(d.get('fakeTlsDomain'))
                        if fake and original_host and original_host!=domain and owned_name(fake,original_host):
                            raise ValueError('MTProto FakeTLS использует старый домен; сначала согласуй новые секреты всех клиентов.')
                        if fake and owned_name(fake,domain):
                            front=d.get('domainFronting')
                            if not front:
                                d['domainFronting']={'ip':'127.0.0.1', 'port':local_tls_port,
                                                    'proxyProtocol':False}
                                changed_d=True
                            elif isinstance(front,dict) and front.get('ip')=='127.0.0.1' and front.get('port')==10446 and local_tls_port!=10446:
                                front['port']=local_tls_port;changed_d=True
                    for entry in s.get('externalProxy',[]) or []:
                        if isinstance(entry,dict) and original_host and entry.get('dest')==original_host:
                            entry['dest']=domain;changed_s=True
                    if disable_tuic and r['protocol']=='tuic' and 'enable' in fields:
                        c.execute('UPDATE inbounds SET enable=0 WHERE id=?',(r['id'],))
                    if changed_s and 'stream_settings' in fields:
                        c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',
                                  (json.dumps(s,ensure_ascii=False,separators=(',',':')),r['id']))
                    if changed_d:
                        c.execute('UPDATE inbounds SET settings=? WHERE id=?',
                                  (json.dumps(d,ensure_ascii=False,separators=(',',':')),r['id']))
                routeinfo=describe(c, domain)
                assert_routes_unambiguous(routeinfo)
                update_hosts(c,original_host,domain,routeinfo)
            if c.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
                raise ValueError('Нарушена целостность подготовленной копии')
    except Exception:
        dst.unlink(missing_ok=True)
        raise



def sni_inventory(c):
    """List editable inbounds without disclosing secrets or profile URLs."""
    for r in row_data(c):
        if r['protocol'] != 'mtproto' and r['stream'].get('security') != 'reality':
            continue
        print(f"ID {r['id']} | {r['protocol']} / {network(r) or '-'} | "
              f"SNI: {', '.join(get_snis(r)) or '-'} | "
              f"{'enabled' if r['enabled'] else 'disabled'}")


def change_snis(source, out, public, mappings):
    """Stage one/multiple SNI changes. NEVER edit source or live SQLite.

    Update REALITY settings + every corresponding host, and MTProto FakeTLS
    in the inbound JSON plus global clients.secret (if present). Preserve
    UUIDs, REALITY private keys, individual 16-byte MTProto secret prefixes,
    traffic counters, IDs and all other inbounds. Fail closed on ambiguity.
    """
    src = pathlib.Path(source).resolve()
    dst = pathlib.Path(out).resolve()
    if src == dst or dst.exists():
        raise ValueError('Нельзя переписывать исходную или существующую базу')
    if not isinstance(mappings, list) or not mappings:
        raise ValueError('Нужно задать хотя бы одно изменение --set ID=SNI')
    requests = {}
    for item in mappings:
        if not isinstance(item, str) or '=' not in item:
            raise ValueError('Неверный --set. Используй --set ID=topN.example.com')
        inbound_id, name = item.split('=', 1)
        if not inbound_id.isdecimal() or int(inbound_id) <= 0 or int(inbound_id) in requests:
            raise ValueError('ID inbound должен быть уникальным положительным числом')
        name = sni_domain(name)
        if not name or not owned_name(name, public) or name == public:
            raise ValueError('Новый SNI должен быть поддоменом собственного основного домена')
        requests[int(inbound_id)] = name
    if len(set(requests.values())) != len(requests):
        raise ValueError('Каждому inbound нужен уникальный SNI')
    with conn_open(src) as current, sqlite3.connect(dst) as staged:
        current.backup(staged)
    try:
        with conn_open(dst, readonly=False) as c:
            with c:
                rows = {r['id']: r for r in row_data(c)}
                if not has_table(c, 'hosts') or not {'id','inbound_id','address','sni','port'}.issubset(columns(c,'hosts')):
                    raise ValueError('Таблица hosts не поддерживает безопасную смену SNI')
                local_port = describe(c, public)['http_port']
                for inbound_id, new_sni in requests.items():
                    if inbound_id not in rows:
                        raise ValueError(f'Не найден inbound ID {inbound_id}')
                    r = rows[inbound_id]
                    if not r['enabled']:
                        raise ValueError(f'Inbound ID {inbound_id} выключен')
                    old_names = get_snis(r)
                    if len(old_names) != 1:
                        raise ValueError(f'Inbound ID {inbound_id}: ожидается один исходный SNI')
                    old_sni = old_names[0]
                    if r['protocol'] == 'mtproto':
                        conf = r['config']
                        clients = conf.get('clients', [])
                        if not isinstance(clients, list):
                            raise ValueError('Неверный MTProto clients JSON')
                        replacements = {}
                        for client in clients:
                            if not isinstance(client, dict):
                                raise ValueError('Неверная запись MTProto клиента')
                            secret = client.get('secret')
                            if not isinstance(secret, str) or len(secret)<36 or secret[:2].lower()!='ee':
                                raise ValueError('MTProto содержит нераспознанный формат секрета; отменено')
                            try:
                                bytes.fromhex(secret[2:34])
                                previous = bytes.fromhex(secret[34:]).decode('utf-8')
                            except (ValueError, UnicodeError) as exc:
                                raise ValueError('MTProto содержит повреждённый FakeTLS-секрет') from exc
                            if not sni_domain(previous):
                                raise ValueError('MTProto: домен внутри секрета некорректен')
                            new_secret = secret[:34] + new_sni.encode('utf-8').hex()
                            replacements[secret] = new_secret
                            client['secret'] = new_secret
                        if len(replacements) != len(clients):
                            raise ValueError('MTProto: одинаковые секреты у нескольких клиентов')
                        if has_table(c,'clients') and has_table(c,'client_inbounds'):
                            if 'secret' not in columns(c,'clients'):
                                raise ValueError('В таблице clients отсутствует колонка secret')
                            linked=c.execute('SELECT c.id,c.secret FROM clients c '
                                             'JOIN client_inbounds ci ON ci.client_id=c.id '
                                             'WHERE ci.inbound_id=?',(inbound_id,)).fetchall()
                            from collections import Counter
                            if Counter(x['secret'] for x in linked)!=Counter(replacements.keys()):
                                raise ValueError('MTProto: секреты в clients и inbound.settings не совпадают')
                            for client in linked:
                                cur = c.execute('UPDATE clients SET secret=? WHERE id=? AND secret=?',
                                                (replacements[client['secret']],client['id'],client['secret']))
                                if cur.rowcount != 1:
                                    raise ValueError('MTProto: конфликт при изменении клиентского секрета')
                        conf['fakeTlsDomain'] = new_sni
                        conf['domainFronting'] = {'ip':'127.0.0.1','port':local_port,'proxyProtocol':False}
                        c.execute('UPDATE inbounds SET settings=? WHERE id=?',
                                  (json.dumps(conf,ensure_ascii=False,separators=(',',':')),inbound_id))
                        print(f'ID {inbound_id} MTProto: SNI -> {new_sni}; обновлено клиентских секретов: {len(clients)}')
                    elif r['stream'].get('security') == 'reality':
                        s = r['stream']
                        reality=s.get('realitySettings')
                        if not isinstance(reality,dict) or not any(k in reality for k in ('target','dest')):
                            raise ValueError(f'REALITY ID {inbound_id}: отсутствует target/dest')
                        reality['serverNames']=[new_sni]
                        for field in ('target','dest'):
                            if field in reality:
                                reality[field]=f'127.0.0.1:{local_port}'
                        hint=reality.get('settings')
                        if isinstance(hint,dict) and 'serverName' in hint:
                            hint['serverName']=new_sni
                        c.execute('UPDATE inbounds SET stream_settings=? WHERE id=?',
                                  (json.dumps(s,ensure_ascii=False,separators=(',',':')),inbound_id))
                        print(f'ID {inbound_id} REALITY: SNI -> {new_sni}; target -> loopback:{local_port}')
                    else:
                        raise ValueError(f'Inbound ID {inbound_id}: поддерживаются только REALITY/MTProto')
                    hosts=c.execute('SELECT * FROM hosts WHERE inbound_id=?',(inbound_id,)).fetchall()
                    if not hosts:
                        raise ValueError(f'Inbound ID {inbound_id}: нет связанных хостов; отменено')
                    for h in hosts:
                        addr=(h['address'] or '').strip().lower()
                        old_host_sni=(h['sni'] or '').strip().lower()
                        if addr not in ('', old_sni, public, new_sni) and not owned_name(addr,public):
                            raise ValueError(f'Host ID {h["id"]}: сторонний адрес; не перезаписываю')
                        if old_host_sni and old_host_sni not in (old_sni,public,new_sni) and not owned_name(old_host_sni,public):
                            raise ValueError(f'Host ID {h["id"]}: сторонний SNI; не перезаписываю')
                        if h['port'] != 443:
                            raise ValueError(f'Host ID {h["id"]}: внешний порт не 443; не перезаписываю')
                        # MTProto gets SNI from the secret, so preserve blank host SNI.
                        new_host_sni = new_sni if r['protocol']!='mtproto' or old_host_sni else h['sni']
                        c.execute('UPDATE hosts SET address=?,sni=? WHERE id=?',
                                  (new_sni,new_host_sni,h['id']))
                for r in row_data(c):
                    if r['enabled'] and r['protocol']=='mtproto':
                        validate_mtproto_clients(c,r)
                assert_routes_unambiguous(describe(c,public))
            if c.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
                raise ValueError('Ошибка проверки целостности изменённой копии')
    except Exception:
        dst.unlink(missing_ok=True)
        raise


def nginx(c, domain, cert, key, http_out, stream_out, ipv6_enabled=True):
    d=describe(c,domain)
    assert_routes_unambiguous(d)
    stream_map=['# Generated from actual enabled inbounds, without hardcoded role names or versions.',
      'stream {','    map $ssl_preread_server_name $vpn_3x_upstream {']
    stream_servers=[]
    for r in d['sni_routes']:
        target = r['relay'] or r['port']
        stream_map.append(f"        {r['sni']} 127.0.0.1:{target};")
        if r['relay']:
            stream_servers.extend([
             '    server {',f"        listen 127.0.0.1:{r['relay']};",
             f"        proxy_pass 127.0.0.1:{r['port']};",'        proxy_protocol on;', '    }'])
    stream_map += [f"        default 127.0.0.1:{d['http_port']};",'    }',
     '    server {','        listen 443;',*(['        listen [::]:443;'] if ipv6_enabled else []),
     '        ssl_preread on;','        proxy_pass $vpn_3x_upstream;',
     '        proxy_connect_timeout 10s;','        proxy_timeout 1h;',
     '    }',*stream_servers,'}']
    root=f'''# Generated from real 3x-ui settings; public TLS termination.
map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
server {{
    listen 127.0.0.1:{d['http_port']} ssl http2;
    server_name {domain};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 16m;
    error_page 404 /404.html;
    location = /404.html {{ internal; root /var/www/3x-ui-landing; }}
'''
    for route in d['http_routes']:
        p=route['path']; dest=route['upstream']; tls=route['tls']; kind=route['kind']
        if kind=='grpc':
            scheme='grpcs' if tls else 'grpc'
            root+=f'''    location ^~ {p}/ {{
        grpc_pass {scheme}://127.0.0.1:{dest};
        grpc_set_header Host $host;
        grpc_read_timeout 1h;
    }}
'''
        else:
            scheme='https' if tls else 'http'
            matcher=f'= {p}' if kind=='ws' else f'^~ {p}'
            root+=f'''    location {matcher} {{
        proxy_pass {scheme}://127.0.0.1:{dest};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
'''
            if kind=='ws':
                root+='        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection $connection_upgrade;\n'
            if tls: root+='        proxy_ssl_verify off; # loopback upstream only\n'
            root+='    }\n'
    root+=f'''    location ^~ {d['web_path']} {{
        proxy_pass https://127.0.0.1:{d['web_port']};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_ssl_verify off; # loopback upstream only
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }}
'''
    if d['sub_port']:
        for p in d['sub_paths']:
            root+=f'''    location ^~ {p} {{
        proxy_pass https://127.0.0.1:{d['sub_port']};
        proxy_ssl_verify off; # loopback upstream only
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }}
'''
    root+='''    location = / { root /var/www/3x-ui-landing; try_files /index.html =404; }
    location = /index.html { root /var/www/3x-ui-landing; try_files /index.html =404; }
    location / { return 404; }
}
'''
    pathlib.Path(http_out).write_text(root,encoding='utf-8')
    pathlib.Path(stream_out).write_text('\n'.join(stream_map)+'\n',encoding='utf-8')
    return d


def check_dualstack(domain, ipv4=None, *, egress=True):
    """Strict dual-stack preflight, read-only and independent of 3x-ui version.

    This checks DNS plus the locally assigned public v6 address and v6 routing.
    It CANNOT establish reachability from the wider Internet / a client network.
    """
    import ipaddress
    try:
        domain = public_host(domain)
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError('Для обязательного IPv4+IPv6 нужен домен, не числовой IP')
    try:
        v4 = {x[4][0] for x in socket.getaddrinfo(domain, None, family=socket.AF_INET)}
        v6 = {x[4][0].split('%', 1)[0] for x in socket.getaddrinfo(domain, None, family=socket.AF_INET6)}
    except OSError as exc:
        raise ValueError(f'Ошибка DNS для {domain}: {exc}') from exc
    if not v4 or not v6:
        raise ValueError('Домен должен иметь и A, и AAAA (IPv4 и IPv6)')
    if ipv4:
        if not ipaddress.ip_address(ipv4).is_global or ipaddress.ip_address(ipv4).version != 4:
            raise ValueError('Некорректный публичный IPv4')
        if v4 != {ipv4}:
            raise ValueError(f'A-записи домена не совпадают с публичным IPv4 {ipv4}: {sorted(v4)}')
    try:
        raw = subprocess.run(['ip','-j','-6','addr','show','scope','global'], check=True,
                             capture_output=True, text=True, timeout=5).stdout
        assigned = set()
        for iface in json.loads(raw):
            for info in iface.get('addr_info', []):
                address = info.get('local', '')
                if address and ipaddress.ip_address(address).is_global and not info.get('tentative'):
                    assigned.add(str(ipaddress.ip_address(address)))
        routes = subprocess.run(['ip','-6','route','show','default'], check=True,
                                capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f'Не удалось проверить локальный IPv6: {exc}') from exc
    if not assigned:
        raise ValueError('У VPS не найден назначенный публичный IPv6')
    if not routes.strip():
        raise ValueError('У VPS отсутствует маршрут IPv6 по умолчанию')
    valid_v6 = {str(ipaddress.ip_address(x)) for x in v6 if ipaddress.ip_address(x).is_global}
    if not valid_v6 or not valid_v6.issubset(assigned):
        raise ValueError(f'AAAA домена {sorted(v6)} не совпадает с публичным IPv6 сервера {sorted(assigned)}')
    if egress:
        try:
            response = subprocess.run(['curl','-6fsS','--noproxy','*','--connect-timeout','4',
                         '--max-time','10','https://api6.ipify.org'], check=True,
                         capture_output=True, text=True, timeout=13).stdout.strip()
            if not ipaddress.ip_address(response).is_global or ipaddress.ip_address(response).version != 6:
                raise ValueError('Сервис внешнего IPv6 вернул некорректный адрес')
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise ValueError(f'Нет подтверждённого исходящего доступа IPv6: {exc}') from exc
    print('Dual-stack OK: A и AAAA корректны; IPv6 назначен серверу; IPv6-маршрут существует.' +
          (' Исходящий IPv6 работает.' if egress else ''))


def check_ipv4_dns(domain, ipv4):
    """IPv4-only domains must not advertise unreachable AAAA endpoints."""
    domain=public_host(domain)
    if is_ipv4_host(domain):
        raise ValueError('Ожидается имя домена, не IP-адрес')
    try:
        a={r[4][0] for r in socket.getaddrinfo(domain,None,family=socket.AF_INET)}
    except OSError as exc:
        raise ValueError(f'Нет DNS A-записи для {domain}: {exc}') from exc
    try:
        aaaa={r[4][0] for r in socket.getaddrinfo(domain,None,family=socket.AF_INET6)}
    except socket.gaierror:
        aaaa=set()
    if a!={ipv4}:
        raise ValueError(f'DNS A для {domain} не равна единственному публичному IPv4 {ipv4}: {sorted(a)}')
    if aaaa:
        raise ValueError(f'Для {domain} опубликована AAAA {sorted(aaaa)}, но выбран IPv4-only. Удали AAAA или включи Dual Stack.')
    print(f'DNS IPv4-only OK: {domain} A={ipv4}, AAAA отсутствует.')


def check_ip_stack(ipv4, ipv6=None, *, egress=True):
    """Check real public IPv4 plus optional assigned/routed public IPv6, no DNS.

    Local checks cannot prove inbound reachability; ACME HTTP-01 handles that.
    """
    try:
        v4=ipaddress.ip_address(ipv4)
        if v4.version!=4 or not v4.is_global:
            raise ValueError()
    except (ValueError,TypeError):
        raise ValueError('Нужен публичный IPv4') from None
    if not ipv6:
        print('IPv4-only OK: публичный IPv4 проверен; DNS не требуется.')
        return None
    try:
        v6=ipaddress.ip_address(ipv6)
        if v6.version!=6 or not v6.is_global:
            raise ValueError()
        raw=subprocess.run(['ip','-j','-6','addr','show','scope','global'],check=True,
                           capture_output=True,text=True,timeout=5).stdout
        assigned={str(ipaddress.ip_address(info['local'])) for iface in json.loads(raw)
                  for info in iface.get('addr_info',[]) if info.get('local') and not info.get('tentative')}
        route=subprocess.run(['ip','-6','route','show','default'],check=True,
                             capture_output=True,text=True,timeout=5).stdout
        if str(v6) not in assigned:
            raise ValueError('У VPS нет выбранного публичного IPv6')
        if not route.strip():
            raise ValueError('У VPS отсутствует маршрут IPv6 по умолчанию')
        if egress:
            out=subprocess.run(['curl','-6fsS','--noproxy','*','--connect-timeout','4',
                                '--max-time','10','https://api6.ipify.org'],check=True,
                               capture_output=True,text=True,timeout=13).stdout.strip()
            if str(ipaddress.ip_address(out)) != str(v6):
                raise ValueError('Исходящий публичный IPv6 отличается от назначенного')
    except (OSError,ValueError,subprocess.SubprocessError,KeyError,json.JSONDecodeError) as exc:
        raise ValueError(f'Проверка IP Dual Stack не прошла: {exc}') from exc
    print('IP Dual Stack OK: IPv4, назначенный IPv6, маршрут и исходящий IPv6 проверены.')
    return str(v6)


def main():
    ap=argparse.ArgumentParser(description='Data-driven 3x-ui database preparer / Nginx generator')
    ap.add_argument('mode',choices=['inspect','prepare','nginx','dualstack','ip-check','dns-ipv4','cert-names','sni-list','change-sni'])
    ap.add_argument('--db')
    ap.add_argument('--ipv4')
    ap.add_argument('--ipv6')
    ap.add_argument('--no-egress',action='store_true')
    ap.add_argument('--domain');ap.add_argument('--cert');ap.add_argument('--key')
    ap.add_argument('--out');ap.add_argument('--old-host')
    ap.add_argument('--disable-tuic',action='store_true')
    ap.add_argument('--disable-domain-sni',action='store_true')
    ap.add_argument('--auto-sni',action='store_true')
    ap.add_argument('--rotate-mtproto',action='store_true')
    ap.add_argument('--candidate',action='append',dest='cover_candidates',default=[])
    ap.add_argument('--sni-seed')
    ap.add_argument('--set', action='append', dest='sni_changes', default=[])
    ap.add_argument('--http-out');ap.add_argument('--stream-out')
    ap.add_argument('--no-ipv6-listener', action='store_true')
    args=ap.parse_args()
    if args.mode == 'dualstack':
        if not args.domain: ap.error('Нужен --domain')
        check_dualstack(args.domain,args.ipv4,egress=not args.no_egress)
        return
    if args.mode == 'ip-check':
        if not args.ipv4: ap.error('Нужен --ipv4')
        check_ip_stack(args.ipv4,args.ipv6,egress=not args.no_egress)
        return
    if args.mode == 'dns-ipv4':
        if not args.ipv4 or not args.domain: ap.error('Нужны --domain и --ipv4')
        check_ipv4_dns(args.domain,args.ipv4)
        return
    if not args.db: ap.error('Нужен --db')
    c=conn_open(args.db)
    try:
        if args.mode=='sni-list':
            sni_inventory(c)
            return
        if args.mode=='cert-names':
            if not args.domain: ap.error('Нужен --domain')
            domain=public_host(args.domain)
            print('\n'.join(cert_names(c,domain,args.old_host)))
            return
        if args.mode=='inspect':
            d=describe(c)
            print(json.dumps(d,ensure_ascii=False,indent=2))
            return
    finally:c.close()
    if args.mode=='change-sni':
        if not args.domain or not args.out: ap.error('Нужны --domain и --out')
        public=public_host(args.domain)
        if public.count('.')<1: ap.error('Нужен основной домен')
        change_snis(args.db,args.out,public,args.sni_changes)
        print('Согласованная копия SNI подготовлена; исходная база не изменена.')
        return
    if not all([args.domain,args.cert,args.key]):ap.error('Нужны --domain, --cert, --key')
    host=public_host(args.domain)
    if any(not CERT_RE.fullmatch(x) or '..' in x for x in (args.cert,args.key)):
        ap.error('Сертификат и ключ должны иметь абсолютные безопасные пути')
    if args.mode=='prepare':
        if not args.out:ap.error('Нужен --out')
        if args.rotate_mtproto and not args.auto_sni:
            ap.error('--rotate-mtproto требует --auto-sni')
        if args.cover_candidates and not args.auto_sni:
            ap.error('--candidate требует --auto-sni')
        prepare(args.db,args.out,host,args.cert,args.key,args.old_host,args.disable_tuic,
                args.disable_domain_sni,args.auto_sni,args.rotate_mtproto,
                args.cover_candidates or None,sni_seed=args.sni_seed)
        print('Копия базы подготовлена; оригинал не изменён.')
        if args.disable_tuic: print('TUIC временно выключен в копии; записи клиентов сохранены.')
        if args.disable_domain_sni: print('Несовместимые доменные SNI-inbound отключены в копии; данные и секреты сохранены.')
        if args.auto_sni: print('IP-режим: несовместимые SNI адаптированы; проверь и обнови клиентские ссылки.')
    else:
        if not args.http_out or not args.stream_out:ap.error('Нужны --http-out и --stream-out')
        with conn_open(args.db) as c:
            d=nginx(c,host,args.cert,args.key,args.http_out,args.stream_out,
                    ipv6_enabled=not args.no_ipv6_listener)
            for note in d['notes']:print('ПРЕДУПРЕЖДЕНИЕ:',note,file=sys.stderr)
            print(f"Nginx config generated for {d['enabled']} enabled / {d['inbounds']} total inbounds.")

if __name__=='__main__':
    try:main()
    except (ValueError,sqlite3.Error,TypeError,KeyError,OSError) as exc:
        print('ОШИБКА:',str(exc),file=sys.stderr)
        sys.exit(1)
