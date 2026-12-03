#!/usr/bin/env python3
"""Synthetic tests for mandatory A+AAAA + local IPv6, no external traffic."""
from pathlib import Path
from unittest.mock import patch
import subprocess
import socket
import sys
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
import db_tool

IPV4='13.140.199.226'
IPV6='2a13:7c00:9:26:f816:3eff:fee8:aa2b'
DOMAIN='kovalenko-family.top'

def fake_dns(domain,port,family):
    if family == socket.AF_INET: return [(None,None,None,None,(IPV4,0))]
    if family == socket.AF_INET6: return [(None,None,None,None,(IPV6,0,0,0))]
    raise AssertionError(f'Unexpected socket address family: {family}')

def commands(args,**kw):
    if args[:4]==['ip','-j','-6','addr']:
        return subprocess.CompletedProcess(args,0,stdout='[{"addr_info":[{"local":"'+IPV6+'","scope":"global"}]}]')
    if args[:4]==['ip','-6','route','show']:
        return subprocess.CompletedProcess(args,0,stdout='default via fe80::1 dev eth0')
    if args[0]=='curl':
        return subprocess.CompletedProcess(args,0,stdout=IPV6)
    raise AssertionError(args)

with patch.object(db_tool.socket,'getaddrinfo',side_effect=fake_dns), patch.object(db_tool.subprocess,'run',side_effect=commands):
    db_tool.check_dualstack(DOMAIN,IPV4)
    try:
        db_tool.check_dualstack(DOMAIN,'13.140.199.225')
    except ValueError as exc:
        assert 'A-записи' in str(exc)
    else: raise AssertionError('Expected v4 mismatch to fail')

with patch.object(db_tool.socket,'getaddrinfo',side_effect=fake_dns):
    def no_default_route(args,**kw):
        if 'route' in args: return subprocess.CompletedProcess(args,0,stdout='')
        return commands(args,**kw)
    with patch.object(db_tool.subprocess,'run',side_effect=no_default_route):
        try: db_tool.check_dualstack(DOMAIN,IPV4,egress=False)
        except ValueError as exc: assert 'маршрут IPv6' in str(exc)
        else: raise AssertionError('No v6 default route should fail')

    def no_assigned_ipv6(args,**kw):
        if 'addr' in args: return subprocess.CompletedProcess(args,0,stdout='[]')
        return commands(args,**kw)
    with patch.object(db_tool.subprocess,'run',side_effect=no_assigned_ipv6):
        try: db_tool.check_dualstack(DOMAIN,IPV4,egress=False)
        except ValueError as exc: assert 'назначенный публичный IPv6' in str(exc)
        else: raise AssertionError('No public v6 address should fail')

    def v4_only_dns(domain,port,family):
        return [] if family==socket.AF_INET6 else fake_dns(domain,port,family)
    with patch.object(db_tool.socket,'getaddrinfo',side_effect=v4_only_dns):
        try: db_tool.check_dualstack(DOMAIN,IPV4,egress=False)
        except ValueError as exc: assert 'A, и AAAA' in str(exc)
        else: raise AssertionError('No AAAA should fail')

assert 'listen [::]:443;' in (root/'landing/install.sh').read_text()
assert 'listen [::]:443;' in (root/'db_tool.py').read_text()
assert 'IPV6=yes' in (root/'setup.sh').read_text()
assert 'DUAL_STACK_REQUIRED=0' in (root/'setup.sh').read_text()
assert 'XUI_SSL_IPV6=' in (root/'setup.sh').read_text()
assert 'ip-check' in (root/'stack-manager.sh').read_text()
assert 'DUAL_STACK_REQUIRED=${DUAL_STACK_REQUIRED:-0}' in (root/'stack-manager.sh').read_text()
assert 'Endpoint = ${SERVER_HOST}:${PORT}' in (root/'wireguard/setup.sh').read_text()
print('PASS: mandatory dual-stack DNS/route/egress checks, IPv6 listeners, hostname WG endpoint.')
