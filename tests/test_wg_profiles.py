#!/usr/bin/env python3
"""Render both actual client heredocs with dummy values; never run installer."""
from pathlib import Path
import re
import subprocess
root = Path(__file__).resolve().parents[1]
block = '''MTU = 1280
S1 = 0
S2 = 0
Jc = 4
Jmin = 40
Jmax = 70
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc600000001012100003602e77b9126ed8c0a131d87aa872c581ec85f780f202e47331b34b287f9118e30d43bf7afc450><r 16>'''
for filename, marker in [('wireguard/setup.sh','PEER_CLIENT'),('wireguard/manage.sh','EOP')]:
    source = (root/filename).read_text()
    heredocs = re.findall(r'<<'+marker+r'\n(.*?)\n'+marker+r'\n', source, re.S)
    client, = [h for h in heredocs if '[Interface]' in h]
    result = subprocess.check_output(['bash','-eu','-c', '''title=Router name=User priv=private addr=10.73.20.2 VPN_PREFIX=10.73.20 next=4 SERVER_PUBLIC=public server_pub=public psk=psk SERVER_HOST=example.org endpoint=example.org PORT=51820
cat <<EOF
'''+client+'\nEOF\n'], text=True)
    assert 'DNS = 1.1.1.1, 9.9.9.9\n'+block+'\n\n[Peer]' in result, filename
    assert result.count('MTU =') == result.count('I1 =') == 1
    assert 'Endpoint = example.org:51820' in result
    assert 'PrivateKey = private' in result
    assert 'PresharedKey = psk' in result
    assert 'AllowedIPs = 0.0.0.0/0' in result
    for other in heredocs:
        if other != client:
            assert 'I1 =' not in other and 'Jc =' not in other
setup=(root/'wireguard/setup.sh').read_text()
server=setup.split('<<SERVER_CONF\n',1)[1].split('\nSERVER_CONF',1)[0]
assert 'I1 =' not in server and 'MTU =' not in server
assert "create_peer 'Роутер'" in setup and "create_peer 'Роутер (Катя)'" in setup
updater=(root/'update-import-tools.sh').read_text()
assert 'wireguard/setup.sh wireguard/manage.sh)' in updater
assert '/usr/local/sbin/3x-ui-wg-setup /usr/local/sbin/3x-ui-wg)' in updater
assert 'marker.group(1)!=version.group(1)' in updater
print('PASS: both client templates, exact AWG fields, ordinary server and updater')
