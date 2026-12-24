"""Use the Ozma SDK checkout's actual draft vault graph reference tool."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'tools'))
import vault_graph as sdk

graph = sdk.verify(json.loads(Path(__file__).with_name('graph.json').read_bytes()))
for item, purpose in zip(graph['items'], ['web-login', 'ssh-auth', 'service-call', 'desktop-login'], strict=True):
    mode = item['release'][0]
    query = dict(item=item['id'], mode=mode, purpose=purpose, revision=item['revision'])
    grant = {(item['id'], mode, purpose)}
    unlocked = {item['vault']}
    for request, allowed, open_vaults, expected in [
        (query, set(), set(), 'denied'),
        (dict(query, purpose='other'), grant, unlocked, 'denied'),
        (dict(query, item='item.absent'), grant, unlocked, 'denied'),
        (query, grant, set(), 'locked'),
        (dict(query, revision='0'), grant, unlocked, 'unavailable'),
        (query, grant, unlocked, 'signed-at-holder' if mode == 'sign-only' else 'released-once'),
    ]:
        actual = sdk.use_item(graph, request, allowed, open_vaults)
        if actual['status'] != expected:
            raise ValueError((purpose, expected, actual['status']))
print('24 SDK decisions passed; advisories:', sdk.advisories(graph))
