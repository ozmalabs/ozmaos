"""Validate the actual draw.io dependency edges and print executable stages."""
from graphlib import TopologicalSorter
from pathlib import Path
from xml.etree import ElementTree

cells = ElementTree.parse(Path(__file__).with_name('browser.drawio')).findall('.//mxCell')
nodes = {c.get('id'): c for c in cells if c.get('wave') is not None}
if set(nodes) != {'W1', *(f'B{i}' for i in range(1, 9))}:
    raise SystemExit('Missing or unexpected browser phase')
deps = {name: set() for name in nodes}
for edge in cells:
    if edge.get('edge') != '1':
        continue
    src, dst = edge.get('source'), edge.get('target')
    if src not in nodes or dst not in nodes or src in deps[dst]:
        raise SystemExit('Unknown endpoint or duplicate dependency')
    deps[dst].add(src)
sorter = TopologicalSorter(deps)
sorter.prepare()  # Raises CycleError for any cycle, including disconnected ones.
stages = []
while sorter.is_active():
    ready = sorted(sorter.get_ready())
    stages.append(ready)
    sorter.done(*ready)
if stages != [['B1'], ['B2', 'B3'], ['W1'], ['B4', 'B5', 'B6'], ['B7'], ['B8']]:
    raise SystemExit('Unexpected scheduling order')
if deps['B7'] != {'B4', 'B5'} or deps['B8'] != {'B6', 'B7'} or deps['W1'] != {'B2', 'B3'}:
    raise SystemExit('Missing join prerequisite')
for stage in stages:
    for name in stage:
        node = nodes[name]
        wave = int(node.attrib['wave'])
        if not node.get('accept') or any(int(nodes[parent].get('wave')) > wave for parent in deps[name]):
            raise SystemExit(f'Invalid gate: {name}')
        print(f"Wave {wave} · {name} after {', '.join(sorted(deps[name])) or 'start'}: {node.get('accept')}")
