"""Offline Ozagia structural review. Never evaluates the JS."""
from hashlib import sha256
from pathlib import Path

from ozagia.index.js_bindings import parse


def projection(source):
    root = parse(source, 'memory.js').root_node
    if root.has_error:
        raise ValueError('syntax recovery is not eligible')

    def visit(node):
        if not node.child_count:
            return f'{node.type}:{node.text.decode()}'
        return f'{node.type}(' + ','.join(map(visit, node.children)) + ')'

    return (visit(root) + '\n').encode()


if __name__ == '__main__':
    folder = Path(__file__).resolve().parent
    src = folder.parents[1] / 'src'
    source = (src / 'memory.js').read_bytes()
    selector = (src / 'memory_format.rs').read_text()
    graph = projection(source)
    digest = sha256(source).hexdigest()
    if (folder / 'memory.graph').read_bytes() != digest.encode() + b'\n' + graph:
        raise SystemExit('source or graph changed: review required')
    for key, data in [('SOURCE', source), ('GRAPH', graph)]:
        if f'const {key}_SHA256: &str = "{sha256(data).hexdigest()}";' not in selector:
            raise SystemExit(f'{key} pin mismatch')
    for old, new in [(b'512', b'511'), (b'%', b'/'), (b'Math', b'window.Math'),
                     (b' MiB', b' MB')]:
        if projection(source.replace(old, new)) == graph:
            raise SystemExit('changed operation incorrectly matched')
    print('Verified memory.js graph and source:', digest)
