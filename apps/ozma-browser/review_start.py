"""Reproduce the Ozagia review of the single owned JS operation offline."""
import hashlib
from pathlib import Path

from ozagia.index.js_bindings import parse


def projection(source):
    root = parse(source, 'start.js').root_node
    if root.has_error:
        raise ValueError('syntax recovery is not eligible')
    # Include anonymous operator tokens, all tree edges and literal values.
    def visit(node):
        if node.child_count == 0:
            return f'{node.type}:{node.text.decode()}'
        return f'{node.type}(' + ','.join(map(visit, node.children)) + ')'
    return visit(root)


if __name__ == '__main__':
    folder = Path(__file__).resolve().parent / 'src'
    source = (folder / 'start.js').read_bytes()
    graph = projection(source)
    digest = hashlib.sha256(source).hexdigest()
    if graph != (folder / 'start.graph').read_text().rstrip('\n'):
        raise SystemExit('graph changed: review required')
    if f'const REVIEWED_SHA256: &str = "{digest}";' not in (folder / 'engine.rs').read_text():
        raise SystemExit('Rust selector does not pin the reviewed source')
    for variant in (source.replace(b'300', b'301'), source.replace(b'>=', b'>'),
                    source.replace(b'greeting;', b'window.greeting;')):
        if projection(variant) == graph:
            raise SystemExit('changed operation incorrectly matched')
    print('Verified start.js graph and source:', digest)
