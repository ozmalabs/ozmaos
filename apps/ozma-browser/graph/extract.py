"""Offline extractor for the two reviewed browser assets only."""
import argparse
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SRC = HERE.parent / 'src'
sys.path.insert(0, str(HERE.parent))
from review_start import projection
from ozagia.index.js_bindings import parse


class Home(HTMLParser):
    elements = 0

    def handle_starttag(self, tag, attrs):
        if tag in {'script', 'iframe', 'object', 'embed'} or any(
            key.startswith('on') or key == 'srcdoc' or
            (value or '').strip().lower().startswith('javascript:')
            for key, value in attrs
        ):
            raise ValueError('active markup')
        self.elements += 1


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate key')
    return result


def invalid_number(_):
    raise ValueError('invalid number')


def profile_id(raw):
    if raw is None:
        return '-'
    data = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_number)
    digest = data.get('source_sha256') if isinstance(data, dict) else None
    if not isinstance(digest, str) or len(digest) != 64 or any(
        c not in '0123456789abcdef' for c in digest
    ):
        raise ValueError('invalid identity')
    return digest


def nodes(node, depth=0):
    kind = node.type
    if kind == 'binary_expression':
        kind = {b'&&': 'and', b'>=': 'ge', b'<': 'lt'}[node.children[1].text]
    yield f'{depth} {kind} {node.start_point[0] + 1}'
    for child in node.named_children:
        yield from nodes(child, depth + 1)


def facts(js, html, profile=None):
    home = Home()
    home.feed(html.decode())
    home.close()
    if projection(js) != (SRC / 'start.graph').read_text().rstrip('\n'):
        raise ValueError('B1 projection changed')
    sha = hashlib.sha256(js).hexdigest()
    if f'const REVIEWED_SHA256: &str = "{sha}";' not in (SRC / 'engine.rs').read_text():
        raise ValueError('B1 selector changed')
    root = parse(js, 'start.js').root_node
    header = f'{sha} {hashlib.sha256(html).hexdigest()} {profile_id(profile)} {home.elements}'
    return '\n'.join([header, *nodes(root)])


def build(folder):
    binary = Path(folder) / 'graph'
    subprocess.run(['rustc', '--edition=2021', 'graph.rs', '-o', binary], cwd=HERE,
                   env={**os.environ, 'TMPDIR': str(folder)}, check=True)
    return binary


def compute(binary, stream):
    proc = subprocess.run([binary], input=stream, capture_output=True, text=True)
    if proc.returncode:
        raise ValueError('unreviewed assets or profile mismatch')
    return json.loads(proc.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, help='local --profile-js JSON file')
    args = parser.parse_args()
    try:
        stream = facts((SRC / 'start.js').read_bytes(), (SRC / 'home.html').read_bytes(),
                       args.profile.read_bytes() if args.profile else None)
        with tempfile.TemporaryDirectory(dir=HERE) as folder:
            result = compute(build(folder), stream)
        print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    except (ValueError, OSError, RecursionError, KeyError, subprocess.SubprocessError):
        raise SystemExit('refused: check reviewed assets, compiler and profile identity') from None


if __name__ == '__main__':
    main()
