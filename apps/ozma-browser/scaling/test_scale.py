import hashlib
import json
import unittest
import scale as s


def sequence():
    revisions = [0] * 17
    for n in range(1, 17):
        yield s.expected(n, 0)
        if n in s.POINTS:
            for k in range(1, n + 1):
                tab = (n - k - 1) % n + 1
                revisions[tab] += 1
                yield s.expected(tab, revisions[tab])


RESULTS = list(sequence())
VERSIONS = {
    'ozma': '0.1.0 (manifest), WebKitGTK 2.52.6',
    'firefox': 'Mozilla Firefox 146.0.1',
    'chromium': 'Google Chrome for Testing 159.0.8154.6',
}


def valid(r, name, native=False, *, expected_sha=None):
    sha = expected_sha or (json.loads((s.HERE.parent/'plan/results/native-admission.json').read_bytes())
                           ['input_elf_sha256'] if native else s.SHA)
    if (r.get('engine') != name or 'abstention' in r or 'step' in r
            or r.get('version') != VERSIONS[name]
            or r.get('document_sha256') != hashlib.sha256(s.DOC).hexdigest()
            or (name == 'ozma' and r.get('release_sha256') != sha)
            or r.get('native_home', False) is not native
            or r.get('loads') != list(range(1, 17)) or r.get('results') != RESULTS
            or r.get('cleanup') != dict(exit_code=0, descendants_remaining=0)
            or set(r.get('samples', {})) != set(map(str, s.POINTS))):
        return False
    for point in r['samples'].values():
        probe = point.get('renderer_probe') or {}
        if (point.get('complete') is not True or point.get('missing_rollups') != 0
                or not all(type(point.get(k)) is int and point[k] > 0 for k in ('pss_kib', 'rss_kib', 'processes'))
                or point['rss_kib'] < point['pss_kib']
                or probe.get('candidates', 0) <= 0
                or probe['candidates'] != probe.get('seccomp_filter_and_no_new_privs')):
            return False
    return True


class Evidence(unittest.TestCase):
    def test_complete(self):
        self.assertTrue(valid(json.loads((s.HERE/'native.json').read_text()), 'ozma', True))
        for name in ('ozma', 'firefox', 'chromium'):
            with self.subTest(engine=name):
                self.assertTrue(valid(json.loads((s.HERE/f'{name}.json').read_text()), name))

    def test_reject(self):
        for change in (
            lambda r: r.update(release_sha256='wrong'),
            lambda r: r.update(version='wrong'),
            lambda r: r.update(document_sha256='wrong'),
            lambda r: r['results'].__setitem__(-1, s.expected(16, 0)),
            lambda r: r['loads'].append(1),
            lambda r: r['samples'].pop('12'),
            lambda r: r['samples']['16'].update(pss_kib=None),
            lambda r: r['samples']['5'].update(missing_rollups=1),
            lambda r: r['samples']['8'].update(renderer_probe=None),
            lambda r: r['samples']['8']['renderer_probe'].update(seccomp_filter_and_no_new_privs=0),
            lambda r: r['cleanup'].update(descendants_remaining=1),
            lambda r: r['cleanup'].update(exit_code=-9),
            lambda r: r.update(abstention='failed'),
        ):
            r = json.loads((s.HERE/'ozma.json').read_text())
            self.assertTrue(valid(r, 'ozma'))
            change(r)
            self.assertFalse(valid(r, 'ozma'))


if __name__ == '__main__':
    unittest.main()
