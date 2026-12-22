"""Offline qualification of admitted Snap command chains and pinned bases."""
import os
from pathlib import Path

import pytest

from ozma_sdk.ozmapack import Package
from ozma_sdk.ozmapack_snap import import_store_base_snap
from ozma_sdk.ozmapack_snap_base import stage_base_snap, validated_chains


def test_declarative_environment_is_rejected():
    base = {'base': 'core22', 'apps': {'a': {'command': 'bin/a', 'command-chain': ['bin/w']}}}
    assert validated_chains(base) == {'bin/a': ['bin/w']}
    for doc in (
        dict(base, environment={'FOO': 'bar'}),
        {'base': 'core22', 'apps': {'a': base['apps']['a']}, 'system-usernames': {'snap_daemon': 'shared'}},
    ):
        assert validated_chains(doc) == {}


def test_literal_declarative_environment_is_guest_only():
    doc = {'base': 'core22', 'apps': {'a': {
        'command': 'bin/a', 'command-chain': ['bin/w'],
        'environment': {'LANG': 'C.UTF-8', 'APP_MODE': 'safe'}}}}
    assert validated_chains(doc) == {'bin/a': ['bin/w']}
    for value in ({'PATH': '$HOME/bin'}, {'X': '$(id)'}, {'X': '`id`'}, {'bad-key': 'v'},
                  {'X': 'x' * 257}, ['X=y']):
        doc['apps']['a']['environment'] = value
        assert validated_chains(doc) == {}


@pytest.mark.skipif(not os.getenv('OZMAPACK_SNAP_ASSERTIONS'), reason='requires pinned Store assertion verifier')
@pytest.mark.parametrize('name', ['core20','core22'])
def test_real_pinned_base_candidate(name, tmp_path):
    image = os.getenv('OZMA_'+name.upper()+'_SNAP')
    if not image:
        pytest.skip('requires trusted base fixture')
    candidate = Path(image)
    assertion = candidate.with_suffix('.assert')
    # Require an independent identity pin as well as the assertion bundle.
    if not assertion.is_file():
        pytest.skip('candidate assertion bundle unavailable')
    snap_id = os.getenv('OZMA_CORE_SNAP_ID_' + name.upper())
    if not snap_id:
        pytest.skip('explicit Store Snap ID pin unavailable')
    pack_path = tmp_path / f'{name}.pack'
    result = import_store_base_snap(candidate.with_suffix('.snap'), assertion, pack_path,
                                    expected_name=name, expected_snap_id=snap_id)
    with Package.open(pack_path) as pack:
        pack.verify(expected=result['generation'])
        staged = tmp_path / 'staged'
        verified = stage_base_snap(pack_path, result['generation'], staged,
                                   expected_name=name, expected_snap_id=snap_id,
                                   assertions=assertion)
        assert verified['store']['name'] == name
        assert (staged / 'base.snap').read_bytes() == candidate.with_suffix('.snap').read_bytes()
