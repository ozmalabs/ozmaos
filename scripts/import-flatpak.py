#!/usr/bin/env python3
"""Offline inventory from an independently provisioned Flatpak approval."""
import argparse
import json
from pathlib import Path

from ozma_sdk.ozmapack_flatpak import import_app


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate approval field')
    return result


def import_approved(source, destination, approval, keyring):
    with Path(approval).open('rb') as f:
        data = f.read(4097)
    if len(data) > 4096:
        raise ValueError('oversized approval')
    pins = json.loads(data, object_pairs_hook=unique)
    if (not isinstance(pins, dict) or set(pins) - {'runtime_commit','extension_commits'} != {'ref', 'commit', 'keyring_sha256'}
            or not isinstance(pins.get('extension_commits', {}), dict)
            or not all(isinstance(v, str) and v for k,v in pins.items() if k != 'extension_commits')):
        raise ValueError('expected exact source approval')
    result = import_app(source, destination, keyring=keyring, **pins)
    return dict(generation=result['generation'], source=result['upstream'],
                metadata_sha256=result['metadata_sha256'], launch=False, grants=[])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'destination', 'approval', 'keyring'):
        parser.add_argument(name, type=Path)
    print(json.dumps(import_approved(**vars(parser.parse_args())), sort_keys=True))
