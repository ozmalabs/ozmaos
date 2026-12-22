#!/usr/bin/env python3
"""Capture an AppImage against host-supplied pins for offline review only."""
import argparse
import json
from pathlib import Path

from ozma_sdk.ozmapack_appimage import import_appimage


def import_approved(source, destination, sha256, architecture):
    inventory = import_appimage(source, destination, sha256=sha256, architecture=architecture)
    return dict(generation=inventory['generation'], source=inventory['source_name'],
                architecture=architecture, launch=False, grants=[])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--architecture', required=True, choices=['x86_64', 'aarch64'])
    print(json.dumps(import_approved(**vars(parser.parse_args())), sort_keys=True))
