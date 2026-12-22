#!/usr/bin/env python3
"""Offline inventory review only; no installation, launch or grant interface."""
import argparse
import json

from ozma_sdk import Package
from ozma_sdk.ozmapack_compat import inspect


def review(path, generation, ecosystem):
    with Package.open(path) as pack:
        inventory = inspect(pack, generation, ecosystem)
        hooks = ecosystem == 'snap' and any(
            r.resource_id.startswith('entry:meta/hooks/') for r in pack.resources(at=generation)
        )
    declarations = inventory['declarations']
    reasons = ['unverified-publisher', 'runtime-unavailable']
    if ecosystem == 'appimage':
        reasons.extend(['no-sandbox-contract', 'embedded-runtime'])
        if declarations['app_run'] == 'symlink':
            reasons.append('unresolved-apprun-link')
    elif ecosystem == 'snap':
        if declarations.get('confinement') != 'strict':
            reasons.append('strict-confinement-not-explicit')
        if any('daemon' in app for app in declarations['apps'].values()):
            reasons.append('service-lifecycle')
        if declarations.get('plugs') or any('plugs' in app for app in declarations['apps'].values()):
            reasons.append('interface-review')
        if hooks:
            reasons.append('lifecycle-hooks')
    else:
        if 'runtime' not in declarations['Application']:
            reasons.append('runtime-unspecified')
        if 'Context' in declarations:
            reasons.append('sandbox-context')
        if any(section.endswith('Bus Policy') for section in declarations):
            reasons.append('bus-policy')
    return dict(source=inventory['source_name'], ecosystem=ecosystem,
                generation=generation, launch=False, grants=[], review=reasons)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ecosystem', choices=('snap', 'flatpak', 'appimage'))
    parser.add_argument('path')
    parser.add_argument('generation')
    print(json.dumps(review(**vars(parser.parse_args())), sort_keys=True))
