"""Offline Dashboard example. Execute only trusted local SDK validator revisions."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = '12eefd64f8776d83f63491bd3492539a4bdbf2c8'
SETTINGS = 'org.ozma.app.settings.private'
LOGGING = 'org.ozma.app.logging.write'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def require(ok, label):
    if not ok:
        raise ValueError('unexpected walkthrough outcome: ' + label)


def reader(repo, revision, directory):
    # Read exact tracked inputs, independent of the SDK working directory's HEAD.
    for relative in ('tools/validate-portable-app.py', 'spec/schemas/runtime/portable-app-v1.schema.json'):
        blob = subprocess.check_output(
            ['git', '--no-optional-locks', '-C', repo, 'cat-file', 'blob', revision + ':' + relative],
            env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL=''),
        )
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    return module('reader_' + revision, directory / 'tools/validate-portable-app.py')


def check(reader, manifest, examples):
    require(not reader.validate(manifest), 'Dashboard manifest')
    duplicate = copy.deepcopy(manifest)
    duplicate['capabilities'].append({'id': SETTINGS, 'requirement': 'optional'})
    require(reader.validate(duplicate), 'duplicate capability ID')
    require(reader.validate(dict(manifest, sdk_contract='99')), 'unsupported contract')
    for example in examples:
        request, result = example['request'], example['result']
        require(request['request_id'] == result['request_id'], 'correlation')
        require(not reader.validate(request) and not reader.validate(result), request['operation'])
    broken = dict(examples[-1]['result'])
    del broken['denial']
    require(reader.validate(broken), 'denied without denial')
    return {'manifest': 'valid', 'duplicate_id': 'rejected', 'valid_pairs': len(examples),
            'unsupported_contract': 'rejected', 'missing_denial': 'rejected'}


def walkthrough(repo):
    core = module('dashboard', ROOT / 'scripts/dashboard_portable_manifest.py')
    manifest = core.load_json(core.MANIFEST_PATH)
    deployment = core.load_json(core.DEPLOYMENT_PATH)
    require(core.package_digest(manifest, deployment) == manifest['package_digest'], 'source digest')
    with tempfile.TemporaryDirectory() as tmp:
        pin = reader(repo, core.SDK_REVISION, Path(tmp) / 'pin')
        candidate = reader(repo, CANDIDATE, Path(tmp) / 'candidate')
        require(not pin.validate(manifest), 'pinned manifest')
        session = core.dashboard_session_manifest(manifest, deployment)
        required = [c['id'] for c in manifest['capabilities'] if c['requirement'] == 'required']
        require(sorted(required) == [SETTINGS, 'org.ozma.fs.read'], 'public requirements')
        require(session['required_capabilities'] == sorted(required + ['org.ozma.status.read']), 'Core requirements')
        require(session['optional_capabilities'] == ['org.ozma.log.append'], 'optional mapping')
        core.validate_required_capability_operations(session)
        try:
            core.validate_required_capability_operations(session, ['health', 'status_read', 'settings_get'])
        except ValueError as error:
            require('org.ozma.fs.read' in str(error), 'missing file operation')
        else:
            raise ValueError('incomplete operation list accepted')
        for cap in (SETTINGS, LOGGING):
            changed = copy.deepcopy(manifest)
            changed['capabilities'] = [c for c in changed['capabilities'] if c['id'] != cap]
            # These are shape and mapping probes only, never replacement packages.
            require(not pin.validate(changed) and not candidate.validate(changed), 'missing declaration shape')
            if cap == SETTINGS:
                try:
                    core.dashboard_session_manifest(changed, deployment)
                except ValueError as error:
                    require('private settings as a required' in str(error), 'required refusal')
                else:
                    raise ValueError('missing private settings accepted')
            else:
                require(core.dashboard_session_manifest(changed, deployment)['optional_capabilities'] == [], 'absent logging')

        context = {'app_id': manifest['app_id'], 'package_digest': manifest['package_digest'],
                   'instance_id': 'fixture-instance', 'session_id': 'fixture-session',
                   'contract_version': manifest['sdk_contract'], 'granted_capabilities': required}
        examples = []

        def pair(request_id, operation, fields, outcome):
            common = {'schema': manifest['schema'], 'request_id': request_id}
            examples.append({'request': {**common, 'context': context, 'operation': operation, **fields},
                             'result': {**common, **outcome}})

        value = {'density': 'compact'}
        receipt = {'status': 'committed', 'revision': 1}
        pair('write-1', 'settings.put', {'key': 'dashboard.view', 'value': value, 'expected_revision': 0}, receipt)
        pair('write-1', 'settings.lookup', {}, receipt)
        pair('read-1', 'settings.get', {'key': 'dashboard.view'}, {'status': 'value', 'revision': 1, 'value': value})
        pair('log-1', 'log.write', {'records': [{'message': 'fixture'}]},
             {'status': 'denied', 'denial': {'code': 'capability_unavailable', 'retryable': False}})
        return {'synthetic': True, 'host_executed': False,
                'pinned': {'revision': core.SDK_REVISION, **check(pin, manifest, examples)},
                'candidate': {'revision': CANDIDATE, **check(candidate, manifest, examples)},
                'core_mapping': session, 'missing_private_settings': 'mapping_refused',
                'missing_file_operation': 'fixture_check_refused',
                'without_optional_logging': [], 'examples': examples}


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: dashboard_manifest_walkthrough.py LOCAL_SDK_REPOSITORY')
    try:
        output = walkthrough(Path(sys.argv[1]).resolve())
    except (OSError, ImportError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'Dashboard walkthrough failed: {error}')
    print(json.dumps(output, indent=2, sort_keys=True))
