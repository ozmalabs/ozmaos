"""Read-only presentation for two already validated, synthetic SDK v1 snapshots."""
import copy
import json
from pathlib import Path


def fixture():
    path = Path(__file__).with_name('interface-host-snapshot-v1.json')
    return json.loads(path.read_text(encoding='utf-8'))


def surfaces(snapshot):
    indexed = {}
    for entry in snapshot['topology']:
        if entry['id'] in indexed:
            raise ValueError('ambiguous surface ID')
        indexed[entry['id']] = entry
    return indexed


def compare(before, after):
    """Compare declarations in caller-supplied order; never infer device state."""
    for snapshot in (before, after):
        if snapshot['schema'] != 'org.ozma.interface-host-snapshot/1':
            raise ValueError('expected interface-host-snapshot v1')
    if before['instance'] != after['instance']:
        raise ValueError('cannot compare different instances')
    if after['generation'] < before['generation']:
        raise ValueError('host generation regressed')

    previous, current = surfaces(before), surfaces(after)
    changes = []
    for key in sorted(previous.keys() | current.keys()):
        old, new = previous.get(key), current.get(key)
        if old != new:
            changes.append({
                'id': key,
                'before': old['availability'] if old else 'absent',
                'after': new['availability'] if new else 'absent',
                'changed_fields': [field for field in ('kind', 'trust', 'geometry')
                                   if old and new and old.get(field) != new.get(field)],
            })

    capabilities = {}
    for channel in ('input', 'feedback', 'accessibility'):
        old = set(before['capabilities'][channel])
        new = set(after['capabilities'][channel])
        if old != new:
            capabilities[channel] = {'lost': sorted(old - new), 'added': sorted(new - old)}
    return {
        'evidence': 'simulated-fixture',
        'snapshots': [{'snapshot_id': s['snapshot_id'], 'generation': s['generation']}
                      for s in (before, after)],
        'changed_host_fields': [field for field in ('generation', 'audience', 'mode', 'state_revision',
                                                     'policy_revision', 'preference_revision', 'resources')
                                if before[field] != after[field]],
        'surface_changes': changes,
        'capability_changes': capabilities,
        'changed_evidence_fields': [key for key in ('policy_evidence', 'device_evidence')
                                    if before['capabilities'].get(key) != after['capabilities'].get(key)],
    }


def example():
    before = fixture()
    after = copy.deepcopy(before)
    after.update(snapshot_id='snapshot-b-2', generation=2, captured_at='2026-12-17T09:00:01Z')
    after['topology'][0]['availability'] = 'unknown'
    after['capabilities']['input'].remove('pointer')
    after['capabilities']['accessibility'].remove('screen-reader')
    return before, after


if __name__ == '__main__':
    print(json.dumps(compare(*example()), sort_keys=True, indent=2))
