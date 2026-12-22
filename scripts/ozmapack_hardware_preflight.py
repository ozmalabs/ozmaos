#!/usr/bin/env python3
"""Read-only Linux inventory before scheduling a dedicated OzmaPack A/B lab run."""
import argparse
import json
from pathlib import Path
import stat
import re


def audio_inventory(pcm=Path('/proc/asound/pcm')):
    """Inventory kernel PCM capabilities without opening capture or playback."""
    try:
        lines = pcm.read_text().splitlines()
    except OSError:
        return {'capture':None,'playback':None,'audio_qualified':False}
    result = {'capture':[],'playback':[],'audio_qualified':False}
    for line in lines:
        match = re.match(r'^(\d+-\d+):',line)
        if match:
            for direction in ('capture','playback'):
                if re.search(r':\s*'+direction+r'\s+[1-9][0-9]*\b',line):
                    result[direction].append(match[1])
    return result


def inventory(labels, *, sys=Path('/sys'), partitions=Path('/dev/disk/by-partlabel')):
    if len(labels) != 3 or len(set(labels)) != 3 or any(
            Path(label).name != label or label in ('', '.', '..') for label in labels):
        raise ValueError('supply distinct partition labels for A, B and recovery')
    devices = {}
    for role, label in zip(('A', 'B', 'recovery'), labels):
        try:
            info = (partitions / label).stat()
            devices[role] = info.st_rdev if stat.S_ISBLK(info.st_mode) else None
        except OSError:
            devices[role] = None
    secure_boot = None
    try:
        value = (sys / 'firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c').read_bytes()
        if len(value) == 5 and value[4] in (0, 1):
            secure_boot = bool(value[4])
    except OSError:
        pass
    try:
        tpm = (sys / 'class/tpm/tpm0/tpm_version_major').read_text().strip()
    except OSError:
        tpm = None
    complete = (secure_boot is True and tpm == '2' and None not in devices.values()
                and len(set(devices.values())) == 3)
    return dict(secure_boot=secure_boot, tpm_major=tpm, device_numbers=devices,
                prerequisites_present=complete, hardware_qualified=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('labels', nargs=3, metavar='PARTLABEL')
    parser.add_argument('--audio',action='store_true',help='include read-only ALSA PCM inventory')
    args = parser.parse_args()
    report = inventory(args.labels)
    if args.audio:
        report['audio'] = audio_inventory()
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if report['prerequisites_present'] else 1)
