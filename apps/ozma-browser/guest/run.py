"""Run the disposable browser initramfs on KVM; retain only allowlisted output."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
KERNEL = '83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def parse(log, browser, core):
    lines = log.splitlines()
    markers = ['OZMA_GUEST_BOOT', 'Ozma Browser: start-page JavaScriptCore checks passed',
               'PASS: JavaScript fetch and WebKit sandbox verified', 'OZMA_CORE_STABLE', 'OZMA_GUEST_PASS']
    core_markers = ['OZMA_CORE_SHA '+core,
                    'ozmad-init: cgroup v2 workload hierarchy prepared at /sys/fs/cgroup/ozma-workloads',
                    'ozmad-broker: owner-UID read-only health socket ready; app access follows catalog and session policy']
    if any(lines.count(m) != 1 for m in core_markers) or log.count('ozmad: supervisor role=forked-child pid=') != 1:
        raise ValueError('missing or restarted Core supervisor')
    if (any(lines.count(m) != 1 for m in markers) or
            any(m in log for m in ('OZMA_GUEST_FAIL', 'OZMA_GUEST_ABORT', 'Kernel panic', 'FAIL:')) or
            sorted(lines.index(m) for m in markers) != [lines.index(m) for m in markers] or
            not lines[-1].endswith('reboot: Power down')):
        raise ValueError('guest did not complete cleanly')
    evidence = re.findall(r'WebKitWebProcess pid=\d+ mount=mnt:\[(\d+)\] browser=mnt:\[(\d+)\] Seccomp=2 NoNewPrivs=1', log)
    if not evidence or any(a == b for a,b in evidence):
        raise ValueError('missing renderer isolation')
    results = [json.loads(line.removeprefix('OZMA_RESULT ')) for line in lines if line.startswith('OZMA_RESULT ')]
    required = dict(sha256=browser, kernel='6.8.0-155-generic', uid=1000, loopback_only=True,
                    sandbox_fetch=True, native_home=True, js_off=True)
    if json.dumps(results, sort_keys=True) != json.dumps([required], sort_keys=True):
        raise ValueError('unexpected guest result')
    rows = re.findall(r'PASS native Home: JS disabled: (False|True) 1/2/16 Home PSS KiB: (\d+) (\d+) (\d+)', log)
    if [r[0] for r in rows] != ['False', 'True'] or any(int(n) <= 0 for row in rows for n in row[1:]):
        raise ValueError('missing Home samples')
    return dict(**required, ozmad_pid1_sha256=core, supervisor_stable=True, health_socket_ready=True,
                home_tabs=[1,2,16], home_pss_kib=[list(map(int, r[1:])) for r in rows],
                distinct_renderer_mount=True, seccomp=2, no_new_privs=1, power_down=True)


def run(kernel, image, supervisor):
    if digest(kernel) != KERNEL:
        raise ValueError('unexpected kernel')
    before = digest(image)
    browser = digest(HERE.parent/'target/release/ozma-browser')
    args = ['qemu-system-x86_64', '-machine', 'q35,accel=kvm,mem-merge=off,memory-backend=ram',
            '-object', 'memory-backend-memfd,id=ram,size=2048M,prealloc=on,share=on',
            '-cpu','host','-m','2048','-smp','2','-nodefaults','-no-reboot','-display','none',
            '-serial','stdio','-nic','none','-kernel',kernel,'-initrd',image,
            '-append','console=ttyS0 rdinit=/init panic=1 quiet']
    log = subprocess.check_output(args, stdin=subprocess.DEVNULL, timeout=90).decode(errors='replace')
    result = parse(log, browser, digest(supervisor))
    if digest(image) != before:
        raise ValueError('image changed during boot')
    return dict(scope='Disposable Linux KVM guest, Xvfb, no NIC', ram_mib=2048, vcpus=2,
                kernel_sha256=KERNEL, image_sha256=before, result=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kernel', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('supervisor', type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.kernel, args.image, args.supervisor), indent=2))
