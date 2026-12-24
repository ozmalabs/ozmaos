import json
import unittest
from run import HERE, KERNEL, parse


class Boot(unittest.TestCase):
    def test_archive(self):
        record = json.loads((HERE/'evidence.json').read_bytes())
        self.assertEqual(record['kernel_sha256'], KERNEL)
        self.assertEqual(record['ram_mib'], 2048)
        result = record['result']
        self.assertEqual(result['sha256'], json.loads((HERE.parent/'wayland/evidence.json').read_bytes())['release'])
        self.assertEqual(result['sha256'], json.loads((HERE.parent/'plan/results/native-admission.json').read_bytes())['input_elf_sha256'])
        self.assertEqual(result['uid'], 1000)
        for key in ('loopback_only','sandbox_fetch','native_home','js_off','supervisor_stable',
                    'health_socket_ready','power_down','distinct_renderer_mount'):
            self.assertIs(result[key], True)

    def test_refusals(self):
        log = '''OZMA_GUEST_BOOT
OZMA_CORE_SHA abc
ozmad-init: cgroup v2 workload hierarchy prepared at /sys/fs/cgroup/ozma-workloads
ozmad-broker: owner-UID read-only health socket ready; app access follows catalog and session policy
ozmad: supervisor role=forked-child pid=55
Ozma Browser: start-page JavaScriptCore checks passed
WebKitWebProcess pid=70 mount=mnt:[9] browser=mnt:[8] Seccomp=2 NoNewPrivs=1
PASS: JavaScript fetch and WebKit sandbox verified
PASS native Home: JS disabled: False 1/2/16 Home PSS KiB: 1 2 3
PASS native Home: JS disabled: True 1/2/16 Home PSS KiB: 1 2 3
OZMA_RESULT {"sha256":"xyz","kernel":"6.8.0-155-generic","uid":1000,"loopback_only":true,"sandbox_fetch":true,"native_home":true,"js_off":true}
OZMA_CORE_STABLE
OZMA_GUEST_PASS
reboot: Power down'''
        parse(log, 'xyz', 'abc')
        for old, new in [('mnt:[9]', 'mnt:[8]'), ('Seccomp=2','Seccomp=0'), ('abc','bad'),
                         ('xyz','wrong'), ('1000','0'), ('OZMA_CORE_STABLE',''),
                         ('OZMA_GUEST_PASS','OZMA_GUEST_FAIL'), ('Power down','halt')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                parse(log.replace(old,new), 'xyz', 'abc')
