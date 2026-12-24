import unittest
from unittest.mock import patch, Mock

import run


class TeardownTests(unittest.TestCase):
    def test_stat_and_redaction(self):
        tail = ' S ' + '0 ' * 18 + '901 902'
        self.assertEqual(run.parse('76 (a ) private)' + tail), ((76, 901), 'other'))
        self.assertEqual(run.parse('76 (WebKitWebProces)' + tail), ((76, 901), 'web'))

    @patch('run.process')
    def test_identity(self, process):
        process.return_value = ((12, 44), 'other')
        self.assertFalse(run.absent({(12, 44)}))
        self.assertTrue(run.absent({(12, 43)}))

    @patch('run.members', side_effect=[{3, 4}, {4}])
    @patch('run.process', side_effect=lambda pid: ((pid, 8), 'other'))
    def test_membership_rechecked(self, process, members):
        seen = {(1, 2): 'web'}
        self.assertEqual(run.observe(None, seen), {(4, 8): 'other'})
        self.assertEqual(set(seen), {(1, 2), (4, 8)})

    @patch('run.os.waitpid', return_value=(0, 0))
    @patch('run.observe')
    @patch('run.empty')
    @patch('run.absent')
    def test_both_checks_required(self, absent, empty, observe, waitpid):
        child = Mock()
        child.poll.return_value = 0
        for a, e in [(False, True), (True, False), (True, True)]:
            absent.return_value, empty.return_value = a, e
            self.assertEqual(run.drained(child, None, {}), a and e)
        child.poll.return_value = None
        self.assertFalse(run.drained(child, None, {}))

    @patch('run.sp.run')
    @patch('run.Path.read_text')
    def test_never_unmount_neighbor_or_other_type(self, read, command):
        read.return_value = ('1 2 0:1 / /other/doc rw - fuse.portal none rw\n'
                             '2 3 0:2 / /mine/doc rw - tmpfs none rw')
        run.remove_portal('/mine')
        command.assert_not_called()
        read.return_value += '\n3 4 0:3 / /mine/doc rw - fuse.portal none rw'
        run.remove_portal('/mine')
        self.assertEqual(command.call_args.args[0], ['/usr/bin/fusermount3', '-u', '/mine/doc'])

    def test_deadline(self):
        with self.assertRaises(TimeoutError):
            run.until(0, lambda: False)
