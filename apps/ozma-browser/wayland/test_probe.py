import unittest
from pathlib import Path

from probe import Trace, verify


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.trace = Trace()
        self.trace.feed(b'xdg_wm_base@1.get_xdg_surface(new id xdg_surface@2, wl_surface@3)')
        self.trace.feed(b'xdg_surface@2.get_toplevel(new id xdg_toplevel@4)')
        self.trace.feed(b'wl_surface@3.frame(new id wl_callback@5)')

    def test_matched_frame(self):
        self.trace.feed(b'wl_surface@3.attach(wl_buffer@6, 0, 0)')
        self.trace.feed(b'wl_surface@3.commit()')
        self.trace.feed(b'wl_callback@7.done(1)')
        self.assertFalse(self.trace.frame)
        self.trace.feed(b'wl_callback@5.done(2)')
        self.assertTrue(self.trace.frame)

    def test_other_surface(self):
        self.trace.feed(b'wl_surface@8.attach(wl_buffer@6, 0, 0)')
        self.trace.feed(b'wl_surface@8.commit()')
        self.trace.feed(b'wl_surface@3.commit()')
        self.trace.feed(b'wl_callback@5.done(1)')
        self.assertFalse(self.trace.frame)

    def test_no_commit(self):
        self.trace.feed(b'wl_surface@3.attach(wl_buffer@6, 0, 0)')
        self.trace.feed(b'wl_callback@5.done(1)')
        self.assertFalse(self.trace.frame)

    def test_digest_mismatch(self):
        with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
            verify(Path(__file__), '0' * 64)


if __name__ == '__main__':
    unittest.main()
