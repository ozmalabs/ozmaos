"""Exercise the operator console against a temporary catalog under Xvfb."""
import os
import json
import tempfile
import sys
import unittest
from unittest.mock import patch

import appimage_manager as manager
import test_appimage_catalog as catalog


@unittest.skipUnless(os.getenv('DISPLAY') and os.getenv('APPIMAGE_TEST_RUNTIME'), 'needs display and AppImage fixture')
class Manager(unittest.TestCase):
    def test_preferences_are_private_and_allowlisted(self):
        with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {'XDG_CONFIG_HOME': home}):
            manager.save_preferences({'geometry': '900x700+10+20', 'view': 'grid', 'grant': True})
            path = manager.preferences_path()
            self.assertEqual(manager.load_preferences(), {'geometry': '900x700+10+20', 'view': 'grid'})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            path.write_text(json.dumps({'geometry': 'bad', 'view': 'grid', 'grants': ['anything']}))
            os.chmod(path, 0o600)
            self.assertEqual(manager.load_preferences(), {'view': 'grid'})

    def test_graphical_launch_reattach_and_cleanup(self):
        fixture = catalog.Catalog('test_selection')
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        window = manager.tk.Tk()
        errors = []
        launches = []

        class Process:
            def __init__(self, *args, **kwargs):
                self.args, self.kwargs, self.returncode = args, kwargs, None
                launches.append(self)

            def poll(self):
                return self.returncode

            def terminate(self):
                self.returncode = 0

            def wait(self, timeout=None):
                return self.returncode

        def invoke(parent, title):
            button, = [w for w in parent.winfo_children() if w.winfo_class() == 'TButton' and w.cget('text') == title]
            button.invoke()

        def interact():
            try:
                table = window.winfo_children()[0]
                table.insert('', 'end', iid=fixture.key, text='fixture')
                table.set(fixture.key, 'revision', '1')
                table.selection_set(fixture.key)
                with (patch.object(manager.simpledialog, 'askinteger', return_value=120),
                      patch.object(manager.messagebox, 'askyesno', side_effect=[False, False, True]),
                      patch.object(manager.subprocess, 'Popen', side_effect=Process)):
                    invoke(window, 'Run graphically')
                    self.assertEqual(len(launches), 2)
                    run_args = launches[0].args[0]
                    self.assertIn('--wayland', run_args)
                    self.assertIn('--display-dir', run_args)
                    display = run_args[run_args.index('--display-dir') + 1]
                    self.assertTrue(os.path.isdir(display))
                    launches[1].returncode = 0
                    invoke(window, 'Switch to app')
                    self.assertEqual(len(launches), 3)
                    self.assertEqual(launches[2].args[0][-1], display)
                    self.assertEqual(launches[0].kwargs['stderr'], manager.subprocess.DEVNULL)
                    self.assertEqual(launches[2].kwargs['stderr'], manager.subprocess.DEVNULL)
                    launches[0].returncode = 0
                    def finish():
                        self.assertFalse(os.path.exists(display))
                        window.destroy()
                    window.after(2600, finish)
            except Exception as exc:
                errors.append(str(exc))
                window.destroy()

        window.after(100, interact)
        with (patch.object(sys, 'argv', ['manager', str(fixture.root)]),
              patch.object(manager.tk, 'Tk', return_value=window),
              patch.dict(os.environ, {'OZMA_KERNEL': '/approved/kernel', 'OZMA_BUSYBOX': '/approved/busybox'}),
              patch.object(manager.subprocess, 'run', side_effect=lambda *a, **k: type('Reply', (),
                  {'returncode': 0, 'stdout': '[]', 'stderr': ''})()),
              patch.object(manager.messagebox, 'showerror', side_effect=lambda *a, **k: errors.append(a))):
            manager.main()
        self.assertFalse(errors, errors)
        self.assertTrue(all(p.poll() is None or p.returncode is not None for p in launches))

    def test_install_and_policies(self):
        fixture = catalog.Catalog('test_selection')
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root, key = fixture.root, fixture.key
        (fixture.work / 'two.AppImage.json').write_text('{"name":"Viewer","version":"1.0","publisher":"Test"}')
        window = manager.tk.Tk()
        errors = []

        def invoke(parent, title):
            button, = [w for w in parent.winfo_children() if w.winfo_class() == 'TButton' and w.cget('text') == title]
            button.invoke()

        def interact():
            try:
                window.winfo_children()[0].selection_set(key)
                note = fixture.work / 'note.txt'
                note.write_text('private document')
                with (patch.object(manager.simpledialog, 'askstring', return_value='note.txt'),
                      patch.object(manager.filedialog, 'askopenfilename', return_value=str(note)),
                      patch.object(manager.filedialog, 'asksaveasfilename', return_value=str(fixture.work/'saved'))):
                    invoke(window, 'Import document')
                    invoke(window, 'Export document')
                    self.assertEqual((fixture.work/'saved').read_bytes(), note.read_bytes())
                invoke(window, 'Install')
                for kind, row, value in [('resources', 0, '768'), ('isolation', 2, 'interactive'), ('restart', 4, '2'),
                                         ('health', 6, '2')]:
                    invoke(window, 'Policies')
                    editor, = [w for w in window.winfo_children() if isinstance(w, manager.tk.Toplevel)]
                    def set_value(index, text):
                        widget, = editor.grid_slaves(row=index, column=1)
                        window.setvar(widget.cget('textvariable'), text)
                    set_value(row, value)
                    if kind == 'health':
                        set_value(7, '5')
                    invoke(editor, 'Apply ' + kind)
            except Exception as exc:
                errors.append(str(exc))
            finally:
                window.destroy()

        window.after(100, interact)
        with (patch.object(sys, 'argv', ['manager', str(root)]), patch.object(manager.tk, 'Tk', return_value=window),
              patch.object(manager.filedialog, 'askopenfilename', return_value=str(fixture.work / 'two.AppImage')),
              patch.object(manager.simpledialog, 'askstring', return_value=fixture.second['digest']),
              patch.object(manager.messagebox, 'askyesno', return_value=True), patch.object(manager.messagebox, 'showinfo'),
              patch.object(manager.messagebox, 'showerror', side_effect=lambda *a, **kw: errors.append(a))):
            manager.main()
        self.assertFalse(errors, errors)
        with catalog.api['catalog'](root) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM installs').fetchone()[0], 2)
            row = db.execute('SELECT details FROM display_metadata JOIN installs USING(id,generation) WHERE digest=?',
                             (fixture.second['digest'],)).fetchone()
            self.assertIn('Viewer', row[0])
            self.assertFalse(db.execute('SELECT 1 FROM running').fetchone())
        for policy, field, expected in [('resources', 'memory_mib', 768), ('isolation', 'priority', 'interactive'),
                                        ('restart_policy', 'attempts', 2), ('health_policy', 'timeout', 5)]:
            self.assertEqual(catalog.api[policy](root, key, 1)[field], expected)
