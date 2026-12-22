"""Local operator console for a trusted AppImage development catalog."""
import argparse
import json
import os
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import re
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

metadata = runpy.run_path(str(Path(__file__).with_name('appimage_metadata.py')))
portal = runpy.run_path(str(Path(__file__).with_name('appimage_portal.py')))

def read_metadata(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('metadata must be a regular file')
    with path.open('rb') as stream:
        return metadata['validate'](stream.read(metadata['MAX_SIDECAR'] + 1))


def preferences_path():
    return Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'ozmaos' / 'appimage-manager.json'


def load_preferences():
    """Load only harmless presentation settings; this file can never grant access."""
    path = preferences_path()
    try:
        if (path.parent.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077
                or path.stat().st_uid != os.geteuid() or path.stat().st_size > 4096):
            return {}
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict):
            return {}
        result = {}
        geometry = data.get('geometry')
        if isinstance(geometry, str) and len(geometry) <= 40 and re.fullmatch(r'\d{3,5}x\d{3,5}(?:[+-]\d{1,5}){0,2}', geometry):
            result['geometry'] = geometry
        if data.get('view') in ('list', 'grid'):
            result['view'] = data['view']
        return result
    except (OSError, ValueError, TypeError):
        return {}


def save_preferences(data):
    path = preferences_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.parent.stat().st_uid != os.geteuid() or path.parent.stat().st_mode & 0o077:
        raise PermissionError('preferences require a private configuration directory')
    safe = {'geometry': data.get('geometry', ''), 'view': data.get('view', 'list')}
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp)/'preferences'
        with pending.open('x', encoding='utf-8') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(safe, stream)
        os.replace(pending, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('catalog', type=Path)
    args = parser.parse_args()
    cli = [sys.executable, Path(__file__).with_name('appimage_catalog.py'), args.catalog]
    window = tk.Tk()
    prefs = load_preferences()
    if prefs.get('geometry'):
        window.geometry(prefs['geometry'])
    window.title('OzmaOS · Applications')
    columns = ('revision', 'service', 'phase', 'health', 'memory')
    table = ttk.Treeview(window, columns=columns, selectmode='browse', height=12)
    table.heading('#0', text='Installation')
    table.column('#0', width=310)
    for name in columns:
        table.heading(name, text='RAM (MiB)' if name == 'memory' else name.title())
        table.column(name, width=115)
    table.pack(fill='both', expand=True)
    status = tk.StringVar()
    ttk.Label(window, textvariable=status).pack(anchor='w')
    active = {}
    gui_runs = {}
    icons = {}
    grid = None
    grid_items = {}
    view = prefs.get('view', 'list')

    def command(*parts):
        reply = subprocess.run(cli + list(map(str, parts)), capture_output=True, text=True, timeout=10)
        if reply.returncode:
            raise RuntimeError(reply.stderr.strip().splitlines()[-1] if reply.stderr else 'Catalog command failed')
        return json.loads(reply.stdout)

    def refresh():
        try:
            installs = command('list')
            runs = {r['id']: r for r in command('executions')}
            services = {r['id']: r['state'] for r in command('managed')}
            for item in installs:
                key = item['id']
                run = runs.get(key, {})
                ram = (run.get('stats') or {}).get('memory_current_bytes')
                values = (item['revision'], services.get(key, 'off'), run.get('phase', 'idle'),
                          run.get('health', '—'), '—' if ram is None else round(ram / 1024**2))
                details = json.loads(item['details']) if item.get('details') else {}
                label = '[Unverified] ' + details.get('name', '') if details else key
                if details.get('version'):
                    label += ' · ' + details['version']
                if details.get('publisher'):
                    label += ' · ' + details['publisher']
                if details:
                    label += ' · ' + key
                if not table.exists(key):
                    table.insert('', 'end', iid=key, text=label)
                else:
                    table.item(key, text=label)
                table.item(key, image='')
                icons.pop(key, None)
                if details.get('icon'):
                    try:
                        encoded = details['icon'].split(',', 1)[1]
                        icon = tk.PhotoImage(data=encoded, format='png')
                        icons[key] = icon.subsample(max(1, (max(icon.width(), icon.height()) + 17) // 18))
                        table.item(key, image=icons[key])
                    except (tk.TclError, IndexError):
                        pass
                if grid is not None and grid.winfo_exists():
                    tile = grid_items.get(key)
                    if tile is None:
                        tile = ttk.Button(grid, text=label, command=lambda k=key: open_tile(k))
                        tile.grid(row=len(grid_items)//4, column=len(grid_items)%4, padx=6, pady=6, sticky='nsew')
                        grid_items[key] = tile
                    tile.configure(text=label, image=icons.get(key), compound='top')
                table.item(key, values=values)
            for key in set(table.get_children()) - {r['id'] for r in installs}:
                table.delete(key)
                if key in grid_items and grid_items[key].winfo_exists():
                    grid_items.pop(key).destroy()
            active.clear()
            active.update(runs)
            for key, run in list(gui_runs.items()):
                process, directory, viewer = run
                if process.poll() is not None:
                    if viewer.poll() is None:
                        viewer.terminate()
                        try:
                            viewer.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            viewer.kill()
                    directory.cleanup()
                    del gui_runs[key]
            status.set(f'{len(installs)} installed · {len(runs)} held · Service launches require ozmad')
        except Exception as error:
            status.set(str(error))
        window.refresh_timer = window.after(2500, refresh)

    def act(action):
        if not table.selection():
            return
        key, = table.selection()
        rev = table.set(key, 'revision')
        try:
            if action == 'enable-service':
                if messagebox.askyesno('Approve trusted fixture', f'Queue {key} revision {rev} now and on future boots?'):
                    command(action, key, rev, '--approve-dev-guest')
            elif action == 'disable-service':
                command(action, key, rev)
            elif action == 'request-stop':
                if key not in active:
                    raise ValueError('Select an active execution')
                command(action, key, rev, active[key]['execution_id'])
            elif action == 'grant':
                recipient = simpledialog.askstring('Share document', 'Recipient installation ID:')
                if not recipient or recipient == key or not table.exists(recipient):
                    return
                recipient_rev = table.set(recipient, 'revision')
                path = simpledialog.askstring('Share document', 'Relative document path:')
                if not path:
                    return
                write = messagebox.askyesnocancel('Access', 'Allow explicit writes? Choose No for read-only.')
                if write is None:
                    return
                mode = 'read and write' if write else 'read'
                if messagebox.askyesno('Confirm sharing', f'Allow {recipient} to {mode} {path} from {key}?'):
                    command('grant', key, rev, recipient, recipient_rev, path, *(['--writable'] if write else []))
            else:
                grants = command('shares', key, rev, '--outgoing')
                if not grants:
                    messagebox.showinfo('Permissions', 'No outgoing document grants')
                    return
                lines = [f"{i}. {g['path']} → {g['recipient']} ({'write' if g['writable'] else 'read'})"
                         for i, g in enumerate(grants, 1)]
                n = simpledialog.askinteger('Revoke document access', '\n'.join(lines) + '\nGrant number to revoke:',
                                            minvalue=1, maxvalue=len(grants))
                if n and messagebox.askyesno('Revoke access', lines[n-1]):
                    command('revoke', key, rev, grants[n-1]['grant_id'])
        except Exception as error:
            messagebox.showerror('Application manager', str(error))

    def select_item(key):
        if table.exists(key):
            table.selection_set(key)
            table.focus(key)

    def open_tile(key):
        if table.exists(key):
            select_item(key)
            graphical_run()

    def show_grid():
        nonlocal grid, view
        if grid is not None and grid.winfo_exists():
            grid.lift()
            return
        grid = tk.Toplevel(window)
        view = 'grid'
        def hide_grid():
            nonlocal view
            view = 'list'
            grid_items.clear()
            grid.destroy()
        grid.protocol('WM_DELETE_WINDOW', hide_grid)
        grid.title('Applications · icon grid')
        grid_items.clear()
        window.after_cancel(window.refresh_timer)
        refresh()

    def switcher():
        running = [(key, run) for key, run in gui_runs.items() if run[0].poll() is None]
        if not running:
            messagebox.showinfo('Running applications', 'No graphical applications are running')
            return
        chooser = tk.Toplevel(window)
        chooser.title('Running applications')
        for key, _ in running:
            def choose(k=key):
                chooser.destroy()
                select_item(k)
                graphical_run()
            ttk.Button(chooser, text=key, command=choose).pack(fill='x', padx=8, pady=4)

    def graphical_run():
        if not table.selection():
            return
        key, = table.selection()
        rev = table.set(key, 'revision')
        if key in gui_runs and gui_runs[key][0].poll() is None:
            process, directory, viewer = gui_runs[key]
            if viewer.poll() is None:
                viewer.terminate()
                viewer.wait(timeout=3)
            if viewer.poll() is not None:
                viewer = subprocess.Popen([sys.executable, Path(__file__).with_name('appimage_display.py'),
                                           str(directory.name)], stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL)
                gui_runs[key] = (process, directory, viewer)
            status.set(f'{key} graphical session running · viewer attached')
            return
        try:
            kernel = os.environ.get('OZMA_KERNEL')
            busybox = os.environ.get('OZMA_BUSYBOX')
            if not kernel or not busybox:
                raise ValueError('Set OZMA_KERNEL and OZMA_BUSYBOX to the approved development guest inputs')
            seconds = simpledialog.askinteger('Session length', 'Graphical session seconds (25–3600):',
                                               initialvalue=900, minvalue=25, maxvalue=3600)
            if seconds is None:
                return
            paste = None
            copy_to = None
            microphone = None
            speaker = None
            if messagebox.askyesno('Clipboard access', 'Grant this run one-shot clipboard transfer files?'):
                paste = filedialog.askopenfilename(title='Choose text file to paste (optional)')
                copy_to = filedialog.asksaveasfilename(title='Choose new private file for copied text (optional)')
                if not paste and not copy_to:
                    paste = copy_to = None
            if messagebox.askyesno('Audio access', 'Grant this run microphone and/or speaker audio files?'):
                microphone = filedialog.askopenfilename(title='Choose microphone WAV input (optional)',
                                                         filetypes=[('WAV audio', '*.wav')])
                speaker = filedialog.asksaveasfilename(title='Choose new speaker WAV output (optional)',
                                                        filetypes=[('WAV audio', '*.wav')])
            if not messagebox.askyesno('Confirm graphical launch',
                    f'Run approved catalog entry {key} revision {rev} in an isolated graphical session for {seconds}s?\n'
                    f'Clipboard files: {bool(paste or copy_to)} · Audio files: {bool(microphone or speaker)}'):
                return
            directory = tempfile.TemporaryDirectory(prefix='ozma-appimage-display-')
            display_dir = Path(directory.name)
            cli_run = [sys.executable, Path(__file__).with_name('appimage_catalog.py'), args.catalog,
                       'run', key, rev, kernel, busybox, '--approve-dev-guest', '--wayland',
                       '--session-seconds', str(seconds), '--display-dir', display_dir]
            if paste:
                cli_run += ['--paste-file', paste]
            if copy_to:
                cli_run += ['--copy-to', copy_to]
            if paste or copy_to:
                cli_run += ['--wayland-clipboard']
            if microphone:
                cli_run += ['--microphone', microphone]
            if speaker:
                cli_run += ['--speaker', speaker]
            process = subprocess.Popen(list(map(str, cli_run)), stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
            viewer_cmd = [sys.executable, Path(__file__).with_name('appimage_display.py'), str(display_dir)]
            viewer = subprocess.Popen(viewer_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            gui_runs[key] = (process, directory, viewer)
            status.set(f'{key} graphical session running · viewer attached')
        except Exception as error:
            messagebox.showerror('Graphical launch', str(error))

    def install():
        source = filedialog.askopenfilename(title='Choose trusted x86-64 AppImage')
        if not source:
            return
        digest = simpledialog.askstring('Verify source', 'Expected SHA-256 from a trusted source:')
        if not digest:
            return
        try:
            with tempfile.TemporaryDirectory() as tmp:
                package = Path(tmp) / 'review.pack'
                info = json.loads(subprocess.check_output([sys.executable, Path(__file__).with_name('import-appimage.py'),
                    source, package, '--sha256', digest.strip(), '--architecture', 'x86_64'],
                    stderr=subprocess.PIPE, timeout=60))
                if messagebox.askyesno('Review AppImage', f"{source}\nSHA-256: {digest.strip()}\n"
                                        f"Generation: {info['generation']}\nInstall without launching or granting access?"):
                    sidecar = Path(source + '.json')
                    details = None
                    if sidecar.is_file() and messagebox.askyesno('Unverified metadata', f'Use labels and icon from {sidecar}?'):
                        details = read_metadata(sidecar)
                        details.pop('verification')
                    options = []
                    if details is not None:
                        target = Path(tmp) / 'metadata.json'
                        target.write_text(json.dumps(details, ensure_ascii=False), encoding='utf-8')
                        options = ['--metadata', target]
                    result = command('install', package, info['generation'], digest.strip(), *options)
                    messagebox.showinfo('Installed', result['id'])
        except subprocess.CalledProcessError as error:
            detail = error.stderr.decode(errors='replace').strip() or 'Package import failed'
            messagebox.showerror('Import failed', detail.splitlines()[-1])
        except Exception as error:
            messagebox.showerror('Installation failed', str(error))

    def edit_policy():
        if not table.selection():
            messagebox.showerror('Application manager', 'Select an installation first')
            return
        key, = table.selection()
        rev = table.set(key, 'revision')
        try:
            current = {name: command(name, key, rev) for name in
                       ('resources', 'isolation', 'restart-policy', 'health-policy')}
        except Exception as error:
            messagebox.showerror('Application manager', str(error))
            return

        editor = tk.Toplevel(window)
        editor.title(f'Policies · {key}')
        fields = {}

        def entry(row, label, value):
            ttk.Label(editor, text=label).grid(row=row, column=0, sticky='w', padx=6, pady=3)
            var = tk.StringVar(value=str(value))
            ttk.Entry(editor, textvariable=var, width=14).grid(row=row, column=1, sticky='ew', padx=6, pady=3)
            return var

        def choice(row, label, value, values):
            ttk.Label(editor, text=label).grid(row=row, column=0, sticky='w', padx=6, pady=3)
            var = tk.StringVar(value=str(value))
            ttk.Combobox(editor, textvariable=var, values=values, state='readonly', width=12).grid(
                row=row, column=1, sticky='ew', padx=6, pady=3)
            return var

        r = current['resources']
        fields['resources'] = (choice(0, f"Resources (epoch {r['epoch']}) · RAM MiB", r['memory_mib'], ('512', '768', '1024')),
                               choice(1, 'vCPUs', r['vcpus'], ('1', '2')))
        i = current['isolation']
        fields['isolation'] = (choice(2, f"Priority (epoch {i['epoch']})", i['priority'],
                                      ('background', 'normal', 'interactive')),
                               choice(3, 'Swap MiB', 'inherit' if i['swap_mib'] is None else i['swap_mib'],
                                      ('inherit', '0', '128', '256')))
        rp = current['restart-policy']
        fields['restart'] = (entry(4, f"Restart (epoch {rp['epoch']}) · attempts 0–3", rp['attempts']),
                             entry(5, 'Backoff seconds (1–30)', rp['backoff_seconds']))
        hp = current['health-policy']
        fields['health'] = (entry(6, f"Health (epoch {hp['epoch']}) · interval 0–59s", hp['interval']),
                            entry(7, 'Timeout seconds (interval < timeout ≤ 60; 0 disables)', hp['timeout']),
                            choice(8, 'Restart on unhealthy', 'yes' if hp['restart'] else 'no', ('yes', 'no')))

        def apply(kind):
            try:
                if kind == 'resources':
                    memory, cpus = fields[kind]
                    command('set-resources', key, rev, current['resources']['epoch'], int(memory.get()), int(cpus.get()))
                elif kind == 'isolation':
                    priority, swap = fields[kind]
                    command('set-isolation', key, rev, current['isolation']['epoch'], priority.get(), swap.get())
                elif kind == 'restart':
                    attempts, backoff = fields[kind]
                    command('set-restart', key, rev, current['restart-policy']['epoch'], int(attempts.get()), int(backoff.get()))
                else:
                    interval, timeout, restart = fields[kind]
                    command('set-health', key, rev, current['health-policy']['epoch'], int(interval.get()),
                            int(timeout.get()), *(['--restart'] if restart.get() == 'yes' else []))
                messagebox.showinfo('Application manager', f'{kind.title()} policy updated')
                editor.destroy()
            except (ValueError, TypeError) as error:
                messagebox.showerror('Invalid policy', str(error), parent=editor)
            except Exception as error:
                messagebox.showerror('Application manager', str(error), parent=editor)

        for row, kind in ((0, 'resources'), (2, 'isolation'), (4, 'restart'), (6, 'health')):
            ttk.Button(editor, text=f'Apply {kind}', command=lambda k=kind: apply(k)).grid(
                row=row, column=2, rowspan=2 if kind != 'health' else 3, padx=6, pady=3)

    def document_exchange(export=False):
        if not table.selection():
            return
        key, = table.selection()
        rev = table.set(key, 'revision')
        name = simpledialog.askstring('Private document', 'Document name:')
        if not name:
            return
        if export:
            portal['choose_export'](window, args.catalog, key, int(rev), name)
        else:
            portal['choose_import'](window, args.catalog, key, int(rev), name)

    ttk.Button(window, text='Install', command=install).pack(side='left', padx=4, pady=8)
    for title, action in [('Queue & enable', 'enable-service'), ('Disable', 'disable-service'),
                          ('Request stop', 'request-stop'), ('Share document', 'grant'), ('Document permissions', 'shares')]:
        ttk.Button(window, text=title, command=lambda a=action: act(a)).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Policies', command=edit_policy).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Run graphically', command=graphical_run).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Icon grid', command=show_grid).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Running apps', command=switcher).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Switch to app', command=graphical_run).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Import document', command=lambda: document_exchange()).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Export document', command=lambda: document_exchange(True)).pack(side='left', padx=4, pady=8)
    refresh()
    if view == 'grid':
        show_grid()
    def cancel_refresh(event):
        if event.widget is window:
            window.after_cancel(window.refresh_timer)
    window.bind('<Destroy>', cancel_refresh)
    def close_manager():
        if any(process.poll() is None for process, _, _ in gui_runs.values()):
            messagebox.showinfo('Running applications', 'Close active applications with Alt+F4 in their viewers before exiting.')
            return
        try:
            save_preferences({'geometry': window.geometry(), 'view': view})
        except OSError:
            pass
        window.destroy()
    window.protocol('WM_DELETE_WINDOW', close_manager)
    window.mainloop()


if __name__ == '__main__':
    main()
