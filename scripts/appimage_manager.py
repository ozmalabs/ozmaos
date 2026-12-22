"""Local operator console for a trusted AppImage development catalog."""
import argparse
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

metadata = runpy.run_path(str(Path(__file__).with_name('appimage_metadata.py')))
portal = runpy.run_path(str(Path(__file__).with_name('appimage_portal.py')))

def read_metadata(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('metadata must be a regular file')
    with path.open('rb') as stream:
        return metadata['validate'](stream.read(metadata['MAX_SIDECAR'] + 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('catalog', type=Path)
    args = parser.parse_args()
    cli = [sys.executable, Path(__file__).with_name('appimage_catalog.py'), args.catalog]
    window = tk.Tk()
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
    icons = {}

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
                table.item(key, values=values)
            for key in set(table.get_children()) - {r['id'] for r in installs}:
                table.delete(key)
            active.clear()
            active.update(runs)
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
    ttk.Button(window, text='Import document', command=lambda: document_exchange()).pack(side='left', padx=4, pady=8)
    ttk.Button(window, text='Export document', command=lambda: document_exchange(True)).pack(side='left', padx=4, pady=8)
    refresh()
    def cancel_refresh(event):
        if event.widget is window:
            window.after_cancel(window.refresh_timer)
    window.bind('<Destroy>', cancel_refresh)
    window.mainloop()


if __name__ == '__main__':
    main()
