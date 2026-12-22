"""Local operator console for a trusted AppImage development catalog."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk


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
                if not table.exists(key):
                    table.insert('', 'end', iid=key, text=key)
                table.item(key, values=values)
            for key in set(table.get_children()) - {r['id'] for r in installs}:
                table.delete(key)
            active.clear()
            active.update(runs)
            status.set(f'{len(installs)} installed · {len(runs)} held · Service launches require ozmad')
        except Exception as error:
            status.set(str(error))
        window.after(2500, refresh)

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

    for title, action in [('Queue & enable', 'enable-service'), ('Disable', 'disable-service'),
                          ('Request stop', 'request-stop'), ('Share document', 'grant'), ('Document permissions', 'shares')]:
        ttk.Button(window, text=title, command=lambda a=action: act(a)).pack(side='left', padx=4, pady=8)
    refresh()
    window.mainloop()


if __name__ == '__main__':
    main()
