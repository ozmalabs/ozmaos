"""Build both checkouts together without a permanent cross-repository dependency."""
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
controller = (Path(sys.argv[1]) / 'mesh-vault-policy').resolve(strict=True)
build=sp.check_output(['cargo','build','--locked','--offline','--bin','snapshot-peer','--message-format=json'],cwd=controller.parent/'mesh-vault-transport',text=True)
peer, = [m['executable'] for m in map(json.loads,build.splitlines()) if m.get('executable') and m['target']['name']=='snapshot-peer']
with tempfile.TemporaryDirectory(prefix='ozma-join-') as d:
    root = Path(d)
    (root/'tests').mkdir()
    shutil.copyfile(here/'trial.rs', root/'tests/trial.rs')
    (root/'Cargo.toml').write_text('''[workspace]
[package]
name = "mesh-vault-join"
version = "0.1.0"
edition = "2021"
publish = false

[dev-dependencies]
tempfile = "3"
ozma-mesh-vault = { path = %s }
mesh-vault-policy = { path = %s }
mesh-vault-transport-trial = { path = %s }
''' % tuple(json.dumps(str(p)) for p in (here.parent, controller, controller.parent/'mesh-vault-transport')))
    shutil.copyfile(here/'Cargo.lock', root/'Cargo.lock')
    for command in [['fmt','--check'], ['clippy','--offline','--locked','--tests','--no-deps','--','-D','warnings'],
                    ['test','--offline','--locked']]:
        sp.run(['cargo',*command],cwd=root,check=True,env={**os.environ,'SNAPSHOT_PEER':peer})
