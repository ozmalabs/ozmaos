"""Run local Mesh Vault checks. External release decisions are never automated."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from graphlib import TopologicalSorter
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
from xml.etree import ElementTree as ET

from execute import APP, HERE

DEPS = {
    'R0': (), 'R1': ('R0',), 'R2': ('R0',), 'R3': ('R0',),
    'R4': ('R1', 'R2'), 'R5': ('R2',), 'R6': ('R2', 'R3'),
    'R7': ('R4', 'R5'), 'R8': ('R5', 'R6'), 'R9': ('R7', 'R8'), 'R10': ('R9',),
}
EXTERNAL = {'R9', 'R10'}
SDK = 'a397fc56b2155cba12318827a370391642e1b87d'
OPEN = {
    'implementation': {
        'R1': 'Live Supervisor login, session grants and revocation for the installed service',
        'R2': 'Protected unlock custody and independently retained recovery inventory',
        'R3': 'External monotonic checkpoint and signing authority',
        'R5': 'Qualified persistent external provider adapters',
        'R7': 'Protected consent, user-managed entries and recipient-bound delivery',
        'R8': 'Production enrollment, key distribution and mesh transport',
    },
    'independent_evidence': {
        'R6': 'Physical restart, power-loss and recovery drill with separate witness custody',
        'R9': 'Independent review of the exact production candidate and enrolled devices',
        'R10': 'Release authority signature, signed installation and live rollback approval',
    },
}


def graph(path=HERE/'release.drawio'):
    cells = ET.parse(path).findall('.//mxCell')
    if len({c.attrib['id'] for c in cells}) != len(cells):
        raise ValueError('duplicate ID')
    deps = {c.get('id'): set() for c in cells if c.get('vertex') == '1'
            and c.get('id') not in ('frame', 'title', 'legend')}
    for c in cells:
        if c.get('edge') != '1':
            continue
        src, dst = c.get('source'), c.get('target')
        if src not in deps or dst not in deps or src in deps[dst]:
            raise ValueError('unknown or duplicate dependency')
        deps[dst].add(src)
    if deps != {key: set(value) for key, value in DEPS.items()}:
        raise ValueError('release prerequisites changed')
    return deps


def waves(deps):
    order = TopologicalSorter(deps)
    order.prepare()
    while order.is_active():
        ready = sorted(order.get_ready())
        yield ready
        order.done(*ready)


def execute(deps, check, jobs):
    status = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for wave in waves(deps):
            futures = {}
            for node in wave:
                if any(status[d] != 'passed' for d in deps[node]):
                    status[node] = 'blocked'
                elif node in EXTERNAL:
                    status[node] = 'external evidence required'
                else:
                    futures[node] = pool.submit(check, node)
            for node, future in futures.items():
                try:
                    future.result()
                    status[node] = 'passed'
                except (OSError, sp.SubprocessError, ValueError) as exc:
                    status[node] = 'failed'
                    print(node, type(exc).__name__, file=sys.stderr, flush=True)
    return status


def revision(repo):
    return sp.check_output(['git','rev-parse','HEAD'], cwd=repo, text=True).strip()


def snapshot(repos):
    result = {}
    for name, repo in repos.items():
        result[name] = revision(repo)
        if sp.check_output(['git','status','--porcelain','--untracked-files=normal'], cwd=repo):
            raise ValueError(f'{name}: qualification requires a clean checkout')
    return result


def checks(args, node):
    controller = args.controller/'mesh-vault-policy'
    transport = args.controller/'mesh-vault-transport'
    browser = APP.parent/'apps/ozma-browser'
    def run(cwd, *cmd):
        print(node, cwd.name, Path(cmd[0]).name, *cmd[1:3], flush=True)
        sp.run(cmd, cwd=cwd, timeout=420, check=True)

    def rust(cwd, *targets):
        run(cwd, 'cargo', 'test', '--offline', '--locked', *targets)

    def lint(cwd, *features):
        run(cwd, 'cargo', 'fmt', '--all', '--check')
        run(cwd, 'cargo', 'clippy', '--locked', '--offline', '--all-targets', '--no-deps',
            *features, '--', '-D', 'warnings')

    def python(cwd, file, *params):
        run(cwd, sys.executable, '-B', file, *params)

    if node == 'R0':
        if revision(args.sdk) != SDK:
            raise ValueError('unexpected SDK revision')
        python(HERE, 'test_plan.py')
        python(HERE, 'test_release.py')
        python(HERE, 'verify_sdk.py', args.sdk)
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp)/'model'
            run(HERE, 'rustc', '--edition=2021', '-Dwarnings', '--test', 'model.rs', '-o', binary)
            run(HERE, binary)
        lint(APP)
        rust(APP, '--test', 'wire', '--', '--include-ignored')
    elif node == 'R1':
        lint(APP/'host')
        rust(APP/'host')
        rust(APP, '--test', 'broker', '--test', 'local')
    elif node == 'R2':
        rust(APP, '--test', 'native', '--test', 'rotation', '--test', 'backup', '--test', 'inventory')
    elif node == 'R3':
        lint(controller)
        rust(controller, '--test', 'controller', '--test', 'simulation', '--test', 'signed', '--test', 'generation')
    elif node == 'R4':
        lint(APP/'service')
        rust(APP/'service')
        python(APP/'service', 'verify_stage.py')
        run(APP/'deployment', 'sh', 'verify.sh')
        run(APP, 'cargo', 'run', '--offline', '--locked', '--example', 'local_demo')
    elif node == 'R5':
        rust(APP, '--lib', '--test', 'routing')
        python(APP, 'keychain/linux.py')
    elif node == 'R6':
        rust(controller, '--lib', '--test', 'local', '--test', 'recovery', '--test', 'signed_process')
        rust(controller, '--doc')
    elif node == 'R7':
        for project in ('consent', 'webkit'):
            lint(APP/project)
        rust(APP/'webkit')
        run(APP/'webkit', 'sh', 'run.sh')
        run(APP/'consent', 'sh', 'verify.sh')
        for profile in ('vault-trial', 'vault-service-trial'):
            lint(browser, '--features', profile)
            rust(browser, '--features', profile, '--', '--test-threads=1')
        run(APP/'webkit', 'sh', 'browser.sh')
        run(APP/'webkit', 'sh', 'browser.sh', 'service')
        run(APP/'webkit', 'sh', 'browser.sh', 'session')
    elif node == 'R8':
        lint(transport)
        rust(transport)
        python(APP, 'join/verify.py', args.controller)
    else:
        raise ValueError('unmapped node')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path)
    parser.add_argument('--controller', type=Path)
    parser.add_argument('--plan-only', action='store_true')
    parser.add_argument('--jobs', type=int, choices=(1,2,3), default=2)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--require-release', action='store_true')
    args = parser.parse_args()
    deps = graph()
    print(' → '.join(' + '.join(w) for w in waves(deps)), flush=True)
    if args.plan_only:
        if args.require_release or args.report:
            parser.error('plan-only cannot issue a result')
        return 0
    if not args.sdk or not args.controller or sys.platform != 'linux':
        parser.error('Linux, --sdk and --controller required')
    args.sdk, args.controller = args.sdk.resolve(), args.controller.resolve()
    repos = {'ozmaos': APP, 'ozma': args.controller, 'sdk': args.sdk}
    try:
        before = snapshot(repos)
    except (ValueError, OSError, sp.SubprocessError) as exc:
        print(f'Qualification refused: {exc}', file=sys.stderr)
        return 1
    status = execute(deps, lambda node: checks(args,node), args.jobs)
    try:
        if snapshot(repos) != before:
            raise ValueError('source revision changed during qualification')
    except (ValueError, OSError, sp.SubprocessError) as exc:
        print(f'Qualification invalidated: {exc}', file=sys.stderr)
        return 1
    report = {'schema':2, 'scope':'synthetic only', 'release_approved':False,
              'revisions':before, 'open_production_requirements':OPEN,
              'nodes': {n: status[n] for n in DEPS}}
    result = json.dumps(report, indent=2)+'\n'
    print(result)
    if args.report:
        args.report.write_text(result)
    if any(status[n]!='passed' for n in DEPS if n not in EXTERNAL):
        return 1
    return 2 if args.require_release else 0


if __name__ == '__main__':
    sys.exit(main())
