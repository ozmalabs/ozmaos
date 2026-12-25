"""Validate dependencies from draw.io and run local evidence, never grant access."""
from argparse import ArgumentParser
from graphlib import TopologicalSorter
from pathlib import Path
from subprocess import run
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
APP = HERE.parents[1] / 'mesh-vault'
EXPECTED = {'V0': set(), 'V1': {'V0'}, 'V2': {'V1'}, 'V3': {'V1'}, 'V4': {'V2','V3'},
            'V5': {'V4'}, 'V6': {'V4','V5'}, 'V7': {'V5','V6'}}


def schedule(path):
    cells = ET.parse(path).findall('.//mxCell')
    ids = [c.attrib['id'] for c in cells]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate cell')
    deps = {c.get('id'):set() for c in cells if c.get('vertex') == '1' and c.get('id') not in ('frame','title','legend')}
    for edge in (c for c in cells if c.get('edge') == '1'):
        a,b = edge.get('source'),edge.get('target')
        if a not in deps or b not in deps or a in deps[b]:
            raise ValueError('unknown or duplicate edge')
        deps[b].add(a)
    graph = TopologicalSorter(deps)
    graph.prepare()
    if deps != EXPECTED:
        raise ValueError('missing or extra dependency')
    while graph.is_active():
        stage = sorted(graph.get_ready())
        yield stage
        graph.done(*stage)


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path)
    parser.add_argument('--controller', type=Path)
    parser.add_argument('--plan-only', action='store_true')
    args=parser.parse_args()
    stages=list(schedule(HERE/'plan.drawio'))
    print(' → '.join(' + '.join(s) for s in stages),flush=True)
    if args.plan_only:
        return
    if not args.sdk or not args.controller:
        parser.error('full checks require --sdk and --controller checkout paths')
    controller=args.controller.resolve()/'mesh-vault-policy'
    transport=controller.parent/'mesh-vault-transport'
    if not sys.platform.startswith('linux'):
        parser.error('full checks require Linux')
    run([sys.executable,'-B',HERE/'test_plan.py'],check=True)
    run([sys.executable,'-B',HERE/'verify_sdk.py',args.sdk.resolve()],check=True)
    with tempfile.TemporaryDirectory() as tmp:
        binary=Path(tmp)/'model'
        run(['rustc','--edition=2021','-Dwarnings','--test',HERE/'model.rs','-o',binary],check=True)
        run([binary],check=True)
    for source in (APP,controller,transport,APP/'host',APP/'consent',APP/'webkit',APP/'service'):
        for cmd in [['fmt','--all','--check'],['clippy','--offline','--locked','--all-targets','--no-deps','--','-D','warnings']]:
            run(['cargo',*cmd],cwd=source,check=True)
    tests = {'V1':['--test','wire','--','--include-ignored'], 'V2':['--test','native','--test','backup','--test','rotation','--test','inventory'],
             'V3':['--test','broker','--test','routing'], 'V4':['--test','local'], 'V5':['--test','simulation'],
             'V6':['--lib'], 'V7':['--doc']}
    for stage in stages[1:]:
        for node in stage:
            print(node,'prototype check',flush=True)
            run(['cargo','test','--offline','--locked',*tests[node]],
                cwd=controller if node in ('V5','V7') else APP,check=True)
            if node=='V4':
                run(['cargo','run','--offline','--locked','--example','local_demo'],cwd=APP,check=True)
                run(['cargo','test','--offline','--locked'],cwd=APP/'host',check=True)
                run(['cargo','test','--offline','--locked'],cwd=APP/'service',check=True)
                run([sys.executable,'-B','verify_stage.py'],cwd=APP/'service',check=True)
                run(['sh','verify.sh'],cwd=APP/'deployment',check=True)
            elif node=='V5':
                run(['cargo','test','--offline','--locked'],cwd=transport,check=True)
                run([sys.executable,'-B','join/verify.py',controller.parent],cwd=APP,check=True)
            elif node=='V6':
                run(['cargo','test','--offline','--locked'],cwd=APP/'webkit',check=True)
                run(['sh','run.sh'],cwd=APP/'webkit',check=True)
                browser=APP.parent/'apps/ozma-browser'
                for profile in ('vault-trial','vault-service-trial'):
                    run(['cargo','test','--locked','--offline','--features',profile,'--','--test-threads=1'],cwd=browser,check=True)
                run(['sh','browser.sh'],cwd=APP/'webkit',check=True)
                run(['sh','browser.sh','service'],cwd=APP/'webkit',check=True)
                run(['sh','browser.sh','session'],cwd=APP/'webkit',check=True)
                run(['sh','verify.sh'],cwd=APP/'consent',check=True)
                run([sys.executable,'-B','keychain/linux.py'],cwd=APP,check=True)
            elif node=='V7':
                recovery=['--lib']
                for suite in sorted((controller/'tests').glob('*.rs')):
                    if suite.stem!='simulation':
                        recovery.extend(['--test',suite.stem])
                run(['cargo','test','--offline','--locked',*recovery],cwd=controller,check=True)
    print('Local prototype checks passed. V2–V7 release gates remain open.')


if __name__=='__main__':
    main()
