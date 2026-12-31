"""Offline server package. Only explicitly named source files are eligible."""
import argparse
import ast
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = """
app community_config community_identity community_monitor community_summary community_transport
vedax_agent vedax_agent_api vedax_agent_model vedax_agent_tools vedax_alerts vedax_api_utils
vedax_capabilities vedax_capabilities_api vedax_knowledge vedax_llm vedax_maintenance vedax_mcp_auth
vedax_notify vedax_ops_decision vedax_ops_exposure vedax_ops_findings vedax_ops_tracker vedax_redact
vedax_security vedax_security_api vedax_sqlite vedax_state
""".split()
WEB = 'index.html app.js shared.js ops.mjs parts.js style.css trace54.js'.split()
EXTRAS = """.env.example LICENSE README.md SECURITY.md CONTRIBUTING.md THIRD_PARTY_NOTICES.md
docs/DEPLOYMENT.md docs/ARCHITECTURE.md docs/OPERATIONS.md examples/report.json
requirements-agent.txt requirements-agent-win.lock""".split()


def load(name):
    p = ROOT / name
    if p.is_symlink() or p.resolve() != p or not p.is_file():
        raise ValueError('Missing file or link in package: ' + name)
    return p.read_bytes()


def verify():
    for f in MODULES:
        source = load(f+'.py')
        compile(source, f+'.py', 'exec')
        for n in ast.walk(ast.parse(source)):
            names = ([n.module or ''] if isinstance(n, ast.ImportFrom) else
                     [a.name for a in n.names] if isinstance(n, ast.Import) else [])
            for name in names:
                if name.startswith(('vedax_', 'community_')) and name not in MODULES:
                    raise ValueError('Unresolved module ' + name)
    scripts = [f for f in WEB if f.endswith(('.js','.mjs'))]
    for name in scripts:
        src = load('web/'+name).decode()
        for spec in re.findall(r"""from\s+['"]([^'"]+)['"]""", src):
            if not spec.startswith('./') or spec[2:] not in scripts:
                raise ValueError('Unexpected import in '+name)
        subprocess.run(['node', '--check', 'web/'+name], cwd=ROOT, check=True)
    subprocess.run(['node', 'tests/web.mjs'], cwd=ROOT, check=True)
    print('Compiled', len(MODULES), 'Python modules and checked', len(scripts), 'ES modules')


def build():
    verify()
    target = ROOT / 'build'
    if target.is_symlink() or target.resolve().parent != ROOT:
        raise ValueError('Unsafe output directory')
    target.mkdir(exist_ok=True)
    out = target / 'community.zip'
    names = [x+'.py' for x in MODULES] + ['web/'+x for x in WEB] + EXTRAS
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        archive = Path(tmp) / 'app.zip'
        with zipfile.ZipFile(archive, 'x') as z:
            for name in sorted(names):
                item = zipfile.ZipInfo(name)
                item.create_system = 3
                item.external_attr = 0o100644 << 16
                z.writestr(item, load(name), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        with zipfile.ZipFile(archive) as z:
            if z.testzip() or z.namelist() != sorted(names):
                raise ValueError('Invalid archive')
        os.replace(archive, out)
    print(out.name, len(names), 'files', hashlib.sha256(out.read_bytes()).hexdigest())


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('--android', action='store_true')
    opts = args.parse_args()
    build()
    if opts.android:
        subprocess.run([sys.executable, '-I', '-B', '-S', 'android/build.py'], cwd=ROOT, check=True)
