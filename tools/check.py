"""Run one offline test group with an isolated environment and loopback-only networking."""
import argparse
import ipaddress
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
for name in list(os.environ):
    if name.startswith(('VC_', 'VEDAX_', 'AGNO_', 'OPENAI_')) or name.lower().endswith('_proxy'):
        del os.environ[name]
os.environ.update(DO_NOT_TRACK='1', AGNO_TELEMETRY='false', PYTHON_DOTENV_DISABLED='1')
counts = {'local': 0, 'denied': 0}


def guard(event, args):
    if event not in ('socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname',
                     'socket.gethostbyaddr', 'socket.bind', 'socket.sendto'):
        return
    host = args[0] if event.startswith('socket.get') else args[1][0]
    if isinstance(host, bytes):
        host = host.decode()
    try:
        ok = host == 'localhost' or ipaddress.ip_address(host).is_loopback
    except (TypeError, ValueError):
        ok = False
    if not ok:
        counts['denied'] += 1
        raise PermissionError('Loopback hosts only')
    counts['local'] += 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--agent', action='store_true', help='Only run optional Agent integration tests')
    parser.add_argument('--case', help='Run a specific unittest module, class or method')
    opts = parser.parse_args()
    sys.addaudithook(guard)
    loader = unittest.defaultTestLoader
    if opts.case or opts.agent:
        suite = loader.loadTestsFromName(opts.case or 'agent_acceptance')
    else:
        suite = loader.discover(str(ROOT / 'tests'), 'test_*.py')
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print('Network events', counts, flush=True)
    sys.exit(int(not result.wasSuccessful() or not result.testsRun or bool(result.skipped) or counts['denied'] > 0))
