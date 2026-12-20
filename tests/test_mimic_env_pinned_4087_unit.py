# -*- coding: utf-8 -*-
"""A ``PCAPKIT_MIMIC`` set where the suite runs reaches no test that does not pin an engine (#4087).

:mod:`tests` drops the variable before either runner imports :mod:`pcapkit`. Each runner
runs :data:`MODULE`, whose tests assert the RFC's refusals that Scapy does not make, in a
child process under ``PCAPKIT_MIMIC=scapy``, and every test passes.

"""
from __future__ import annotations

import os
import re
import subprocess  # nosec: B404
import sys
import unittest

from tests._support import scale_timeout
from tests._tiers import ROOT

#: A module that fails under ``PCAPKIT_MIMIC=scapy`` once the variable reaches it.
MODULE = 'tests/protocols/internet/test_ipv6_route_source_route_3238_unit.py'

#: :file:`util/run_unittest_leg.py` on :data:`MODULE` alone; the root-level modules
#: every leg appends are left out, as they test nothing here.
LEG = '''
import importlib.util, sys
from unittest import mock
spec = importlib.util.spec_from_file_location('run_unittest_leg', sys.argv[1])
leg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(leg)
name = sys.argv[2]
with mock.patch.object(leg, 'cell_root_modules', return_value=()):
    sys.exit(leg.main(['protocols/internet', '--from', name, '--before', name + '~']))
'''


def run(*args: 'str') -> 'subprocess.CompletedProcess[str]':
    """Run :data:`sys.executable` with ``args`` under ``PCAPKIT_MIMIC=scapy``."""
    # The rest of the environment is kept: a nested pytest reads the tier guard's hold from it.
    environ = dict(os.environ, PCAPKIT_MIMIC='scapy')
    environ.pop('PYTHONSAFEPATH', None)
    environ['PYTHONPATH'] = os.pathsep.join(filter(None, [str(ROOT), environ.get('PYTHONPATH')]))
    return subprocess.run([sys.executable, *args], cwd=str(ROOT), env=environ,  # nosec: B603
                          capture_output=True, text=True, timeout=scale_timeout(120), check=False)


class MimicEnvironmentTests(unittest.TestCase):
    """:data:`MODULE` passes under ``PCAPKIT_MIMIC=scapy``, under each runner."""

    def test_pytest(self) -> None:
        result = run('-m', 'pytest', '-q', '-p', 'no:cacheprovider', MODULE)
        summary = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ''
        self.assertRegex(summary, r'^\d+ passed\b', result.stdout[-4000:] + result.stderr[-2000:])
        self.assertNotRegex(summary, r'\b(failed|errors?)\b')

    def test_unittest_leg(self) -> None:
        result = run('-c', LEG, str(ROOT / 'util' / 'run_unittest_leg.py'), MODULE.rsplit('/', 1)[1])
        self.assertRegex(result.stderr, re.compile(r'^OK\b', re.M), result.stderr[-4000:])
        tally = re.search(r'\b(\d+) test\(s\), 0 failure\(s\), 0 error\(s\)', result.stdout)
        if tally is None:
            self.fail(result.stdout[-2000:])
        # Exactly MODULE's tests: a leg that let other modules in would also pass on theirs.
        dotted = MODULE.rsplit('.', 1)[0].replace('/', '.')
        expected = unittest.defaultTestLoader.loadTestsFromName(dotted).countTestCases()
        self.assertEqual(int(tally.group(1)), expected)
