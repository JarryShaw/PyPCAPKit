# -*- coding: utf-8 -*-
"""#4362: every cap over a pytest run is at least twice the run's per-test timeout.

A cap that fires first kills a hung test with no dump naming it, so a step capped
under twice :file:`pyproject.toml`'s ``timeout`` passes pytest a smaller
``--timeout``. A cap is a job's or a step's ``timeout-minutes``, or a GNU
``timeout`` deadline over the run, each read on a KTLO leg and on a supported one.
A step runs pytest when its script does, or when it runs a script an earlier step
of its job wrote with a here-document that does.

"""

from __future__ import annotations

import pathlib
import re
import unittest
from typing import TYPE_CHECKING

from tests import _workflows

try:
    import tomllib
except ImportError:  # Python 3.10 and older
    tomllib = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): reads the workflow files, a question about the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A line that runs pytest, rather than naming it in a comment or a message.
PYTEST = re.compile(r'^(?!\s*(?:#|echo\b)).*-m pytest\b', re.MULTILINE)
#: A ``--timeout`` passed to pytest, in seconds.
TIMEOUT = re.compile(r'--timeout[= ](\d+)\b')
#: A GNU ``timeout`` deadline: a literal duration, or the variable holding one.
DEADLINE = re.compile(r'--kill-after=\S+\s+(?:"?\$\{?(\w+)\}?"?|(\d+[smh]?))(?=[\s)]|$)')
#: A here-document writing a script: its path, its delimiter, then its body.
HEREDOC = re.compile(r'cat > (\S+) <<\'?(\w+)\'?\n(.*?)\n\s*\2$', re.DOTALL | re.MULTILINE)
#: The only expression a cap may be: one value on a KTLO leg, another elsewhere.
KTLO = re.compile(r"^\$\{\{ matrix\.ktlo && ('[^']*'|\d+) \|\| ('[^']*'|\d+) \}\}$")

#: The steps this reads, by workflow, job and name, so a reader that stops finding
#: one fails here rather than passing on nothing.
KNOWN = {
    ('unit-tests.yml', 'project-tests', 'Run the project pins'),
    ('unit-tests.yml', 'integration', 'Run full test suite'),
    ('unit-tests.yml', 'pypcap-parity', 'Run full test suite'),
    ('unit-tests.yml', 'test', 'Run unit tests'),
    ('unit-tests.yml', 'engine-tests', 'Run the KTLO cells (non-blocking)'),
    ('unit-tests.yml', 'engine-tests', 'Run the supported cells'),
}


def default_timeout() -> 'int':
    """``timeout`` under :file:`pyproject.toml`'s ``[tool.pytest.ini_options]``."""
    with open(ROOT / 'pyproject.toml', 'rb') as file:
        return tomllib.load(file)['tool']['pytest']['ini_options']['timeout']


def variant(value: 'Any', ktlo: 'bool') -> 'Any':
    """``value`` on a KTLO leg or a supported one; an expression it cannot read raises."""
    if not isinstance(value, str) or '${{' not in value:
        return value
    match = KTLO.match(value.strip())
    if match is None:
        raise ValueError(f'cannot read {value!r}')
    chosen = match.group(1 if ktlo else 2)
    return chosen.strip("'") if chosen.startswith("'") else int(chosen)


def seconds(duration: 'str') -> 'int':
    """A GNU ``timeout`` duration in seconds."""
    unit = {'s': 1, 'm': 60, 'h': 3600}.get(duration[-1], 1)
    return int(duration.rstrip('smh')) * unit


def pytest_steps(workflow: 'dict[str, Any]') -> 'Iterator[tuple[str, dict[str, Any], dict[str, Any], str]]':
    """``(job id, job, step, script)`` for each step running pytest, ``script`` what it runs."""
    for job_id, job in (workflow.get('jobs') or {}).items():
        written: 'dict[str, str]' = {}
        for step in job.get('steps') or []:
            run = step.get('run') or ''
            for path, _, body in HEREDOC.findall(run):
                written[path] = body
            own = HEREDOC.sub('', run)
            script = own + ''.join(f'\n{body}' for path, body in written.items() if path in own)
            if PYTEST.search(script):
                yield job_id, job, step, script


def caps(job: 'dict[str, Any]', step: 'dict[str, Any]', script: 'str', ktlo: 'bool') -> 'list[int]':
    """Every cap in seconds over ``step``'s pytest run on a KTLO leg or a supported one."""
    found = [int(variant(owner['timeout-minutes'], ktlo)) * 60 for owner in (job, step)
             if 'timeout-minutes' in owner]
    env = step.get('env') or {}
    for name, literal in DEADLINE.findall(script):
        duration = literal or variant(env.get(name, ''), ktlo)
        if duration:
            found.append(seconds(str(duration)))
    return found


def per_test(script: 'str', default: 'int') -> 'int':
    """The longest per-test timeout any pytest line of ``script`` runs under."""
    lines = [line for line in script.splitlines() if PYTEST.match(line)]
    return max(int(match.group(1)) if (match := TIMEOUT.search(line)) else default for line in lines)


def short_caps(workflow: 'dict[str, Any]', name: 'str', default: 'int') -> 'list[str]':
    """What :meth:`TestTheCaps.test_every_cap_is_twice_its_timeout` refuses in ``workflow``."""
    found = []
    for job_id, job, step, script in pytest_steps(workflow):
        timeout = per_test(script, default)
        legs = {'KTLO': caps(job, step, script, True), 'supported': caps(job, step, script, False)}
        if legs['KTLO'] == legs['supported']:
            legs = {'every': legs['KTLO']}
        found.extend(f'{name} {job_id} {step.get("name")!r}, {leg} leg: {cap}s cap, {timeout}s per test'
                     for leg, found_caps in legs.items() for cap in found_caps if cap < 2 * timeout)
    return found


@unittest.skipIf(tomllib is None, 'tomllib needs Python 3.11+')
class TestTheCaps(unittest.TestCase):
    """Each capped pytest run leaves a hung test time to fail by name."""

    def test_every_cap_is_twice_its_timeout(self) -> None:
        default = default_timeout()
        for path in sorted(_workflows.WORKFLOWS.glob('*.yml')):
            with self.subTest(workflow=path.name):
                self.assertEqual(short_caps(_workflows.load(path.name), path.name, default), [])

    def test_the_reader_finds_the_capped_steps(self) -> None:
        found = {(path.name, job_id, step.get('name'))
                 for path in sorted(_workflows.WORKFLOWS.glob('*.yml'))
                 for job_id, _, step, _ in pytest_steps(_workflows.load(path.name))}
        self.assertLessEqual(KNOWN, found)

    def test_a_short_cap_is_refused(self) -> None:
        def workflow(job_cap: 'Any', step_cap: 'Any', run: 'str', env: 'Optional[dict[str, str]]' = None) -> 'Any':
            step = {'name': 'Run', 'timeout-minutes': step_cap, 'run': run, 'env': env or {}}
            return {'jobs': {'job': {'timeout-minutes': job_cap, 'steps': [step]}}}

        rows = (
            ('a short step cap', workflow(45, 10, 'python -m pytest -q'), True),
            ('a short job cap', workflow(20, 45, 'python -m pytest -q'), True),
            ('a short KTLO cap', workflow(45, '${{ matrix.ktlo && 25 || 45 }}', 'python -m pytest'), True),
            ('a short deadline', workflow(45, 45, '"$t" --kill-after=1m 5m python -m pytest'), True),
            ('a short deadline variable', workflow(
                45, 45, 'deadline=("$t" --signal=INT --kill-after=2m "$KTLO_TIMEOUT")\npython -m pytest',
                {'KTLO_TIMEOUT': "${{ matrix.ktlo && '20m' || '' }}"}), True),
            ('a fitting --timeout', workflow(45, 10, 'python -m pytest --timeout 300'), False),
            ('a --timeout too long', workflow(45, 10, 'python -m pytest --timeout=301'), True),
            ('a comment naming pytest', workflow(45, 1, '# python -m pytest\necho "python -m pytest"'), False),
            ('a written script', {'jobs': {'job': {'timeout-minutes': 45, 'steps': [
                {'run': "cat > \"$R/cell.sh\" <<'CELL'\npython -m pytest\nCELL"},
                {'timeout-minutes': 10, 'run': 'bash "$R/cell.sh"'}]}}}, True),
        )
        for label, document, refused in rows:
            with self.subTest(label):
                self.assertEqual(bool(short_caps(document, 'w.yml', 900)), refused)

    def test_an_unread_expression_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            variant('${{ matrix.cap }}', True)


if __name__ == '__main__':
    unittest.main()
