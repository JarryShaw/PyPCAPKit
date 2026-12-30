# -*- coding: utf-8 -*-
"""#4362: every cap over a pytest run is at least twice the run's per-test timeout.

A cap that fires first kills a hung test with no dump naming it, so a step capped
under twice :file:`pyproject.toml`'s ``timeout`` passes pytest a smaller
``--timeout``. A cap is a job's ``timeout-minutes``, which each such job sets, a
step's, each a whole number of minutes, or a GNU ``timeout`` deadline over the run,
each read on a KTLO leg and on a supported one. The per-test timeout is the largest
reading of the step's script, read whole as one run and per pytest run, and must be
a number above zero; a reading of 0 from any is the timeout. Each run takes its own
``--timeout``, else a ``PYTEST_TIMEOUT`` its own prefix or the innermost ``env``
sets, else its own ``-o timeout=``, else :file:`pyproject.toml`'s, the order
pytest-timeout reads them in. What may not reach a run only raises its timeout: a
``PYTEST_TIMEOUT`` set anywhere in the script but a pytest run's prefix, and the
``--timeout`` and ``-o timeout=`` of every other command. A pytest run is a
command, split at ``&&``, ``||``, ``;`` and ``|`` outside quotes and ``$( )``, other
than a comment or an ``echo``, that holds ``-m pytest`` or whose first word past any
``NAME=value`` prefixes is ``pytest``: ``exec pytest``, ``timeout 600 pytest``, a
path to pytest and ``py.test`` are not read. A step runs pytest when its script
holds one, or a line other than a comment or an ``echo`` that reads as one, or when
it runs a script an earlier step of its job wrote with a here-document that does.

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

#: A line or a command naming pytest rather than running it: a comment, or a message.
NAMED = re.compile(r'\s*(?:#|echo\b)')
#: What separates the commands of a line outside quotes and ``$( )``: ``&&``, ``||``,
#: ``;`` or a pipe. Its first group, an escaped character, a quoted string or a
#: ``$( )`` holding one level of parentheses at most, is matched so that it stays whole.
SEPARATOR = re.compile(r"""(\\.|\$'(?:\\.|[^'\\])*'|\$\((?:[^()]|\([^()]*\))*\)"""
                       r"""|"(?:\\.|[^"\\])*"|'[^']*')|&&|\|\|?|;""")
#: A pytest run: a command holding ``-m pytest``, or whose first word past any
#: ``NAME=value`` prefixes is ``pytest``.
PYTEST = re.compile(r'-m pytest\b|^\s*(?:\w+=\S*\s+)*pytest(?=\s|$)')
#: A ``--timeout`` passed to pytest, and its value.
CLI = re.compile(r'(?<![\w-])--timeout(?:=|\s+)([^\s;&|)]+)')
#: A ``PYTEST_TIMEOUT`` a script sets, and its value.
ENV = re.compile(r'(?<![\w$])PYTEST_TIMEOUT=([^\s;&|)]+)')
#: An ``-o timeout=`` or ``--override-ini timeout=``, and its value.
INI = re.compile(r'''(?:(?<![\w-])-o|(?<![\w-])--override-ini)(?:=|\s*)['"]?timeout=([^\s;&|)'"]+)''')
#: A timeout as a script or an ``env`` writes it, a number of seconds, quoted or not.
SECONDS = re.compile(r'''(['"]?)(\d+(?:\.\d+)?)\1''')
#: A GNU ``timeout`` deadline: a literal duration, or the variable holding one.
DEADLINE = re.compile(r'--kill-after=\S+\s+(?:"?\$\{?(\w+)\}?"?|(\d+[smh]?))(?=[\s)]|$)')
#: A here-document writing a script: its path, its delimiter, then its body.
HEREDOC = re.compile(r'cat > (\S+) <<\'?(\w+)\'?\n(.*?)\n\s*\2$', re.DOTALL | re.MULTILINE)
#: The only expression a cap may be: one value on a KTLO leg, another elsewhere.
KTLO = re.compile(r"^\$\{\{ matrix\.ktlo && ('[^']*'|\d+) \|\| ('[^']*'|\d+) \}\}$")

#: The steps running pytest, by workflow, job and name, so a reader that stops finding
#: one, or a step that starts running pytest, fails here rather than passing on what it
#: was not shown.
KNOWN = {
    ('cron-vendor.yml', 'vendor-update', 'Test the regenerated tree'),
    ('experimental.yml', 'experimental', 'Run unit tests'),
    ('experimental.yml', 'macos', 'Run unit tests'),
    ('experimental.yml', 'windows', 'Run unit tests'),
    ('unit-tests.yml', 'engine-tests', 'Run the KTLO cells (non-blocking)'),
    ('unit-tests.yml', 'engine-tests', 'Run the supported cells'),
    ('unit-tests.yml', 'gate', 'Run full test suite'),
    ('unit-tests.yml', 'integration', 'Run full test suite'),
    ('unit-tests.yml', 'integration-ktlo', 'Run full test suite'),
    ('unit-tests.yml', 'project-tests', 'Run the project pins'),
    ('unit-tests.yml', 'pypcap-parity', 'Run full test suite'),
    ('unit-tests.yml', 'pypcap-parity-ktlo', 'Run full test suite'),
    ('unit-tests.yml', 'test', 'Run unit tests'),
    ('unit-tests.yml', 'test-ktlo', 'Run unit tests'),
    ('unit-tests.yml', 'test-latest-tier', 'Run unit tests'),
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


def timeout_seconds(value: 'Any') -> 'float':
    """``value``, a timeout as a script or an ``env`` gives it, in seconds; anything else raises."""
    match = SECONDS.fullmatch(str(value))
    if isinstance(value, bool) or match is None:
        raise ValueError(f'cannot read the timeout {value!r}')
    return float(match.group(2))


def commands(script: 'str') -> 'list[str]':
    """Each command of ``script``, less :data:`NAMED`'s.

    The comment lines go first, so a comment ending in a backslash continues
    nothing, then each line ending in a backslash is joined to the next, then each
    line is split at :data:`SEPARATOR` outside quotes and ``$( )``.

    """
    kept = '\n'.join(line for line in script.splitlines() if not line.lstrip().startswith('#'))
    lines = kept.replace('\\\n', ' ').splitlines()
    return [command for line in lines for command in SEPARATOR.sub(lambda match: match[1] or '\n', line).split('\n')
            if not NAMED.match(command)]


def unnamed(script: 'str') -> 'list[str]':
    """Each line of ``script`` not matching :data:`NAMED`."""
    return [line for line in script.splitlines() if not NAMED.match(line)]


def pytest_steps(workflow: 'dict[str, Any]') -> 'Iterator[tuple[str, dict[str, Any], dict[str, Any], str]]':
    """``(job id, job, step, script)`` for each step running pytest, ``script`` what it runs.

    A step runs pytest where one of its script's :func:`commands`, or one of its
    :func:`unnamed` lines, does.

    """
    for job_id, job in (workflow.get('jobs') or {}).items():
        written: 'dict[str, str]' = {}
        for step in job.get('steps') or []:
            run = step.get('run') or ''
            for path, _, body in HEREDOC.findall(run):
                written[path] = body
            own = HEREDOC.sub('', run)
            script = own + ''.join(f'\n{body}' for path, body in written.items() if path in own)
            if any(PYTEST.search(command) for command in commands(script) + unnamed(script)):
                yield job_id, job, step, script


def caps(job: 'dict[str, Any]', step: 'dict[str, Any]', script: 'str', ktlo: 'bool') -> 'list[int]':
    """Every cap in seconds over ``step``'s pytest run on a KTLO leg or a supported one.

    A ``timeout-minutes`` that is not a whole number of minutes raises :exc:`ValueError`.

    """
    found = []
    for owner in (job, step):
        if 'timeout-minutes' in owner:
            minutes = variant(owner['timeout-minutes'], ktlo)
            if isinstance(minutes, bool) or not isinstance(minutes, int):
                raise ValueError(f'the cap {minutes!r} is not a whole number of minutes')
            found.append(minutes * 60)
    env = step.get('env') or {}
    for name, literal in DEADLINE.findall(script):
        duration = literal or variant(env.get(name, ''), ktlo)
        if duration:
            found.append(seconds(str(duration)))
    return found


def per_test(workflow: 'dict[str, Any]', job: 'dict[str, Any]', step: 'dict[str, Any]', script: 'str',
             default: 'float', ktlo: 'bool') -> 'float':
    """The per-test timeout ``step``'s ``script`` runs pytest under, in seconds.

    That is the largest of the whole-script reading and each run's. Read whole, as
    one run, its :func:`unnamed` lines give their largest ``--timeout``, else the
    largest ``PYTEST_TIMEOUT`` they or the innermost ``env`` set, else the largest
    ``-o timeout=``, else ``default``. A run, one of its :func:`commands` running
    pytest, reads its own in the same order, a ``PYTEST_TIMEOUT`` its prefix sets
    before the ``env``'s. What may not reach a run only raises its timeout, so it
    takes the largest of its readings with and without them: a ``PYTEST_TIMEOUT``
    another command sets, read in place of the ``env``'s, and the ``--timeout`` and
    ``-o timeout=`` of every command not running pytest, which ``"$@"``, ``"${@}"``,
    ``$*``, an array, a variable or ``PYTEST_ADDOPTS`` may pass. A reading of 0 or
    less, which bounds nothing, from the whole script or any run, is the timeout
    instead. A value it cannot read raises :exc:`ValueError`.

    """
    found = commands(script)
    runs = [command for command in found if PYTEST.search(command)]
    others = [command for command in found if not PYTEST.search(command)]
    exported = [value for command in others for value in ENV.findall(command)]
    env = [variant(owner['env']['PYTEST_TIMEOUT'], ktlo) for owner in (step, job, workflow)
           if isinstance(owner.get('env'), dict) and 'PYTEST_TIMEOUT' in owner['env']][:1]

    def largest(*readings: 'list[Any]') -> 'float':
        for values in readings:
            if values:
                return max(timeout_seconds(value) for value in values)
        return default

    def reading(run: 'str', script_env: 'bool', other_options: 'bool') -> 'float':
        cli, ini = CLI.findall(run), INI.findall(run)
        if other_options:
            cli += [value for command in others for value in CLI.findall(command)]
            ini += [value for command in others for value in INI.findall(command)]
        return largest(cli, ENV.findall(run) or (exported if script_env else []) or env, ini)

    whole = '\n'.join(unnamed(script))
    timeouts = [largest(CLI.findall(whole), ENV.findall(whole) + env, INI.findall(whole)), *(
        reading(run, script_env, other_options) for run in runs
        for script_env in (False, True) for other_options in (False, True))]
    return min(timeouts) if min(timeouts) <= 0 else max(timeouts)


def short_caps(workflow: 'dict[str, Any]', name: 'str', default: 'float') -> 'list[str]':
    """Each cap over a pytest step of ``workflow`` that is under twice its timeout, or that it cannot read."""
    found = []
    for job_id, job, step, script in pytest_steps(workflow):
        where = f'{name} {job_id} {step.get("name")!r}'
        if 'timeout-minutes' not in job:
            found.append(f'{where}: the job sets no timeout-minutes, so its cap is six hours')
        legs = {}
        for leg, ktlo in (('KTLO', True), ('supported', False)):
            try:
                legs[leg] = (per_test(workflow, job, step, script, default, ktlo), caps(job, step, script, ktlo))
            except ValueError as error:
                found.append(f'{where}, {leg} leg: {error}')
        if legs.get('KTLO') == legs.get('supported') and 'KTLO' in legs:
            legs = {'every': legs['KTLO']}
        for leg, (timeout, found_caps) in legs.items():
            if timeout <= 0:
                found.append(f'{where}, {leg} leg: a timeout of {timeout:g}s bounds nothing')
            found.extend(f'{where}, {leg} leg: {cap}s cap, {timeout:g}s per test'
                         for cap in found_caps if cap < 2 * timeout)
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
        self.assertEqual(found, KNOWN, 'a step running pytest is new or gone, or the reader stops finding one')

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
            ('a bare pytest', workflow(45, 10, 'pytest tests'), True),
            ('pytest under coverage run', workflow(45, 10, 'python -m coverage run -m pytest'), True),
            ('--timeout=901 on its own set -- line',
             workflow(45, 30, 'set -- tests --timeout=901\npython -m pytest "$@"'), True),
            ('-o timeout=901', workflow(45, 30, 'python -m pytest -o timeout=901'), True),
            ('--override-ini=timeout=901', workflow(45, 30, 'python -m pytest --override-ini=timeout=901'), True),
            ('PYTEST_TIMEOUT=901 in the script', workflow(45, 30, 'PYTEST_TIMEOUT=901 python -m pytest'), True),
            ('PYTEST_TIMEOUT 901 in the step env', workflow(45, 30, 'python -m pytest', {'PYTEST_TIMEOUT': '901'}),
             True),
            ('PYTEST_TIMEOUT 901 in the job env', {'jobs': {'job': {
                'timeout-minutes': 30, 'env': {'PYTEST_TIMEOUT': 901}, 'steps': [{'run': 'python -m pytest'}]}}}, True),
            ('PYTEST_TIMEOUT 901 in the workflow env', {'env': {'PYTEST_TIMEOUT': 901}, 'jobs': {'job': {
                'timeout-minutes': 30, 'steps': [{'run': 'python -m pytest'}]}}}, True),
            ('a --timeout over a longer PYTEST_TIMEOUT',
             workflow(45, 10, 'python -m pytest --timeout 300', {'PYTEST_TIMEOUT': '901'}), False),
            ('a PYTEST_TIMEOUT over a longer -o timeout=',
             workflow(45, 10, 'python -m pytest -o timeout=901', {'PYTEST_TIMEOUT': '300'}), False),
            ('the longer of two --timeout runs',
             workflow(45, 10, 'python -m pytest --timeout 150 || python -m pytest --timeout 301'), True),
            ('a step PYTEST_TIMEOUT over a shorter job one', {'jobs': {'job': {
                'timeout-minutes': 30, 'env': {'PYTEST_TIMEOUT': 300},
                'steps': [{'run': 'python -m pytest', 'env': {'PYTEST_TIMEOUT': 901}}]}}}, True),
            ('a --timeout read whole, not its leading digits',
             workflow(45, 45, 'python -m pytest --timeout 9e2'), True),
            ('a --timeout in a comment or an echo', workflow(
                45, 30, '# a; python -m pytest --timeout 901\necho "python -m pytest --timeout 901"; python -m pytest'),
             False),
            ('another variable ending in PYTEST_TIMEOUT', workflow(45, 30, 'MY_PYTEST_TIMEOUT=901 python -m pytest'),
             False),
            ('a fractional --timeout', workflow(45, 10, 'python -m pytest --timeout 1.5'), False),
            ('two runs, one bare', workflow(45, 10, 'python -m pytest --timeout 150\npython -m pytest'), True),
            ('two runs on one line, one bare', workflow(45, 10, 'python -m pytest --timeout 150 || python -m pytest'),
             True),
            ('PYTEST_TIMEOUT exported for every run', workflow(45, 30, 'export PYTEST_TIMEOUT=901\npython -m pytest'),
             True),
            ('a --timeout in only one branch', workflow(
                45, 10, 'if [ -n "$X" ]; then\n  python -m pytest --timeout 150\nelse\n  python -m pytest\nfi'), True),
            ('a PYTEST_TIMEOUT prefix on one run only',
             workflow(45, 10, 'PYTEST_TIMEOUT=300 python -m pytest tests/a\npython -m pytest tests/b'), True),
            ('a set -- --timeout on only one path', workflow(
                45, 10, 'if [ -n "$X" ]; then set -- --timeout 150; else set -- -q; fi\npython -m pytest "$@"'), True),
            ('a set -- --timeout on every path', workflow(
                45, 10, 'if [ -n "$X" ]; then set -- --timeout 150; else set -- --timeout 300; fi\n'
                'python -m pytest "$@"'), True),
            ('a set -- --timeout in an if with no else',
             workflow(45, 10, 'if [ -n "$X" ]; then set -- --timeout 150; fi\npython -m pytest "$@"'), True),
            ('a conditional set -- "$@" append', workflow(
                45, 10, 'set -- -q\nif [ -n "$X" ]; then set -- "$@" --timeout 150; fi\npython -m pytest "$@"'), True),
            ('an && set -- "$@" append',
             workflow(45, 10, 'set -- -q\n[ -n "$X" ] && set -- "$@" --timeout 150\npython -m pytest "$@"'), True),
            ('a set -- in a case arm',
             workflow(45, 10, 'set -- --timeout 150\ncase "$X" in a) set -- -q ;; esac\npython -m pytest "$@"'), True),
            ('a conditional export',
             workflow(45, 10, 'if [ -n "$X" ]; then export PYTEST_TIMEOUT=150; fi\npython -m pytest'), True),
            ('a PYTEST_TIMEOUT prefix on another command',
             workflow(45, 10, 'PYTEST_TIMEOUT=150 python util/a.py\npython -m pytest'), True),
            ('a longer PYTEST_TIMEOUT prefix on another command',
             workflow(45, 30, 'PYTEST_TIMEOUT=901 python util/a.py\npython -m pytest'), True),
            *((f'a longer PYTEST_TIMEOUT in {form!r}', workflow(45, 30, f'{form}\npython -m pytest'), True)
              for form in ('export PYTEST_TIMEOUT=901  # long', 'export A="b c" PYTEST_TIMEOUT=901',
                           '{ export PYTEST_TIMEOUT=901; }', 'declare -x PYTEST_TIMEOUT=901',
                           'PYTEST_TIMEOUT=901 "$@"')),
            ('a PYTEST_TIMEOUT prefix on a run reaches no other run', workflow(
                45, 10, 'PYTEST_TIMEOUT=901 python -m pytest --timeout 300 a\npython -m pytest -o timeout=300 b'),
             False),
            ('a comment ending in a backslash',
             workflow(45, 10, '# note \\\npython -m pytest\npython -m pytest --timeout 150'), True),
            ('a --timeout after a quoted ;', workflow(45, 30, 'python -m pytest -k "a;b" --timeout 901'), True),
            ('a --timeout after a quoted ||', workflow(45, 30, 'python -m pytest -k "a || b" --timeout 901'), True),
            ('a --timeout after a quoted |', workflow(45, 30, "python -m pytest -k 'a | b' --timeout 901"), True),
            ('an escaped quote opening no string', workflow(45, 30, "echo it\\'s; pytest --timeout 901 -k 'a'"), True),
            ('a --timeout after a || in a substitution',
             workflow(45, 30, 'pytest $(ls a || true) --timeout 901'), True),
            ('a set -- --timeout for a "${@}" run',
             workflow(45, 30, 'set -- --timeout 901\npython -m pytest "${@}"'), True),
            ('a set -- --timeout for a $* run', workflow(45, 30, 'set -- --timeout 901\npython -m pytest $*'), True),
            ('a --timeout in an array a run expands',
             workflow(45, 30, 'args=(--timeout 901)\npython -m pytest "${args[@]}"'), True),
            ('a --timeout in a variable a run expands',
             workflow(45, 30, 'ARGS="--timeout 901"\npython -m pytest $ARGS'), True),
            ('a --timeout in PYTEST_ADDOPTS',
             workflow(45, 30, 'export PYTEST_ADDOPTS="--timeout=901"\npython -m pytest'), True),
            ('a --timeout from an echo in a substitution, after python -m pytest',
             workflow(45, 30, 'python -m pytest $(true; echo --timeout 901)'), True),
            ('a --timeout from an echo in a substitution', workflow(45, 30, 'pytest $(true; echo --timeout 901)'),
             True),
            ('a --timeout an echo after && writes for a run',
             workflow(45, 30, 'true && echo --timeout 901 >> f; python -m pytest $(cat f)'), True),
            ('a run echoed from a substitution', workflow(45, 30, 'true; echo $(python -m pytest --timeout 901)'),
             True),
            ('a run after an echo ending in an escaped backslash',
             workflow(45, 30, 'echo C:\\\\\npython -m pytest --timeout 901'), True),
            ('a --timeout 0 on one run of two', workflow(45, 30, 'python -m pytest --timeout 0 a\npython -m pytest b'),
             True),
            ('PYTEST_TIMEOUT=0 exported for a bare run', workflow(45, 30, 'export PYTEST_TIMEOUT=0\npython -m pytest'),
             True),
            ('a PYTEST_TIMEOUT=0 prefix on one run beside a --timeout 60 on another',
             workflow(45, 30, 'PYTEST_TIMEOUT=0 python -m pytest a\npython -m pytest --timeout 60 b'), True),
            ('an echo quoting a ; and a run', workflow(45, 10, 'echo "next; python -m pytest"'), False),
            ('no job cap', {'jobs': {'job': {'steps': [{'timeout-minutes': 30, 'run': 'python -m pytest'}]}}}, True),
            ('a cap that is not a whole number', workflow(45, '30', 'python -m pytest'), True),
            ('a --timeout of 0', workflow(45, 45, 'python -m pytest --timeout 0'), True),
            ('a --timeout of a variable', workflow(45, 45, 'python -m pytest --timeout "$T"'), True),
        )
        for label, document, refused in rows:
            with self.subTest(label):
                self.assertEqual(bool(short_caps(document, 'w.yml', 900)), refused)

    def test_an_unread_expression_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            variant('${{ matrix.cap }}', True)


if __name__ == '__main__':
    unittest.main()
