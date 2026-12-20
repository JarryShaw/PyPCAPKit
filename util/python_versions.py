# -*- coding: utf-8 -*-
"""The Python version tiers in :file:`.github/python-versions.toml`, as the workflows read them (#1660).

Every workflow matrix that runs Python legs, and the version of every job that
runs on one interpreter, comes from that file through this script. A workflow
runs it with the runner's own ``python3``, before any setup-python step, as
``python3 util/python_versions.py --github-output``, which appends one step
output per name below to ``$GITHUB_OUTPUT``. So it is standard library only:
:mod:`tomllib` needs 3.11, and each image it runs on has a newer ``python3`` --
3.12.3 on Ubuntu 24.04, 3.14.4 on 26.04, which ``ubuntu-latest`` names from
2026-10-19, and 3.14.7 on ``macos-latest`` (macOS 26 arm64), per
actions/runner-images' READMEs at 2c421200c.

``latest``
    The newest supported CPython, for the single-interpreter jobs.
``compatibility``
    Both tiers. A KTLO leg carries ``ktlo: true``, and ``os`` where
    ``ubuntu-latest`` cannot provide it.
``compatibility-supported``
    The supported tier alone, the legs whose names are required contexts, for a
    docs-only or test-only pull request (#2243).
``test``, ``integration``
    The supported tier alone, CPython's then PyPy's (#1958); ``test`` marks the
    ``latest`` leg ``coverage: true``, and runs each PyPy version as a leg per
    :data:`PYPY_PARTS` entry, carrying it as ``part`` (#2899).
``test-latest``, ``integration-latest``
    The ``latest`` leg of each alone, as ``test`` and ``integration`` spell it,
    for a test-only pull request (#2243).
``test-ktlo``, ``integration-ktlo``
    Each KTLO version, CPython's then PyPy's, as a leg carrying ``ktlo: true``,
    and ``os`` as above, for unit-tests.yml's jobs of the same names, which
    nothing gating waits on (#1738); ``test-ktlo``'s PyPy legs in parts, as
    ``test``'s are.
``pypcap-parity-ktlo``
    The same, for CPython's KTLO versions below 3.12. Of the outputs
    unit-tests.yml reads, only the ``*-ktlo`` ones hold a KTLO version.
``experimental``
    Each experimental version as a leg carrying ``experimental: true``, for
    experimental.yml's ``experimental`` job, a workflow of its own so that nothing
    waits on it (#1732); each GraalPy version as a leg per
    :data:`GRAALPY_PARTS` entry, carrying it as ``part`` (#3320).
    No other output holds an experimental version.
``pypcap-parity``
    The supported versions below 3.12.
``pypi``, ``pypi-ktlo``
    CPython, then PyPy, on ``ubuntu-latest``: the supported tier, and the KTLO
    one as legs carrying ``ktlo: true``, for Create Release's jobs of the same
    names, the second of which nothing gating needs (#3691).
``conda-supported``, ``conda-ktlo``
    The CPython versions the ``conda-test`` and ``conda-test-ktlo`` of
    create-release.yml, cron-conda.yml and conda-dry-run.yml install the noarch
    package on, a tier each, oldest first, as one matrix axis (#3133); nothing
    gating needs the second (#3689, #3691).
``engine-supported``, ``engine-ktlo``
    What ``engine-tests`` installs on ``ubuntu-latest``, one version per line,
    as ``actions/setup-python`` reads a list.
``pypi-wheels``, ``conda-builds``
    The supported tier's wheel tags, and :data:`CONDA_BUILD`, which Create
    Release's completeness checks count.

Each matrix has the shape of the one its job spelled out by hand at the commit
``tests/project/test_python_versions_1660.py`` pins -- a ``python-version`` axis,
then ``include`` -- so GitHub expands it to the same legs in the same order, and
that test compares the two.

Run without arguments it prints every output; with names, just their values.

Its annotations and outputs go through :file:`util/_actions.py` (#2047), so a
sparse checkout of this script lists that file too, and Create Release, which
runs a released commit's copy of it, copies that commit's helper beside it.

"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import tomllib
from typing import TYPE_CHECKING

try:  # #2047: run as `python util/<script>.py`, with util/ first on sys.path
    import _actions
except ImportError:  # imported as util.<script>, or loaded by path, from the repository root
    from util import _actions

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILE = ROOT / '.github' / 'python-versions.toml'

#: Each implementation, and how its versions are spelled: as setup-python's
#: ``python-version`` reads them, ``3.14t`` a free-threaded CPython and GraalPy by
#: its own release line (#1660).
SPELLING = {'cpython': re.compile(r'3\.(\d+)t?'), 'pypy': re.compile(r'pypy3\.(\d+)'),
            'graalpy': re.compile(r'graalpy-(\d+)\.(\d+)')}
#: The implementations every file lists; a GraalPy table is optional.
MANDATORY = ('cpython', 'pypy')
#: The implementations unit-tests.yml's ``test`` and ``integration`` jobs and
#: their KTLO twins run, in this order: each runs the ``ALL`` test tier, and
#: ``latest`` the whole suite (#1958).
TESTED = ('cpython', 'pypy')
#: The parts a PyPy leg of ``test`` and ``test-ktlo`` runs as, a job each (#2899, #3464):
#: util/pytest_shards.py's ``--part``, of the ``SHARDS`` its ``Run unit tests`` names.
PYPY_PARTS = (1, 2, 3)
#: The parts a GraalPy leg of experimental.yml's ``experimental`` runs as, a job
#: each, as :data:`PYPY_PARTS` are (#3320).
GRAALPY_PARTS = (1, 2)
TIERS = ('supported', 'ktlo', 'pre-release', 'experimental')
#: The images a version may name as its ``runner``.
RUNNER = re.compile(r'ubuntu-\d{2}\.04')
#: Wheel tag prefix per implementation, as util/wheel_rename.py writes it.
WHEEL_PREFIX = {'cpython': 'cp', 'pypy': 'pp'}
#: The build tag of the one conda package, ``noarch: python``, whose build string is ``py_<number>`` (#3133).
CONDA_BUILD = 'py'
#: PyPCAP's and PyPCAPFile's ``python_version < '3.12'`` markers in pyproject.toml:
#: from 3.12 the parity job would install neither and cover nothing new.
PARITY_BELOW = (3, 12)


def key(version: 'str') -> 'tuple[int, int]':
    """``'3.10'``, ``'3.10t'`` or ``'pypy3.10'`` as ``(3, 10)``, ``'graalpy-25.4'`` as ``(25, 4)``, for ordering."""
    found = re.fullmatch(r'(?:pypy)?3\.(?P<minor>\d+)t?|graalpy-(?P<line>\d+)\.(?P<release>\d+)', version)
    if found is None:
        raise ValueError(f'not a Python version: {version!r}')
    if found['minor'] is not None:
        return 3, int(found['minor'])
    return int(found['line']), int(found['release'])


def experimental_only(impl: 'str', version: 'str') -> 'bool':
    """Whether ``version`` is a build the experimental tier holds, and no other (#1660).

    Free-threaded CPython and GraalPy: no wheel tag or ``Compat`` leg
    handles either, and the weekly job (:file:`util/update_python_versions.py`)
    has no source to compute a tier for one, so it keeps their lines as written.

    """
    return impl == 'graalpy' or (impl == 'cpython' and version.endswith('t'))


def load(path: 'pathlib.Path' = FILE) -> 'dict[str, Any]':
    """The tier file, validated.

    Raises :exc:`ValueError` naming the first problem: invalid TOML, an unknown
    key or tier, a misspelt version or runner, a ``latest`` that is not a
    supported CPython, an exemption missing a field, or a pre-release entry -- no
    workflow has the non-blocking pre-release legs one needs
    (``allow-prereleases``, a name of its own), so listing one fails here
    instead of running it as something else. An exemption's reason is the
    comment above it, which :mod:`tomllib` does not keep.

    The experimental tier holds free-threaded CPython and GraalPy, and they hold
    no other (:func:`experimental_only`): promoting one to a blocking tier needs
    its wheel and ``Compat`` leg first, so that fails here too. They
    are listed after the other versions of their table, which keeps each tier's
    lines one run for the prose that cites them.

    """
    data = tomllib.loads(pathlib.Path(path).read_text(encoding='utf-8'))
    if set(data) - {'latest', 'versions', 'exemptions'}:
        raise ValueError('the top level holds only "latest", "versions" and "exemptions"')
    versions = data.get('versions')
    if not isinstance(versions, dict) or not set(MANDATORY) <= set(versions) <= set(SPELLING):
        raise ValueError(f'"versions" maps {sorted(MANDATORY)}, and optionally '
                         f'{sorted(set(SPELLING) - set(MANDATORY))}, to their versions')
    for impl, entries in versions.items():
        if not isinstance(entries, dict) or not entries:
            raise ValueError(f'{impl} lists no versions')
        for version, entry in entries.items():
            where = f'{impl} {version}'
            if not SPELLING[impl].fullmatch(version):
                raise ValueError(f'{where}: not spelt as {SPELLING[impl].pattern}')
            if not isinstance(entry, dict) or 'tier' not in entry or set(entry) - {'tier', 'runner'}:
                raise ValueError(f'{where}: an entry is {{"tier": ...}}, with an optional "runner"')
            if entry['tier'] not in TIERS:
                raise ValueError(f'{where}: tier {entry["tier"]!r} is not one of {TIERS}')
            if entry['tier'] == 'pre-release':
                raise ValueError(f'{where}: no workflow runs pre-release legs yet; wire their '
                                 'non-blocking mechanics before listing one (#1660)')
            if entry['tier'] == 'experimental' and not experimental_only(impl, version):
                raise ValueError(f'{where}: the experimental tier holds free-threaded CPython and GraalPy '
                                 'only; the weekly job computes the tier of every other version (#1660)')
            if entry['tier'] != 'experimental' and experimental_only(impl, version):
                raise ValueError(f'{where}: free-threaded CPython and GraalPy are experimental only; give them '
                                 'a wheel and a Compat leg before a blocking tier (#1660)')
            if 'runner' in entry and not RUNNER.fullmatch(str(entry['runner'])):
                raise ValueError(f'{where}: runner {entry["runner"]!r} is not an ubuntu-YY.04 image')
        rest = [version for version, entry in entries.items() if entry['tier'] != 'experimental']
        last = [version for version, entry in entries.items() if entry['tier'] == 'experimental']
        if list(entries) != sorted(rest, key=key) + sorted(last, key=key):
            raise ValueError(f'{impl}: list the versions oldest first, the experimental ones after the rest')
    if data.get('latest') not in tier(data, 'cpython', 'supported'):
        raise ValueError(f'latest {data.get("latest")!r} is not a supported CPython version')
    for index, exemption in enumerate(data.get('exemptions', [])):
        fields = ('workflow', 'job', 'where', 'value')
        if (not isinstance(exemption, dict) or set(exemption) != set(fields)
                or not all(isinstance(exemption[name], str) and exemption[name] for name in fields)):
            raise ValueError(f'exemption {index}: give each of {fields}, as a non-empty string')
    return data


def tier(data: 'dict[str, Any]', impl: 'str', name: 'str') -> 'list[str]':
    """The versions of ``impl`` in tier ``name``, oldest first; none for an implementation not listed."""
    return [version for version, entry in data['versions'].get(impl, {}).items() if entry['tier'] == name]


def runner(data: 'dict[str, Any]', impl: 'str', version: 'str') -> 'Optional[str]':
    """The image ``version`` needs, or :data:`None` for ``ubuntu-latest``."""
    return data['versions'][impl][version].get('runner')


def on_latest(data: 'dict[str, Any]', impl: 'str', name: 'str', job: 'str') -> 'list[str]':
    """Tier ``name`` of ``impl`` as a job pinned to ``ubuntu-latest`` can run it.

    A KTLO version needing an older image is left out. A supported one cannot be,
    so that raises: ``job`` would silently stop testing it.

    """
    found = []
    for version in tier(data, impl, name):
        if runner(data, impl, version) is None:
            found.append(version)
        elif name == 'supported':
            raise ValueError(f'{job} runs on ubuntu-latest only, which cannot run supported {version}')
    return found


def ktlo_legs(data: 'dict[str, Any]', impl: 'str' = 'cpython') -> 'list[dict[str, Any]]':
    """Each KTLO version of ``impl`` as a leg, with the image it needs as ``os``."""
    include = []
    for version in tier(data, impl, 'ktlo'):
        leg = {'python-version': version, 'ktlo': True}  # type: dict[str, Any]
        if runner(data, impl, version) is not None:
            leg['os'] = runner(data, impl, version)
        include.append(leg)
    return include


def tiered(data: 'dict[str, Any]', impl: 'str' = 'cpython') -> 'dict[str, Any]':
    """python-compatibility.yml's ``compatibility``: the supported tier as the axis, each KTLO version added by ``include``."""
    return {'python-version': tier(data, impl, 'supported'), 'include': ktlo_legs(data, impl)}


def supported_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """unit-tests.yml's ``integration``: the supported tier of each of :data:`TESTED`.

    Its KTLO legs are ``integration-ktlo``'s (#1738). PyPy's legs (#1958) run the
    ``ALL`` tier, as every leg but ``latest`` does.

    """
    return {'python-version': [version for impl in TESTED for version in tier(data, impl, 'supported')],
            'include': []}


def legs_matrix(found: 'list[dict[str, Any]]') -> 'dict[str, Any]':
    """``found`` in the shape of every other matrix here: a ``python-version`` axis that ``include`` marks."""
    return {'python-version': [leg['python-version'] for leg in found], 'include': found}


def ktlo_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """unit-tests.yml's ``test-ktlo`` and ``integration-ktlo``: the KTLO legs alone, out of the gating jobs (#1738).

    Each of :data:`TESTED`'s, CPython's then PyPy's (#1958).

    ``Required checks passed`` reads one ``needs.<job>.result`` per job, and
    ``unittest-ordering`` needs ``test``, so a KTLO leg that fails as a job -- a
    lost runner, or the job cap -- would fail both from inside ``test``.

    """
    return legs_matrix([leg for impl in TESTED for leg in ktlo_legs(data, impl)])


def experimental_legs(data: 'dict[str, Any]') -> 'list[dict[str, Any]]':
    """Each experimental version, CPython's then GraalPy's, as a leg of its own (#1660)."""
    found = []
    for impl in SPELLING:
        for version in tier(data, impl, 'experimental'):
            leg = {'python-version': version, 'experimental': True}  # type: dict[str, Any]
            if runner(data, impl, version) is not None:
                leg['os'] = runner(data, impl, version)
            found.append(leg)
    return found


def in_parts(matrix: 'dict[str, Any]', impl: 'str' = 'pypy',
             parts: 'tuple[int, ...]' = PYPY_PARTS) -> 'dict[str, Any]':
    """``matrix`` with each leg of ``impl`` as a leg per entry of ``parts``: PyPy's (#2899), GraalPy's (#3320).

    Each part is an ``include`` entry of its own, its version off the axis:
    GitHub merges an entry into the axis's legs alone, so a second part of a
    version the axis held would overwrite the first rather than add a leg.

    """
    split = [version for version in matrix['python-version'] if SPELLING[impl].fullmatch(version)]
    marks = {entry['python-version']: entry for entry in matrix['include'] if entry['python-version'] in split}
    include = [entry for entry in matrix['include'] if entry['python-version'] not in split]
    include += [dict(marks.get(version, {'python-version': version}), part=part)
                for version in split for part in parts]
    return {'python-version': [version for version in matrix['python-version'] if version not in split],
            'include': include}


def test_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """unit-tests.yml's ``test``: ``integration``'s legs, the one coverage leg on ``latest``, and PyPy's in parts."""
    matrix = supported_matrix(data)
    matrix['include'].insert(0, {'python-version': data['latest'], 'coverage': True})
    return in_parts(matrix)


def on_latest_only(matrix: 'dict[str, Any]', latest: 'str') -> 'dict[str, Any]':
    """``matrix`` cut to its ``latest`` leg, ``include`` entries for that leg kept (#2243)."""
    return {'python-version': [version for version in matrix['python-version'] if version == latest],
            'include': [entry for entry in matrix['include'] if entry['python-version'] == latest]}


def supported_only(matrix: 'dict[str, Any]') -> 'dict[str, Any]':
    """``matrix`` without its KTLO legs, which ``include`` adds (#2243)."""
    return {'python-version': matrix['python-version'],
            'include': [entry for entry in matrix['include'] if entry.get('ktlo') is not True]}


def experimental_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """experimental.yml's ``experimental``: the experimental legs alone, out of ``test`` (#1732), GraalPy's in parts.

    ``Required checks passed`` and ``unittest-ordering`` wait on every leg of
    ``test``, and every ``workflow_run`` consumer of "Unit Tests" on its run, so a
    leg in that workflow that runs for two hours holds up every pull request.
    The shape of every other matrix here, a ``python-version`` axis that
    ``include`` marks, which keys each leg by its version. #3320: GraalPy's tier,
    run as one job, needs most of the 6 hours a hosted runner's job may run, so
    its leg is a job per :data:`GRAALPY_PARTS` entry, as a PyPy leg of ``test`` is.

    """
    return in_parts(legs_matrix(experimental_legs(data)), 'graalpy', GRAALPY_PARTS)


def parity_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """unit-tests.yml's ``pypcap-parity``: every supported version below :data:`PARITY_BELOW`.

    Its KTLO ones are ``pypcap-parity-ktlo``'s (#1738).

    """
    supported = [v for v in on_latest(data, 'cpython', 'supported', 'pypcap-parity') if key(v) < PARITY_BELOW]
    return {'python-version': supported, 'include': []}


def parity_ktlo_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """unit-tests.yml's ``pypcap-parity-ktlo``: each KTLO version below :data:`PARITY_BELOW` it can run (#1738)."""
    ktlo = [v for v in on_latest(data, 'cpython', 'ktlo', 'pypcap-parity') if key(v) < PARITY_BELOW]
    return legs_matrix([{'python-version': version, 'ktlo': True} for version in ktlo])


def pypi_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """create-release.yml's ``pypi``: one wheel per supported CPython and PyPy version.

    Its KTLO legs are ``pypi-ktlo``'s (#3691).

    """
    return {'python-version': [v for impl in WHEEL_PREFIX for v in on_latest(data, impl, 'supported', 'pypi')],
            'include': []}


def pypi_ktlo_matrix(data: 'dict[str, Any]') -> 'dict[str, Any]':
    """create-release.yml's ``pypi-ktlo``: each KTLO CPython and PyPy version ``ubuntu-latest`` can run (#3691)."""
    return legs_matrix([{'python-version': v, 'ktlo': True}
                        for impl in WHEEL_PREFIX for v in on_latest(data, impl, 'ktlo', 'pypi')])


def wheel_tag(version: 'str') -> 'str':
    """``'3.11'`` as ``'cp311'``, ``'pypy3.11'`` as ``'pp311'``."""
    impl = 'pypy' if version.startswith('pypy') else 'cpython'
    return WHEEL_PREFIX[impl] + ''.join(map(str, key(version)))


#: Each output's builder.
OUTPUTS = {
    'latest': lambda data: data['latest'],
    'test': test_matrix,
    'test-latest': lambda data: on_latest_only(test_matrix(data), data['latest']),
    'test-ktlo': lambda data: in_parts(ktlo_matrix(data)),
    'experimental': experimental_matrix,
    'integration': supported_matrix,
    'integration-latest': lambda data: on_latest_only(supported_matrix(data), data['latest']),
    'integration-ktlo': ktlo_matrix,
    'compatibility': tiered,
    'compatibility-supported': lambda data: supported_only(tiered(data)),
    'pypcap-parity': parity_matrix,
    'pypcap-parity-ktlo': parity_ktlo_matrix,
    'pypi': pypi_matrix,
    'pypi-ktlo': pypi_ktlo_matrix,
    'conda-supported': lambda data: tier(data, 'cpython', 'supported'),
    'conda-ktlo': lambda data: tier(data, 'cpython', 'ktlo'),
    'engine-supported': lambda data: '\n'.join(on_latest(data, 'cpython', 'supported', 'engine-tests')),
    'engine-ktlo': lambda data: '\n'.join(on_latest(data, 'cpython', 'ktlo', 'engine-tests')),
    'pypi-wheels': lambda data: ' '.join(map(wheel_tag, pypi_matrix(data)['python-version'])),
    'conda-builds': lambda data: CONDA_BUILD,
}  # type: dict[str, Callable[[dict[str, Any]], Any]]


def outputs(data: 'dict[str, Any]') -> 'dict[str, str]':
    """Every output, as the string a workflow reads: JSON for a matrix, plain text otherwise."""
    found = {}
    for name, build in OUTPUTS.items():
        value = build(data)
        found[name] = value if isinstance(value, str) else json.dumps(value, separators=(',', ':'))
    return found


def write_github_output(values: 'dict[str, str]') -> 'None':
    """Append ``values`` to ``$GITHUB_OUTPUT``, a multi-line one under a fresh delimiter."""
    for name, value in values.items():
        _actions.set_output(name, value)


def main(argv: 'Optional[list[str]]' = None) -> 'int':
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('names', nargs='*', metavar='NAME', help='print only these outputs, one per line')
    parser.add_argument('--file', type=pathlib.Path, default=FILE, help='the tier file (default: %(default)s)')
    parser.add_argument('--github-output', action='store_true', help='append every output to $GITHUB_OUTPUT')
    args = parser.parse_args(argv)

    try:
        values = outputs(load(args.file))
        unknown = sorted(set(args.names) - set(values))
        if unknown:
            raise ValueError(f'no output named {", ".join(unknown)}; there are {", ".join(values)}')
    except (OSError, ValueError) as error:  # tomllib.TOMLDecodeError is a ValueError
        _actions.annotate('error', f'{args.file}: {error}', title='Cannot read the Python version tiers')
        return 1

    if args.github_output:
        if not os.environ.get('GITHUB_OUTPUT'):
            _actions.annotate('error', '--github-output only works inside a workflow step',
                              title='GITHUB_OUTPUT is not set')
            return 1
        write_github_output(values)
    for name in args.names:
        print(values[name])
    if not args.names:
        for name, value in values.items():
            print(f'{name}: {value}'.replace('\n', ' '))
    return 0


if __name__ == '__main__':
    sys.exit(main())
