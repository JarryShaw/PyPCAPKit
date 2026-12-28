"""The workflow files under :file:`.github/workflows`, parsed once per process (#1967).

The tests that pin workflow structure read the same files over and over, and
PyYAML's pure-Python loader is slow on the larger ones. :func:`load` parses a file's text once and hands every caller its own deep
copy, so a test may edit what it gets without the next caller seeing the edit.

* **The cache is keyed on the text**, which is read again on every call. A test
  that writes a doctored copy of a workflow, or rewrites a file in place, gets
  that text parsed, however the file's size and modification time compare.
* **The C loader is used where PyYAML was built with libyaml**, and the
  pure-Python :class:`yaml.SafeLoader` otherwise. Both build the same objects
  from these files; :mod:`tests.project.test_workflow_loader_1967_unit` checks it.
* **The top-level** ``on:`` **key is spelt** ``'on'``. YAML 1.1, which PyYAML
  implements, reads a plain ``on`` as the boolean :data:`True`, where GitHub reads
  the trigger key.
* **Without PyYAML** (the ``test`` extra) :func:`load`, :func:`loads`,
  :func:`job` and :func:`steps` raise :exc:`unittest.SkipTest`, so a test that
  needs one skips. :func:`pinned` and :func:`versions` read a parsed ``uses`` or
  the raw text and need no PyYAML (#4313).
* **Every action is pinned to a commit** (#1968), written
  ``uses: owner/repo@<sha> # vX.Y.Z``. A parsed ``uses`` holds only
  ``owner/repo@<sha>``, since YAML drops the comment, so :func:`pinned` checks
  the reference and :func:`versions` reads the comment from the raw text.
* **A secret or the run's token is read by name, by index or whole**, in any case
  and in any key of a job or of the workflow, which each job inherits.
  :func:`job_reads` names what a job reads, and :data:`FORMS` feeds each form to
  a scan.

"""

from __future__ import annotations

import copy
import functools
import importlib.util
import re
import unittest
from typing import TYPE_CHECKING

from tests._tiers import ROOT

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

try:
    from yaml import CSafeLoader as Loader
except ImportError:  # pragma: no cover - no PyYAML, or one built without libyaml
    Loader = None if yaml is None else yaml.SafeLoader

if TYPE_CHECKING:
    import os
    from typing import Any, Iterator, Union

    PathLike = Union[str, 'os.PathLike[str]']

__all__ = ['WORKFLOWS', 'HAS_YAML', 'NO_YAML', 'PINNED', 'READ', 'FORMS', 'load', 'loads', 'job', 'steps', 'pinned',
           'versions', 'strings', 'reads', 'job_reads']

#: Directory holding the workflow files. A relative name given to :func:`load` is
#: read from here; an absolute path is read as it stands.
WORKFLOWS = ROOT / '.github' / 'workflows'
#: Whether PyYAML is installed, as a ``skipUnless`` gate :mod:`tests._dependency_gates` reads.
HAS_YAML = importlib.util.find_spec('yaml') is not None
#: Why a helper skips its caller where PyYAML is missing.
NO_YAML = 'PyYAML, from the test extra, is not installed'
#: How many distinct texts :func:`_parse` keeps. The workflow files, the same files
#: as an older commit held them, and the copies a test doctors all fit.
CACHE_SIZE = 128
#: A ``uses:`` line pinned to a commit with its version comment, read from the raw
#: text: the action (``owner/repo`` and any sub-path), the 40-hex commit and the
#: version the comment names, which is what Dependabot rewrites on a bump.
PINNED = re.compile(r'(?m)^\s*(?:- )?uses: (?P<action>[\w.-]+/[\w.-]+(?:/[^@\s]+)?)'
                    r'@(?P<sha>[0-9a-f]{40}) # (?P<version>v\d[\w.-]*)\s*$')
#: A read of a secret or of the run's token, in any case, as the runner looks up a
#: context and its keys: ``secrets`` by name, by index or whole, as ``secrets.X``,
#: ``secrets['X']``, ``toJSON(secrets)`` or a job's ``secrets:``; the token by name
#: or by index; and ``github`` whole, as ``toJSON(github)``, ``github.*``, by a key
#: that is no literal, which may be the token, or bare anywhere in a ``${{ }}``
#: expression but its strings, as ``${{ github || '' }}``, since ``||`` and ``&&``
#: return an operand.
READ = re.compile(r"(?i:(?P<secrets>\bsecrets\b)(?:\s*\.\s*(?P<name>\w+)|\s*\[\s*'(?P<index>\w+)'\s*\])?|"
                  r'(?P<token>\bgithub\W+token\b)|[(,]\s*github\s*[,)]|'
                  r"\$\{\{(?=(?:[^'}]|\}(?!\})|'[^']*')*?(?<![\w.-])github(?![\w-])(?!\s*[.\[]))|"
                  r"\bgithub\s*\.\s*\*|\bgithub\s*\[(?!\s*'[^']*'\s*\]))")
#: Each form of :data:`READ`, as a positive control feeds it to a scan: where it
#: goes, the ``env:`` of the ``workflow``, a ``job`` or a ``step``, its value, and
#: what :func:`reads` names it.
FORMS = (
    ('workflow', '${{ secrets.LEAKED }}', 'secrets.LEAKED'),
    ('job', '${{ secrets.LEAKED }}', 'secrets.LEAKED'),
    ('step', "${{ secrets['LEAKED'] }}", 'secrets.LEAKED'),
    ('step', '${{ SECRETS.leaked }}', 'secrets.LEAKED'),
    ('step', '${{ toJSON(secrets) }}', 'secrets'),
    ('step', '${{ toJSON(SECRETS) }}', 'secrets'),
    ('step', '${{ secrets[matrix.key] }}', 'secrets'),
    ('step', "${{ github['token'] }}", 'github.token'),
    ('step', '${{ GITHUB.TOKEN }}', 'github.token'),
    ('job', '${{ github }}', 'github'),
    ('step', '${{ toJSON(github) }}', 'github'),
    ('step', '${{ github[matrix.key] }}', 'github'),
    ('step', '${{ join(github.*) }}', 'github'),
    ('step', '${{ toJSON(false || github) }}', 'github'),
    ('step', '${{ toJSON(true && github) }}', 'github'),
    ('step', '${{ toJSON(github || false) }}', 'github'),
    ('step', "${{ github || '' }}", 'github'),
    ('step', "${{ '' || github }}", 'github'),
)


@functools.lru_cache(maxsize=CACHE_SIZE)
def _parse(text: 'str') -> 'Any':
    """``text`` parsed, with the top-level ``on`` key restored; shared, so never handed out."""
    document = yaml.load(text, Loader=Loader)  # nosec: B506 - Loader is a safe loader
    if isinstance(document, dict):
        document = {('on' if key is True else key): value for key, value in document.items()}
    return document


def loads(text: 'str') -> 'Any':
    """``text``, a workflow's contents, parsed: a fresh copy the caller may change."""
    if yaml is None:  # pragma: no cover
        raise unittest.SkipTest(NO_YAML)
    return copy.deepcopy(_parse(text))


def load(path: 'PathLike') -> 'Any':
    """The workflow at ``path``, a name under :data:`WORKFLOWS` or an absolute path, parsed.

    The file is read on every call and parsed only when its text is new to this
    process. The result is the caller's own copy.

    """
    if yaml is None:  # pragma: no cover
        raise unittest.SkipTest(NO_YAML)
    return loads((WORKFLOWS / path).read_text(encoding='utf-8'))


def job(path: 'PathLike', job_id: 'str') -> 'dict[str, Any]':
    """Job ``job_id`` of the workflow at ``path``, as :func:`load` reads it."""
    return load(path)['jobs'][job_id]


def steps(path: 'PathLike', job_id: 'str') -> 'list[dict[str, Any]]':
    """The ``steps`` of job ``job_id`` of the workflow at ``path``, as :func:`load` reads it."""
    return job(path, job_id)['steps']


def pinned(uses: 'object', action: 'str') -> 'bool':
    """Whether ``uses``, a parsed step's ``uses``, is ``action`` pinned to a full commit sha."""
    return re.fullmatch(rf'{re.escape(action)}@[0-9a-f]{{40}}', str(uses)) is not None


def versions(path: 'PathLike', action: 'str') -> 'list[str]':
    """The version comment on each line of the workflow at ``path`` pinning ``action``, in order."""
    text = (WORKFLOWS / path).read_text(encoding='utf-8')
    return [match['version'] for match in PINNED.finditer(text) if match['action'] == action]


def strings(value: 'object') -> 'Iterator[str]':
    """Each string of ``value``, a parsed workflow or a part of one: each key and each value, at any depth.

    A scan searches each as it stands: :func:`repr` escapes a quote, and writes a
    line break as ``\\n``, which leaves no word boundary before the next line. An
    ``if:`` holding no ``${{`` comes wrapped in ``${{ }}``, as GitHub evaluates a
    job's or a step's ``if:`` as an expression without one, so :data:`READ` reads
    ``if: github || false`` as it reads ``${{ github || false }}``.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            if key == 'if' and isinstance(item, str) and '${{' not in item:
                item = '${{ ' + item + ' }}'
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def reads(value: 'object') -> 'set[str]':
    """Each :data:`READ` in ``value``, a parsed workflow or a part of one.

    A secret read by name or by index is ``secrets.<NAME>``, upper-cased as GitHub
    stores a secret's name, and the token ``github.token``; a context read whole is
    its name alone, ``secrets`` or ``github``.
    """
    found = set()  # type: set[str]
    for text in strings(value):
        for match in READ.finditer(text):
            if match['secrets']:
                name = match['name'] or match['index']
                found.add(f'secrets.{name.upper()}' if name else 'secrets')
            else:
                found.add('github.token' if match['token'] else 'github')
    return found


def job_reads(spec: 'dict[str, Any]', job_id: 'str') -> 'set[str]':
    """What job ``job_id`` of ``spec``, a parsed workflow, :func:`reads`, the workflow's own keys included."""
    return reads({key: value for key, value in spec.items() if key != 'jobs'}) | reads(spec['jobs'][job_id])
