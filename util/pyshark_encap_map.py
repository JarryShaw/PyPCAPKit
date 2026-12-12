# -*- coding: utf-8 -*-
"""Regenerate the two hand-maintained tables in :mod:`pcapkit.toolkit.pyshark`.

GitHub issue #851. :file:`pcapkit/toolkit/pyshark.py` carries
``ENCAP_TYPE_TO_LINKTYPE`` (Wireshark's internal ``WTAP_ENCAP_*`` number ->
:class:`~pcapkit.const.reg.linktype.LinkType`) and ``FILTER_NAME_TO_LINKTYPE``
(a PDML root protocol's *filter* name -> the same enum), added by #850 as two
literal dict blocks. Neither table was ever transcribed from a Wireshark
source file -- there is not one on this host to transcribe -- each entry is
one round trip through Wireshark's own ``wiretap/pcap-common.c``, and this
script is that round trip, made runnable instead of ad hoc.

The method, as #850 used it
--------------------------------

For every encapsulation :program:`editcap` accepts under ``-T``:

1. ``editcap -F pcap -T <encap> <source> <tmp>`` rewrites the source capture
   as that encapsulation. Some encapsulations refuse the rewrite entirely --
   their dissector cannot re-encode this capture's Ethernet frames -- and are
   simply skipped; those are the *refused* the acceptance arithmetic below
   asserts.
2. The **value** is read from the 4-byte little-endian ``network`` field at
   offset 20 of ``<tmp>``'s own pcap file header -- not looked up in a table,
   since the whole point is not to trust a second table transcribed by hand.
3. The **key**, for ``ENCAP_TYPE_TO_LINKTYPE``, is ``frame.encap_type`` as
   :program:`tshark`'s PDML output reports it for ``<tmp>``'s first packet.
   The **key** for ``FILTER_NAME_TO_LINKTYPE`` is the ``name`` of the first
   ``<proto>`` PDML emits after ``frame`` -- the outermost dissector's filter
   name, which is what :mod:`pyshark` exposes as ``packet.layers[0]
   .layer_name`` and what :func:`pcapkit.toolkit.pyshark.tcp_traceflow` falls
   back to when a capture carries no ``frame.encap_type`` field at all.

Traps in the round trip
-----------------------

**A PDML ``showname`` can hold a ``/``.** ``tshark`` renders
``frame.encap_type``'s ``showname`` as ``"Encapsulation type: NULL/Loopback
(15)"`` -- the display name itself, not just this one, can contain the
character. A regex that expects the name to be made of "word" characters up
to the parenthesised number -- ``r'(\\w+) \\((\\d+)\\)'``, say -- stops at the
``/`` and drops the row outright, which silently loses 10 of the 157 rows,
``null`` itself among them.
:func:`parse_parenthesised_number` is anchored to the *end* of the string
instead, so the name in front of the number can contain anything at all.

**The ``editcap -T`` help listing carries bogus tokens.** Piping
``editcap -T ''`` (an empty argument, which is how the flag's own help text
says to list the encapsulations) through any plain whitespace-based split --
:func:`str.split` over the whole output, with no maxsplit -- gives **1237**
tokens (measured against Wireshark 4.6.9), because ``editcap: The available
encapsulation types for the "-T" flag are:`` and every one-line description
contribute their own words on top of the 226 real tokens. The listing also
opens with **two** banner lines, not one: ``editcap: "" isn't a valid
encapsulation type`` (the error for the empty argument itself) and then ``editcap: The available
encapsulation types for the "-T" flag are:`` immediately after it -- so a
line-oriented split still has two non-entries to exclude, not one. The true
count is **226**, and
the shape that yields it is ``<token> - <description>``, anchored to leading
whitespace so neither banner line -- both flush against the left margin, with
no leading whitespace at all -- can match:

.. code-block:: shell

   sed -n 's/^[[:space:]]\\{1,\\}\\([A-Za-z0-9._-]\\{1,\\}\\) - .*/\\1/p'

:data:`_ENCAP_LINE` is that same shape, read with :mod:`re` instead of
:program:`sed` so the count is asserted in-process rather than trusted from a
shell pipeline.

What is deliberately left out
------------------------------

A DLT with no :class:`~pcapkit.const.reg.linktype.LinkType` member --
``editcap -T hhdlc`` writes DLT 121, which the enum does not define -- is
skipped rather than invented, in both tables, the same way an unmapped
``frame.encap_type`` already raises :exc:`~pcapkit.utilities.exceptions
.MissingKeyError` rather than resolving to a near-miss DLT (#843).
``FILTER_NAME_TO_LINKTYPE`` additionally excludes a root name that resolved
to more than one distinct DLT across the sweep (ambiguous: the PDML node does
not say which arrived) and the two pseudo-protocol roots ``fake-field-wrapper``
(:mod:`pyshark`'s ``data``, meaning no dissector recognised the frame) and
``_ws.malformed`` (the one capture :program:`tshark` could not parse). Both
tables' own module-level comments in :file:`pcapkit/toolkit/pyshark.py` --
untouched by this script, which only rewrites the two dict *bodies* -- record
the full accounting of what was excluded and why.

Byte-stable output
-------------------

Re-running this script against an unchanged tree must change nothing, which
is the only thing that makes it worth having. Each dict's entries are
emitted key-ascending, one entry per line, with the trailing ``# <sources>``
comment aligned to one column past the longest entry in *that* dict -- exactly
the formatting already committed, verified below by :func:`main`'s own diff
against the file it just wrote back.

Several releases
----------------

The committed tables hold the sweeps of every release :data:`EXPECTED_SWEEPS`
records, and a run measures only its own, so :func:`merge_tables` lays the
sweep over the committed rows. A key or name the sweep saw takes what the sweep
made of it, a row or none; any other keeps the row another release measured,
as 4.6.9 keeps the ``frame.encap_type`` keys 5.0.0 adds. A key the committed
tables resolve, for this release, to the member the sweep reads keeps its
committed member (:func:`settled_keys`), so a key in
:data:`pcapkit.toolkit.pyshark._ENCAP_TYPE_MOVED` holds the member from before
its move (#3592).

Usage
-----

.. code-block:: shell

   python util/pyshark_encap_map.py            # regenerate pcapkit/toolkit/pyshark.py
   python util/pyshark_encap_map.py --check     # exit non-zero if it has drifted

Requires the :program:`tshark` and :program:`editcap` binaries, of a release
:data:`EXPECTED_SWEEPS` records; their absence is
reported on :data:`sys.stderr` and exits cleanly rather than raising, so a
host without Wireshark installed does not turn "nothing to regenerate" into a
traceback. It reads the PDML with lxml (#1894), which the ``test`` extra
installs on CPython alone, since PyPI has no wheel of it for GraalPy or PyPy.

This cannot be run in CI to verify the committed tables, only locally against
a pinned Wireshark
------------------------------------------------------------------------------

:data:`EXPECTED_SWEEPS` holds properties of each Wireshark release it names,
not of this script's method, and this script refuses to rewrite anything when
the installed Wireshark is a release it does not name, or disagrees with its
entry, rather than silently regenerating a *different* table (#851 was explicit
that a discrepancy here is a finding, not license to overwrite what was
measured and committed) -- see :class:`EncapSweepError`. A distribution's
packaged Wireshark, what an ``apt``-based CI runner installs, is whatever its
Ubuntu release ships, and the counts move with the release: Wireshark 4.2.2's
``editcap -T`` accepts 224 encapsulations, not 4.6.9's 226 (measured on #851's
CI legs: ``AssertionError: 224 != 226``), so this script refuses it, by design.

That is harmless to the *committed* tables at runtime -- an
``ENCAP_TYPE_TO_LINKTYPE``/``FILTER_NAME_TO_LINKTYPE`` entry an older install
would never produce is simply never looked up by one -- and is arguably the
right way round: the tables should be at least as rich as the newest
Wireshark a user might have, not capped at whatever a distribution happens to
package. The real consequence is narrower and worth being plain about: **this
generator can only be re-run, and its output only re-verified, on a host with
Wireshark pinned to a release** :data:`EXPECTED_SWEEPS` **names**. CI's
packaged Wireshark is not pinned, so CI does not run this script at all. The
tests of it live in ``tests/project/test_pyshark_encap_map.py``: the parsing
and formatting helpers against fabricated input run everywhere, and the classes that shell
out to a real Wireshark skip in CI, because the jobs that install
:program:`tshark` run their own test selections, which leave that module out.

"""
from __future__ import annotations

import argparse
import ast
import difflib
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from typing import Any, Callable, Collection, Optional, Sequence

__all__ = [
    'EncapSweepError', 'detect_tshark_version', 'expected_sweep', 'parse_parenthesised_number',
    'parse_pdml', 'list_encap_types', 'measure_encap', 'build_tables', 'render_dict',
    'parse_block', 'settled_keys', 'merge_tables', 'rewrite', 'main',
]

#: Repository root, taken from this file's location rather than the working
#: directory -- the same spelling :file:`util/changelog_md.py` and
#: :file:`util/bump_version.py` use, and for the same reason: the script gives
#: the same answer run from anywhere.
ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The module both generated dict blocks live in.
TARGET = ROOT / 'pcapkit' / 'toolkit' / 'pyshark.py'

#: The capture every encapsulation is measured from. Generated by
#: :file:`examples/generators/make_samples.py`; this script does not run that
#: generator itself -- see :func:`main`.
SOURCE_CAPTURE = ROOT / 'examples' / 'captures' / 'in.pcap'

#: Expected sweep arithmetic against :data:`SOURCE_CAPTURE` per Wireshark
#: release -- the encapsulations ``editcap -T`` accepts, those of them it writes
#: as pcap, and those it refuses -- asserted rather than assumed (#851's
#: acceptance criterion). A mismatch means either Wireshark's own encapsulation
#: list moved, or the source capture is not the one every comment in
#: :data:`TARGET` was measured against -- either way, a generated table nobody
#: checked is worse than a script that refuses to run.
EXPECTED_SWEEPS = {
    '4.6.9': (226, 157, 69),
    '5.0.0': (231, 160, 71),
}  # type: dict[str, tuple[int, int, int]]

#: Any ``X.Y.Z`` in ``tshark --version``, whose first line reads
#: ``"TShark (Wireshark) 4.6.9 (Git commit ...)."`` in upstream and distribution
#: builds alike.
_VERSION_PATTERN = re.compile(r'(\d+\.\d+\.\d+)')

#: A row of a committed table, as :func:`render_dict` writes it.
_ROW = re.compile(r"^    (\d+|'[^'\\]*'): Enum_LinkType\.(\w+), +# (\S+)$")

#: The ``<token> - <description>`` shape of ``editcap -T ''``'s listing,
#: anchored to leading whitespace so the banner lines -- which have none --
#: cannot match. See the module docstring's second trap.
_ENCAP_LINE = re.compile(r'^[ \t]+([A-Za-z0-9._-]+) - .*$')

#: The trailing parenthesised integer of a PDML ``showname``, e.g.
#: ``"Encapsulation type: NULL/Loopback (15)"`` -> ``15``. Anchored to the
#: *end* of the string rather than to a run of name-shaped characters, so a
#: ``/`` earlier in the name -- as in that example -- cannot stop the match.
#: See the module docstring's first trap.
_PAREN_NUMBER = re.compile(r'\((\d+)\)\s*$')

#: PDML root-protocol names that name a parser outcome rather than a
#: link-layer or payload dissector, and are therefore never eligible for
#: ``FILTER_NAME_TO_LINKTYPE`` regardless of how many DLTs they cover.
#: ``fake-field-wrapper`` is what :program:`tshark` emits when no dissector
#: recognised the frame at all -- :mod:`pyshark` reports it as ``data`` --
#: and ``_ws.malformed`` is what it emits when it could not parse the frame
#: it did recognise.
_PSEUDO_PROTOCOLS = frozenset({'fake-field-wrapper', '_ws.malformed', 'data'})

#: Offset of the ``network`` field in a classic pcap file header (RFC-less,
#: but stable since libpcap's very first release): magic (4) + version (4) +
#: thiszone (4) + sigfigs (4) + snaplen (4) = 20 bytes in.
_DLT_OFFSET = 20


class EncapSweepError(RuntimeError):
    """The sweep did not match what every comment in :data:`TARGET` asserts.

    Raised rather than silently regenerating a different table -- per #851,
    a discrepancy here is a finding about the generator (or about Wireshark
    having moved), not license to overwrite what #850 measured and committed.

    """


class Missing(NamedTuple):
    """Why the sweep skipped one encapsulation."""

    #: The ``editcap -T`` token.
    name: str
    #: Human-readable reason, for the summary :func:`main` prints.
    reason: str


class Measurement(NamedTuple):
    """One encapsulation's round trip through :program:`editcap`/:program:`tshark`."""

    #: The ``editcap -T`` token that produced this measurement.
    name: str
    #: The DLT read from the rewritten file's own pcap header.
    dlt: int
    #: ``frame.encap_type``, read from the rewritten file's first packet.
    encap_type: int
    #: The first PDML ``<proto>`` after ``frame``, or :obj:`None` if there
    #: was none at all.
    root_name: 'Optional[str]'


def detect_tshark_version(tshark: 'Optional[str]') -> 'Optional[str]':
    """The ``X.Y.Z`` :program:`tshark` reports itself as, or :obj:`None`.

    Args:
        tshark: Path or bare name of the :program:`tshark` binary, or
            :obj:`None` if it was not found at all.

    Returns:
        The version string, or :obj:`None` if *tshark* is :obj:`None` or its
        ``--version`` output does not contain a recognisable ``X.Y.Z``.

    """
    if tshark is None:
        return None
    completed = subprocess.run([tshark, '--version'], capture_output=True,
                               text=True, check=False)
    match = _VERSION_PATTERN.search(completed.stdout or completed.stderr)
    return match.group(1) if match else None


def expected_sweep(version: str) -> 'tuple[int, int, int]':
    """The sweep arithmetic :data:`EXPECTED_SWEEPS` records for a Wireshark release.

    Args:
        version: The release, as :func:`detect_tshark_version` reads it, or
            ``''`` if it read none.

    Returns:
        The encapsulations ``editcap -T`` accepts, writes and refuses.

    Raises:
        EncapSweepError: If no arithmetic is recorded for *version*, whose
            sweep then has nothing to be checked against.

    """
    expected = EXPECTED_SWEEPS.get(version)
    if expected is None:
        raise EncapSweepError(
            f'tshark reports {version or "no X.Y.Z release"}; the sweep arithmetic is recorded only for '
            f'Wireshark {", ".join(EXPECTED_SWEEPS)}, so nothing could check this sweep'
        )
    return expected


def parse_parenthesised_number(showname: str) -> int:
    """Extract the trailing ``(N)`` integer from a PDML ``showname``.

    Args:
        showname: A field's ``showname`` attribute, e.g.
            ``"Encapsulation type: NULL/Loopback (15)"``.

    Returns:
        The integer, ``15`` for that example.

    Raises:
        ValueError: If *showname* does not end in a parenthesised integer.

    """
    match = _PAREN_NUMBER.search(showname)
    if match is None:
        raise ValueError(f'no parenthesised number at the end of {showname!r}')
    return int(match.group(1))


def parse_pdml(document: bytes) -> 'Any':
    """The root element of :program:`tshark`'s PDML, parsed strictly by lxml (#1894).

    Bytes, not text: the document declares its own encoding, which lxml reads
    and refuses to be handed an already-decoded string with. Malformed XML
    raises :exc:`lxml.etree.XMLSyntaxError`, and so does nesting past libxml2's
    depth limit, which ``huge_tree=False`` keeps. No DTD is loaded and nothing
    is fetched: an entity in text is left unexpanded, and an attribute that
    references an external one is an error, so an entity naming a file or a URL
    is never read. lxml is imported here, so only a sweep needs it.

    Args:
        document: ``tshark -T pdml``'s standard output.

    Returns:
        The ``<pdml>`` element.

    """
    from lxml import etree  # pylint: disable=import-outside-toplevel

    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False, load_dtd=False)
    return etree.fromstring(document, parser)


def list_encap_types(editcap: str) -> 'list[str]':
    """The ``editcap -T`` tokens this binary accepts, in the order it lists them.

    Args:
        editcap: Path (or bare name, resolved against ``PATH``) of the
            :program:`editcap` binary.

    Returns:
        Every accepted encapsulation token, as many as
        :data:`EXPECTED_SWEEPS` records for the release.

    Raises:
        EncapSweepError: If the listing does not parse to any tokens at all,
            which means ``-T ''`` no longer lists encapsulations the way it
            does in 4.6.9.

    """
    # An empty ``-T`` argument is deliberately invalid input -- it is how the
    # flag's own ``--help`` text says to get the listing -- so a non-zero
    # exit is the expected outcome and is not treated as a failure here.
    completed = subprocess.run(
        [editcap, '-T', ''], capture_output=True, text=True, check=False,
    )
    text = completed.stdout + completed.stderr

    names = [match.group(1) for line in text.splitlines()
             for match in (_ENCAP_LINE.match(line),) if match]
    if not names:
        raise EncapSweepError(
            f"{editcap} -T '' produced no recognisable encapsulation listing; "
            f'either the binary is not editcap, or its -T help output has '
            f'changed shape since Wireshark 4.6.9:\n{text}'
        )
    return names


def measure_encap(editcap: str, tshark: str, source: pathlib.Path,
                   name: str, tmp_dir: pathlib.Path) -> 'Measurement | Missing':
    """Round-trip one encapsulation through :program:`editcap` and :program:`tshark`.

    Args:
        editcap: Path or bare name of the :program:`editcap` binary.
        tshark: Path or bare name of the :program:`tshark` binary.
        source: Capture to rewrite -- :data:`SOURCE_CAPTURE` in practice.
        name: The ``editcap -T`` token to measure.
        tmp_dir: Scratch directory for the rewritten capture.

    Returns:
        A :class:`Measurement` if *name* could be written as pcap from
        *source* and read back; a :class:`Missing` naming why not, if
        :program:`editcap` refused the rewrite.

    """
    out_path = tmp_dir / f'{name}.pcap'
    written = subprocess.run(
        [editcap, '-F', 'pcap', '-T', name, str(source), str(out_path)],
        capture_output=True, text=True, check=False,
    )
    if written.returncode != 0 or not out_path.is_file():
        return Missing(name, written.stderr.strip() or 'editcap refused the rewrite')

    with open(out_path, 'rb') as file:
        header = file.read(_DLT_OFFSET + 4)
    dlt, = struct.unpack_from('<I', header, _DLT_OFFSET)

    pdml = subprocess.run(
        [tshark, '-r', str(out_path), '-c', '1', '-T', 'pdml'],
        capture_output=True, check=False,
    )
    root = parse_pdml(pdml.stdout)
    packet = root.find('packet')
    if packet is None:
        return Missing(name, 'tshark produced no packet in its PDML output')

    protos = packet.findall('proto')
    frame_index = next((index for index, proto in enumerate(protos)
                         if proto.get('name') == 'frame'), None)
    if frame_index is None:
        return Missing(name, 'PDML output carried no "frame" protocol')

    frame = protos[frame_index]
    field = frame.find(".//field[@name='frame.encap_type']")
    if field is None:
        return Missing(name, 'frame layer carried no frame.encap_type field')
    try:
        encap_type = parse_parenthesised_number(field.get('showname', ''))
    except ValueError as error:
        return Missing(name, f'frame.encap_type showname unreadable: {error}')

    root_name = (protos[frame_index + 1].get('name')
                 if frame_index + 1 < len(protos) else None)

    return Measurement(name=name, dlt=dlt, encap_type=encap_type, root_name=root_name)


def build_tables(measurements: 'Sequence[Measurement]', linktype: 'Any') -> (
        'tuple[dict[int, tuple[Any, list[str]]], dict[str, tuple[Any, list[str]]], list[str]]'):
    """Group the sweep's measurements into the two tables' entries.

    Args:
        measurements: Every successfully written-and-read encapsulation, in
            the order :func:`list_encap_types` produced them -- ascending
            within a shared key, which is what lets the multi-source comment
            (``# fddi,fddi-nettl,fddi-swapped``) come out in the same order
            every time.
        linktype: The :class:`~pcapkit.const.reg.linktype.LinkType` enum.

    Returns:
        ``(encap_entries, filter_entries, notes)`` -- the two tables' key ->
        (member, [source names]) mappings, plus human-readable notes about
        what was measured but excluded (an unmapped DLT, an ambiguous filter
        name, ...), for :func:`main` to print.

    """
    notes = []  # type: list[str]

    # *linktype* is one of this project's registry enums: an unknown value
    # does not raise out of the constructor, ``_missing_`` answers it with an
    # unregistered ``Unassigned`` pseudo-member (#775) -- so ``LinkType(121)``
    # *succeeds* rather than telling us 121 was never a real member. So the
    # values genuinely registered are read off the members themselves, and
    # ``dlt in known_values`` is the check; ``linktype(dlt)`` is only ever
    # called once *that* has already said yes, so it never reaches
    # ``_missing_`` itself.
    known_values = frozenset(member.value for member in linktype)

    by_encap_type = {}  # type: dict[int, list[Measurement]]
    by_root_name = {}  # type: dict[str, list[Measurement]]
    for measurement in measurements:
        by_encap_type.setdefault(measurement.encap_type, []).append(measurement)
        if measurement.root_name is not None:
            by_root_name.setdefault(measurement.root_name, []).append(measurement)

    encap_entries = {}  # type: dict[int, tuple[Any, list[str]]]
    for key, group in sorted(by_encap_type.items()):
        dlts = {item.dlt for item in group}
        if len(dlts) != 1:
            notes.append(
                f'frame.encap_type {key} maps to more than one DLT within the '
                f'sweep ({sorted(dlts)}); left out of ENCAP_TYPE_TO_LINKTYPE '
                f'rather than guessing one'
            )
            continue
        dlt = dlts.pop()
        if dlt not in known_values:
            names = ','.join(item.name for item in group)
            notes.append(
                f'frame.encap_type {key} (editcap -T {names}, DLT {dlt}) has no '
                f'LinkType member; left out of ENCAP_TYPE_TO_LINKTYPE'
            )
            continue
        encap_entries[key] = (linktype(dlt), [item.name for item in group])

    filter_entries = {}  # type: dict[str, tuple[Any, list[str]]]
    for name, group in sorted(by_root_name.items()):
        if name in _PSEUDO_PROTOCOLS:
            continue
        dlts = {item.dlt for item in group}
        members = {linktype(dlt) for dlt in dlts if dlt in known_values}
        if len(members) != 1:
            if len(dlts) > 1:
                notes.append(
                    f'filter name {name!r} is ambiguous within the sweep '
                    f'({len(dlts)} distinct DLTs); left out of '
                    f'FILTER_NAME_TO_LINKTYPE'
                )
            continue
        filter_entries[name] = (members.pop(), [item.name for item in group])

    return encap_entries, filter_entries, notes


def _key_repr(key: 'int | str') -> str:
    """Render a dict key the way the committed tables spell it."""
    return repr(key) if isinstance(key, str) else str(key)


def render_dict(name: str, entries: 'dict[Any, tuple[Any, list[str]]]',
                 value_type: str) -> str:
    """Render one ``NAME = cast(..., { ... })`` block, byte-for-byte as it is committed.

    The literal is wrapped in :func:`typing.cast` rather than annotated,
    because mypy reads an :mod:`aenum` member as its ``int`` value, so a
    ``dict[..., Enum_LinkType]`` annotation fails on every entry (#2145).

    Args:
        name: The dict's variable name, e.g. ``ENCAP_TYPE_TO_LINKTYPE``.
        entries: Key -> (enum member, [source names]), key-ascending.
        value_type: The key type's spelling in the ``cast`` target,
            ``dict[...]`` (``int`` or ``str``).

    Returns:
        The complete block, ending in a single newline.

    """
    rows = []  # type: list[tuple[str, str]]
    for key, (member, sources) in entries.items():
        code = f'    {_key_repr(key)}: Enum_LinkType.{member.name},'
        rows.append((code, ','.join(sources)))

    width = max((len(code) for code, _ in rows), default=0) + 2

    lines = [f"{name} = cast('dict[{value_type}, Enum_LinkType]', {{"]
    for code, comment in rows:
        lines.append(f'{code.ljust(width)}# {comment}')
    lines.append('})  # a cast, as mypy reads aenum members as int (#2145)')
    return '\n'.join(lines) + '\n'


def _find_block(lines: 'list[str]', name: str) -> 'tuple[int, int]':
    """Locate ``NAME = cast(..., { ... })`` in a file's lines.

    The block is found by its opening ``NAME = ...{`` line and its first
    closing ``}`` line after that -- sufficient here because no value in
    either table is itself a mapping, so no line before the close can start
    with ``}``.

    Args:
        lines: The file's contents, split on ``'\\n'``.
        name: The dict's variable name.

    Returns:
        The indices of the opening and the closing line.

    Raises:
        EncapSweepError: If *name*'s block cannot be found, which means
            :data:`TARGET` no longer has the shape this script rewrites.

    """
    start = next((index for index, line in enumerate(lines)
                  if line.startswith(f'{name} = ') and line.endswith('{')), None)
    if start is None:
        raise EncapSweepError(f'{TARGET} has no {name!r} block to replace')
    end = next((index for index in range(start + 1, len(lines))
                if lines[index].startswith('}')), None)
    if end is None:
        raise EncapSweepError(f'{TARGET} has no closing brace for {name!r}')
    return start, end


def _replace_block(text: str, name: str, replacement: str) -> str:
    """Swap ``NAME = cast(..., { ... })`` for *replacement* in *text*.

    Args:
        text: The file's current contents.
        name: The dict's variable name.
        replacement: The complete rendered block, from :func:`render_dict`.

    Returns:
        *text* with that one block replaced.

    Raises:
        EncapSweepError: If *name*'s block cannot be found (:func:`_find_block`).

    """
    lines = text.split('\n')
    start, end = _find_block(lines, name)
    return '\n'.join(lines[:start] + replacement.rstrip('\n').split('\n') + lines[end + 1:])


def parse_block(text: str, name: str, linktype: 'Any') -> 'dict[Any, tuple[Any, list[str]]]':
    """Read a committed table back into the entries :func:`render_dict` wrote it from.

    Args:
        text: :data:`TARGET`'s current contents.
        name: The dict's variable name.
        linktype: The :class:`~pcapkit.const.reg.linktype.LinkType` enum.

    Returns:
        Key -> (enum member, [source names]), in the order the block lists them.

    Raises:
        EncapSweepError: If the block cannot be found (:func:`_find_block`), or a
            row in it is not one :func:`render_dict` writes.

    """
    lines = text.split('\n')
    start, end = _find_block(lines, name)
    entries = {}  # type: dict[Any, tuple[Any, list[str]]]
    for line in lines[start + 1:end]:
        match = _ROW.match(line)
        if match is None:
            raise EncapSweepError(f'{TARGET} has a {name!r} row this script does not write: {line!r}')
        key, member, sources = match.groups()
        entries[ast.literal_eval(key)] = (linktype[member], sources.split(','))
    return entries


def settled_keys(committed: 'dict[int, tuple[Any, list[str]]]', entries: 'dict[int, tuple[Any, list[str]]]',
                 resolve: 'Callable[[int], Any]') -> 'set[int]':
    """The keys of a sweep's ``ENCAP_TYPE_TO_LINKTYPE`` entries the committed table settles.

    Args:
        committed: The committed entries, as :func:`parse_block` reads them.
        entries: This sweep's, as :func:`build_tables` returns them.
        resolve: Resolves a committed key for the release swept, as
            :func:`pcapkit.toolkit.pyshark._encap_linktype` does given that release.

    Returns:
        Every key the committed table resolves to the member this sweep measured,
        whose committed member :func:`merge_tables` keeps: one whose row is
        unchanged, and one moved from that release on (#3592).

    """
    return {key for key, (member, _) in entries.items() if key in committed and resolve(key) is member}


def merge_tables(committed: 'dict[Any, tuple[Any, list[str]]]',
                 entries: 'dict[Any, tuple[Any, list[str]]]',
                 seen: 'Collection[Any]', kept: 'Collection[Any]' = ()) -> 'dict[Any, tuple[Any, list[str]]]':
    """Lay one release's sweep over a committed table (see the module docstring).

    Args:
        committed: The table's committed entries, as :func:`parse_block` reads them.
        entries: Its entries from this sweep, as :func:`build_tables` returns them.
        seen: Every key or name this sweep measured, including those
            :func:`build_tables` left out.
        kept: Keys of *entries* whose committed member stands, with this
            sweep's sources.

    Returns:
        Key -> (enum member, [source names]), key-ascending: a key in *seen*
        has its row from *entries*, or none, and any other its committed row.

    """
    merged = {key: row for key, row in committed.items() if key not in seen}
    for key, (member, sources) in entries.items():
        merged[key] = (committed[key][0] if key in kept else member, sources)
    return dict(sorted(merged.items()))


def rewrite(current: str, encap_entries: 'dict[int, tuple[Any, list[str]]]',
            filter_entries: 'dict[str, tuple[Any, list[str]]]') -> str:
    """Return *current* with both dict blocks replaced by freshly rendered ones.

    Args:
        current: :data:`TARGET`'s current contents.
        encap_entries: As returned by :func:`build_tables`.
        filter_entries: As returned by :func:`build_tables`.

    Returns:
        The rewritten contents.

    """
    updated = _replace_block(
        current, 'ENCAP_TYPE_TO_LINKTYPE',
        render_dict('ENCAP_TYPE_TO_LINKTYPE', encap_entries, 'int'),
    )
    return _replace_block(
        updated, 'FILTER_NAME_TO_LINKTYPE',
        render_dict('FILTER_NAME_TO_LINKTYPE', filter_entries, 'str'),
    )


def main(argv: 'Optional[Sequence[str]]' = None) -> int:
    """Command line entry point.

    Args:
        argv: Argument list, defaulting to :data:`sys.argv`.

    Returns:
        ``0`` on success, or when :program:`tshark`/:program:`editcap` are
        absent -- see the module docstring for why that is not a failure.
        ``1`` if ``--check`` found :data:`TARGET` stale.

    Raises:
        EncapSweepError: If :data:`EXPECTED_SWEEPS` records nothing for the
            installed Wireshark, or its sweep's arithmetic does not match the record.

    """
    parser = argparse.ArgumentParser(
        prog='pyshark_encap_map.py',
        description=(
            'Regenerate ENCAP_TYPE_TO_LINKTYPE and FILTER_NAME_TO_LINKTYPE in '
            'pcapkit/toolkit/pyshark.py by sweeping every encapsulation editcap '
            'accepts.'
        ),
    )
    parser.add_argument('--check', action='store_true',
                         help='write nothing; exit non-zero if the committed '
                              'file has drifted')
    parser.add_argument('--editcap', default='editcap',
                         help='editcap binary (default: %(default)s, resolved '
                              'against PATH)')
    parser.add_argument('--tshark', default='tshark',
                         help='tshark binary (default: %(default)s, resolved '
                              'against PATH)')
    parser.add_argument('--source', type=pathlib.Path, default=SOURCE_CAPTURE,
                         help='capture to sweep from (default: %(default)s)')
    args = parser.parse_args(argv)

    editcap = shutil.which(args.editcap)
    tshark = shutil.which(args.tshark)
    if editcap is None or tshark is None:
        missing = [tool for tool, path in (('editcap', editcap), ('tshark', tshark))
                   if path is None]
        print(
            f'{", ".join(missing)} not found on PATH -- skipping. '
            f'ENCAP_TYPE_TO_LINKTYPE and FILTER_NAME_TO_LINKTYPE were measured '
            f'with Wireshark {" and ".join(EXPECTED_SWEEPS)} and nothing here can '
            f're-measure them without it; the committed tables in {TARGET} are left '
            f'exactly as they are.',
            file=sys.stderr,
        )
        return 0

    if not args.source.is_file():
        print(
            f'{args.source} does not exist. It is generated -- run '
            f'"python examples/generators/make_samples.py" first, then re-run '
            f'this script.',
            file=sys.stderr,
        )
        return 0

    # Imported here rather than at module level: this script has to run --
    # and print its --check verdict -- even where pcapkit itself is not
    # importable, which is exactly the case argparse and the earlier
    # tshark/editcap and source-capture checks exist to report cleanly rather
    # than as a bare ImportError traceback.
    #
    # ROOT is put at the front of sys.path, and any pip-installed editable
    # finder is evicted from sys.meta_path first, so that "the LinkType this
    # process sees" is unconditionally *this* checkout's
    # pcapkit/const/reg/linktype.py rather than whatever an unrelated
    # editable install (`pip install -e .` run against a different checkout
    # entirely -- a sibling clone, another git worktree) happens to point
    # at. A meta_path finder is consulted before sys.path is, so inserting
    # ROOT alone is not enough to override one; measured the hard way while
    # regenerating this table across a git worktree whose venv's editable
    # install pointed at the main checkout, where it silently kept reading
    # the main checkout's (older) linktype.py and produced a table that
    # matched the *wrong* base.
    sys.path.insert(0, str(ROOT))
    for _finder in list(sys.meta_path):
        if 'editable' in type(_finder).__module__.lower():
            sys.meta_path.remove(_finder)
    from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
    from pcapkit.toolkit.pyshark import _encap_linktype

    _pcapkit_file = getattr(sys.modules.get('pcapkit'), '__file__', None) or ''
    if not _pcapkit_file.startswith(str(ROOT)):
        raise EncapSweepError(
            f'pcapkit resolved to {_pcapkit_file!r}, not under {ROOT} -- an '
            f'editable install pointed at a different checkout is still '
            f'winning, and this script refuses to measure LinkType membership '
            f'against the wrong tree'
        )

    version = detect_tshark_version(tshark) or ''
    want_accepted, want_writable, want_refused = expected_sweep(version)
    accepted = list_encap_types(editcap)

    measurements = []  # type: list[Measurement]
    refused = []  # type: list[Missing]
    with tempfile.TemporaryDirectory(prefix='pyshark_encap_map_') as tmp:
        tmp_dir = pathlib.Path(tmp)
        for name in accepted:
            result = measure_encap(editcap, tshark, args.source, name, tmp_dir)
            if isinstance(result, Missing):
                refused.append(result)
            else:
                measurements.append(result)

    if len(accepted) != want_accepted:
        raise EncapSweepError(
            f'editcap -T accepted {len(accepted)} encapsulations, expected '
            f'{want_accepted} for Wireshark {version}; every table comment measured '
            f'against that release needs re-checking, not just this script'
        )
    if len(measurements) != want_writable:
        raise EncapSweepError(
            f'{len(measurements)} encapsulations were writable from {args.source}, '
            f'expected {want_writable}'
        )
    if len(refused) != want_refused:
        raise EncapSweepError(
            f'{len(refused)} encapsulations were refused, expected {want_refused}'
        )
    print(f'sweep: {len(accepted)} accepted, {len(measurements)} writable, '
          f'{len(refused)} refused (matches the arithmetic recorded for {version})')

    encap_entries, filter_entries, notes = build_tables(measurements, Enum_LinkType)
    for note in notes:
        print(f'note: {note}', file=sys.stderr)

    current = TARGET.read_text(encoding='utf-8')
    committed = parse_block(current, 'ENCAP_TYPE_TO_LINKTYPE', Enum_LinkType)
    release = tuple(int(part) for part in version.split('.'))
    kept = settled_keys(committed, encap_entries, lambda key: _encap_linktype(key, lambda: release))
    want = rewrite(
        current,
        merge_tables(committed, encap_entries, {item.encap_type for item in measurements}, kept),
        merge_tables(parse_block(current, 'FILTER_NAME_TO_LINKTYPE', Enum_LinkType), filter_entries,
                     {item.root_name for item in measurements if item.root_name is not None}),
    )

    if not args.check:
        if want != current:
            # newline='\n' rather than the default None: every string this
            # script builds already ends its lines in '\n', so on Windows the
            # default would translate each into '\r\n' on the way out and
            # rewrite every line rather than the few that actually
            # changed. .gitattributes' `* text=auto` keeps CRLF from reaching
            # a commit either way, so this is hardening against a noisy local
            # diff, not a fix for output this repository would ever ship.
            TARGET.write_text(want, encoding='utf-8', newline='\n')
            print(f'wrote {TARGET}')
        else:
            print(f'{TARGET} already matches the sweep; nothing to write')
        return 0

    if want == current:
        print(f'{TARGET} matches the sweep')
        return 0

    print(f'{TARGET} has drifted from the sweep', file=sys.stderr)
    sys.stderr.writelines(difflib.unified_diff(
        current.splitlines(keepends=True),
        want.splitlines(keepends=True),
        fromfile=f'{TARGET.name} (committed)',
        tofile=f'{TARGET.name} (regenerated)',
    ))
    return 1


if __name__ == '__main__':
    sys.exit(main())
