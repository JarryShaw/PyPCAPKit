# -*- coding: utf-8 -*-
"""Read the code ledgers' ``WONTFIX`` tables for :file:`docs/source/wontfix.rst` (#3984).

Each ``test_*_unit.py`` under :file:`tests/protocols/undissected/codes/` files the
codes an issue closed as not planned in its ``WONTFIX`` table, per family, each with
that issue. :func:`rst` renders them by reason, then as one table per registry, which the
``wontfix-ledger`` directive of :file:`docs/source/conf.py` parses as the page builds,
so the page holds no copy of a ledger to drift from it. The tables are read with
:mod:`ast`, and only :func:`rows` imports :mod:`pcapkit`, for each code's number.

"""
from __future__ import annotations

import ast
import importlib
import pathlib
import re
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parents[1]
#: The code ledgers.
LEDGERS = ROOT / 'tests' / 'protocols' / 'undissected' / 'codes'

#: A ``WONTFIX`` entry: the issue that closed its code as not planned, then, where the
#: entry records it, the reason after a colon.
ENTRY = re.compile(r'#(?P<issue>[1-9][0-9]*)(?:: (?P<reason>\S.*))?')

#: Per family label, the registry's title, its enumeration as ``module:QualName``, and
#: how a code's number is written.
REGISTRIES = {
    'icmpv4-type': ('ICMPv4 Types', 'pcapkit.const.icmp.type:Type', '{}'),
    'ipv4-option': ('IPv4 Options', 'pcapkit.const.ipv4.option_number:OptionNumber', '{}'),
    'ipv6-route-type': ('IPv6 Routing Types', 'pcapkit.const.ipv6.routing:Routing', '{}'),
    'pcapng-block': ('PCAP-NG Block Types', 'pcapkit.const.pcapng.block_type:BlockType', '{:#010x}'),
    'ppp-control': ('PPP Protocol Numbers', 'pcapkit.const.ppp.protocol:Protocol', '{:#06x}'),
    'sctp-ppid': ('SCTP Payload Protocol Identifiers',
                  'pcapkit.const.sctp.payload_protocol_identifier:PayloadProtocolIdentifier', '{}'),
    'tcp-option': ('TCP Options', 'pcapkit.const.tcp.option:Option', '{}'),
}  # type: dict[str, tuple[str, str, str]]

#: Per issue, the reason it gives for closing its codes as not planned, for the
#: entries that record none of their own.
REASONS = {
    3026: 'no published format: registered without one, or defined only in its project\'s code',
    3041: 'no published format',
    3042: 'no published format',
    3043: 'no specification: the registry cites no document, and none gives a layout',
    3044: 'no specification: no public description of the message exists',
    3045: 'no published format: the registration names no document',
    3046: 'no payload format: the service carries arbitrary octets',
    3543: 'no published format',
}  # type: dict[int, str]


class Entry(NamedTuple):
    """One ``WONTFIX`` entry of a ledger."""

    #: The ledger, relative to the repository root.
    ledger: 'str'
    #: The family label.
    family: 'str'
    #: The code's name in its enumeration.
    name: 'str'
    #: The issue that closed it as not planned.
    issue: 'int'
    #: Why: the entry's own reason, or else its issue's in :data:`REASONS`, empty
    #: when neither gives one.
    reason: 'str'


def entries() -> 'list[Entry]':
    """Every ``WONTFIX`` entry of the ledgers, by ledger, family and wire order."""
    found = []  # type: list[Entry]
    for path in sorted(LEDGERS.glob('test_*_unit.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'), str(path))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id == 'WONTFIX' for target in node.targets)):
                continue
            for family, codes in ast.literal_eval(node.value).items():
                for name, value in codes.items():
                    match = ENTRY.fullmatch(value)
                    if match is None:
                        raise ValueError(f'{path.name}: {family}/{name} is neither #NNN nor #NNN: reason')
                    issue = int(match['issue'])
                    found.append(Entry(path.relative_to(ROOT).as_posix(), family, name, issue,
                                       match['reason'] or REASONS.get(issue, '')))
    return found


def enumeration(family: 'str') -> 'type':
    """The enumeration of family ``family``'s codes."""
    module, _, qualname = REGISTRIES[family][1].partition(':')
    return getattr(importlib.import_module(module), qualname)


def rows() -> 'dict[str, list[tuple[str, Entry]]]':
    """Per family label, each entry with its code's number as the page writes it."""
    table = {}  # type: dict[str, list[tuple[str, Entry]]]
    for entry in entries():
        number = REGISTRIES[entry.family][2].format(enumeration(entry.family)[entry.name].value)
        table.setdefault(entry.family, []).append((number, entry))
    return table


def rst() -> 'list[str]':
    """The page's tables, as reStructuredText lines: the reasons, then one per registry."""
    tables = sorted(rows().items(), key=lambda item: REGISTRIES[item[0]][0])
    reasons = {}  # type: dict[str, tuple[set[str], set[int]]]
    for family, table in tables:
        for _, entry in table:
            titles, issues = reasons.setdefault(entry.reason, (set(), set()))
            titles.add(REGISTRIES[family][0])
            issues.add(entry.issue)
    lines = ['By Reason', '-' * len('By Reason'), '', '.. list-table::', '   :header-rows: 1', '',
             '   * - Reason', '     - Registries', '     - Rulings']
    for reason, (titles, issues) in sorted(reasons.items()):
        lines += [f'   * - {reason}', f'     - {", ".join(sorted(titles))}',
                  '     - ' + ', '.join(f':issue:`{issue}`' for issue in sorted(issues))]
    lines.append('')
    for family, table in tables:
        title, path, _ = REGISTRIES[family]
        lines += [title, '-' * len(title), '',
                  f':class:`~{path.replace(":", ".")}`, filed in :file:`{table[0][1].ledger}`.', '',
                  '.. list-table::', '   :header-rows: 1', '',
                  '   * - Number', '     - Name', '     - Reason', '     - Ruling']
        for number, entry in table:
            lines += [f'   * - ``{number}``', f'     - ``{entry.name}``', f'     - {entry.reason}',
                      f'     - :issue:`{entry.issue}`']
        lines.append('')
    return lines
