# -*- coding: utf-8 -*-
"""The ``layer=`` and ``protocol=`` stops are typed as the member or a ``str``. C.f. #4456.

A protocol stop matches a name in any case, an alias such as ``'HTTP/2'`` that
is no registry key included, so the owner took option A on #4456: each stop is
typed as the :class:`~pcapkit.protocols.protocol.Layer` or
:class:`~pcapkit.protocols.protocol.ProtocolName` member or a ``str``, and an
alias passes mypy. ``Extractor`` and ``extract`` type ``protocol`` so too and
keep ``layer`` as the member alone. The annotations are read as written, from
the source and from :func:`inspect.signature`, since each is a string naming
types imported only under ``TYPE_CHECKING``.

"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import os
import unittest

#: Test tier (#1958): annotations read from the source, the same on every interpreter.
__tier__ = 'LATEST'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))

#: Root of the protocol package, whose stops are scanned.
PROTOCOLS = os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, 'pcapkit', 'protocols')


def members(annotation: 'str') -> 'set[str]':
    """The top-level members of a union annotation, an ``Optional[...]`` unwrapped into ``None``."""
    text = annotation.strip()
    if text.startswith('Optional[') and text.endswith(']'):
        return members(text[len('Optional['):-1]) | {'None'}
    parts, depth, start = [], 0, 0
    for index, char in enumerate(text):
        depth += char == '['
        depth -= char == ']'
        if char == '|' and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return {part.strip() for part in parts}


def stops() -> 'list[tuple[str, int, str, str]]':
    """Every ``layer`` and ``protocol`` stop under :mod:`pcapkit.protocols`.

    Each is ``(path, line, name, annotation)``. A stop is the ``layer`` and the
    ``protocol`` of a function taking both, whatever their annotation but ``Any``,
    which ``_check_stops`` takes to refuse anything else, or the ``_exlayer`` and
    ``_exproto`` attributes holding one. Alone, a ``layer`` is a stop where typed
    as a ``str`` or a ``Layer``, since otherwise it is a protocol instance, as in
    a checksum cover; a ``protocol`` where typed as a ``ProtocolName``, or as both
    a ``str`` and a ``ProtocolBase``, and never a ``ModuleDescriptor``, since
    otherwise it is a field, an instance or a registration.

    """
    found = []
    for dirpath, _, filenames in os.walk(PROTOCOLS):
        for filename in filenames:
            if not filename.endswith('.py'):
                continue
            path = os.path.join(dirpath, filename)
            with open(path, encoding='utf-8') as file:
                source = file.read()
            tree = ast.parse(source, filename=path)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = node.args
                    pairs = [(arg.arg, arg.annotation, arg.lineno)
                             for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
                    paired = {'layer', 'protocol'} <= {name for name, _, _ in pairs}
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                        and node.target.id in ('_exlayer', '_exproto'):
                    pairs = [({'_exlayer': 'layer', '_exproto': 'protocol'}[node.target.id],
                              node.annotation, node.lineno)]
                    paired = True
                else:
                    continue
                for name, annotation, line in pairs:
                    if name not in ('layer', 'protocol'):
                        continue
                    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
                        text = annotation.value
                    else:
                        text = ast.get_source_segment(source, annotation) or '' if annotation else ''
                    types = members(text)
                    if paired and text == 'Any':
                        continue
                    if not paired and name == 'layer' and not types & {'str', 'Layer'}:
                        continue
                    if not paired and name == 'protocol' and (
                            'ProtocolName' not in types and not {'str', 'ProtocolBase'} <= types
                            or any('ModuleDescriptor' in item for item in types)):
                        continue
                    found.append((os.path.relpath(path, PROTOCOLS), line, name, text))
    return found


class ProtocolStopTests(unittest.TestCase):
    """Every protocol-level stop takes the member or a ``str``, :obj:`None` as no stop."""

    EXPECTED = {
        'layer': {'Layer', 'str', 'None'},
        'protocol': {'ProtocolName', 'str', 'ProtocolBase', 'Type[ProtocolBase]', 'None'},
    }

    def test_every_stop_is_typed_as_the_member_or_a_str(self) -> None:
        found = stops()
        # the scan reaches the base's own stops, so an empty walk cannot pass
        for name in ('layer', 'protocol'):
            self.assertIn(('protocol.py', name), {(path, kind) for path, _, kind, _ in found})
        for path, line, name, annotation in found:
            with self.subTest(path=path, line=line, name=name):
                self.assertEqual(members(annotation), self.EXPECTED[name], annotation)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SignatureTests(unittest.TestCase):
    """The public stops, read as :func:`inspect.signature` gives them."""

    def _members(self, function: 'object', name: 'str') -> 'set[str]':
        annotation = inspect.signature(function).parameters[name].annotation  # type: ignore[arg-type]
        self.assertIsInstance(annotation, str)
        return members(annotation)

    def test_the_protocol_constructor_analyze_and_from_file(self) -> None:
        from pcapkit.protocols.internet.ip.protocol import IP
        from pcapkit.protocols.protocol import Protocol
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.protocols.transport.transport import Transport

        for function in (Protocol.__init__, Protocol.analyze, Protocol.from_file, IP.__init__,
                         Transport.analyze, SCTP.analyze):
            with self.subTest(function=function.__qualname__):
                self.assertLessEqual({'Layer', 'str'}, self._members(function, 'layer'))
                self.assertLessEqual({'ProtocolName', 'str'}, self._members(function, 'protocol'))

    def test_extractor_and_extract_take_an_alias_protocol_and_a_member_layer(self) -> None:
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.interface.core import extract

        for function in (Extractor.__init__, extract):
            with self.subTest(function=function.__qualname__):
                self.assertEqual(self._members(function, 'protocol'), {'Protocols', 'str', 'None'})
                # the reconciliation on #4456 keeps ``layer`` the member alone here
                self.assertNotIn('str', self._members(function, 'layer'))


if __name__ == '__main__':
    unittest.main()
