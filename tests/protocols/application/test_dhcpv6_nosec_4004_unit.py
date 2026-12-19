# -*- coding: utf-8 -*-
"""DHCPv6's unspecified IPv4 defaults carry bandit's B104 marker (#4004).

bandit's B104 reads every ``'0.0.0.0'`` as a bind to all interfaces. In
:mod:`pcapkit.protocols.application.dhcpv6.protocol` each is the IPv4 value a
builder writes when the data leaves it out, so its line carries ``# nosec B104``.
Only this module is read, as ``develop`` holds unmarked sites elsewhere (#4005).

"""
from __future__ import annotations

import ast
import io
import re
import tokenize
import unittest

#: Test tier (#1958): a scan of one module's text, the same on every interpreter.
__tier__ = 'LATEST'

#: A ``nosec`` comment naming B104, spelled as bandit's comment parser accepts it.
NOSEC_B104 = re.compile(r'#\s*nosec:?\s[^#]*\bB104\b')


class DHCPv6NosecTests(unittest.TestCase):
    """The B104 marker on the DHCPv6 builders' IPv4 defaults."""

    def test_every_unspecified_ipv4_literal_carries_the_b104_marker(self) -> None:
        from pcapkit.protocols.application.dhcpv6 import protocol

        with tokenize.open(protocol.__file__) as file:
            text = file.read()
        comments = {token.start[0]: token.string
                    for token in tokenize.generate_tokens(io.StringIO(text).readline)
                    if token.type == tokenize.COMMENT}
        lines = text.splitlines()

        unmarked = {node.lineno: lines[node.lineno - 1].strip() for node in ast.walk(ast.parse(text))
                    if isinstance(node, ast.Constant) and node.value == '0.0.0.0'
                    and NOSEC_B104.search(comments.get(node.lineno, '')) is None}
        self.assertEqual(unmarked, {})


if __name__ == '__main__':
    unittest.main()
