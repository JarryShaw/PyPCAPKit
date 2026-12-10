# -*- coding: utf-8 -*-
"""Pins on what :mod:`pcapkit` leaves undissected (#3008).

:mod:`~tests.protocols.undissected.codes` holds a module per module of
:file:`examples/generators/option_families/`, pinning the codes of its families that
have no per-entry handler, and one pinning the SCTP payload protocol identifiers no
dissector is bound to. :mod:`~tests.protocols.undissected.stubs` holds a module per
placeholder under :file:`pcapkit/protocols/*/NotImplemented/`, pinning what its code
or port reaches. :mod:`tests.protocols.undissected._ledger` is the reader they share.

"""
