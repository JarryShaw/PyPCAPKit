# -*- coding: utf-8 -*-
"""Whether the IPsec modules beside this one can run their cryptography cases. C.f. #3716.

A module imports :data:`HAS_CRYPTO` rather than calling the probe itself, since
:mod:`tests._dependency_gates` resolves an imported flag through the module defining it.

Nothing here imports :mod:`pcapkit`.

"""
from __future__ import annotations

import importlib.util

__all__ = ['HAS_CRYPTO']


def _cryptography_imports() -> bool:
    """Whether cryptography is installed and its compiled binding loads.

    PyPy 8.0.1's ``pypy3.12`` exports its C API without the ``PyPy`` prefix PyO3
    links against, so a cryptography built there fails to import on an undefined
    ``PyPy*`` symbol (#3201), and ``find_spec`` alone would run the cases against a
    cryptography pcapkit rightly reports unavailable.

    """
    if importlib.util.find_spec('cryptography') is None:
        return False
    try:
        import cryptography.hazmat.primitives.ciphers.aead  # pylint: disable=import-outside-toplevel,unused-import
    except ImportError:
        return False
    return True


HAS_CRYPTO = _cryptography_imports()
