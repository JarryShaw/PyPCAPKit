# -*- coding: utf-8 -*-

import pathlib
import sys
from builtins import ModuleNotFoundError
from collections.abc import Collection
from functools import cached_property

__all__ = [
    # exceptions
    'ModuleNotFoundError',

    # classes
    'Collection', 'cached_property',

    # modules
    'pathlib',
]

# PyPy 8.0 binds ``NoneType`` in ``builtins``, so aenum 3.1.17's ``_common``,
# which binds its own only on a ``NameError``, binds none, and importing aenum
# fails with ``AttributeError: module 'aenum._common' has no attribute
# 'NoneType'`` (#1958). ``aenum._common`` stays in ``sys.modules``, so binding the
# name there and importing again completes it. This module is imported before
# any pcapkit module that imports aenum.
if sys.implementation.name == 'pypy':
    try:
        import aenum  # pylint: disable=unused-import
    except AttributeError:
        sys.modules['aenum._common'].NoneType = type(None)  # type: ignore[attr-defined]
        import aenum  # pylint: disable=unused-import
