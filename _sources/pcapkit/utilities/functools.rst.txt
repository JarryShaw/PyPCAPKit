Keyword Aliases
===============

.. module:: pcapkit.utilities.functools

:mod:`pcapkit.utilities.functools` holds :func:`keyword_aliases`, which lets a
function take some of its keywords under other names as well. A builder of
:mod:`pcapkit.protocols` takes through it the names its data model gives the
fields it builds from, so a rebuild from a parsed model's fields, or from its
``to_dict()``, keeps them (:issue:`3602`). It wraps any function and imports no
protocol, so it is in :mod:`pcapkit.utilities`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.10.1

.. autofunction:: pcapkit.utilities.functools.keyword_aliases
