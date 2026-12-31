Keyword Aliases
===============

.. module:: pcapkit.utilities.functools

:mod:`pcapkit.utilities.functools` holds :func:`keyword_aliases`, which lets a
function take some of its keywords under other names as well. A builder of
:mod:`pcapkit.protocols` takes through it the names its data model gives the
fields it builds from, so a rebuild from a parsed model's fields, or from its
``to_dict()``, keeps them (:issue:`3602`). A protocol's
:attr:`~pcapkit.protocols.protocol.ProtocolBase.__rebuild_aliases__` takes the same
syntax, which :func:`check_aliases` checks and :func:`apply_aliases` follows. It wraps
any function and imports no protocol, so it is in :mod:`pcapkit.utilities`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.10.1

.. autofunction:: pcapkit.utilities.functools.keyword_aliases

.. autofunction:: pcapkit.utilities.functools.check_aliases

.. autofunction:: pcapkit.utilities.functools.apply_aliases
