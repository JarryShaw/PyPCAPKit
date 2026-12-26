Version Compatibility
=====================

.. module:: pcapkit.utilities.compat

:mod:`pcapkit.utilities.compat` supplies each name below on an interpreter older
than the version given, and on a newer one exports the standard-library object
in the last column:

.. list-table::
   :header-rows: 1

   * - Name
     - Below
     - Supplied By
     - On Newer Interpreters
   * - ``Mapping``
     - Python 3.9
     - :obj:`typing.Mapping`
     - :class:`collections.abc.Mapping`
   * - ``Tuple``
     - Python 3.9
     - :obj:`typing.Tuple`
     - :class:`tuple`
   * - ``List``
     - Python 3.9
     - :obj:`typing.List`
     - :class:`list`
   * - ``Dict``
     - Python 3.9
     - :obj:`typing.Dict`
     - :class:`dict`
   * - ``unquote``
     - Python 3.9
     - a wrapper that also takes :class:`bytes`
     - :func:`urllib.parse.unquote`
   * - ``TypeAlias``
     - Python 3.10
     - ``typing_extensions.TypeAlias``
     - :data:`typing.TypeAlias`
   * - ``default_threading_excepthook``
     - Python 3.10
     - ``_thread._excepthook``
     - :data:`threading.__excepthook__`
   * - ``get_annotations``
     - Python 3.10
     - a backport that reads a class only
     - :func:`inspect.get_annotations`
   * - ``UnionType``
     - Python 3.10
     - :data:`None`
     - :class:`types.UnionType`
   * - ``StrEnum`` and ``auto``
     - Python 3.11
     - ``aenum.StrEnum`` and ``aenum.auto``
     - :class:`enum.StrEnum` and :class:`enum.auto`
   * - ``final``
     - Python 3.11
     - ``typing_extensions.final``
     - :func:`typing.final`
   * - ``localcontext``
     - Python 3.11
     - a wrapper that also takes ``**kwargs``
     - :func:`decimal.localcontext`
   * - ``show_flag_values``
     - Python 3.11
     - a backport
     - :func:`enum.show_flag_values`

It also exports :mod:`pathlib`, :exc:`ModuleNotFoundError`,
:class:`collections.abc.Collection` and :func:`functools.cached_property`
straight from the standard library, since :mod:`pcapkit` requires Python 3.8 or
later (:issue:`2051`).

.. function:: final(f)

   :func:`typing.final` from Python 3.11 on, and ``typing_extensions.final``
   below it. Both record ``__final__ = True`` on the decorated object at
   runtime, which :class:`~pcapkit.corekit.infoclass.Info` and
   :class:`~pcapkit.protocols.schema.Schema` read to refuse a class
   marked ``@final`` without :func:`~pcapkit.corekit.infoclass.info_final` or
   :func:`~pcapkit.protocols.schema.schema_final`. Plain
   :func:`typing.final` records nothing below 3.11 (gh-90500).

   .. versionchanged:: 1.5.0

      Taken from ``typing_extensions`` below Python 3.11 rather than 3.8, so
      that ``__final__`` is recorded on every supported version (:issue:`778`).

.. function:: unquote(string, encoding='utf-8', errors='replace')

   :func:`urllib.parse.unquote`, which accepts :class:`bytes` from Python 3.9 on.
   Below 3.9, a :class:`bytes` ``string`` is unquoted to octets with
   :func:`urllib.parse.unquote_to_bytes` and then decoded with ``encoding`` and
   ``errors``.

.. data:: default_threading_excepthook

   The interpreter's own default thread exception hook, even when
   :func:`threading.excepthook` has been replaced:
   :data:`threading.__excepthook__` from Python 3.10 on, and ``_thread._excepthook``
   on 3.8 and 3.9.

.. class:: cached_property(func)

   :func:`functools.cached_property` itself.

   .. versionchanged:: 1.5.0

      No longer a backport below Python 3.8, which 1.5.0 does not install on
      (:issue:`2051`).
