Version Compatibility
=====================

.. module:: pcapkit.utilities.compat

:mod:`pcapkit.utilities.compat` exports :mod:`pathlib`, :exc:`ModuleNotFoundError`,
:class:`collections.abc.Collection` and :func:`functools.cached_property`
straight from the standard library, since :mod:`pcapkit` requires Python 3.11 or
later (:issue:`3699`).

.. versionremoved:: 1.13.0

   The backports for Python 3.8 to 3.10, with no alias: ``Mapping``, ``Tuple``,
   ``List``, ``Dict``, ``unquote``, ``StrEnum``, ``auto``, ``final``,
   ``localcontext``, ``show_flag_values``, ``TypeAlias``,
   ``default_threading_excepthook``, ``get_annotations`` and ``UnionType``.
   Import each from the standard library instead: :class:`collections.abc.Mapping`,
   the builtin :class:`tuple`, :class:`list` and :class:`dict`,
   :func:`urllib.parse.unquote`, :class:`enum.StrEnum`, :class:`enum.auto`,
   :func:`typing.final`, :func:`decimal.localcontext`,
   :func:`enum.show_flag_values`, :data:`typing.TypeAlias`,
   :data:`threading.__excepthook__`, :func:`inspect.get_annotations` and
   :class:`types.UnionType` (:issue:`3699`).

.. class:: cached_property(func)

   :func:`functools.cached_property` itself.

   .. versionchanged:: 1.5.0

      No longer a backport below Python 3.8, which 1.5.0 does not install on
      (:issue:`2051`).
