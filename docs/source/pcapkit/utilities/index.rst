================
Module Utilities
================

.. module:: pcapkit.utilities

:mod:`pcapkit.utilities` holds the cross-cutting services :mod:`pcapkit` is
built with, and imports nothing from :mod:`pcapkit` outside itself (see
:ref:`utilities-or-corekit`):

* user-refined exceptions and warnings, and logging;
* the tunable limits of :mod:`~pcapkit.utilities.config`;
* a compatibility layer, timestamp conversion, sequence-number arithmetic,
  the :mod:`lines <pcapkit.utilities.lines>` text protocols exchange, and pickle
  reductions;
* the :mod:`checks <pcapkit.utilities.conformance>` a reader makes of a value
  that breaks a format or value rule, or that no rule covers but is odd;
* the :mod:`context variables <pcapkit.utilities.contextvars>` its modules
  share, :mod:`lazy imports <pcapkit.utilities.importlib>` for a package's
  exports, an :mod:`abstract-class check <pcapkit.utilities.inspect>` that
  reads no interpreter flag, a :mod:`callback runner
  <pcapkit.utilities.callbacks>` that a raising callback does not stop, and
  :mod:`keyword aliases <pcapkit.utilities.functools>`;
* wrappers around third-party libraries.

.. toctree::
   :maxdepth: 2

   exceptions
   warnings
   logging
   config
   chardet
   datetime
   seqnum
   lines
   pickle
   conformance
   contextvars
   importlib
   inspect
   callbacks
   functools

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
