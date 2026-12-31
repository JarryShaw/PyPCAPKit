Version Compatibility
=====================

.. module:: pcapkit.utilities.compat

:mod:`pcapkit.utilities.compat` exports :func:`scoped_set`, which
backports to Python 3.11 to 3.13 the context-manager token
:meth:`ContextVar.set <contextvars.ContextVar.set>` returns from 3.14
(:issue:`4277`), and :data:`THREAD_INHERIT_CONTEXT` (:issue:`4402`). Every other
name it once re-exported comes from the standard library,
since :mod:`pcapkit` requires Python 3.11 or later (:issue:`3699`). On PyPy, importing it
works around |aenum|_ failing to import because its ``aenum._common`` binds no
``NoneType``, by binding the name there and importing |aenum|_ again
(:issue:`1958`). :mod:`pcapkit.utilities.exceptions` imports it first, so the
workaround runs before any module imports |aenum|_.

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

   The re-exports of names every supported interpreter has, with no alias:
   ``pathlib``, ``ModuleNotFoundError``, ``Collection`` and ``cached_property``.
   Import each from the standard library instead: :mod:`pathlib`, the builtin
   :exc:`ModuleNotFoundError`, :class:`collections.abc.Collection` and
   :func:`functools.cached_property` (:issue:`4254`).

.. function:: scoped_set(var, value)

   Set the :class:`~contextvars.ContextVar` ``var`` to ``value`` for one ``with``
   block, and reset it on leaving the block, an exception included::

      with scoped_set(frame_depth, depth):
          ...

   The set happens at the call, and the block's ``as`` target is the
   :class:`~contextvars.Token` it returns. From Python 3.14 this is
   :meth:`ContextVar.set <contextvars.ContextVar.set>` itself, whose token is its
   own context manager; below it, a backport that behaves the same. A
   :mod:`pcapkit` module scopes a set through it rather than a ``try`` /
   ``finally`` that resets the token, unless the set is conditional
   (:issue:`4277`).

   .. versionadded:: 1.13.0

.. data:: THREAD_INHERIT_CONTEXT
   :type: bool

   Whether a new :class:`threading.Thread` starts in a copy of its starter's
   :class:`~contextvars.Context`: ``sys.flags.thread_inherit_context`` from Python
   3.14, set by ``-X thread_inherit_context`` and on by default on a free-threaded
   build, and :data:`False` below it, where a thread starts in an empty one
   (:issue:`4402`).

   .. versionadded:: 1.13.0
