Version Compatibility
=====================

.. module:: pcapkit.utilities.compat

:mod:`pcapkit.utilities.compat` exports :func:`scoped_set`, which
backports to Python 3.11 to 3.13 the context-manager token
:meth:`ContextVar.set <contextvars.ContextVar.set>` returns from 3.14
(:issue:`4277`), :data:`THREAD_INHERIT_CONTEXT` (:issue:`4402`), and the Python 3.11
names below, which it ports to 3.10 (:issue:`4493`). On PyPy, importing it
works around |aenum|_ failing to import because its ``aenum._common`` binds no
``NoneType``, by binding the name there and importing |aenum|_ again
(:issue:`1958`). :mod:`pcapkit.utilities.exceptions` imports it first, so the
workaround runs before any module imports |aenum|_.

.. versionremoved:: 1.13.0

   The backports for Python 3.8 to 3.10, with no alias: ``Mapping``, ``Tuple``,
   ``List``, ``Dict``, ``unquote``, ``auto``, ``final``, ``show_flag_values``,
   ``TypeAlias``, ``default_threading_excepthook``, ``get_annotations`` and
   ``UnionType``. Import each from the standard library instead:
   :class:`collections.abc.Mapping`, the builtin :class:`tuple`, :class:`list` and
   :class:`dict`, :func:`urllib.parse.unquote`, :class:`enum.auto`,
   :func:`typing.final`, :func:`enum.show_flag_values`, :data:`typing.TypeAlias`,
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

.. class:: StrEnum

   :class:`enum.StrEnum` from Python 3.11, and a port of it below. A member is its
   :class:`str` value, which :func:`str` and :func:`format` give, and
   :class:`enum.auto` gives the member's lower-cased name.

   .. versionchanged:: 1.13.0

      Below Python 3.11, a port of the standard library's class rather than
      |aenum|_'s, so it takes :class:`enum.auto` (:issue:`4493`).

.. class:: IntEnum

   :class:`enum.IntEnum` from Python 3.11, and below it a subclass whose :func:`str`
   gives a member's :class:`int` value, as 3.11's does, where 3.10's gives
   ``'Class.NAME'``.

   .. versionadded:: 1.13.0

.. function:: localcontext(ctx=None, **kwargs)

   :func:`decimal.localcontext` from Python 3.11, and below it a port taking 3.11's
   keyword attributes: ``prec``, ``rounding``, ``Emin``, ``Emax``, ``capitals``,
   ``clamp``, and ``flags`` and ``traps`` as a dict of every signal. Each is set on
   the copy at the call, so an unknown or invalid one raises there.

   .. versionchanged:: 1.13.0

      Below Python 3.11, copies the context and sets the keyword attributes at the
      call rather than on entering the block, so the block runs in the context as it
      was at the call, and an unknown or invalid attribute raises there, an unknown
      one as :exc:`TypeError` rather than :exc:`AttributeError` (:issue:`4493`).

.. function:: add_note(exc, note)

   :meth:`BaseException.add_note` from Python 3.11, called as ``add_note(exc, note)``,
   and below it a port that appends ``note`` to ``exc.__notes__``, creating the list
   if missing. Python 3.10 prints no notes with a traceback.

   .. versionadded:: 1.13.0
