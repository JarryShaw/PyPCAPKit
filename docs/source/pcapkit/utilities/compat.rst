Version Compatibility
=====================

.. module:: pcapkit.utilities.compat

:mod:`pcapkit.utilities.compat` exports :func:`scoped_set`, which
backports to Python 3.11 to 3.13 the context-manager token
:meth:`ContextVar.set <contextvars.ContextVar.set>` returns from 3.14
(:issue:`4277`), :data:`THREAD_INHERIT_CONTEXT` (:issue:`4402`), and the Python 3.11
names below, with stand-ins for 3.10 (:issue:`4493`). On PyPy, importing it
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

.. class:: IntFlag

   :class:`enum.IntFlag` from Python 3.11, and |aenum|_'s below it, which names a
   composite value and gives its :func:`repr` as 3.11's does, as ``'A|C'`` and
   ``<Bits.A|C: 5>``, where 3.10's :class:`enum.IntFlag` gives :data:`None` and the
   members in reverse, bar a case below. For a class ``C``, with HTTP/2's ``HEADERS``
   flags (bits 0, 2, 3 and 5) where a bullet names them, |aenum|_'s differs from 3.11's
   in ways that include these:

   * A negative value from ``-64`` to ``-1``, 64 being the power of two above ``C``'s
     highest bit, keeps only its members' bits, and so does ``~`` of a value from 0 to
     63: ``~C.END_STREAM`` is 44 and ``C(-1)`` is 45, where 3.11's are 62 and 63.
   * ``C(0) in value`` is :data:`False`, where 3.11's is :data:`True`. An :class:`int`,
     such as another class's :class:`int` member, ``in`` a value gives a :class:`bool`,
     where 3.11's raises :exc:`TypeError`.
   * ``x in C`` is :data:`True` for a value of ``C`` that is not a member, such as a
     composite, a zero or an undeclared bit, and for another class's :class:`int` member
     whose value ``C`` already holds, as a member's or one built before, where 3.11's is
     :data:`False`. For an object that is not an enum member, such as an :class:`int`, a
     :class:`str` or :data:`None`, it gives a :class:`bool`, where 3.11's raises
     :exc:`TypeError`.
   * ``C['END_STREAM|PADDED']``, or any other member names joined by ``|``, gives their
     value, where 3.11's raises :exc:`KeyError`. A hashable key that is not a
     :class:`str` raises :exc:`KeyError` only if ``'|' in key`` is :data:`False`, as for
     a :class:`tuple` of names, where 3.11's always does: ``C[1]`` and ``C[None]`` raise
     :exc:`TypeError`.
   * Calling a class with no members gives a value for an :class:`int`, as ``E(0)``
     gives ``<E: 0>``, and raises :exc:`ValueError` otherwise, where 3.11's always
     raises :exc:`TypeError`.
   * A member set to ``enum.auto()`` raises :exc:`TypeError` as the class is created,
     where 3.11's takes it. |aenum|_'s ``auto()`` works.
   * The name and :func:`repr` of a value holding a bit that no single-bit member has
     include a member of several bits only if it shares no bit with a single-bit member,
     with the rest as a number, where 3.11's include every member of several bits the
     value holds: with members ``A = 1`` and ``AC = 5``, ``C(7)`` is named ``'A|6'``,
     where 3.11's is ``'A|AC|2'``.
   * Iterating a value skips each bit that only members of several bits have, where
     3.11's gives ``C(bit)`` for it once that value has been built, and :data:`None`
     before.
   * A class is not a subclass of :class:`enum.IntFlag`, though it is of
     :class:`enum.Flag` and :class:`int`.
   * A class's :func:`repr` is ``<aenum 'C'>`` and its ``__members__`` an
     :class:`~collections.OrderedDict`, where 3.11's are ``<flag 'C'>`` and a
     :class:`types.MappingProxyType`.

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
