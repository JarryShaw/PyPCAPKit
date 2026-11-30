# -*- coding: utf-8 -*-
"""Threads making a class's first construction at once all finish it (GitHub issue #3243).

An :class:`~pcapkit.corekit.infoclass.Info` or :class:`~pcapkit.protocols.schema.Schema`
class left unfinalised at definition is finalised on its first construction: the names
of every class in its MRO are walked with :func:`dir`, then the class's own namespace is
written. Two threads constructing it at once each walk while the other writes, which
raises "dictionary changed size during iteration" where the interpreter lets a thread
run part way through the walk -- free-threaded CPython kept the first HTTP/1 layer of a
frame as Raw for it. So that finalisation holds
:data:`pcapkit.utilities.importlib.import_lock`, and re-reads the state once it holds it.

CPython walks a namespace in one step, so here the first thread's walk of the class's
own namespace pauses after its first name, until the other thread has constructed the
class or ``WAIT`` has passed. A write made in the pause is the race; with the lock, the
other thread waits it out.

"""
import builtins
import threading
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType
    from typing import Any, Callable

#: Test tier (#1958): races two threads on a lock.
__tier__ = 'ALL'

#: Seconds the paused walk waits for the other thread's construction, which the lock holds up.
WAIT = 2.0


class FirstConstructionTests(unittest.TestCase):
    """A class's first construction, made by two threads at once."""

    def race(self, module: 'ModuleType', klass: 'type', build: 'Callable[[], Any]') -> 'dict[str, Any]':
        """Construct ``klass`` from two threads, the first pausing part way through its walk.

        Args:
            module: The module whose finalisation walks ``klass`` with :func:`dir`.
            klass: A class not constructed yet.
            build: Constructs ``klass``.

        Returns:
            What each thread constructed.

        """
        walking, built = threading.Event(), threading.Event()
        results, errors = {}, []  # type: dict[str, Any], list[BaseException]

        def paused_dir(obj: 'Any') -> 'list[str]':
            if obj is not klass or threading.current_thread() is not first or walking.is_set():
                return builtins.dir(obj)
            names = []
            for index, name in enumerate(vars(obj)):
                if index == 1:
                    walking.set()
                    built.wait(WAIT)
                names.append(name)
            return sorted(set(names).union(builtins.dir(obj)))

        def call(name: 'str') -> 'None':
            try:
                if name == 'second':
                    walking.wait(WAIT)
                results[name] = build()
            except BaseException as error:  # pylint: disable=broad-except
                errors.append(error)
            finally:
                if name == 'second':
                    built.set()

        module.dir = paused_dir  # type: ignore[attr-defined]
        self.addCleanup(delattr, module, 'dir')

        first = threading.Thread(target=call, args=('first',), daemon=True)
        second = threading.Thread(target=call, args=('second',), daemon=True)
        first.start()
        second.start()
        for thread in (first, second):
            thread.join(WAIT * 5)
            self.assertFalse(thread.is_alive(), thread)

        self.assertTrue(walking.is_set())
        self.assertEqual(errors, [])
        return results

    def test_an_info_class_is_finalised_while_another_thread_walks_it(self) -> 'None':
        """The second thread writes nothing in an ``Info`` class while the first walks its namespace."""
        from pcapkit.corekit import infoclass
        from pcapkit.corekit.infoclass import FinalisedState, Info

        class Plain(Info):
            value: int

        results = self.race(infoclass, Plain, lambda: Plain(value=1))
        self.assertIs(Plain.__dict__['__finalised__'], FinalisedState.BASE)
        for name in ('first', 'second'):
            self.assertEqual(dict(results[name]), {'value': 1}, name)

    def test_a_schema_class_is_finalised_while_another_thread_walks_it(self) -> 'None':
        """The second thread writes nothing in a ``Schema`` class while the first walks its namespace."""
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.infoclass import FinalisedState
        from pcapkit.protocols import schema
        from pcapkit.protocols.schema import Schema

        class Plain(Schema):
            value: 'int' = UInt8Field()

        results = self.race(schema, Plain, lambda: Plain(value=1))
        self.assertIs(Plain.__dict__['__finalised__'], FinalisedState.BASE)
        for name in ('first', 'second'):
            self.assertEqual(results[name].pack(), b'\x01', name)


if __name__ == '__main__':
    unittest.main()
