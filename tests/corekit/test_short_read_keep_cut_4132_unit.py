# -*- coding: utf-8 -*-
"""GitHub issue #4132: the core records a cut on an info or a data model.

``keep_cut`` keeps a :class:`~pcapkit.corekit.schema.short_read.Cut` on an info as its
``(field, count)`` pair, with the width the parse read the header at when one is
given, which ``cut_at`` reads back and a data model's ``to_dict`` carries.

"""

import unittest

#: Test tier (#1958): no capture, a question about the core's API.
__tier__ = 'LATEST'


def model() -> 'object':
    """A data model of one field, ``a``."""
    from pcapkit.corekit.infoclass import info_final
    from pcapkit.protocols.data import Data

    @info_final
    class Model(Data):
        a: 'int'

        def __init__(self, a: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called

    return Model(a=1)


class KeepCutTests(unittest.TestCase):
    """``keep_cut`` writes the pair ``cut_at`` reads, and the width beside it."""

    def test_keeps_the_pair_not_the_cut(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut, keep_cut

        info = model()
        keep_cut(info, Cut('b', 2, 'declared'))  # type: ignore[arg-type]
        self.assertIs(type(vars(info)['__short_read__']), tuple)
        self.assertEqual(vars(info)['__short_read__'], ('b', 2))
        self.assertNotIn('__short_width__', vars(info))

    def test_keeps_the_width_given(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut, keep_cut

        for width in (0, 9):
            with self.subTest(width=width):
                info = model()
                keep_cut(info, Cut('b', 2), width)  # type: ignore[arg-type]
                self.assertEqual(vars(info)['__short_width__'], width)

    def test_cut_at_reads_it_back(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut, cut_at, keep_cut

        info = model()
        keep_cut(info, Cut('b', 2), 9)  # type: ignore[arg-type]
        record = cut_at(info)  # type: ignore[arg-type]
        self.assertIsInstance(record, Cut)
        self.assertEqual((record.field, record.count, record.cause), ('b', 2, 'capture'))  # type: ignore[union-attr]
        self.assertEqual(info.get('__short_read__'), ('b', 2))  # type: ignore[attr-defined]

    def test_no_cut_keeps_nothing(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at, keep_cut

        info = model()
        keep_cut(info, None, 9)  # type: ignore[arg-type]
        self.assertNotIn('__short_read__', vars(info))
        self.assertNotIn('__short_width__', vars(info))
        self.assertIsNone(cut_at(info))  # type: ignore[arg-type]

    def test_a_data_models_dict_carries_it(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut, keep_cut

        info = model()
        keep_cut(info, Cut('b', 2), 9)  # type: ignore[arg-type]
        dumped = info.to_dict()  # type: ignore[attr-defined]
        self.assertEqual((dumped['__short_read__'], dumped['__short_width__']), (('b', 2), 9))


if __name__ == '__main__':
    unittest.main()
