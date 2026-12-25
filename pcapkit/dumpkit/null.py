# -*- coding: utf-8 -*-
"""Null Dumper
=================

.. module:: pcapkit.dumpkit.null

:mod:`pcapkit.dumpkit.null` holds :class:`NotImplementedIO`, the fallback
dumper for an unsupported output format, which writes nothing.

"""
from typing import TYPE_CHECKING

from pcapkit.dumpkit.common import DumperBase

if TYPE_CHECKING:
    from typing import IO, Any

    from typing_extensions import Literal

__all__ = ['NotImplementedIO']


class NotImplementedIO(DumperBase):
    """Unspecified output format."""

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def kind(self) -> 'Literal["null"]':
        """File format of current dumper."""
        return 'null'

    ##########################################################################
    # Methods.
    ##########################################################################

    def write_block(self, value: 'dict[str, Any]', file: 'IO[str]', *, name: 'object') -> 'None':  # pylint: disable=unused-argument
        """Call this function to write contents.

        Args:
            value: content to be dumped
            file: output file
            name: name of current content block

        """

    ##########################################################################
    # Data models.
    ##########################################################################

    def __call__(self, value: 'dict[str, Any]', *, name: 'object' = None) -> 'NotImplementedIO':  # pylint: disable=unused-argument
        """Dump a new frame.

        Args:
            value: content to be dumped
            name: name of current content block

        Returns:
            The dumper itself (to support chain calling).

        """
        return self

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _dump_header(self) -> 'None':
        """Initially dump file heads and tails."""
