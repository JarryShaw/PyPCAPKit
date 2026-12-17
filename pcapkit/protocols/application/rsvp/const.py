# -*- coding: utf-8 -*-
"""constants for RSVP protocol

.. versionadded:: 1.13.0

"""

__all__ = ['RSVP_VERSION', 'RSVP_HEADER_LENGTH']

#: Version of RSVP the common header carries (:rfc:`2205#section-3.1.1`).
RSVP_VERSION = 1
#: Octets of the common header (:rfc:`2205#section-3.1.1`).
RSVP_HEADER_LENGTH = 8
