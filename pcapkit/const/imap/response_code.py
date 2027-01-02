# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""IMAP Response Code
========================

.. module:: pcapkit.const.imap.response_code

This module contains the constant enumeration for **IMAP Response Code**,
which is automatically generated from :class:`pcapkit.vendor.imap.response_code.ResponseCode`.

"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from aenum import StrEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.corekit.sentinels import NO_DEFAULT
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ResponseCode']


class ResponseCode(EnumRegistry, StrEnum):
    """[ResponseCode] IMAP Response Code"""

    #: NEWNAME, obsolete [:rfc:`2060`]
    NEWNAME = 'NEWNAME'

    #: REFERRAL [:rfc:`2221`]
    REFERRAL = 'REFERRAL'

    #: ALERT [:rfc:`3501`][:rfc:`9051`]
    ALERT = 'ALERT'

    #: BADCHARSET [:rfc:`3501`][:rfc:`9051`]
    BADCHARSET = 'BADCHARSET'

    #: PARSE [:rfc:`3501`][:rfc:`9051`]
    PARSE = 'PARSE'

    #: PERMANENTFLAGS [:rfc:`3501`][:rfc:`9051`]
    PERMANENTFLAGS = 'PERMANENTFLAGS'

    #: READ-ONLY [:rfc:`3501`][:rfc:`9051`]
    READ_ONLY = 'READ-ONLY'

    #: READ-WRITE [:rfc:`3501`][:rfc:`9051`]
    READ_WRITE = 'READ-WRITE'

    #: TRYCREATE [:rfc:`3501`][:rfc:`9051`]
    TRYCREATE = 'TRYCREATE'

    #: UIDNEXT [:rfc:`3501`][:rfc:`9051`]
    UIDNEXT = 'UIDNEXT'

    #: UIDVALIDITY [:rfc:`3501`][:rfc:`9051`]
    UIDVALIDITY = 'UIDVALIDITY'

    #: UNSEEN [:rfc:`3501`][:rfc:`9051`]
    UNSEEN = 'UNSEEN'

    #: UNKNOWN-CTE [:rfc:`3516`][:rfc:`9051`]
    UNKNOWN_CTE = 'UNKNOWN-CTE'

    #: UIDNOTSTICKY [:rfc:`4315`][:rfc:`9051`]
    UIDNOTSTICKY = 'UIDNOTSTICKY'

    #: APPENDUID [:rfc:`4315`][:rfc:`9051`]
    APPENDUID = 'APPENDUID'

    #: COPYUID [:rfc:`4315`][:rfc:`9051`]
    COPYUID = 'COPYUID'

    #: URLMECH [:rfc:`4467`]
    URLMECH = 'URLMECH'

    #: TOOBIG [:rfc:`4469`]
    TOOBIG = 'TOOBIG'

    #: BADURL [:rfc:`4469`]
    BADURL = 'BADURL'

    #: HIGHESTMODSEQ [:rfc:`4551`]
    HIGHESTMODSEQ = 'HIGHESTMODSEQ'

    #: NOMODSEQ [:rfc:`4551`]
    NOMODSEQ = 'NOMODSEQ'

    #: MODIFIED [:rfc:`4551`]
    MODIFIED = 'MODIFIED'

    #: COMPRESSIONACTIVE [:rfc:`4978`]
    COMPRESSIONACTIVE = 'COMPRESSIONACTIVE'

    #: CLOSED [:rfc:`5162`][:rfc:`9051`]
    CLOSED = 'CLOSED'

    #: NOTSAVED [:rfc:`5182`]
    NOTSAVED = 'NOTSAVED'

    #: BADCOMPARATOR [:rfc:`5255`]
    BADCOMPARATOR = 'BADCOMPARATOR'

    #: ANNOTATE [:rfc:`5257`]
    ANNOTATE = 'ANNOTATE'

    #: ANNOTATIONS [:rfc:`5257`]
    ANNOTATIONS = 'ANNOTATIONS'

    #: TEMPFAIL [:rfc:`5259`]
    TEMPFAIL = 'TEMPFAIL'

    #: MAXCONVERTMESSAGES [:rfc:`5259`]
    MAXCONVERTMESSAGES = 'MAXCONVERTMESSAGES'

    #: MAXCONVERTPARTS [:rfc:`5259`]
    MAXCONVERTPARTS = 'MAXCONVERTPARTS'

    #: NOUPDATE [:rfc:`5267`]
    NOUPDATE = 'NOUPDATE'

    #: NOTIFICATIONOVERFLOW [:rfc:`5465`]
    NOTIFICATIONOVERFLOW = 'NOTIFICATIONOVERFLOW'

    #: BADEVENT [:rfc:`5465`]
    BADEVENT = 'BADEVENT'

    #: UNDEFINED-FILTER [:rfc:`5466`]
    UNDEFINED_FILTER = 'UNDEFINED-FILTER'

    #: METADATA [:rfc:`5464`]
    METADATA = 'METADATA'

    #: UNAVAILABLE [:rfc:`5530`][:rfc:`9051`]
    UNAVAILABLE = 'UNAVAILABLE'

    #: AUTHENTICATIONFAILED [:rfc:`5530`][:rfc:`9051`]
    AUTHENTICATIONFAILED = 'AUTHENTICATIONFAILED'

    #: AUTHORIZATIONFAILED [:rfc:`5530`][:rfc:`9051`]
    AUTHORIZATIONFAILED = 'AUTHORIZATIONFAILED'

    #: EXPIRED [:rfc:`5530`][:rfc:`9051`]
    EXPIRED = 'EXPIRED'

    #: PRIVACYREQUIRED [:rfc:`5530`][:rfc:`9051`]
    PRIVACYREQUIRED = 'PRIVACYREQUIRED'

    #: CONTACTADMIN [:rfc:`5530`][:rfc:`9051`]
    CONTACTADMIN = 'CONTACTADMIN'

    #: NOPERM [:rfc:`5530`][:rfc:`9051`]
    NOPERM = 'NOPERM'

    #: INUSE [:rfc:`5530`][:rfc:`9051`]
    INUSE = 'INUSE'

    #: EXPUNGEISSUED [:rfc:`5530`][:rfc:`9051`]
    EXPUNGEISSUED = 'EXPUNGEISSUED'

    #: CORRUPTION [:rfc:`5530`][:rfc:`9051`]
    CORRUPTION = 'CORRUPTION'

    #: SERVERBUG [:rfc:`5530`][:rfc:`9051`]
    SERVERBUG = 'SERVERBUG'

    #: CLIENTBUG [:rfc:`5530`][:rfc:`9051`]
    CLIENTBUG = 'CLIENTBUG'

    #: CANNOT [:rfc:`5530`][:rfc:`9051`]
    CANNOT = 'CANNOT'

    #: LIMIT [:rfc:`5530`][:rfc:`9051`]
    LIMIT = 'LIMIT'

    #: OVERQUOTA [:rfc:`5530`][:rfc:`9051`]
    OVERQUOTA = 'OVERQUOTA'

    #: ALREADYEXISTS [:rfc:`5530`][:rfc:`9051`]
    ALREADYEXISTS = 'ALREADYEXISTS'

    #: NONEXISTENT [:rfc:`5530`][:rfc:`9051`]
    NONEXISTENT = 'NONEXISTENT'

    #: USEATTR [:rfc:`6154`]
    USEATTR = 'USEATTR'

    #: DOWNGRADED [:rfc:`6858`]
    DOWNGRADED = 'DOWNGRADED'

    #: MAILBOXID [:rfc:`8474`]
    MAILBOXID = 'MAILBOXID'

    #: CAPABILITY [:rfc:`3501`][:rfc:`9051`]
    CAPABILITY = 'CAPABILITY'

    #: HASCHILDREN [:rfc:`9051`]
    HASCHILDREN = 'HASCHILDREN'

    #: UIDREQUIRED [:rfc:`9586`]
    UIDREQUIRED = 'UIDREQUIRED'

    #: INPROGRESS [:rfc:`9585`]
    INPROGRESS = 'INPROGRESS'

    #: TOOMANY [:rfc:`10022`]
    TOOMANY = 'TOOMANY'

    #: TOOFEW [:rfc:`10022`]
    TOOFEW = 'TOOFEW'

    @classmethod
    def get(cls, key: Any, default: Any = NO_DEFAULT) -> ResponseCode:
        """Resolve ``key`` to a member, folding a :class:`str` to upper case.

        A response code is read case-insensitively (:rfc:`9051#section-9`),
        and each member is valued its code in upper case.

        Args:
            key: Key to get enum item.
            default: An already-registered value to fall back to, as
                :meth:`~pcapkit.corekit.enum.EnumLookup.get` takes it.

        Returns:
            The member ``key`` names or carries.

        Raises:
            EnumKeyError: If ``key`` names no member and there is no usable
                ``default``.
            EnumValueError: If ``key`` is not a :class:`str` and there is no
                usable ``default``.

        """
        if isinstance(key, str):
            return super().get(key.upper(), default)
        return super().get(key, default)

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is a code, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not a :class:`str` holding an
                ``atom``, as the ``resp-text-code`` grammar of
                :rfc:`9051#section-9` opens with one.

        """
        if not (isinstance(value, str) and re.fullmatch(r'[\x21\x23\x24\x26\x27\x2b-\x5b\x5e-\x7a\x7c-\x7e]+', value)):
            raise EnumValueError(f'{value!r} is not a valid {cls.__name__}')

    @classmethod
    def _missing_(cls, value: str) -> ResponseCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item, matched case-insensitively
                (:rfc:`9051#section-9`). A code no member carries resolves to an
                unregistered member named after it in upper case and valued as
                given (:issue:`860`).

        """
        if not (isinstance(value, str) and re.fullmatch(r'[\x21\x23\x24\x26\x27\x2b-\x5b\x5e-\x7a\x7c-\x7e]+', value)):
            raise ValueError(f'{value!r} is not a valid {cls.__name__}')
        if (code := value.upper()) in cls._value2member_map_:
            return cls._value2member_map_[code]
        return cls._unregistered_member(value, code)
