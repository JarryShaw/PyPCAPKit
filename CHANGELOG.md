## 1.10.2 -- unreleased

A bug-fix release: a HIP `LOCATOR_SET` whose Length is short of its locators reads them by their own lengths and warns, and an HTTP/2 PRIORITY or HEADERS frame built from its data model's names keeps its stream dependency. None is a breaking change.

- **Fixed** -- A HIP `LOCATOR_SET` parameter whose Length is short of its locators reads each locator by its own Locator Length ([RFC 8046 Section 4](https://datatracker.ietf.org/doc/html/rfc8046#section-4)), as far as the parameter's padded record runs, where it cut the last at the Length and zero-filled the rest of its address ([#3634](https://github.com/JarryShaw/PyPCAPKit/issues/3634), [#3637](https://github.com/JarryShaw/PyPCAPKit/pull/3637)). Such a parameter is nonconforming, as any whose Length disagrees with its fields is: a parse warns with a `ProtocolWarning` naming it, where only a `packet length < 0` `SchemaWarning` showed, and a rebuild gives back the octets parsed, where it wrote the Length its locators sum to. A construction from such octets raises `ProtocolError`, where it built them.

- **Fixed** -- An HTTP/2 PRIORITY frame, or a HEADERS frame with the PRIORITY flag, built from `frame` fields under its data model's names, as a parsed frame's `to_dict()` holds them, keeps its Exclusive bit and Stream Dependency ([#3636](https://github.com/JarryShaw/PyPCAPKit/issues/3636), [#3638](https://github.com/JarryShaw/PyPCAPKit/pull/3638)). Their builders took the two only as `excl_dep` and `sid_dep`, so such a rebuild dropped the model's `excl_dependency` and `stream_dependency` and wrote the defaults. They take the model's names as well, and a value given under both names raises `UnexpectedKeyword`. The HEADERS builder takes the PRIORITY flag too, as the new `priority` keyword or a `flags` mapping's `PRIORITY`, so a frame without the flag, whose model holds a `stream_dependency` of 0, rebuilds without the priority fields ([RFC 9113 Section 6.2](https://datatracker.ietf.org/doc/html/rfc9113#section-6.2)); left unset, the flag is set wherever `sid_dep` is given.

---

Full changelog: <https://jarryshaw.github.io/PyPCAPKit/changelog.html>
