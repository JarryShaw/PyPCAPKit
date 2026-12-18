# -*- coding: utf-8 -*-
"""#3922: no :file:`Makefile` target uploads, tags or pushes.

Create Release tags and publishes every release, past its test gate and the
``github-release`` approval (:file:`docs/source/contributing/releasing.rst`). A target
that uploads skips both, and one that tags or pushes writes refs outside that path, so
no command of the :file:`Makefile`, in a recipe or a variable, runs one :data:`MARKERS`
names. ``dist-clean`` and ``dist-build`` stay as a local build check.

:func:`publishing` reads the commands as make and its shell do, as
JarryShaw/DictDumper@d5e0e40's scan does: continuations and comments as each reads them,
the shell's ``'...'``, ``"..."`` and backslash quoting, and each variable the
:file:`Makefile` assigns, for every target or for one, expanded to the value make gives
it. It errs toward flagging: a command keeps a ``#`` after its start, so a comment there
can flag it but never hide it, each target's values are tried on every recipe, and a
conditional is read as if each branch ran, in order. A marker is searched for anywhere in
a command, so a leading program and its options, as in ``pipenv run twine upload``, hide
nothing, and an option or a ``$`` expansion between a program and its subcommand is read
past. Beyond it are a value make computes (a function, an automatic variable,
``define``) or takes from outside the file, one the shell sets, and the shell's
``$'...'`` and ``$"..."`` quoting and brace expansion. :class:`TestTheScan` checks the
scan on lines that publish and lines that do not. The sdist ships no :file:`Makefile`,
so there the check skips.

"""

from __future__ import annotations

import pathlib
import re
import unittest

#: Test tier (#1958): reads the Makefile, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
MAKEFILE = ROOT / 'Makefile'

#: What may come between a program and its subcommand: an option, with at most one value, or an
#: expansion, make's or the shell's, which may hold options or nothing.
BETWEEN = r'-\S+(?:\s+(?!-)\S+)?|\$\([^()]*\)|\$\{[^{}]*\}|\$\S+'


def command(program: str, subcommand: str) -> re.Pattern[str]:
    """``program subcommand``, past anything :data:`BETWEEN` them, as ``git -C $(DIR) push``."""
    return re.compile(rf'\b{program}(?:\s+(?:{BETWEEN}))*\s+{subcommand}\b')


#: The commands that publish, by route; a route not named here passes unseen.
MARKERS = {
    'twine upload': command('twine', 'upload'),
    'publish': command('(?:flit|hatch|pdm|poetry|uv)', 'publish'),
    'git tag': command('git', 'tag'),
    'git push': command('git', 'push'),
    'gh release': command('gh', 'release'),
    'anaconda upload': command('anaconda', 'upload'),
}
#: Lines each marker must match, among them the recipe lines #3922 removed.
ROUTES = {
    'twine upload': ('pipenv run twine upload dist/* -r pypi --skip-existing',
                     'python -m twine --no-color upload dist/*'),
    'publish': ('uv publish', '$(RUN) hatch publish -r test'),
    'git tag': ('git tag --sign "v$(VERSION)"', 'git -c tag.gpgSign=true tag v1.0.0'),
    'git push': ('git push --tags', 'git -C build push origin HEAD'),
    'gh release': ('gh release create v1.0.0 dist/*', 'GH_REPO=JarryShaw/PyPCAPKit gh release upload v1.0.0 x'),
    'anaconda upload': ('anaconda -t "$$TOKEN" upload dist/*.conda',),
}
#: Lines no marker may match.
BENIGN = ('pipenv run twine check dist/*', 'pipenv run python -m build', 'git status --porcelain',
          'git describe --tags', 'git log --grep tag', 'gh pr view', '.PHONY: dist-upload git-tag')

#: A variable assignment: ``target:`` first if it is for one target, then ``export``, ``override`` or
#: ``private`` if any. A name holds anything but blanks, ``:``, ``#`` and ``=``. ``!=`` takes a command's
#: output, so it assigns nothing here: the scan reads that command as a line of its own.
ASSIGNMENT = re.compile(r'(?:(?P<target>[^:#=]+):(?![:=])\s*)?(?:(?:export|override|private)\s+)*'
                        r'(?P<name>[^\s:#=]+?)\s*(?P<op>:::=|::=|:=|\?=|\+=|!=|=)\s*(?P<value>.*)')
#: ``$$``, which make passes on as ``$``, or a reference to a variable: ``$(NAME)``, ``${NAME}``, or
#: ``$N`` for a name of one character.
REFERENCE = re.compile(r'\$\$|\$\((?P<paren>[^\s:#=$()]+)\)|\$\{(?P<brace>[^\s:#=${}]+)\}|\$(?P<char>[^\s({$])')
#: The shell's ``'...'`` and ``"..."`` quoting, and a character a backslash escapes; not ``$'...'`` or ``$"..."``.
QUOTING = re.compile(r"""'(?P<single>[^']*)'|"(?P<double>(?:[^"\\]|\\.)*)"|\\(?P<escaped>.)""")


def continues(line: str) -> bool:
    """Whether ``line`` runs on into the next: it ends in an odd run of backslashes."""
    return (len(line) - len(line.rstrip('\\'))) % 2 == 1


def logical_lines(text: str) -> list[list[str]]:
    """The lines of ``text``, each with the lines it continues into."""
    groups = [[]]  # type: list[list[str]]
    for line in text.splitlines():
        groups[-1].append(line)
        if not continues(line):
            groups.append([])
    return [group for group in groups if group]


def joined(group: list[str]) -> str:
    """A line outside a recipe and the lines it continues into, joined as make joins them."""
    return ' '.join(line[:-1] if continues(line) else line for line in group)


def uncommented(line: str) -> str:
    """``line`` up to make's comment: a ``#`` outside any reference, unless an odd run of backslashes escapes it.

    That is how make 4.3 and later read it; an older make takes a ``#`` in a reference as a comment too,
    and stops at the reference the comment leaves open.
    """
    index = 0
    while index < len(line):
        if line[index] == '$':
            opening = line[index + 1:index + 2]
            index += 2
            if opening in ('(', '{'):
                closing = ')' if opening == '(' else '}'
                depth = 1
                while index < len(line) and depth:
                    depth += (line[index] == opening) - (line[index] == closing)
                    index += 1
        elif line[index] == '#' and (index - len(line[:index].rstrip('\\'))) % 2 == 0:
            return line[:index]
        else:
            index += 1
    return line


def commands(group: list[str]) -> list[str]:
    """What a line and the lines it continues into can run.

    Outside a recipe, make joins them into one line, a comment whole if it starts as one. A recipe
    line goes to the shell, where a comment ends at its own newline and the lines after it run, so
    each line is read alone, unless it starts as a comment, and joined to the next until one does.
    """
    if not group[0].startswith('\t'):
        text = joined(group)
        return [text] if text.strip() and not text.lstrip().startswith('#') else []
    found = {}  # type: dict[str, None]
    run = ''
    for index, line in enumerate(group):
        line = line.removeprefix('\t')
        line = line[:-1] if continues(line) else line
        # make takes its own `@`, `-` and `+` off the start of a recipe line.
        if line.lstrip(' \t@+-' if index == 0 else ' \t').startswith('#'):
            found[run] = None
            run = ''
        else:
            found[line] = None
            run += line
    found[run] = None
    return [line for line in found if line.strip()]


def expand(text: str, values: dict[str, tuple[str, bool]], seen: frozenset[str] = frozenset()) -> str:
    """``text`` with each reference to a variable of ``values`` replaced as make replaces it.

    ``values`` holds each value with whether it is simple, as ``:=`` makes one, so expanded already.
    """
    def value(match: re.Match[str]) -> str:
        name = match['paren'] or match['brace'] or match['char']
        if name is None or name in seen or name not in values:
            return match[0]
        found, simple = values[name]
        return found if simple else expand(found, values, seen | {name})
    return REFERENCE.sub(value, text)


def assign(values: dict[str, tuple[str, bool]], name: str, op: str, value: str) -> None:
    """Assign ``value`` to ``name`` in ``values`` as make's ``op`` does, for :func:`expand`."""
    simple = op in (':=', '::=', ':::=')
    if op == '+=' and name in values:
        old, simple = values[name]
        values[name] = (f'{old} {expand(value, values) if simple else value}', simple)
    elif op != '?=' or name not in values:
        values[name] = (expand(value, values) if simple else value, simple)


def environments(groups: list[list[str]]) -> list[dict[str, tuple[str, bool]]]:
    """The variables a recipe may see, for :func:`expand`: the Makefile's own, alone and with a target's.

    A target's values hold in its recipe and in those of the targets it needs, so each target's are
    tried on every recipe, and all of them together.
    """
    values = {}  # type: dict[str, tuple[str, bool]]
    targets = {}  # type: dict[str, list[tuple[str, str, str]]]
    together = []  # type: list[tuple[str, str, str]]
    for group in groups:
        # make drops a value's comment, but not the blank before it.
        match = None if group[0].startswith('\t') else ASSIGNMENT.fullmatch(uncommented(joined(group)).lstrip())
        if match is None or match['op'] == '!=':
            continue
        if match['target'] is None:
            assign(values, match['name'], match['op'], match['value'])
        else:
            entry = (match['name'], match['op'], match['value'])
            targets.setdefault(match['target'].strip(), []).append(entry)
            together.append(entry)
    found = [values]
    for entries in [*targets.values(), together] if len(targets) > 1 else targets.values():
        found.append(dict(values))
        for entry in entries:
            assign(found[-1], *entry)
    return found


def unquoted(text: str) -> str:
    """``text`` with the shell's quoting taken off, and a blank it quoted kept from splitting a word."""
    def word(match: re.Match[str]) -> str:
        found = next(group for group in match.groups() if group is not None)
        return re.sub(r'\s', '_', found)
    return QUOTING.sub(word, text)


def publishing(text: str) -> dict[str, list[str]]:
    """Each of :func:`commands` in Makefile ``text`` running one :data:`MARKERS` names, by route.

    Each is matched with the variables of each of :func:`environments` expanded (:func:`expand`), both as
    written, so that a command quoted for ``sh -c`` still counts, and with its quoting taken off
    (:func:`unquoted`).
    """
    groups = logical_lines(text)
    variables = environments(groups)
    found = {}  # type: dict[str, list[str]]
    for group in groups:
        for line in commands(group):
            texts = set()  # type: set[str]
            for values in variables:
                expanded = expand(line, values)
                texts.update((expanded, unquoted(expanded)))
            for route, marker in MARKERS.items():
                if any(marker.search(text) for text in texts):
                    found.setdefault(route, []).append(line.strip())
    return found


class TestTheMakefile(unittest.TestCase):
    """No line of the :file:`Makefile` publishes."""

    def test_no_line_publishes(self) -> None:
        if not MAKEFILE.is_file():
            self.skipTest('Makefile is not shipped in the source distribution')
        text = MAKEFILE.read_text(encoding='utf-8')
        # Not vacuous: the scan reads the recipes.
        self.assertRegex(text, r'(?m)^\t\S', 'the Makefile has no recipe')
        self.assertEqual(publishing(text), {})


class TestTheScan(unittest.TestCase):
    """Lines :func:`publishing` must flag, and lines it must not."""

    def test_each_marker_matches_its_routes(self) -> None:
        self.assertEqual(set(ROUTES), set(MARKERS))
        for route, lines in ROUTES.items():
            for line in lines:
                with self.subTest(route=route, line=line):
                    self.assertEqual(publishing(f'target:\n\t{line}\n'), {route: [line]})

    def test_no_marker_matches_a_line_that_publishes_nothing(self) -> None:
        for line in BENIGN:
            with self.subTest(line=line):
                self.assertEqual(publishing(f'target:\n\t{line}\n'), {})

    def test_it_reads_variables_and_continuations_but_not_comments(self) -> None:
        text = ('UPLOAD = twine upload dist/*\n'
                'release:\n\tgit \\\n\t\tpush --tags\n'
                '# git tag v1\n\t# gh release create\n')
        self.assertEqual(set(publishing(text)), {'twine upload', 'git push'})

    def test_it_expands_the_makefiles_own_variables(self) -> None:
        """A program or a subcommand in a variable, however it is assigned and referenced."""
        for text, routes in (
                ('TWINE = $(RUN) twine\nrelease:\n\t$(TWINE) upload dist/*\n', {'twine upload'}),
                ('GIT = git\nrelease:\n\t$(GIT) tag --sign v1\n\t$(GIT) push --tags\n', {'git tag', 'git push'}),
                ('GIT := git\nrelease:\n\t${GIT} push --tags\n', {'git push'}),
                ('GIT ?= git\nGIT ?= echo\nrelease:\n\t$(GIT) tag v1\n', {'git tag'}),
                ('UPLOAD = twine\nUPLOAD += upload\nrelease:\n\t$(UPLOAD) dist/*\n', {'twine upload'}),
                ('override GH = gh\nrelease:\n\t$(GH) release create v1\n', {'gh release'}),
                ('export GIT = git\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                # A recursive variable expands where it is used, a simple one where it is assigned.
                ('release:\n\t$(LATE) push --tags\nLATE = $(PROGRAM)\nPROGRAM = git\n', {'git push'}),
                ('PROGRAM = git\nEARLY := $(PROGRAM)\nPROGRAM = echo\nrelease:\n\t$(EARLY) push\n', {'git push'}),
                ('PROGRAM = git\nEARLY ::= $(PROGRAM)\nPROGRAM = echo\nrelease:\n\t$(EARLY) push\n', {'git push'}),
                ('PROGRAM = git\nEARLY :::= $(PROGRAM)\nPROGRAM = echo\nrelease:\n\t$(EARLY) push\n', {'git push'}),
                # So does what `+=` adds to a simple one.
                ('ACTION = push\nCMD := git\nCMD += $(ACTION)\nACTION = status\nrelease:\n\t$(CMD) --tags\n',
                 {'git push'}),
                # The shell's own `$(...)`, which make writes as `$$(...)`.
                ('GIT = git\nrelease:\n\techo $$(GIT) push\n', set()),
                # make drops a value's comment, but not the blank before it.
                ('GIT = git # the VCS\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                ('GIT = git # the VCS\nrelease:\n\t$(GIT)push --tags\n', {'git push'}),
                # A `#` in a reference starts no comment (make 4.3 on), nor does one a backslash escapes.
                ('PROGRAM = $(NOTHING:x=#) git\nrelease:\n\t$(PROGRAM) push --tags\n', {'git push'}),
                ('PROGRAM = x\\# ; git\nrelease:\n\t$(PROGRAM) push --tags\n', {'git push'}),
                # A target's value holds in its recipe and in those of the targets it needs.
                ('release: GIT = git\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                ('release: private GIT = git\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                ('release: export GIT = git\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                ('GIT = echo\nrelease: GIT = git\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                ('release: GIT = git\ndocs: GIT = echo\nrelease:\n\t$(GIT) push --tags\n', {'git push'}),
                ('release: build\nrelease: GIT = git\nbuild:\n\t$(GIT) push --tags\n', {'git push'}),
                ('release: build\nrelease: GIT = git\nbuild: ACTION = push\nbuild:\n\t$(GIT) $(ACTION) --tags\n',
                 {'git push'}),
                # Any name make takes, in each form of reference.
                ('G = git\nrelease:\n\t$G push --tags\n', {'git push'}),
                ('GIT-CMD = git\nrelease:\n\t$(GIT-CMD) push --tags\n', {'git push'}),
                ('GIT.CMD = git\nrelease:\n\t${GIT.CMD} push --tags\n', {'git push'}),
        ):
            with self.subTest(text=text):
                self.assertEqual(set(publishing(text)), routes)

    def test_it_reads_past_a_reference_between_program_and_subcommand(self) -> None:
        """A flag set in a variable, as this Makefile keeps its flag sets, assigned here or not."""
        for text, routes in (
                ('release:\n\t$(RUN) twine $(TWINE_FLAGS) upload dist/*\n', {'twine upload'}),
                ('release:\n\tgit ${GIT_FLAGS} -C build push origin HEAD\n', {'git push'}),
                ('TWINE_FLAGS =\nrelease:\n\t$(RUN) twine $(TWINE_FLAGS) upload dist/*\n', {'twine upload'}),
                ('UPLOADER = twine\nFLAGS = --verbose\nrelease:\n\t$(UPLOADER) $(FLAGS) upload dist/*\n',
                 {'twine upload'}),
                # make's one-letter reference, or the shell's own variable.
                ('release:\n\tgit $V push --tags\n', {'git push'}),
                ('release:\n\tgit $$GIT_FLAGS push --tags\n', {'git push'}),
                # `!=` takes a command's output, unknown here, so its reference is read past (make 4.0 on).
                ('FLAGS != echo -C build\nrelease:\n\tgit $(FLAGS) push --tags\n', {'git push'}),
        ):
            with self.subTest(text=text):
                self.assertEqual(set(publishing(text)), routes)

    def test_it_reads_the_shells_quoting(self) -> None:
        """One word to the shell: an option's value, a program, a subcommand, or a command for ``sh -c``."""
        for route, line in (
                ('git push', "bash -c 'git push --tags'"),
                ('git tag', "git -c user.name='Jarry Shaw' tag v1"),
                ('git push', 'git -c "user.name=Jarry Shaw" push --tags'),
                # A double quote a backslash escapes stays inside the double quotes.
                ('git push', f'git -c "user.name=Jarry {chr(92)}"JS{chr(92)}" Shaw" push --tags'),
                ('git tag', 'git -c user.name=Jarry\\ Shaw tag v1'),
                ('anaconda upload', "anaconda -t 'a token' upload dist/*.conda"),
                ('git push', "'git' push --tags"),
                ('git push', 'git "push" --tags'),
        ):
            with self.subTest(line=line):
                self.assertEqual(publishing(f'target:\n\t{line}\n'), {route: [line]})

    def test_a_recipe_comment_ends_at_its_newline(self) -> None:
        """make hands a recipe line and its continuations to one shell, where a comment ends at its newline."""
        for text, routes in (
                ('release:\n\t# git tag --sign v1 && \\\n\tgit push --tags\n', {'git push'}),
                ('release:\n\t@# git tag --sign v1 && \\\n\tgit push --tags\n', {'git push'}),
                ('release:\n\techo ONE && \\\n\t# git tag v1 \\\n\tgit push --tags\n', {'git push'}),
                # A comment later in the line ends at its newline too.
                ('release:\n\techo KEEP # trailing \\\n\tgit push --tags\n', {'git push'}),
                ('release:\n\techo KEEP # trailing\\\n\tgit push --tags\n', {'git push'}),
                # Outside a recipe, make's comment runs on through its continuations, and a line ending in an
                # escaped backslash does not continue.
                ('release:\n\t@echo ALL\n# git tag v1 \\\n\tgit push --tags\n', set()),
                ('release:\n\t@echo ALL\n# git tag v1 \\\\\n\tgit push --tags\n', {'git push'}),
        ):
            with self.subTest(text=text):
                self.assertEqual(set(publishing(text)), routes)


if __name__ == '__main__':
    unittest.main()
