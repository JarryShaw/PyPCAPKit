# -*- coding: utf-8 -*-
"""Every :mod:`pcapkit` module that annotates defers its annotations (GitHub issue #4493).

Each opens with ``from __future__ import annotations`` (:pep:`563`), so an annotation
is stored as its source text on every supported interpreter, and is written without
quotes. Below a docstring the import is on the next line, as the owner ruled in
review of PR #4515; a module with no docstring takes it first, or one blank line
below its opening comments. One blank line follows it. The :mod:`pcapkit.vendor`
crawler templates render the same import, so placed, into each :mod:`pcapkit.const`
module they generate, and write their annotations and member lines unquoted too, or
the next regeneration would undo both. A template is checked as the text it renders,
each replacement field stood in for, so no crawler runs.

A package ``__init__.py`` that annotates nothing goes without it: the import
defers nothing there, and binds a public ``annotations`` in the package's
namespace, which :file:`tests/project/test_public_api.py` reads as an export.

This module is unit-tier: it reads source text and never imports the package.

"""
import ast
import pathlib
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Iterator

#: Repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Package directory checked.
PACKAGE = ROOT / 'pcapkit'

#: Modules left without the import, by path relative to :data:`ROOT`: the
#: SNMP module pycrate_asn1c writes verbatim, which annotates nothing (#3688).
EXCEPTIONS = frozenset({'pcapkit/protocols/application/snmp/asn1/_snmp.py'})

#: What every module and every template carries.
FUTURE = 'from __future__ import annotations'

#: A crawler whose template puts a blank line above the import and quotes a
#: class-body annotation, and whose member line quotes its own, for the
#: planted-defect check.
PLANTED_CRAWLER = '''\
T = f"""\\
# -*- coding: utf-8 -*-
'Doc.'

from __future__ import annotations
{IMPORT}import os
class {NAME}:
    x: 'int'
"""


M = f"{name}: 'T' = {code}"
'''


def modules(bare: 'bool' = False) -> 'Iterator[pathlib.Path]':
    """Every module of the package that takes the import, or with ``bare`` every one that does not."""
    for path in sorted(PACKAGE.rglob('*.py')):
        skip = path.relative_to(ROOT).as_posix() in EXCEPTIONS or (
            path.name == '__init__.py' and not annotates(ast.parse(path.read_text(encoding='utf-8'))))
        if skip is bare:
            yield path


def annotates(tree: 'ast.Module') -> 'bool':
    """Whether a module holds any annotation."""
    return any(isinstance(node, ast.AnnAssign) or (
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (node.returns is not None or any(
            arg.annotation is not None for arg in (*node.args.posonlyargs, *node.args.args,
                                                   *node.args.kwonlyargs, node.args.vararg, node.args.kwarg)
            if arg is not None)))
        for node in ast.walk(tree))


def defers_annotations(tree: 'ast.Module') -> 'bool':
    """Whether the first statement after the docstring is the future import."""
    body = tree.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return bool(body) and isinstance(body[0], ast.ImportFrom) and body[0].module == '__future__' \
        and any(alias.name == 'annotations' for alias in body[0].names)


def misplaced(text: 'str') -> 'str | None':
    """Why the future import in ``text`` is not where it goes, or ``None`` if it is.

    Below a docstring it is on the next line, as ruled in review of PR #4515. In a
    module with no docstring it is the first line, or one blank line below the
    comments that open the module. One blank line follows it, two before a ``def``
    or ``class``, as isort has it.
    """
    tree = ast.parse(text)
    if not defers_annotations(tree):
        return None
    body, lines = tree.body, text.splitlines()
    if isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        (doc, future), rest = body[:2], body[2:]
        want = doc.end_lineno + 1
    else:
        future, rest = body[0], body[1:]
        comments = [index for index, row in enumerate(lines[:future.lineno - 1]) if row.strip()]
        want = comments[-1] + 3 if comments else 1
    if future.lineno != want:
        return f'line {future.lineno}, not line {want}'
    if not rest:
        return None
    after = rest[0]
    start = after.decorator_list[0].lineno if getattr(after, 'decorator_list', None) else after.lineno
    gap = next((index for index, row in enumerate(lines[future.end_lineno:start - 1]) if row.strip()),
               start - 1 - future.end_lineno)
    want = 2 if isinstance(after, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else 1
    return None if gap == want else f'{gap} blank lines after it, not {want}'


def quoted_annotations(tree: 'ast.Module') -> 'Iterator[int]':
    """Yield the line of every annotation written as, or holding, a string literal.

    A string inside ``Literal[...]`` is a value, and so is ``Annotated``'s metadata,
    so neither counts.
    """
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            anns = [arg.annotation for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                               args.vararg, args.kwarg) if arg is not None]
            anns.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            anns = [node.annotation]
        else:
            continue
        for ann in anns:
            if ann is not None:
                yield from _strings(ann)


def _strings(node: 'ast.expr') -> 'Iterator[int]':
    """Yield the line of each string literal ``node`` uses as a type."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            yield node.lineno
        return
    if isinstance(node, ast.Subscript):
        name = node.value.attr if isinstance(node.value, ast.Attribute) else getattr(node.value, 'id', None)
        if name == 'Literal':
            return
        if name == 'Annotated' and isinstance(node.slice, ast.Tuple) and node.slice.elts:
            yield from _strings(node.slice.elts[0])
            return
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.expr):
            yield from _strings(child)


def rendered(node: 'ast.JoinedStr', prefixes: 'bool' = False) -> 'str':
    """The text an f-string renders, each replacement field stood in for by the name ``_F_``.

    With ``prefixes``, a field that opens a line and runs into more text on it stands
    in as nothing instead, as a template's optional import renders.
    """
    text = ''
    for index, part in enumerate(node.values):
        if isinstance(part, ast.Constant):
            text += str(part.value)
            continue
        after = node.values[index + 1] if index + 1 < len(node.values) else None
        opens = text == '' or text.endswith('\n')
        runs_on = isinstance(after, ast.Constant) and not str(after.value).startswith('\n')
        text += '' if prefixes and opens and runs_on else '_F_'
    return text


def templates(tree: 'ast.Module') -> 'Iterator[tuple[int, str]]':
    """Yield each crawler template in a vendor module as it renders, with its line.

    It is the first rendering that parses, the one with prefixes second, or if
    neither does the first, for the caller's parse to report.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            text = rendered(node)
            if not text.startswith('# -*- coding'):
                continue
            try:
                ast.parse(text)
            except SyntaxError:
                other = rendered(node, prefixes=True)
                try:
                    ast.parse(other)
                except SyntaxError:
                    pass
                else:
                    text = other
            yield node.lineno, text


def emitters(tree: 'ast.Module') -> 'Iterator[tuple[int, ast.Module]]':
    """Yield each one-line f-string that renders an annotated assignment, as a member line does."""
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr) and node.lineno == node.end_lineno:
            try:
                body = ast.parse(rendered(node).strip())
            except SyntaxError:
                continue
            if len(body.body) == 1 and isinstance(body.body[0], ast.AnnAssign):
                yield node.lineno, body


class FutureAnnotationsTests(unittest.TestCase):
    """#4493: the future import, in every module and every template."""

    def test_every_module_defers_its_annotations(self) -> 'None':
        missing = [path.relative_to(ROOT).as_posix() for path in modules()
                   if not defers_annotations(ast.parse(path.read_text(encoding='utf-8')))]
        self.assertEqual(missing, [], f'{FUTURE!r} is not the first statement after the docstring')

    def test_every_module_places_the_import(self) -> 'None':
        placed = [f'{path.relative_to(ROOT).as_posix()}: {why}' for path in modules()
                  if (why := misplaced(path.read_text(encoding='utf-8'))) is not None]
        self.assertEqual(placed, [], 'below the docstring, or the opening comments, then a blank line')

    def test_a_package_init_annotating_nothing_binds_no_annotations(self) -> 'None':
        bound = [path.relative_to(ROOT).as_posix() for path in modules(bare=True)
                 if path.name == '__init__.py' and defers_annotations(ast.parse(path.read_text(encoding='utf-8')))]
        self.assertGreater(sum(1 for _ in modules(bare=True)), 0)
        self.assertEqual(bound, [], 'the import would add a public annotations to these packages')

    def test_no_annotation_is_quoted(self) -> 'None':
        quoted = [f'{path.relative_to(ROOT).as_posix()}:{line}' for path in modules()
                  for line in quoted_annotations(ast.parse(path.read_text(encoding='utf-8')))]
        self.assertEqual(quoted, [], 'the future import makes these quotes unnecessary')

    def test_every_template_renders_the_import_and_no_quoted_annotation(self) -> 'None':
        seen = 0
        for path in sorted((PACKAGE / 'vendor').rglob('*.py')):
            for line, text in templates(ast.parse(path.read_text(encoding='utf-8'))):
                seen += 1
                with self.subTest(template=f'{path.relative_to(ROOT).as_posix()}:{line}'):
                    first = next(row for row in text.splitlines() if row.startswith(('from ', 'import ')))
                    self.assertEqual(first, FUTURE)
                    tree = ast.parse(text)
                    self.assertTrue(defers_annotations(tree))
                    self.assertIsNone(misplaced(text))
                    self.assertEqual(list(quoted_annotations(tree)), [], 'lines of the rendered template')
        self.assertGreater(seen, 0, 'no crawler template found')

    def test_every_member_line_renders_its_annotation_unquoted(self) -> 'None':
        seen = 0
        for path in sorted((PACKAGE / 'vendor').rglob('*.py')):
            for line, body in emitters(ast.parse(path.read_text(encoding='utf-8'))):
                seen += 1
                with self.subTest(emitter=f'{path.relative_to(ROOT).as_posix()}:{line}'):
                    self.assertEqual(list(quoted_annotations(body)), [])
        self.assertGreater(seen, 0, 'no member line found')

    def test_the_rendered_default_template_defers_its_annotations(self) -> 'None':
        try:
            from pcapkit.vendor.default import LINE
        except ImportError as exc:  # pragma: no cover
            self.skipTest(f'vendor dependencies missing: {exc}')
        rendered = LINE('Sample', 'Sample Registry [:rfc:`1`]', 'isinstance(value, int)', 'A = 0',
                        'return super()._missing_(value)', 'pcapkit.vendor.sample.sample')
        tree = ast.parse(rendered)
        self.assertTrue(defers_annotations(tree))
        self.assertIsNone(misplaced(rendered))
        self.assertEqual(list(quoted_annotations(tree)), [])

    def test_the_checks_find_a_planted_defect(self) -> 'None':
        planted = ast.parse('"""Doc."""\nimport os\n\ndef f(x: \'int\') -> None: ...\n')
        self.assertFalse(defers_annotations(planted))
        self.assertEqual(list(quoted_annotations(planted)), [4])
        nested = ast.parse("a: list['A']\nb: Literal['b']\nc: Annotated[int, 'c']\nd: Annotated['D', 1]\n")
        self.assertEqual(list(quoted_annotations(nested)), [1, 4])
        crawler = ast.parse(PLANTED_CRAWLER)
        [(_, text)] = templates(crawler)
        self.assertEqual(list(quoted_annotations(ast.parse(text))), [7])
        self.assertEqual(misplaced(text), 'line 4, not line 3')
        [(line, body)] = emitters(crawler)
        self.assertEqual((line, list(quoted_annotations(body))), (12, [1]))
        doc = '"""Doc."""\n'
        self.assertEqual(misplaced(f'{doc}\n{FUTURE}\n\nimport os\n'), 'line 3, not line 2')
        self.assertEqual(misplaced(f'{doc}{FUTURE}\nimport os\n'), '0 blank lines after it, not 1')
        self.assertEqual(misplaced(f'{doc}{FUTURE}\n\n\nimport os\n'), '2 blank lines after it, not 1')
        self.assertEqual(misplaced(f'{doc}{FUTURE}\n\nclass A: ...\n'), '1 blank lines after it, not 2')
        self.assertIsNone(misplaced(f'{doc}{FUTURE}\n\n# Note.\nimport os\n'))
        self.assertIsNone(misplaced(f'{doc}{FUTURE}\n\n\nclass A: ...\n'))
        self.assertIsNone(misplaced(f'{FUTURE}\n\nimport os\n'))
        self.assertIsNone(misplaced(f'{FUTURE}\n'))
        coding = '# -*- coding: utf-8 -*-\n'
        self.assertIsNone(misplaced(f'{coding}\n{FUTURE}\n\nimport os\n'))
        self.assertEqual(misplaced(f'{coding}\n\n{FUTURE}\n\nimport os\n'), 'line 4, not line 3')
        self.assertEqual(misplaced(f'{coding}{FUTURE}\n\nimport os\n'), 'line 2, not line 3')
        self.assertEqual(misplaced(f'\n{FUTURE}\n\nimport os\n'), 'line 2, not line 1')
        self.assertEqual(misplaced(f'{coding}\n{FUTURE}\nimport os\n'), '0 blank lines after it, not 1')
        self.assertTrue(defers_annotations(ast.parse(f'"""Doc."""\n{FUTURE}\n')))
        self.assertTrue(defers_annotations(ast.parse(f'{FUTURE}\n')))
        self.assertFalse(annotates(ast.parse('import os\nx = 1\n')))
        self.assertTrue(annotates(ast.parse('def f(*, x: int): ...\n')))


if __name__ == '__main__':
    unittest.main()
