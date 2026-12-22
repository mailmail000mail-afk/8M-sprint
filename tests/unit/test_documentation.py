"""Public source signatures must stay synchronized with API.md."""

import ast
from pathlib import Path
import unittest


class DocumentationTests(unittest.TestCase):
    def test_all_public_functions_and_modules_are_documented(self) -> None:
        root = Path(__file__).resolve().parents[2]
        api = (root / "docs/API.md").read_text(encoding="utf-8")
        count = 0
        for path in (root / "src/cryptocore").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            self.assertTrue(ast.get_docstring(tree), str(path))
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                    self.assertTrue(ast.get_docstring(node), node.name)
                    functions = [(method, node.name) for method in node.body if isinstance(method, ast.FunctionDef)]
                elif isinstance(node, ast.FunctionDef):
                    functions = [(node, "")]
                else:
                    continue
                for function, owner in functions:
                    if function.name.startswith("_") and function.name not in ("__init__", "__enter__", "__exit__", "__call__"):
                        continue
                    name = (owner + "." if owner else "") + function.name
                    doc = ast.get_docstring(function)
                    self.assertTrue(doc, name)
                    self.assertIn("Returns:", doc, name)
                    self.assertIn("Security:", doc, name)
                    self.assertIn(name + "(" + ast.unparse(function.args) + ")", api)
                    count += 1
        self.assertGreater(count, 90)


if __name__ == "__main__":
    unittest.main()
