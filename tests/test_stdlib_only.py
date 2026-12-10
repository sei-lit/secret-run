import ast
import sys
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "secret_run"


def imported_modules(path: Path) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


class StdlibOnlyTest(unittest.TestCase):
    def test_package_imports_only_the_standard_library(self):
        files = sorted(PACKAGE.glob("*.py"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=path.name):
                outside = imported_modules(path) - set(sys.stdlib_module_names) - {"secret_run"}
                self.assertEqual(outside, set())


if __name__ == "__main__":
    unittest.main()
