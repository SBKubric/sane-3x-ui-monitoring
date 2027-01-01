import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import route


class Routes(unittest.TestCase):
    def test_work_into_stack(self):
        for base in ("stack/issue-1", "stack/issue-12345", "feat-multiple-routes"):
            with self.subTest(base=base):
                self.assertEqual(route.mode(base, "123-change", False), "stack")

    def test_stack_into_main(self):
        for head in ("stack/issue-456", "feat-multiple-routes"):
            self.assertEqual(route.mode("main", head, True), "full")

    def test_refuse_direct_nested_malformed_or_foreign_promotion(self):
        for base, head, local in [
            ("main", "123-change", True), ("main", "stack/issue-2", False),
            ("main", "feat-multiple-routes", False), ("main", "stack/issue-2/a", True),
            ("stack/issue-2", "stack/issue-3", True), ("stack/issue-1", "main", True),
            ("feat-multiple-routes", "stack/issue-3", True), ("dev", "work", True),
            ("stack/issue-0", "work", True), ("stack/issue-03", "work", True),
            ("stack/issue-abc", "work", True), ("stack/issue-1", "", True),
        ]:
            with self.subTest(base=base, head=head, local=local):
                with self.assertRaises(ValueError):
                    route.mode(base, head, local)


if __name__ == "__main__":
    unittest.main()
