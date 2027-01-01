import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stack_go import packages


class Selection(unittest.TestCase):
    def test_module_boundaries_and_base_smoke(self):
        self.assertIn("./config", packages("panel", []))
        self.assertIn("./internal/panel", packages("monitor", []))
        self.assertIn("./cmd/fleet", packages("fleet", []))
        self.assertNotIn("./internal/feed", packages("panel", ["fleet/internal/feed/x.go"]))

    def test_shared_contracts(self):
        self.assertIn("./managed/profile", packages("panel", ["fleet/contracts/v1/c.json"]))
        self.assertIn("./managed/fairshare", packages("panel", ["tests/fleet/fairshare/vectors.json"]))

    def test_real_package(self):
        module = "panel" if Path("fleet/go.mod").is_file() else "monitor"
        path = "web/service/x.go" if module == "panel" else "internal/client/config/x.go"
        self.assertIn("./" + str(Path(path).parent), packages(module, [path]))


if __name__ == "__main__":
    unittest.main()
