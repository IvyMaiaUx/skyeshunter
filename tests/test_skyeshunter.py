import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from authorization import AuthorizationRequired, require_authorization
from scope_rules import host_matches

class TestScopeRules(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(host_matches("exemplo.com", "exemplo.com"))
        self.assertTrue(host_matches("https://api.exemplo.com/v1", "api.exemplo.com"))
    def test_wildcard_subdomain_only(self):
        self.assertTrue(host_matches("*.exemplo.com", "api.exemplo.com"))
        self.assertFalse(host_matches("*.exemplo.com", "exemplo.com"))
    def test_lookalike_never_matches(self):
        self.assertFalse(host_matches("exemplo.com", "evil-exemplo.com"))
        self.assertFalse(host_matches("exemplo.com", "exemplo.com.evil.com"))
        self.assertFalse(host_matches("*.exemplo.com", "exemplo.com.evil.com"))
    def test_out_of_scope(self):
        self.assertFalse(host_matches("exemplo.com", "outro.com"))

class TestAuthorizationGate(unittest.TestCase):
    def test_blocks_without_confirmation(self):
        for value in (False, None, "true", 1):
            with self.assertRaises(AuthorizationRequired):
                require_authorization(value)
    def test_allows_explicit_true(self):
        require_authorization(True)

if __name__ == "__main__":
    unittest.main()
