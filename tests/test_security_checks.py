"""Contrôles de sécurité automatisés sur le projet fil rouge Docker."""

import ast
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_text(rel_path: str) -> str:
    with open(os.path.join(ROOT, rel_path), "r", encoding="utf-8") as fh:
        return fh.read()


class SecurityHardeningTests(unittest.TestCase):
    def test_compose_hardening(self):
        compose = read_text("compose.yaml")
        self.assertIn("internal: true", compose, "backend_net doit être isolé (internal: true)")
        self.assertNotIn("docker.sock", compose, "Ne jamais monter /var/run/docker.sock")
        self.assertIn("no-new-privileges:true", compose)
        self.assertIn("cap_drop:", compose)
        self.assertIn("read_only: true", compose)
        self.assertIn("127.0.0.1:8080:8080", compose)

    def test_dockerfiles_non_root_and_no_secrets(self):
        for rel in ("api/Dockerfile", "nginx/Dockerfile"):
            df = read_text(rel)
            self.assertRegex(df, r"(?m)^USER\s+\d+:\d+", f"{rel} doit définir un USER numérique non-root")
            self.assertNotIn("USER root", df)
            self.assertNotIn("PASSWORD", df.upper())
            self.assertNotIn("SECRET", df.upper())

    def test_postgres_security_controls(self):
        hba = read_text("postgres/pg_hba.conf")
        self.assertNotIn("trust", hba.lower(), "pg_hba.conf ne doit jamais utiliser 'trust'")
        self.assertNotRegex(hba, r"\bmd5\b", "pg_hba.conf ne doit pas utiliser 'md5' obsolète")
        self.assertIn("scram-sha-256", hba)
        self.assertIn("reject", hba)

        sql = read_text("postgres/init.sql")
        self.assertIn("REVOKE ALL ON SCHEMA public FROM PUBLIC", sql)
        self.assertIn("ENABLE ROW LEVEL SECURITY", sql)
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("CREATE POLICY", sql)
        self.assertNotIn("SUPERUSER;", sql)

    def test_api_python_syntax_and_practices(self):
        src = read_text("api/app.py")
        ast.parse(src)
        self.assertIn("PasswordHasher", src, "Doit utiliser Argon2id via argon2-cffi")
        self.assertNotIn("hashlib.md5", src)
        self.assertNotIn("hashlib.sha1", src)
        self.assertIn("set_config('app.current_user_id'", src)
        # Vérifier qu'aucune f-string SQL dangereuse n'est utilisée dans conn.execute
        self.assertIsNone(re.search(r'conn\.execute\(\s*f["\']', src))


if __name__ == "__main__":
    unittest.main(verbosity=2)
