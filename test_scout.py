"""Synthetic tests only; no host filesystem inventory or network calls."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
SCRIPT = Path(__file__).resolve().with_name("pqc_scan.py")

class ScoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)/"repo"
        self.root.mkdir()
    def tearDown(self): self.tmp.cleanup()
    def write(self,name,text):
        p=self.root/name; p.parent.mkdir(parents=True,exist_ok=True); p.write_text(text,encoding="utf-8"); return p
    def run_scan(self,*args,root=None):
        p=subprocess.run([sys.executable,"-I","-B",str(SCRIPT),"--root",str(root or self.root),"--format","json",*args],
                         capture_output=True,text=True,timeout=15)
        self.assertIn(p.returncode,(0,2),p.stderr)
        return p.returncode,json.loads(p.stdout)
    def test_static_and_privacy(self):
        self.write("Cargo.lock",'[[package]]\nname = "rustls"\nversion = "0.23.46"\ndependencies = [\n "aws-lc-rs",\n]\n\n[[package]]\nname = "ring"\nversion = "0.17.14"\n')
        self.write("Cargo.toml",'rustls = { version = "0.23", features = ["ring"], default-features = false }\n')
        self.write("src/main.rs",'let algorithm = std::env::var("SECRET_VALUE");\nlet x = "ML-KEM-1024";\nlet y = "Ed25519";\n// X25519\n')
        self.write("nginx.conf",'ssl_protocols TLSv1.2;\nssl_min_protocol_version = TLSv1.2\nssl_protocols TLSv1.3;\n')
        self.write("sshd_config",'KexAlgorithms curve25519-sha256\nKexAlgorithms +curve25519-sha256\nKexAlgorithms mlkem768x25519-sha256\n')
        self.write("go.mod","module sample\ngo 1.23.0\n")
        self.write(".github/workflows/build.yml","env: tlsmlkem=0\n")
        self.write("config.yml",'password: SUPER_PRIVATE_TEST_55\nalgorithm: ${SELECTED_ALGORITHM}\n')
        self.write("private.key","X25519 PRIVATE_KEY_TEST_66")
        self.write("key-config.toml","-----BEGIN PRIVATE KEY-----\nX25519 PRIVATE_KEY_TEST_77")
        self.write("secrets.yml","RSA SECRET_FILE_88")
        self.write("target/cache.rs","Ed25519")
        before={p.relative_to(self.root):p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        rc,r=self.run_scan()
        ids={f["id"] for f in r["findings"]}
        self.assertTrue({"D02","C12","C13","C01","A02","C05","C06","C07","C08","C10","C11","U01"}<=ids)
        self.assertTrue(any(f["evidence"]=="rustls 0.23.46" for f in r["findings"]))
        tls=[f for f in r["findings"] if f["id"]=="C05"]
        self.assertEqual([f["grade"] for f in tls],["RED","YELLOW"])
        self.assertEqual(r["unique_uninspected_surfaces"],len(r["uninspected"]))
        self.assertEqual(r["credit"]["publisher"],"Cryptography Consulting LLC")
        self.assertFalse(any(x["status"]=="GREEN" for x in r["scorecard"].values()))
        output=json.dumps(r)
        for v in ("SUPER_PRIVATE_TEST_55","PRIVATE_KEY_TEST_66","PRIVATE_KEY_TEST_77","SECRET_FILE_88","SELECTED_ALGORITHM","SECRET_VALUE"):
            self.assertNotIn(v,output)
        self.assertFalse(any("target/" in f["location"] for f in r["findings"]))
        after={p.relative_to(self.root):p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before,after)
        self.assertEqual(rc,0)
    def test_empty_is_unknown(self):
        self.write("main.rs","fn main() {}")
        rc,r=self.run_scan()
        self.assertEqual(rc,0)
        self.assertFalse(r["findings"])
        self.assertTrue(all(v["status"]=="UNKNOWN" for v in r["scorecard"].values()))
    def test_limit_is_explicit(self):
        for i in range(4): self.write(f"x{i}.rs","let k = X25519;")
        rc,r=self.run_scan("--max-files","1")
        self.assertEqual(rc,2)
        self.assertTrue(r["limit_reached"])
        self.assertEqual(r["coverage"]["files_read"],1)
        self.assertTrue(r["findings"])
    def test_link_skips(self):
        outside=Path(self.tmp.name)/"outside.rs"; outside.write_text("let k = Ed25519;")
        self.write("safe.rs","let k = X25519;")
        try: (self.root/"link.rs").symlink_to(outside)
        except OSError: self.skipTest("symlink not available")
        rc,r=self.run_scan()
        self.assertFalse(any(f["id"]=="A02" for f in r["findings"]))
        self.assertGreater(r["coverage"].get("links_or_mounts",0),0)
    def test_large_and_binary(self):
        self.write("huge.rs","X25519 "*400)
        (self.root/"binary.rs").write_bytes(b"\x00RSA")
        self.write("good.rs","let k = ML_KEM_1024;")
        rc,r=self.run_scan("--max-file-kib","1")
        self.assertEqual(r["coverage"]["size_limit"],1)
        self.assertEqual(r["coverage"]["binary_skipped"],1)
        self.assertTrue(any(f["id"]=="C01" for f in r["findings"]))
    def test_whole_volume_rejected(self):
        rc,r=self.run_scan(root=Path(self.root.anchor))
        self.assertEqual(rc,2)
        self.assertFalse(r["scopes"])
        self.assertTrue(r["coverage_gap_examples"])

if __name__=="__main__": unittest.main(verbosity=2)
