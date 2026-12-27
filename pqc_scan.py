#!/usr/bin/env python3
"""PQC Readiness Scout v0.1.0 — local, read-only evidence inventory.

Inspired by the Post-Quantum Readiness Audit Agent Prompt, published by
Cryptography Consulting LLC (map v0.5.0, 2026-12-27).
https://pq.cryptography.consulting/AUDIT-PROMPT.md
Independent implementation; not affiliated with or endorsed by the publisher.
"""
import argparse
import collections
import datetime
import json
import os
import re
import ssl
import stat
import sys
import time
from pathlib import Path

VERSION = "0.1.0"
CREDIT = {
    "publisher": "Cryptography Consulting LLC",
    "source": "Post-Quantum Readiness Audit Agent Prompt",
    "url": "https://pq.cryptography.consulting/AUDIT-PROMPT.md",
    "source_snapshot": "map v0.5.0, 2026-12-27",
    "relationship": "Independent implementation inspired by the published checklist; no endorsement implied."
}
REFERENCES = {
    "NIST": "https://csrc.nist.gov/Projects/Post-Quantum-Cryptography",
    "ASD": "https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography",
    "GO": "https://go.dev/doc/go1.24",
    "RUSTLS": "https://docs.rs/rustls/latest/rustls/",
    "OPENSSL": "https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/",
    "SSH": "https://www.openssh.com/txt/release-10.0",
    "AUDIT": CREDIT["url"]
}
TRACKS = ("Confidentiality", "Authentication", "Privacy/advanced", "Classical transition")
RULES = [
    # ID, track, evidence grade, regex, guidance, source key.
    ("C01", "Confidentiality", "YELLOW", r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|ML[-_]?KEM[-_]?(?:512|768|1024)|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)\b",
     "PQC/hybrid marker; verify provider, actual negotiation, fallback and both ends. Not proof of deployment.", "NIST"),
    ("C02", "Confidentiality", "YELLOW", r"\b(?:X25519|X448|ECDH|Diffie[- ]Hellman|curve25519-sha256|diffie-hellman-group\d+-sha\d+)\b",
     "Classical key-establishment marker. Determine whether used alone or in a hybrid; classical alone is quantum-vulnerable.", "ASD"),
    ("C03", "Confidentiality", "YELLOW", r"\b(?:AES[-_ ]?128(?:[-_ ]?GCM)?|Aes128Gcm|AES128GCM)\b",
     "Review protection lifetime and key wrapping; ASD 2030 target includes AES-256. AES-128 is not automatically an exploitable flaw.", "ASD"),
    ("C04", "Confidentiality", "YELLOW", r"\b(?:AES[-_ ]?256(?:[-_ ]?GCM)?|Aes256Gcm|AES256GCM)\b",
     "AES-256 marker; check mode, nonce discipline and key management. It cannot prove end-to-end PQ readiness.", "ASD"),
    ("A01", "Authentication", "YELLOW", r"\b(?:ML[-_]?DSA[-_]?(?:44|65|87)|SLH[-_]?DSA(?:[-_][A-Za-z0-9]+)*|fips204|fips205)\b",
     "PQC signature marker; verify signer, verifier, roots, validation and classical-only rejection.", "NIST"),
    ("A02", "Authentication", "YELLOW", r"\b(?:RSA(?:[-_ ]?(?:2048|3072|4096))?|ECDSA|Ed25519|Ed448|RS256|RS384|RS512|ES256|ES384|ES512)\b",
     "Classical authentication marker; map to actual signing and verification paths. Larger RSA/ECC is not PQ-safe.", "ASD"),
    ("P01", "Privacy/advanced", "YELLOW", r"\b(?:V?OPRF|Privacy[-_ ]?Pass|OPAQUE|CPace|PAKE|BBS[+]?|VRF|FROST|BLS(?:12[-_]?381)?|zero[- ]knowledge|ZK[- ]proof)\b",
     "Review protocol-specific migration; do not invent replacement primitives. Some tokens are ambiguous.", "AUDIT"),
    ("P02", "Privacy/advanced", "YELLOW", r"\b(?:Kyber(?:512|768|1024)?|Dilithium(?:2|3|5)?|X25519Kyber768Draft00|pqcrypto[-_][A-Za-z0-9_-]+)\b",
     "Review draft vs finalized standard and wire/key-format compatibility; names alone do not identify implementation.", "NIST"),
    ("T01", "Classical transition", "YELLOW", r"\b(?:prime256v1|secp256r1|P[-_]?256|ES256|Ed25519)\b",
     "Review classical CA/signing role and platform policy dates. This match is not evidence of a public CA chain or a deadline violation.", "AUDIT"),
    ("T02", "Classical transition", "YELLOW", r"\b(?:P[-_]?384|P[-_]?521|secp384r1|secp521r1|RSA[-_ ]?(?:3072|4096))\b",
     "Larger classical key parameter; separate interim hardening from PQ migration.", "ASD"),
    ("T03", "Classical transition", "YELLOW", r"\b(?:SHA[-_ ]?256|Sha256)\b",
     "Review long-term ASD target and protocol role; SHA-256 is not automatically an insecure hash.", "ASD"),
    ("U01", "Confidentiality", "UNKNOWN", r"\b(?:algorithm|curve|cipher|group|kex|crypto_provider|signature_algorithm)\b\s*[:=]\s*(?:\$\{|\$[A-Za-z_]|os\.getenv|os\.environ|std::env|env::var|process\.env|getenv\(|config\.|settings\.)",
     "Runtime-selected algorithm: inspect the effective deployed setting. Do not export environment values.", "AUDIT"),
    ("U02", "Authentication", "UNKNOWN", r"\b(?:signature_algorithm|signing_algorithm|key_algorithm|jwt_algorithm)\b\s*[:=]\s*(?:\$\{|\$[A-Za-z_]|os\.getenv|std::env|env::var|process\.env|getenv\(|config\.|settings\.)",
     "Runtime-selected signature algorithm; verify effective settings and verifier policy.", "AUDIT"),
    ("A03", "Authentication", "YELLOW", r"--certificate-(?:identity|oidc-issuer)-regexp(?:=|\s+)[\"']\.\*[\"']",
     "Broad Cosign identity/issuer matching candidate: review the trust constraints. Separate from PQ capability.", "AUDIT"),
    ("A04", "Authentication", "YELLOW", r"\b(?:ml[-_](?:dsa|kem)\.output_formats\s*=\s*expanded-only|ml[-_]dsa\.retain_seed\s*=\s*no)\b",
     "Key encoding compatibility review: confirm the format accepted by approved libraries; no key material inspected.", "AUDIT"),
    ("P03", "Privacy/advanced", "YELLOW", r"\b(?:fn|def|function)\s+(?:ml_?kem|ml_?dsa|slh_?dsa|ntt|poly_ntt)[A-Za-z0-9_]*\s*\(",
     "Possible local primitive implementation or wrapper; trace to maintained, validated library. No claim that it is custom crypto.", "AUDIT"),
]
COMPILED = [(rid, track, grade, re.compile(pat, re.I), note, ref) for rid, track, grade, pat, note, ref in RULES]
SURFACES = [
    ("Public ingress and CDN edge", "Confidentiality", "Network owner: verify negotiated group on authorized endpoints."),
    ("Origin, service mesh and internal mTLS", "Confidentiality", "Network owner: verify each internal hop, not just external edge."),
    ("B2B and legacy TLS/DTLS", "Confidentiality", "Integration owner: confirm negotiated protocol and approved exception."),
    ("SSH, CI/CD, VPN and bastions", "Confidentiality", "Network owner: verify effective configuration and negotiated key exchange."),
    ("Encrypted archives, email and backups", "Confidentiality", "Data owner: map retention, envelope wrapping and restore."),
    ("Identity, tokens, PKI and trust roots", "Authentication", "IAM owner: verify algorithms, verifiers, roots, retirement and rollout."),
    ("HSMs and module validation", "Authentication", "Crypto owner: verify exact module, version and validation scope."),
    ("Firmware, OT and code signing", "Authentication", "Release owner: inventory immutable roots and verifier updates."),
    ("Enterprise Wi-Fi / 802.1X", "Authentication", "Network owner: verify authentication and certificate buffer constraints."),
    ("DNSSEC and routing", "Authentication", "Network owner: verify protocol and vendor roadmap."),
    ("Advanced privacy primitives", "Privacy/advanced", "Protocol owner: assess standard maturity and architecture."),
    ("Public CA chains and 2027 CA policy", "Classical transition", "PKI owner: inspect chain and current browser/OS policy directly."),
    ("Network buffers, token and archive sizes", "Privacy/advanced", "Architecture owner: measure authorized staging traffic, storage and RAM."),
    ("Compiled dependency and runtime coverage", "Confidentiality", "Build owner: verify resolved features, targets, providers and release artifacts."),
]
SKIP_DIRS = {".git",".svn",".hg",".ssh",".aws",".gnupg",".azure",".kube",".docker",".codex",".cache",
             "node_modules","target","dist","build","out","vendor","venv",".venv","__pycache__",
             "windows","winsxs","system volume information","$recycle.bin","appdata","proc","sys","dev"}
ALLOWED_HIDDEN = {".github",".cargo"}
SENSITIVE = re.compile(r"(?:^|[._-])(?:secret[s]?|credential[s]?|password[s]?|private[-_]?key|id_rsa|id_ed25519|keystore|keytab|token[s]?)(?:[._-]|$)", re.I)
FILE_NAMES = {"cargo.toml","cargo.lock","go.mod","go.sum","package.json","package-lock.json","pnpm-lock.yaml","yarn.lock",
              "requirements.txt","pipfile","pipfile.lock","poetry.lock","uv.lock","gemfile","gemfile.lock","pom.xml",
              "dockerfile","containerfile","makefile","ssh_config","sshd_config","openssl.cnf","caddyfile"}
EXTS = {".rs",".go",".py",".js",".ts",".jsx",".tsx",".c",".h",".cpp",".hpp",".java",".kt",".swift",".cs",".rb",
        ".toml",".yaml",".yml",".conf",".cfg",".ini",".cnf",".tf",".tfvars",".xml",".gradle",".properties"}
DEPENDENCIES = {"rustls","tokio-rustls","reqwest","ring","aws-lc-rs","aws-lc-sys","openssl","openssl-sys",
                "native-tls","ml-kem","ml-dsa","fips203","fips204","fips205","libcrux","pqcrypto-kyber",
                "curve25519-dalek","ed25519-dalek","x25519-dalek","rsa","p256","p384","aes-gcm","sha2","sha3",
                "quinn","cosign","cryptography","pyopenssl","paramiko","pynacl","pycryptodome",
                "jsonwebtoken","jose","node-forge","@noble/post-quantum","@noble/curves","golang.org/x/crypto"}
DEP_PATTERN = re.compile(r"(?<![\w/-])(?:" + "|".join(re.escape(x) for x in sorted(DEPENDENCIES,key=len,reverse=True)) + r")(?![\w/-])", re.I)
MANIFESTS = FILE_NAMES - {"ssh_config","sshd_config","openssl.cnf","caddyfile"}
REPARSE = getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400)

def eligible(p):
    n=p.name.lower()
    if n.startswith(".") or SENSITIVE.search(n) or n in {"passwd","shadow"}:
        return False
    return n in FILE_NAMES or n.startswith(("dockerfile.","requirements-")) or p.suffix.lower() in EXTS

def unsafe_stat(s):
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s,"st_file_attributes",0) & REPARSE)

def local_path(p):
    # Reject UNC, drive-root scans, and symlink/reparse components. No remote I/O intended.
    p=Path(os.path.abspath(p))
    if os.name=="nt":
        if str(p).startswith(("\\\\","//")):
            raise ValueError("UNC paths are not allowed")
        import ctypes
        if ctypes.windll.kernel32.GetDriveTypeW(str(p.anchor)) not in (2,3,5,6):
            raise ValueError("not a recognised local drive")
    for q in (p,*p.parents):
        s=q.lstat()
        if unsafe_stat(s): raise ValueError("symlink/reparse point")
    return p

def safe_path(p):
    # Paths can reveal repository structure. Avoid control characters in terminal.
    return ascii(str(p))[1:-1]

class Audit:
    def __init__(self,args):
        self.args=args; self.counts=collections.Counter(); self.issues=[]; self.findings=[]
        self.started=time.monotonic(); self.root_labels=[]
        self.aborted=False
    def limit(self, inside_file=False):
        if (self.counts["entries"]>=self.args.max_entries or
            (not inside_file and self.counts["files_read"]>=self.args.max_files) or
            (not inside_file and self.counts["bytes_read"]>=self.args.max_total_mib*1048576) or
            len(self.findings)>=self.args.max_findings or time.monotonic()-self.started>=self.args.seconds):
            self.aborted=True; return True
        return False
    def gap(self,where,reason):
        self.counts[reason]+=1
        if len(self.issues)<100: self.issues.append({"location":where,"reason":reason})
    def finding(self,rid,track,grade,where,line,evidence,note,ref):
        if len(self.findings)>=self.args.max_findings:
            self.aborted=True; return
        self.findings.append(dict(id=rid,track=track,grade=grade,location=where,line=line,
                                  evidence=evidence,assessment=note,reference=REFERENCES[ref]))
    def inspect(self,p,where):
        if self.limit(): return
        if not eligible(p): self.counts["excluded_file_type"]+=1; return
        try:
            s=p.lstat()
            if unsafe_stat(s) or not stat.S_ISREG(s.st_mode):
                self.gap(where,"links_or_special_files"); return
            if s.st_nlink>1:
                self.gap(where,"hardlinked_file_skipped"); return
            remaining=self.args.max_total_mib*1048576-self.counts["bytes_read"]
            cap=min(self.args.max_file_kib*1024,remaining)
            if s.st_size>cap: self.gap(where,"size_limit"); return
            flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
            fd=os.open(p,flags)
            with os.fdopen(fd,"rb") as f:
                actual=os.fstat(f.fileno())
                if not stat.S_ISREG(actual.st_mode) or (actual.st_dev,actual.st_ino)!=(s.st_dev,s.st_ino):
                    self.gap(where,"file_changed"); return
                data=f.read(cap+1)
            self.counts["bytes_read"]+=len(data)
            if len(data)>cap: self.gap(where,"size_limit"); return
            if data.startswith((b"\xff\xfe",b"\xfe\xff")):
                content=data.decode("utf-16")
            else:
                if b"\x00" in data: self.gap(where,"binary_skipped"); return
                content=data.decode("utf-8-sig")
            if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----",content):
                self.gap(where,"private_key_content_skipped"); return
            self.counts["files_read"]+=1
        except (OSError,UnicodeError,ValueError):
            self.gap(where,"unreadable_or_unsupported"); return
        manifest=p.name.lower() in MANIFESTS or p.name.lower().startswith("requirements-")
        for n,line in enumerate(content.splitlines(),1):
            if self.limit(inside_file=True): break
            if len(line)>16384: self.gap(where,"long_line_skipped"); continue
            line=line.strip()
            if not line or line.startswith(("#","//",";","/*","*","<!--")): continue
            for rid,track,grade,rx,note,ref in COMPILED:
                match=rx.search(line)
                if match:
                    # Only fixed-grammar algorithm markers, never source lines or dynamic values.
                    evidence=match.group() if rid in {"C01","C02","C03","C04","A02","T01","T02","T03"} else rid
                    self.finding(rid,track,grade,where,n,evidence,note,ref)
            if manifest:
                for dep in sorted({m.group().lower() for m in DEP_PATTERN.finditer(line)}):
                    self.finding("D01","Confidentiality","YELLOW",where,n,dep,
                                 "Dependency mention only; verify resolved platform/features, role, provider and shipped binary.", "AUDIT")
            self.config_rules(p,line,where,n)
        if p.name.lower()=="cargo.lock": self.cargo_lock(content,where)
    def config_rules(self,p,line,where,n):
        def add(rid,track,grade,evidence,note,ref="AUDIT"):
            self.finding(rid,track,grade,where,n,evidence,note,ref)
        # Anchored directives only: configuration candidates rather than statements of live posture.
        m=re.match(r"^(?:ssl_protocols|SSLProtocol|ssl_min_protocol_version|MinProtocol|MaxProtocol)\s*(?:=\s*)?(.+)",line,re.I)
        if m:
            v=m[1].split("#",1)[0]
            modern=bool(re.search(r"TLSv?1\.3",v,re.I))
            legacy=bool(re.search(r"TLSv?1\.[012](?!\d)",v,re.I))
            if legacy:
                only_old = (m[0].lower().startswith("ssl_protocols") and bool(re.fullmatch(r"\s*(?:TLSv?1\.[012]\s*;?\s*)+",v,re.I))) or (m[0].lower().startswith("maxprotocol") and bool(re.fullmatch(r"\s*TLSv?1\.[012]\s*;?\s*",v,re.I)))
                add("C05","Confidentiality","RED" if only_old and not modern else "YELLOW","TLS legacy-version directive",
                    "Review effective TLS version policy. Older-version-only candidate cannot use TLS 1.3 hybrid groups; check inheritance, minus/exclusion syntax and runtime before concluding.", "ASD")
            elif modern: add("C06","Confidentiality","YELLOW","TLS 1.3 directive","TLS 1.3 alone does not establish PQ key exchange.", "ASD")
        m=re.match(r"^KexAlgorithms\s+(.+)",line,re.I)
        if m:
            v=m[1].split("#",1)[0].strip()
            if v.startswith(("+","-","^")):
                add("C07","Confidentiality","UNKNOWN","SSH modifier directive","Resolve default and modified algorithm list.", "SSH")
            elif re.fullmatch(r"[A-Za-z0-9@.,_-]+",v) and not re.search(r"mlkem|sntrup",v,re.I):
                add("C08","Confidentiality","RED","SSH list without detected hybrid KEX","Explicit list has no recognised PQ hybrid; validate effective SSH config and authorized negotiation.", "SSH")
        if re.search(r"\bmlkem768x25519-sha256@openssh\.com\b",line,re.I):
            add("C09","Confidentiality","RED","SSH ML-KEM spelling","Review the algorithm name against the installed SSH version; standard name has no suffix.", "SSH")
        if p.name.lower()=="go.mod":
            m=re.fullmatch(r"go\s+(\d+)\.(\d+)(?:\.\d+)?",line)
            if m:
                old=(int(m[1]),int(m[2]))<(1,24)
                add("C10","Confidentiality","YELLOW","Go "+m[1]+"."+m[2],
                    "Older declared Go version: check compatibility defaults and tlsmlkem overrides." if old else
                    "Declared Go version supports a modern default on matching toolchain; verify effective runtime.", "GO")
        if re.search(r"\btlsmlkem\s*=\s*0\b",line):
            add("C11","Confidentiality","RED","tlsmlkem=0 marker","May suppress Go PQ TLS defaults; inspect actual GODEBUG/build policy.", "GO")
        if re.search(r"\brustls\s*=.*\bring\b",line,re.I):
            add("C12","Confidentiality","YELLOW","rustls ring feature mention","Confirm selected provider; ring does not supply ML-KEM in the referenced rustls release. Features alone are not runtime selection.", "RUSTLS")
        if re.search(r"\brustls\s*=.*default-features\s*=\s*false",line,re.I):
            add("C13","Confidentiality","YELLOW","rustls defaults disabled","Review exact-version feature list and selected provider. prefer-post-quantum behavior varies by release.", "RUSTLS")
    def cargo_lock(self,content,where):
        # Cargo lockfiles are inventory, not a resolved feature or artifact list.
        for block in re.finditer(r"(?m)^\[\[package\]\][ \t]*\n(.*?)(?=^\[\[package\]\]|\Z)",content,re.S):
            if self.limit(inside_file=True): break
            a=re.search(r'(?m)^name\s*=\s*"([A-Za-z0-9_-]+)"',block[1])
            b=re.search(r'(?m)^version\s*=\s*"(\d{1,5}\.\d{1,5}\.\d{1,5}(?:[-+][0-9A-Za-z.-]{1,32})?)"',block[1])
            if not(a and b) or a[1] not in DEPENDENCIES: continue
            name,ver=a[1],b[1]
            line=content.count("\n",0,block.start())+1
            note="Locked package only; no feature, target reachability, or deployment evidence."
            if name=="rustls":
                nums=re.match(r"(\d+)\.(\d+)\.(\d+)",ver)
                if nums and tuple(map(int,nums.groups()))<(0,23,27):
                    note+=" Older than the source checklist's 0.23.27 hybrid-default reference; check exact release."
                else: note+=" Verify selected provider and exact release defaults."
            self.finding("D02","Confidentiality","YELLOW",where,line,name+" "+ver,note,"RUSTLS" if name=="rustls" else "AUDIT")
    def scan(self,raw,label,system=False):
        try:
            p=local_path(raw)
            if p==Path(p.anchor): raise ValueError("whole volume excluded")
            if any(q.lower() in SKIP_DIRS or SENSITIVE.search(q) for q in p.parts[1:]):
                raise ValueError("excluded sensitive/system path")
        except (OSError,ValueError):
            self.gap(label,"scope_inaccessible_or_excluded"); return
        self.root_labels.append({"scope":label,"path":safe_path(p)})
        if p.is_file(): self.inspect(p,label+"/"+safe_path(p.name)); return
        if not p.is_dir(): self.gap(label,"not_directory"); return
        try: device=p.stat().st_dev
        except OSError: self.gap(label,"unreadable_directory"); return
        # Iterative bounded walk; don't list or sort an entire enormous directory at once.
        stack=[p]
        while stack and not self.limit():
            d=stack.pop()
            try:
                with os.scandir(d) as items:
                    for ent in items:
                        if self.limit(): break
                        self.counts["entries"]+=1
                        q=Path(ent.path); rel=label+"/"+safe_path(q.relative_to(p))
                        try:
                            s=ent.stat(follow_symlinks=False)
                            if unsafe_stat(s) or s.st_dev!=device:
                                self.gap(rel,"links_or_mounts"); continue
                            if stat.S_ISDIR(s.st_mode):
                                name=q.name.lower()
                                if name in SKIP_DIRS or SENSITIVE.search(name) or (name.startswith(".") and name not in ALLOWED_HIDDEN):
                                    self.counts["excluded_directory"]+=1; continue
                                if len(q.relative_to(p).parts)>24:
                                    self.gap(rel,"depth_limit"); continue
                                stack.append(q)
                            elif stat.S_ISREG(s.st_mode):
                                self.inspect(q,rel)
                            else: self.counts["excluded_special"]+=1
                        except OSError: self.gap(rel,"unreadable_entry")
            except OSError: self.gap(label+"/"+safe_path(d.relative_to(p)),"unreadable_directory")
    def installed_inventory(self):
        # Inventory only known crypto/network products, no publisher, install path or other fields.
        names = {"openssl","openssh","openssh client","openssh server","nginx","apache","apache http server",
                 "haproxy","caddy","postgresql","strongswan","wireguard","openvpn","git","go programming language",
                 "node.js","python","docker desktop","hashicorp vault","putty","curl"}
        def product(name):
            n=name.lower().strip()
            if n in names: return n
            for base in sorted(names,key=len,reverse=True):
                if re.fullmatch(re.escape(base)+r"[- ](?:v?\d[\d.]*|\d[\d.]* \(x64\))",n): return base
            return None
        def report_item(name,version,location):
            if self.limit(inside_file=True): return
            if not isinstance(version,str): return
            v=re.match(r"^(\d{1,5}(?:\.\d{1,5}){0,4}[a-z]?)",version)
            if v: self.finding("H03","Confidentiality","YELLOW",location,None,name+" "+v[1],
                               "Installed-product metadata only; verify actual binary, bundled crypto and runtime policy.","AUDIT")
        if os.name=="nt":
            import winreg
            key=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
            for flag in (winreg.KEY_WOW64_64KEY,winreg.KEY_WOW64_32KEY):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,key,0,winreg.KEY_READ|flag) as parent:
                        for i in range(min(winreg.QueryInfoKey(parent)[0],2000)):
                            if self.limit(): return
                            try:
                                with winreg.OpenKey(parent,winreg.EnumKey(parent,i)) as h:
                                    name,_=winreg.QueryValueEx(h,"DisplayName")
                                    canonical=product(name) if isinstance(name,str) else None
                                    if canonical:
                                        ver,_=winreg.QueryValueEx(h,"DisplayVersion")
                                        report_item(canonical,ver,"HKLM uninstall product inventory")
                            except OSError: continue
                except OSError: self.gap("HKLM uninstall product inventory","unreadable_registry")
        elif sys.platform.startswith("linux"):
            p=Path("/var/lib/dpkg/status")
            try:
                p=local_path(p)
                st=p.lstat()
                cap=min(16*1048576,self.args.max_total_mib*1048576-self.counts["bytes_read"])
                if st.st_size>cap: self.gap("dpkg package inventory","size_limit"); return
                with p.open("rb") as f: data=f.read(cap+1)
                self.counts["bytes_read"]+=len(data)
                if len(data)>cap: self.gap("dpkg package inventory","size_limit"); return
                pkgs={"openssl","openssh-client","openssh-server","libssl3","libssl3t64","nginx","apache2","haproxy",
                      "caddy","postgresql","strongswan","wireguard","wireguard-tools","openvpn","git","curl","nodejs","docker.io"}
                for block in data.decode("utf-8",errors="replace").split("\n\n"):
                    if self.limit(inside_file=True): return
                    m=re.search(r"(?m)^Package: ([a-z0-9+.-]+)$",block)
                    if not m or m[1] not in pkgs or not re.search(r"(?m)^Status: install ok installed$",block): continue
                    v=re.search(r"(?m)^Version: (?:\d+:)?([^\n]+)$",block)
                    if v: report_item(m[1],v[1],"dpkg package inventory")
            except (OSError,ValueError): self.gap("dpkg package inventory","unavailable_package_inventory")
        else:
            self.gap("OS package inventory","unsupported_platform_inventory")
    def system(self):
        self.counts["runtime_metadata"]+=1
        v=re.match(r"(OpenSSL|LibreSSL)\s+(\d+\.\d+\.\d+[a-z]?)",ssl.OPENSSL_VERSION)
        if v:
            self.finding("H01","Confidentiality","YELLOW","scanner Python ssl runtime",None,v[0],
                         "Only Python's linked TLS library, not every installed program or server. Check provider and actual negotiated group.","OPENSSL")
        else: self.gap("scanner Python ssl runtime","unknown_ssl_version")
        self.installed_inventory()
        if os.name=="nt":
            base=Path(os.environ.get("ProgramData",r"C:\ProgramData"))
            self.scan(base/"ssh","system/openssh",True)
            # Inspect only explicit Schannel protocol flags; these don't prove application use.
            import winreg
            for protocol in ("TLS 1.0","TLS 1.1","TLS 1.2","TLS 1.3"):
                for role in ("Client","Server"):
                    key=r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"+ "\\"+protocol+"\\"+role
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,key,0,winreg.KEY_READ) as h:
                            for setting in ("Enabled","DisabledByDefault"):
                                try:
                                    val,typ=winreg.QueryValueEx(h,setting)
                                    if typ==winreg.REG_DWORD and val in (0,1):
                                        self.finding("H02","Confidentiality","YELLOW","HKLM/"+key,None,setting+"="+str(val),
                                                     "Explicit Schannel setting only; verify OS defaults, application and negotiation separately.","ASD")
                                except OSError: self.gap("HKLM/"+key+"/"+setting,"not_explicit_or_inaccessible")
                    except OSError: self.gap("HKLM/"+key,"not_explicit_or_inaccessible")
        else:
            for name in ("ssh","ssl/openssl.cnf","nginx","apache2","httpd","haproxy","caddy","strongswan.conf","strongswan.d","postgresql","crypto-policies"):
                self.scan(Path("/etc")/name,"system/"+name,True)
    def report(self):
        tracks={}
        for t in TRACKS:
            counts=collections.Counter(f["grade"] for f in self.findings if f["track"]==t)
            status="RED CANDIDATES" if counts["RED"] else "YELLOW / REVIEW" if counts["YELLOW"] else "UNKNOWN"
            tracks[t]={"status":status,"candidate_counts":dict(counts),
                       "uninspected_surfaces":sum(s[1]==t for s in SURFACES)}
        return {"tool":"PQC Readiness Scout","version":VERSION,"credit":CREDIT,
                "scan_time_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "platform":sys.platform,"python_version":sys.version.split()[0],
                "scopes":self.root_labels,"mode":"offline static local inventory; no commands, network probes, or changes",
                "scorecard":tracks,"coverage":dict(self.counts),"limit_reached":self.aborted,
                "coverage_gap_examples":self.issues,"findings":self.findings,
                "unique_uninspected_surfaces":len(SURFACES),
                "uninspected":[{"surface":s[0],"track":s[1],"status":"NOT INSPECTED: OWNER CHECK REQUIRED","next":s[2]} for s in SURFACES],
                "limitations":["No GREEN deployment claims from static evidence.",
                "Only selected source/config files and limited local metadata; comments, minified files, skipped paths and unsupported encodings can hide evidence.",
                "No key/certificate store, process memory, binaries, service state, external endpoints, full registry/app inventory, or container internals inspected.",
                "Not vulnerability enumeration, full CBOM, penetration test, FIPS validation or NIST/ASD compliance certification.",
                "No absence inferred from missing matches. Runtime algorithm candidates need manual resolution."],
                "references":REFERENCES}

def text_report(r):
    print(f'{r["tool"]} {r["version"]} | {r["scan_time_utc"]}')
    print("Inspired by "+r["credit"]["source"]+" - Published by "+r["credit"]["publisher"])
    print(r["credit"]["url"])
    print("Independent implementation. Static evidence only; never a deployment pass.")
    print("\nSCORECARD")
    for t,v in r["scorecard"].items(): print(f'- {t}: {v["status"]} {v["candidate_counts"]} | {v["uninspected_surfaces"]} owner checks')
    print("\nSCOPES / COVERAGE")
    for s in r["scopes"]: print(f'- {s["scope"]}: {s["path"]}')
    print(json.dumps(r["coverage"],sort_keys=True)); print("Limit reached:",r["limit_reached"])
    for f in r["findings"]:
        print(f'[{f["grade"]}] {f["id"]} {f["location"]}'+(f':{f["line"]}' if f["line"] else "")+f' | {f["evidence"]} | {f["assessment"]} | {f["reference"]}')
    print("\nUNINSPECTED SURFACES:",r["unique_uninspected_surfaces"])
    for s in r["uninspected"]: print(f'- {s["surface"]}: {s["status"]}. {s["next"]}')
    print("\nSKIPPED / UNREADABLE (first 100 examples)")
    for g in r["coverage_gap_examples"]: print(f'- {g["location"]}: {g["reason"]}')
    print("\nLIMITATIONS")
    for x in r["limitations"]: print("-",x)

def positive(value):
    n=int(value)
    if n<1: raise argparse.ArgumentTypeError("must be positive")
    return n

def main():
    p=argparse.ArgumentParser(description="Offline PQC evidence scout; only scan local systems you own or have permission to assess.")
    p.add_argument("--system",action="store_true",help="Inspect selected local OS config and TLS metadata (not a full machine scan).")
    p.add_argument("--root",action="append",default=[],help="Explicit local source/config root, repeatable.")
    p.add_argument("--format",choices=("text","json"),default="text")
    p.add_argument("--max-files",type=positive,default=4000)
    p.add_argument("--max-entries",type=positive,default=25000)
    p.add_argument("--max-file-kib",type=positive,default=2048)
    p.add_argument("--max-total-mib",type=positive,default=64)
    p.add_argument("--max-findings",type=positive,default=2000)
    p.add_argument("--seconds",type=positive,default=45,help="Cooperative time budget; filesystem I/O can block.")
    p.add_argument("--version",action="version",version=VERSION)
    a=p.parse_args()
    if not a.root and not a.system: p.error("choose --system and/or --root PATH; no implicit broad scan")
    audit=Audit(a)
    if a.system: audit.system()
    for i,root in enumerate(a.root,1):
        if audit.limit(): break
        audit.scan(root,"root"+str(i))
    report=audit.report()
    if a.format=="json": print(json.dumps(report,ensure_ascii=True,indent=2))
    else: text_report(report)
    return 2 if report["limit_reached"] or not (audit.counts["files_read"] or audit.counts["runtime_metadata"]) else 0

if __name__=="__main__":
    sys.exit(main())
