#!/usr/bin/env python3
import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile
import unittest

from binary import BOMSMITH

TYPE = "application/vnd.in-toto+json"


def openssl(*arguments, data=None):
    return subprocess.run(["openssl", *arguments], input=data, capture_output=True, check=True).stdout


def encoded(payload_type, payload):
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type.encode(), len(payload), payload)


class Sign(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.d = pathlib.Path(directory.name)
        for name in ("a", "b"):
            (self.d / f"{name}.key").write_bytes(openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"))
            (self.d / f"{name}.pub").write_bytes(openssl("pkey", "-in", self.d / f"{name}.key", "-pubout"))
        (self.d / "sbom").write_bytes(b'{"a": 1}\n')

    def run_it(self, *arguments):
        return subprocess.run([BOMSMITH, *arguments], cwd=self.d, capture_output=True, text=True, timeout=60)

    def verify(self, file="sbom", signature="sig", key="a.pub"):
        return self.run_it("verify", file, signature, "--key", key)

    def signed(self):
        p = self.run_it("sign", "sbom", "sig", "--key", "a.key")
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads((self.d / "sig").read_text())

    def write_openssl_bundle(self, statement, payload_type=TYPE, signed_type=None):
        payload = json.dumps(statement).encode()
        signature = openssl("dgst", "-sha256", "-sign", self.d / "a.key", data=encoded(signed_type or payload_type, payload))
        (self.d / "sig").write_text(json.dumps({"dsseEnvelope": {"payload": base64.b64encode(payload).decode(), "payloadType": payload_type,
                                                                 "signatures": [{"sig": base64.b64encode(signature).decode()}]}}))

    def statement(self, **more):
        digest = hashlib.sha256((self.d / "sbom").read_bytes()).hexdigest()
        return {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "sbom", "digest": {"sha256": digest}}],
                "predicateType": "urn:bomsmith:signature:v1", "predicate": {}, **more}

    def test_openssl_accepts_the_signature(self):
        envelope = self.signed()["dsseEnvelope"]
        payload = base64.b64decode(envelope["payload"])
        self.assertEqual(json.loads(payload), self.statement())
        (self.d / "raw").write_bytes(base64.b64decode(envelope["signatures"][0]["sig"]))
        openssl("dgst", "-sha256", "-verify", self.d / "a.pub", "-signature", self.d / "raw", data=encoded(envelope["payloadType"], payload))

    def test_a_signature_of_openssl(self):
        self.write_openssl_bundle(self.statement())
        self.assertEqual(self.verify().returncode, 0)

    def test_the_url_safe_alphabet(self):
        self.write_openssl_bundle(self.statement(subject=[{"name": "\u07ff\u07ff", "digest": self.statement()["subject"][0]["digest"]}], note="???>>>"))
        text = (self.d / "sig").read_text()
        bundle = json.loads(text)
        envelope = bundle["dsseEnvelope"]
        for of in (envelope, envelope["signatures"][0]):
            for key in ("payload", "sig"):
                if key in of:
                    of[key] = of[key].replace("+", "-").replace("/", "_")
        self.assertNotEqual(json.loads(text), bundle)
        (self.d / "sig").write_text(json.dumps(bundle))
        self.assertEqual(self.verify().returncode, 0)

    def test_the_file_the_key_and_the_signature_must_fit(self):
        bundle = self.signed()
        p = self.verify()
        self.assertEqual((p.returncode, p.stdout.splitlines()[0]), (0, "valid sbom"))
        (self.d / "other").write_bytes(b'{"a": 2}\n')
        for options, wanted in (({"file": "other"}, "is for sbom with another content"), ({"key": "b.pub"}, "not from this key")):
            p = self.verify(**options)
            self.assertEqual(p.returncode, 1)
            self.assertIn(wanted, p.stdout)
        payload = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
        payload["subject"][0]["digest"]["sha256"] = hashlib.sha256((self.d / "other").read_bytes()).hexdigest()
        bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
        (self.d / "sig").write_text(json.dumps(bundle))
        self.assertEqual(self.verify(file="other").returncode, 1)

    def test_no_signature_is_not_valid(self):
        bundle = self.signed()
        for signatures in ([], [{}], [{"sig": ""}], [{"sig": "!"}]):
            bundle["dsseEnvelope"]["signatures"] = signatures
            (self.d / "sig").write_text(json.dumps(bundle))
            self.assertEqual(self.verify().returncode, 1)

    def test_another_statement_of_the_same_key_is_no_signature(self):
        for more in ({"predicateType": "https://example.org/rejected/v1"}, {"_type": "https://example.org/other"}):
            self.write_openssl_bundle(self.statement(**more))
            self.assertEqual(self.verify().returncode, 2)
        self.write_openssl_bundle(self.statement(), payload_type="text/plain")
        self.assertEqual(self.verify().returncode, 2)
        self.write_openssl_bundle(self.statement(), signed_type="text/plain")
        self.assertEqual(self.verify().returncode, 1)

    def test_a_mistake_exits_with_2_and_shows_no_key(self):
        (self.d / "ed.key").write_bytes(openssl("genpkey", "-algorithm", "ed25519"))
        (self.d / "locked.key").write_bytes(openssl("pkcs8", "-topk8", "-in", self.d / "a.key", "-passout", "pass:x"))
        for key in ("a.pub", "ed.key", "locked.key", "sbom", "none"):
            p = self.run_it("sign", "sbom", "out", "--key", key)
            self.assertEqual((p.returncode, (self.d / "out").exists()), (2, False), key)
            for line in (self.d / key).read_text().splitlines() if key != "none" else ():
                self.assertNotIn(line, p.stderr + p.stdout)
        self.signed()
        self.assertEqual(self.verify(key="a.key").returncode, 2)
        self.assertEqual(self.verify(signature="sbom").returncode, 2)

    def test_the_signature_never_replaces_the_file_or_the_key(self):
        (self.d / "link").symlink_to("sbom")
        (self.d / "hard").hardlink_to(self.d / "a.key")
        before = {name: (self.d / name).read_bytes() for name in ("sbom", "a.key")}
        for output in ("sbom", "./sbom", "link", "a.key", "hard"):
            self.assertEqual(self.run_it("sign", "sbom", output, "--key", "a.key").returncode, 2, output)
            self.assertEqual({name: (self.d / name).read_bytes() for name in before}, before)
        self.signed()
        self.signed()

    def test_an_empty_file_is_a_mistake(self):
        (self.d / "sbom").write_bytes(b"")
        self.assertEqual(self.run_it("sign", "sbom", "sig", "--key", "a.key").returncode, 2)

    def test_a_file_name_cannot_control_the_terminal(self):
        name = "s\x1b[31m\u202eb\nvalid x"
        (self.d / name).write_bytes(b"1")
        for p in (self.run_it("sign", name, "sig", "--key", "a.key"), self.verify(file=name), self.verify(file=name + "\x1b")):
            for character in ("\x1b", "\u202e"):
                self.assertNotIn(character, p.stdout + p.stderr)
        self.assertEqual(self.verify(file=name).stdout.count("\n"), 2)

    def test_a_full_error_output_is_no_crash(self):
        with open("/dev/full", "w") as full:
            p = subprocess.run([BOMSMITH, "sign", "none", "sig", "--key", "none"], cwd=self.d, stderr=full, timeout=60)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
