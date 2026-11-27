import contextlib
import io
import json
import os
import tempfile
import unittest

from docker_image_auditor.analyzers import (
    AuditOptions,
    audit,
    compute_wasted,
    mask,
    parse_build_args,
    redact,
    scan_text_for_tokens,
)
from docker_image_auditor.cli import main
from docker_image_auditor.image import ImageLoadError, final_filesystem, load_image_tar
from docker_image_auditor.sample import MB, build_demo_image, build_image_tar


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def path(self, name):
        return os.path.join(self.tmp, name)

    def checks(self, result):
        return {f.check for f in result.findings}


class LoadImageTests(TempDirCase):
    def test_legacy_and_oci_layouts_load_identically(self):
        layers = [{"etc/": b"", "etc/os-release": b"x" * 100}, {"app/run.sh": b"echo hi"}]
        for oci in (False, True):
            with self.subTest(oci=oci):
                p = build_image_tar(self.path(f"img-{oci}.tar"), layers, oci=oci)
                img = load_image_tar(p)
                self.assertEqual(img.name, "sample:latest")
                self.assertEqual(len(img.layers), 2)
                self.assertEqual(img.total_size, 107)
                self.assertIn("/app/run.sh", final_filesystem(img))

    def test_history_maps_to_layers_skipping_empty_layers(self):
        history = [
            {"created_by": "ADD base"},
            {"created_by": "ENV A=b", "empty_layer": True},
            {"created_by": "RUN make"},
        ]
        p = build_image_tar(self.path("h.tar"), [{"a": b"1"}, {"b": b"2"}], history=history)
        img = load_image_tar(p)
        self.assertEqual([l.created_by for l in img.layers], ["ADD base", "RUN make"])
        self.assertEqual(len(img.history), 1)

    def test_whiteouts_remove_files_from_final_fs(self):
        layers = [
            {"data/big.bin": b"0" * 50, "data/keep.txt": b"k", "cache/a": b"a", "cache/b": b"b"},
            {"data/.wh.big.bin": b"", "cache/.wh..wh..opq": b""},
        ]
        img = load_image_tar(build_image_tar(self.path("w.tar"), layers))
        fs = final_filesystem(img)
        self.assertNotIn("/data/big.bin", fs)
        self.assertIn("/data/keep.txt", fs)
        self.assertNotIn("/cache/a", fs)

    def test_invalid_archive_raises(self):
        bad = self.path("bad.tar")
        with open(bad, "wb") as fh:
            fh.write(b"not a tar")
        with self.assertRaises(ImageLoadError):
            load_image_tar(bad)
        with self.assertRaises(ImageLoadError):
            load_image_tar(self.path("missing.tar"))


class RootUserTests(TempDirCase):
    def _audit(self, user):
        cfg = {} if user is None else {"User": user}
        return audit(load_image_tar(build_image_tar(self.path("u.tar"), [{"a": b"1"}], config=cfg)))

    def test_root_variants_flagged(self):
        for user in (None, "", "root", "0", "0:0", "root:root"):
            with self.subTest(user=user):
                self.assertIn("root-user", self.checks(self._audit(user)))

    def test_non_root_not_flagged(self):
        for user in ("app", "1000", "1000:1000", "nobody"):
            with self.subTest(user=user):
                self.assertNotIn("root-user", self.checks(self._audit(user)))


class SecretTests(TempDirCase):
    def test_parse_build_args(self):
        args = parse_build_args("|2 NPM_TOKEN=abc123 VERSION=1.2 /bin/sh -c npm ci")
        self.assertEqual(args, {"NPM_TOKEN": "abc123", "VERSION": "1.2"})
        self.assertEqual(parse_build_args("/bin/sh -c echo hi"), {})

    def test_mask_hides_value(self):
        masked = mask("supersecretvalue")
        self.assertNotIn("supersecretvalue", masked)
        self.assertTrue(masked.startswith("su"))
        self.assertEqual(mask("abc"), "***")

    def test_redact_masks_secrets_but_keeps_other_text(self):
        out = redact("|2 NPM_TOKEN=abcdef123456 VERSION=1.2 /bin/sh -c npm ci")
        self.assertNotIn("abcdef123456", out)
        self.assertIn("VERSION=1.2", out)
        self.assertNotIn("legacyvalue99", redact("/bin/sh -c #(nop) ENV API_SECRET legacyvalue99"))
        self.assertEqual(redact("ENV PATH /usr/bin"), "ENV PATH /usr/bin")

    def test_token_patterns(self):
        hits = scan_text_for_tokens("curl -H 'x' https://user:pa55word@example.com/repo AKIAABCDEFGHIJKLMNOP")
        kinds = {k for k, _ in hits}
        self.assertIn("AWS access key id", kinds)
        self.assertIn("Basic-auth URL", kinds)
        self.assertTrue(all("pa55word" not in m for _, m in hits))

    def test_env_and_history_leaks_detected_and_masked(self):
        history = [
            {"created_by": "/bin/sh -c #(nop)  ARG GITHUB_TOKEN", "empty_layer": True},
            {"created_by": "|1 GITHUB_TOKEN=tok_value_123 /bin/sh -c git clone repo"},
            {"created_by": "/bin/sh -c #(nop) ENV DB_PASSWORD=hunter2hunter2", "empty_layer": True},
            {"created_by": "ENV SAFE_VAR=hello", "empty_layer": True},
        ]
        cfg = {"Env": ["PATH=/bin", "DB_PASSWORD=hunter2hunter2", "APP_TOKEN=$APP_TOKEN", "GPG_KEY=ABCDEF"],
               "User": "app"}
        result = audit(load_image_tar(build_image_tar(self.path("s.tar"), [{"a": b"1"}], cfg, history)))
        titles = " | ".join(f.title for f in result.findings)
        self.assertIn("env-secret", self.checks(result))
        self.assertIn("build-arg-leak", self.checks(result))
        self.assertIn("GITHUB_TOKEN", titles)
        self.assertIn("DB_PASSWORD", titles)
        self.assertNotIn("APP_TOKEN", titles)  # variable reference only
        self.assertNotIn("GPG_KEY", titles)    # known-safe name
        self.assertNotIn("SAFE_VAR", titles)
        dumped = json.dumps(result.to_dict())
        self.assertNotIn("hunter2hunter2", dumped)
        self.assertNotIn("tok_value_123", dumped)

    def test_secret_files_live_and_deleted(self):
        layers = [
            {"app/.env": b"X=1", "app/.env.example": b"X=", "root/.ssh/id_rsa": b"key",
             "etc/ssl/certs/ca.pem": b"cert"},
            {"root/.ssh/.wh.id_rsa": b""},
        ]
        result = audit(load_image_tar(build_image_tar(self.path("f.tar"), layers, {"User": "app"})))
        by_check = {}
        for f in result.findings:
            by_check.setdefault(f.check, []).append(f.title)
        self.assertTrue(any("/app/.env" in t for t in by_check.get("secret-file", [])))
        self.assertTrue(any("id_rsa" in t for t in by_check.get("deleted-secret-file", [])))
        all_titles = " ".join(f.title for f in result.findings)
        self.assertNotIn(".env.example", all_titles)
        self.assertNotIn("ca.pem", all_titles)


class SizeTests(TempDirCase):
    def test_wasted_space_overwrite_and_delete(self):
        layers = [
            {"opt/big.bin": b"0" * 1000, "opt/conf": b"a" * 10},
            {"opt/conf": b"b" * 20},
            {"opt/.wh.big.bin": b""},
        ]
        img = load_image_tar(build_image_tar(self.path("z.tar"), layers))
        wasted = {w["path"]: w for w in compute_wasted(img)}
        self.assertEqual(wasted["/opt/big.bin"]["size"], 1000)
        self.assertEqual(wasted["/opt/big.bin"]["reason"], "deleted")
        self.assertEqual(wasted["/opt/conf"]["reason"], "overwritten")
        self.assertEqual(wasted["/opt/conf"]["size"], 10)

    def test_hotspots_and_cache_findings(self):
        layers = [{
            "usr/lib/huge.so": b"0" * (3 * MB),
            "var/lib/apt/lists/pkgs": b"0" * (2 * MB),
            "etc/small": b"x",
        }]
        img = load_image_tar(build_image_tar(self.path("hs.tar"), layers, {"User": "app"}))
        opts = AuditOptions(top=5, min_hotspot_bytes=1 * MB, waste_threshold_bytes=1 * MB)
        result = audit(img, opts)
        self.assertEqual(result.largest_files[0]["path"], "/usr/lib/huge.so")
        self.assertNotIn("/etc/small", [f["path"] for f in result.largest_files])
        self.assertIn("/usr/lib", [d["path"] for d in result.largest_dirs])
        self.assertIn("cache-dir", self.checks(result))
        self.assertAlmostEqual(result.layers[0]["percent"], 100.0)


class CliTests(TempDirCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_demo_image_text_report(self):
        p = build_demo_image(self.path("demo.tar"))
        code, out, _ = self.run_cli(p, "--no-color")
        self.assertEqual(code, 1)  # has critical findings, default --fail-on high
        for expected in ("Container runs as root", "NPM_TOKEN", "API_KEY", "Wasted space",
                         "/var/lib/apt/lists", "id_rsa", "/app/.env"):
            self.assertIn(expected, out)
        self.assertNotIn("fake-demo-token-0000", out)

    def test_json_output_and_fail_on_never(self):
        p = build_demo_image(self.path("demo.tar"))
        code, out, _ = self.run_cli(p, "--json", "--fail-on", "never")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["image"], "demo/bad-image:latest")
        self.assertEqual(len(data["layers"]), 4)
        self.assertGreater(data["wasted_bytes"], 40 * MB - 1)

    def test_clean_image_exits_zero(self):
        p = build_image_tar(self.path("clean.tar"), [{"app/run": b"ok"}], {"User": "app"})
        code, out, _ = self.run_cli(p, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("No issues found.", out)

    def test_missing_target_without_docker(self):
        code, _, err = self.run_cli("no-such-image:latest", "--docker-bin", "definitely-not-docker-xyz")
        self.assertEqual(code, 2)
        self.assertIn("not found", err)


if __name__ == "__main__":
    unittest.main()
