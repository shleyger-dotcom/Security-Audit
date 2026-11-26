"""Tests for the secure-code package checker (check_packages.py).

Run from the plugin root:  python -m unittest discover -s tests -v
No test uses the network: every registry call is replaced by a mock.
"""

from __future__ import annotations

import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills" / "secure-code" / "scripts"))

import check_packages as cp  # noqa: E402


def no_network(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("the test must not reach a registry")


class TmpDir(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="check-packages-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        patcher = mock.patch.object(cp, "_get", no_network)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path


class CheckTests(TmpDir):
    def test_empty_folder(self) -> None:
        result = cp.check(str(self.root))
        self.assertEqual((result["packages"], result["undeclared_imports"]), ([], []))

    def test_empty_requirements(self) -> None:
        self.write("requirements.txt", "\n# only a comment\n")
        self.assertEqual(cp.check(str(self.root))["packages"], [])

    def test_undeclared_without_manifest(self) -> None:
        self.write("snippet.py", "import os\nimport flask_jwt_auth_utils\nimport yaml\n")
        names = {u["name"]: u for u in cp.check(str(self.root), offline=True)["undeclared_imports"]}
        self.assertEqual(set(names), {"flask_jwt_auth_utils", "yaml"})
        self.assertEqual(names["yaml"]["registry_name"], "pyyaml")
        self.assertEqual(names["yaml"]["status"], "skipped")

    def test_local_module_is_not_undeclared(self) -> None:
        self.write("app.py", "import requests\nimport helper\n")
        self.write("helper.py", "x = 1\n")
        self.write("docs/requests.md", "x\n")
        names = {u["name"] for u in cp.check(str(self.root), offline=True)["undeclared_imports"]}
        self.assertEqual(names, {"requests"})

    def test_js_imports(self) -> None:
        self.write("package.json", '{"dependencies": {"express": "4"}}')
        self.write("a.js", "const fs = require('fs');\nimport x from 'express';\nimport y from 'left-padz';\n"
                           "import z from './local';\nimport q from 'node:path';\n")
        names = {u["name"] for u in cp.check(str(self.root), offline=True)["undeclared_imports"]}
        self.assertEqual(names, {"left-padz"})

    def test_private_index_names_not_sent(self) -> None:
        self.write("requirements.txt", "--extra-index-url https://pypi.acme.internal/simple\ncompany-utils==1.0\n")
        self.write("app.py", "import company_utils\n")
        result = cp.check(str(self.root))  # no_network fails the test if the name is sent
        self.assertEqual(result["private_indexes"]["pypi"], ["https://pypi.acme.internal/simple"])
        self.assertEqual({p["status"] for p in result["packages"]}, {"skipped"})

    def test_npm_private_scope(self) -> None:
        self.write(".npmrc", "@acme:registry=https://npm.acme.internal/\n")
        self.write("package.json", '{"dependencies": {"@acme/auth": "1.0.0"}}')
        result = cp.check(str(self.root))
        self.assertIn("private registry", result["packages"][0]["detail"])

    def test_allow_public_lookup_sends_name(self) -> None:
        self.write("requirements.txt", "--index-url https://pypi.acme.internal/simple\nrequests\n")
        with mock.patch.object(cp, "fetch_status", return_value=("exists", "", [])) as fetch:
            result = cp.check(str(self.root), allow_public=True)
        fetch.assert_called_once_with("pypi", "requests")
        self.assertEqual(result["packages"][0]["status"], "exists")

    def test_manifest_error_is_reported(self) -> None:
        self.write("package.json", "{not json")
        result = cp.check(str(self.root), offline=True)
        self.assertEqual(result["packages"][0]["status"], "error")

    def test_symlink_is_not_read(self) -> None:
        secret = self.root / "outside.txt"
        secret.write_text("--index-url https://user:pw@host.example/simple\n", encoding="utf-8")
        link = self.root / "requirements.txt"
        try:
            link.symlink_to(secret)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available")
        self.assertEqual(cp.read_text(link), "")

    def test_package_limit(self) -> None:
        self.write("requirements.txt", "\n".join("pkg%d" % i for i in range(cp.MAX_PACKAGES + 5)))
        with mock.patch.object(cp, "fetch_status", return_value=("exists", "", [])):
            result = cp.check(str(self.root))
        statuses = [p["status"] for p in result["packages"]]
        self.assertEqual(statuses.count("exists"), cp.MAX_PACKAGES)
        self.assertEqual(statuses.count("skipped"), 5)


class FetchStatusTests(unittest.TestCase):
    def test_missing_on_404(self) -> None:
        err = urllib.error.HTTPError("u", 404, "nf", None, io.BytesIO())  # type: ignore[arg-type]
        with mock.patch.object(cp, "_get", side_effect=err):
            self.assertEqual(cp.fetch_status("pypi", "no-such-pkg")[0], "missing")

    def test_error_on_server_failure(self) -> None:
        err = urllib.error.HTTPError("u", 503, "x", None, io.BytesIO())  # type: ignore[arg-type]
        with mock.patch.object(cp, "_get", side_effect=err):
            self.assertEqual(cp.fetch_status("pypi", "x")[0], "error")

    def test_error_when_offline(self) -> None:
        with mock.patch.object(cp, "_get", side_effect=urllib.error.URLError("no route")):
            self.assertEqual(cp.fetch_status("npm", "x")[0], "error")

    def test_exists_with_young_package(self) -> None:
        body = json.dumps({"releases": {"0.1": [{"upload_time_iso_8601": "2999-01-01T00:00:00Z"}]}}).encode()
        with mock.patch.object(cp, "_get", return_value=(200, body)):
            status, _, signals = cp.fetch_status("pypi", "fresh")
        self.assertEqual(status, "exists")
        self.assertTrue(any("releases: 1" in s for s in signals))

    def test_bad_metadata_still_exists(self) -> None:
        with mock.patch.object(cp, "_get", return_value=(200, b"not json")):
            status, _, signals = cp.fetch_status("pypi", "x")
        self.assertEqual(status, "exists")
        self.assertTrue(signals)

    def test_maven_tries_second_registry(self) -> None:
        err = urllib.error.HTTPError("u", 404, "nf", None, io.BytesIO())  # type: ignore[arg-type]
        with mock.patch.object(cp, "_get", side_effect=[err, (200, b"<versions><version>1</version></versions>")]):
            self.assertEqual(cp.fetch_status("maven", "androidx.core:core")[0], "exists")


class RiskTests(unittest.TestCase):
    def test_risk(self) -> None:
        self.assertEqual(cp.risk(downloads=5), ["downloads (total): 5"])
        self.assertEqual(cp.risk(first="2000-01-01T00:00:00Z", count=10, downloads=10 ** 6), [])
        self.assertEqual(cp.risk(), [])


class ParserTests(unittest.TestCase):
    def names(self, parser, text: str) -> dict:
        return dict(parser(text))

    def test_python_manifests(self) -> None:
        pyproject = ('[project]\ndependencies = ["requests"]\n[project.optional-dependencies]\ndev = ["pytest"]\n'
                     '[dependency-groups]\nlint = ["ruff", {include-group = "dev"}]\n'
                     '[tool.poetry.group.test.dependencies]\nhypothesis = "^6"\n')
        self.assertEqual(set(self.names(cp.parse_pyproject, pyproject)), {"requests", "pytest", "ruff", "hypothesis"})
        self.assertEqual(set(self.names(cp.parse_setup_py,
                                        "from setuptools import setup\nsetup(install_requires=['click>=8'])\n")), {"click"})
        self.assertEqual(set(self.names(cp.parse_setup_cfg, "[options]\ninstall_requires =\n    attrs\n    six\n")),
                         {"attrs", "six"})
        got = self.names(cp.parse_requirements, "-e ./local\ngit+https://x/y.git#egg=y\nflask==2\n-r other.txt\n")
        self.assertIsNotNone(got["./local"])
        self.assertIsNotNone(got["y"])
        self.assertIsNone(got["flask"])

    def test_setup_py_syntax_error(self) -> None:
        with self.assertRaises(ValueError):
            cp.parse_setup_py("def (")

    def test_package_json(self) -> None:
        got = self.names(cp.parse_package_json,
                         '{"dependencies": {"a": "1", "b": "file:../b", "c": "user/repo"}, "optionalDependencies": {"d": "2"}}')
        self.assertIsNone(got["a"])
        self.assertIsNotNone(got["b"])
        self.assertIsNotNone(got["c"])
        self.assertIn("d", got)

    def test_cargo_and_go(self) -> None:
        got = self.names(cp.parse_cargo,
                         '[dependencies]\nserde = "1"\nlocal = { path = "../l" }\nfoo = { package = "real-foo", version = "1" }\n'
                         'shared = { workspace = true }\n[dependencies.tokio]\nversion = "1"\n')
        self.assertEqual(set(got), {"serde", "local", "real-foo", "tokio"})
        self.assertIsNotNone(got["local"])
        mods = self.names(cp.parse_gomod,
                          "module x\nrequire github.com/a/b v1.0.0\nrequire (\n\tgithub.com/e/f v0.1.0\n)\n"
                          "replace github.com/e/f => ../f\n")
        self.assertIsNone(mods["github.com/a/b"])
        self.assertIsNotNone(mods["github.com/e/f"])

    def test_ruby_php_dotnet(self) -> None:
        gems = self.names(cp.parse_gemfile, "gem 'rails', '~> 7'\ngem \"mine\", git: 'https://x'\n  s.add_dependency 'rack'\n")
        self.assertEqual(set(gems), {"rails", "mine", "rack"})
        self.assertIsNotNone(gems["mine"])
        self.assertEqual(set(self.names(cp.parse_composer,
                                        '{"require": {"php": ">=8", "ext-json": "*", "monolog/monolog": "^3"}}')),
                         {"monolog/monolog"})
        self.assertEqual(set(self.names(cp.parse_nuget,
                                        '<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13" /></ItemGroup>')),
                         {"Newtonsoft.Json"})

    def test_jvm(self) -> None:
        pom = ("<project><groupId>com.acme</groupId><dependencies>"
               "<dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId></dependency>"
               "<dependency><groupId>com.acme</groupId><artifactId>core</artifactId></dependency>"
               "<dependency><groupId>${g}</groupId><artifactId>x</artifactId></dependency>"
               "</dependencies></project>")
        got = self.names(cp.parse_pom, pom)
        self.assertIsNone(got["com.google.guava:guava"])
        self.assertIsNotNone(got["com.acme:core"])
        self.assertIsNotNone(got["${g}:x"])
        gradle = ('dependencies {\n  implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.0")\n'
                  "  testImplementation 'junit:junit:4.13.2'\n}\n")
        self.assertEqual(set(self.names(cp.parse_gradle, gradle)),
                         {"org.jetbrains.kotlinx:kotlinx-coroutines-core", "junit:junit"})

    def test_dart_elixir(self) -> None:
        got = self.names(cp.parse_pubspec,
                         "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^1.0.0\n  mine:\n    path: ../mine\n")
        self.assertIsNotNone(got["flutter"])
        self.assertIsNone(got["http"])
        self.assertIsNotNone(got["mine"])
        mix = 'defp deps do\n  [\n    {:jason, "~> 1.4"},\n    {:mine, path: "../mine"}\n  ]\nend\n'
        got = self.names(cp.parse_mix, mix)
        self.assertIsNone(got["jason"])
        self.assertIsNotNone(got["mine"])

    def test_registry_urls(self) -> None:
        self.assertEqual(cp.registry_urls("go", "github.com/BurntSushi/toml"),
                         ["https://proxy.golang.org/github.com/!burnt!sushi/toml/@latest"])
        self.assertEqual(len(cp.registry_urls("maven", "androidx.core:core")), 2)


if __name__ == "__main__":
    unittest.main()
