"""Check that dependencies exist in public registries (PyPI, npm, crates.io, Go, RubyGems, Packagist, NuGet, Maven,
pub.dev, Hex), look for signs of slopsquatting, and find imports that no manifest declares (Python, JS/TS).

Reads manifests as text only. It never runs project code. It sends package names to public registries,
so use --offline for a private project. Output: JSON on stdout."""
import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import ast  # noqa: E402
import configparser  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from pathlib import Path  # noqa: E402


SKIP_DIRS = {
    "node_modules", ".git", "vendor", "dist", "build", ".venv", "venv", "env", "__pycache__", ".next", ".nuxt",
    "target", "coverage", ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".vscode", "obj", ".gradle", "Pods",
    "DerivedData", ".build", ".dart_tool", "_build", ".stack-work",
}
MAX_FILE_BYTES = 1_000_000
LANG_BY_SUFFIX = {
    ".py": "python", ".pyw": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".vue": "vue", ".svelte": "svelte",
}


def read_text(path):
    # shortcut: a symlink is not read (it can point to ~/.aws/credentials), so a symlinked manifest is skipped
    path = Path(path)
    if path.is_symlink():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def iter_files(paths):
    """Yield (path, language) for source files of the languages that this script reads."""
    for root in paths:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for f in sorted(filenames):
                p = Path(dirpath) / f
                lang = LANG_BY_SUFFIX.get(p.suffix.lower())
                if not lang or f.endswith(".min.js") or p.is_symlink():
                    continue
                try:
                    if p.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                yield p, lang


def emit(obj):
    sys.stdout.buffer.write(json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()


def fail(message):
    emit({"error": message})
    sys.exit(1)


def main_guard(fn):
    """Run main. An unexpected exception becomes a JSON error with exit code 1, not a traceback."""
    try:
        fn()
    except SystemExit:
        raise
    except Exception as exc:  # CLI boundary: a script failure must not look like a clean result
        fail("internal script error: {}: {}".format(type(exc).__name__, exc))


PYPI_URL = "https://pypi.org/pypi/{}/json"
NPM_URL = "https://registry.npmjs.org/{}"
NPM_DOWNLOADS_URL = "https://api.npmjs.org/downloads/point/last-week/{}"
NPM_ACCEPT = "application/vnd.npm.install-v1+json"
REGISTRY_URLS = {
    "crates": "https://crates.io/api/v1/crates/{}",
    "go": "https://proxy.golang.org/{}/@latest",
    "rubygems": "https://rubygems.org/api/v1/gems/{}.json",
    "packagist": "https://repo.packagist.org/p2/{}.json",
    "nuget": "https://api.nuget.org/v3-flatcontainer/{}/index.json",
    "pub": "https://pub.dev/api/packages/{}",
    "hex": "https://hex.pm/api/packages/{}",
}
# Maven: Central first, then Google Maven (androidx, com.android.*): google() in Gradle is public.
MAVEN_URLS = ("https://repo1.maven.org/maven2/{}/maven-metadata.xml",
              "https://dl.google.com/android/maven2/{}/maven-metadata.xml")
REGISTRY = {"pypi": "PyPI", "npm": "npm", "crates": "crates.io", "go": "proxy.golang.org", "rubygems": "RubyGems",
            "packagist": "Packagist", "nuget": "NuGet", "maven": "Maven Central / Google Maven", "pub": "pub.dev",
            "hex": "Hex"}
TIMEOUT = 5
WORKERS = 8
MAX_PACKAGES = 200
# Signs of slopsquatting: the name is new, or almost nobody uses the package.
YOUNG_DAYS = 90
LOW_DOWNLOADS = 100
NPM_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
NPM_LINK_PREFIXES = ("file:", "link:", "workspace:", "git+", "git:", "github:", "gitlab:", "bitbucket:",
                     "http:", "https:", "portal:", "npm:", "./", "../", "/", "~/")

# Distribution name -> import name, where they differ.
PY_IMPORT_ALIASES = {
    "pyyaml": "yaml", "beautifulsoup4": "bs4", "pillow": "PIL", "scikit-learn": "sklearn",
    "opencv-python": "cv2", "opencv-python-headless": "cv2", "opencv-contrib-python": "cv2",
    "python-dateutil": "dateutil", "python-dotenv": "dotenv", "psycopg2-binary": "psycopg2",
    "psycopg-binary": "psycopg", "attrs": "attr", "protobuf": "google", "pyjwt": "jwt", "mysqlclient": "MySQLdb",
    "djangorestframework": "rest_framework", "pymupdf": "fitz", "pyzmq": "zmq", "pyserial": "serial",
    "pycryptodome": "Crypto", "pycryptodomex": "Cryptodome", "msgpack-python": "msgpack", "faiss-cpu": "faiss",
    "faiss-gpu": "faiss", "tensorflow-gpu": "tensorflow", "pywin32": "win32api", "setuptools": "pkg_resources",
    "typing-extensions": "typing_extensions", "google-api-python-client": "googleapiclient",
    "ruamel.yaml": "ruamel", "python-telegram-bot": "telegram", "discord.py": "discord",
}
# Reverse map: import name -> likely PyPI name (the first one in the list above).
PY_DIST_BY_IMPORT = {}
for _dist, _imp in PY_IMPORT_ALIASES.items():
    PY_DIST_BY_IMPORT.setdefault(_imp, _dist)

PUBLIC_INDEX_HOSTS = ("pypi.org", "pythonhosted.org", "registry.npmjs.org", "registry.yarnpkg.com", "crates.io",
                      "rubygems.org", "packagist.org", "nuget.org", "repo1.maven.org", "repo.maven.apache.org",
                      "maven.google.com", "dl.google.com", "plugins.gradle.org", "pub.dev", "pub.dartlang.org",
                      "hex.pm", "proxy.golang.org")
TOML_SOURCE_RE = re.compile(r"(?ms)^\[\[\s*(?:tool\.(?:poetry|pdm)\.source|tool\.uv\.index|source)\s*\]\](.*?)(?=^\s*\[|\Z)")
TOML_URL_RE = re.compile(r"(?m)^\s*url\s*=\s*[\"']([^\"']+)")
PIP_INDEX_RE = re.compile(r"(?m)^\s*(?:-i|--index-url|--extra-index-url|index[-_]url|extra[-_]index[-_]url)\b[\s=:]*[\"']?([^\s\"']+)")
NPMRC_SCOPE_RE = re.compile(r"(?m)^\s*(@[\w.-]+):registry\s*=\s*(\S+)")
NPMRC_REGISTRY_RE = re.compile(r"(?m)^\s*(?:registry\s*=|npmRegistryServer\s*:)\s*[\"']?([^\s\"']+)")

# For Python 3.8-3.9, which have no sys.stdlib_module_names.
STDLIB_FALLBACK = set("""
__future__ _thread abc aifc argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii
binhex bisect builtins bz2 calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys compileall
concurrent configparser contextlib contextvars copy copyreg cProfile crypt csv ctypes curses dataclasses datetime
dbm decimal difflib dis distutils doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput
fnmatch formatter fractions ftplib functools gc getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac
html http imaplib imghdr imp importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging
lzma mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib
ntpath numbers operator optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes pkgutil platform
plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc queue quopri random re
readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtpd
smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string
stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios
textwrap threading time timeit tkinter token tokenize trace traceback tracemalloc tty turtle turtledemo types
typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib
xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
""".split())

NODE_BUILTINS = set("""
assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain
events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl
stream string_decoder sys test timers tls trace_events tty url util v8 vm wasi worker_threads zlib
""".split())

JS_IMPORT_RE = re.compile(r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|^\s*import\s+)(["'])([^"'\n]+)\1""")
JS_LANGS = {"javascript", "typescript", "vue", "svelte"}


def norm(name):
    return re.sub(r"[-_.]+", "_", name).lower()


def strip_toml_comment(line):
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:i]
    return line


def bracket_depth(text):
    depth, quote = 0, None
    for ch in text:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
    return depth


def pep508(spec):
    """(name, None) or (name-or-spec, reason to skip)."""
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", spec)
    if not m:
        return spec.strip(), "not parsed as a package name"
    if m.group(2).startswith("@"):
        return m.group(1), "direct link (name @ url): not from a registry"
    return m.group(1), None


def parse_requirements(text):
    out = []
    for raw in text.splitlines():
        line = re.split(r"\s+#", raw, maxsplit=1)[0].strip()
        if not line or line.startswith("#") or line.startswith(("-r", "-c", "--requirement", "--constraint")):
            continue
        if line.startswith(("-e", "--editable")):
            target = line.split(None, 1)[1] if " " in line else line[2:]
            egg = re.search(r"#egg=([\w.-]+)", target)
            out.append((egg.group(1) if egg else target, "editable or local link: not from a registry"))
            continue
        if line.startswith("-"):
            continue
        if "://" in line or line.startswith((".", "/", "~", "git+", "file:")) or re.match(r"^[A-Za-z]:[\\/]", line):
            egg = re.search(r"#egg=([\w.-]+)", line)
            out.append((egg.group(1) if egg else line, "path, URL or git link: not from a registry"))
            continue
        out.append(pep508(line))
    return out


# Tables with PEP 508 arrays, and tables of the form `name = version` (Poetry, Pipfile).
ARRAY_TABLE_RE = re.compile(r"^(?:project|project\.optional-dependencies|dependency-groups)$")
KEYVAL_TABLE_RE = re.compile(r"^(?:tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)|packages|dev-packages)$")


def parse_pyproject(text):
    """pyproject.toml and Pipfile: [project], optional-dependencies, dependency-groups, Poetry groups, [packages]."""
    out, table = [], None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        s = strip_toml_comment(lines[i]).strip()
        header = re.match(r"^\[\[?\s*([^\]]+?)\s*\]\]?$", s)
        if header:
            table = re.sub(r"[\"'\s]", "", header.group(1))
        elif table and ARRAY_TABLE_RE.match(table) and re.match(r"^[\w.-]+\s*=\s*\[", s) \
                and (table != "project" or re.match(r"^dependencies\s*=", s)):
            buf = s.split("=", 1)[1]
            while bracket_depth(buf) > 0 and i + 1 < len(lines):
                i += 1
                buf += "\n" + strip_toml_comment(lines[i])
            buf = re.sub(r"\{[^}]*\}", "", buf)  # {include-group = "..."} is not a package
            for dq, sq in re.findall(r"\"([^\"]*)\"|'([^']*)'", buf):
                out.append(pep508(dq or sq))
        elif table and KEYVAL_TABLE_RE.match(table):
            m = re.match(r"^[\"']?([A-Za-z0-9][A-Za-z0-9._-]*)[\"']?\s*=\s*(.*)$", s)
            if m and m.group(1).lower() != "python":
                value = m.group(2)
                if value.startswith("{") and re.search(r"\b(?:path|git|url)\s*=", value):
                    out.append((m.group(1), "path, git or url dependency: not from a registry"))
                else:
                    out.append((m.group(1), None))
        i += 1
    return out


def parse_setup_py(text):
    """install_requires / extras_require / tests_require from a setup(...) call. Literals only."""
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise ValueError(str(exc))
    out = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "setup"):
            continue
        for kw in node.keywords:
            if kw.arg in ("install_requires", "tests_require"):
                values = [kw.value]
            elif kw.arg == "extras_require" and isinstance(kw.value, ast.Dict):
                values = kw.value.values
            else:
                continue
            for v in values:
                for elt in getattr(v, "elts", []):
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        out.append(pep508(elt.value))
    return out


def parse_setup_cfg(text):
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read_string(text)
    except configparser.Error as exc:
        raise ValueError(str(exc))
    values = []
    if cfg.has_option("options", "install_requires"):
        values.append(cfg.get("options", "install_requires"))
    if cfg.has_section("options.extras_require"):
        values.extend(v for _, v in cfg.items("options.extras_require"))
    return [pep508(line) for v in values for line in v.splitlines()
            if line.strip() and not line.strip().startswith(("#", "file:"))]


CARGO_TABLE_RE = re.compile(r"^(?:workspace\.)?(?:target\..+\.)?(?:dev-|build-)?dependencies$")
CARGO_SUBTABLE_RE = re.compile(r"^(?:workspace\.)?(?:target\..+\.)?(?:dev-|build-)?dependencies\.([\w-]+)$")


def parse_cargo(text):
    out, table = [], None
    for raw in text.splitlines():
        s = strip_toml_comment(raw).strip()
        header = re.match(r"^\[\s*([^\]]+?)\s*\]$", s)
        if header:
            table = re.sub(r"[\"'\s]", "", header.group(1))
            sub = CARGO_SUBTABLE_RE.match(table)
            if sub:  # shortcut: path/git inside a [dependencies.x] sub-table is not seen, check by hand when the status is missing
                out.append((sub.group(1), None))
            continue
        m = re.match(r"^[\"']?([A-Za-z0-9_-]+)[\"']?\s*=\s*(.*)$", s) if table and CARGO_TABLE_RE.match(table) else None
        if not m:
            continue
        value = m.group(2)
        real = re.search(r"\bpackage\s*=\s*[\"']([^\"']+)", value)
        if re.search(r"\b(?:path|git|registry)\s*=", value):
            out.append((m.group(1), "path, git or registry dependency: not from crates.io"))
        elif re.search(r"\bworkspace\s*=\s*true", value):
            continue  # declared in [workspace.dependencies], checked there
        else:
            out.append((real.group(1) if real else m.group(1), None))
    return out


def parse_gomod(text):
    mods, replaced, block = [], {}, None
    for raw in text.splitlines():
        line = raw.split("//")[0].strip()
        if not line:
            continue
        if line == ")":
            block = None
            continue
        m = re.match(r"^(require|replace|exclude|retract)\s*\($", line)
        if m:
            block = m.group(1)
            continue
        m = re.match(r"^(require|replace)\s+(.+)$", line)
        kind, body = (m.group(1), m.group(2)) if m else (block, line)
        if kind == "require":
            mods.append(body.split()[0])
        elif kind == "replace" and "=>" in body:
            left, right = body.split("=>", 1)
            if right.split()[0].startswith((".", "/")):
                replaced[left.split()[0]] = right.split()[0]
    return [(mod, "replace to a local path {}: not from a registry".format(replaced[mod]) if mod in replaced else None)
            for mod in mods]


GEM_RE = re.compile(r"""^\s*(?:gem|\w+\.add_(?:runtime_|development_)?dependency)\s*\(?\s*["']([^"']+)["'](.*)$""")


def parse_gemfile(text):
    """Gemfile and *.gemspec."""
    out = []
    for line in text.splitlines():
        m = GEM_RE.match(line)
        if m:
            local = re.search(r"(?:\b|:)(?:path|git|github|gitlab|bitbucket)\s*(?::|=>)", m.group(2))
            out.append((m.group(1), "path or git: not from RubyGems" if local else None))
    return out


def parse_composer(text):
    data = json.loads(text)
    # platform requirements (php, ext-*, lib-*, composer-plugin-api) have no "/"
    return [(name, None) for section in ("require", "require-dev") for name in (data.get(section) or {}) if "/" in name]


NUGET_RE = re.compile(r"""<(?:PackageReference|PackageVersion|package)\b[^>]*?\b(?:Include|Update|id)\s*=\s*["']([^"']+)["']""",
                      re.I)


def parse_nuget(text):
    """*.csproj / *.fsproj / *.vbproj, packages.config, Directory.Packages.props."""
    return [(name, None) for name in NUGET_RE.findall(text)]


def parse_pom(text):
    text = re.sub(r"(?s)<!--.*?-->", "", text)
    head = re.sub(r"(?s)<(dependencies|dependencyManagement|build|profiles|reporting)>.*?</\1>", "", text)
    project = re.sub(r"(?s)<parent>.*?</parent>", "", head)
    # modules of this project are not published to Central: skip their groupId
    own = set(re.findall(r"<groupId>\s*([^<\s]+)\s*</groupId>", project) or
              re.findall(r"<groupId>\s*([^<\s]+)\s*</groupId>", head))
    out = []
    for block in re.findall(r"(?s)<dependency>(.*?)</dependency>", text):
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", block)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
        if not (g and a):
            continue
        name = g.group(1) + ":" + a.group(1)
        if "${" in name:
            out.append((name, "name from a ${...} property: not checked"))
        elif re.search(r"<scope>\s*system\s*<", block):
            out.append((name, "scope system: local jar"))
        elif g.group(1) in own:
            out.append((name, "module of this project: not from a registry"))
        else:
            out.append((name, None))
    return out


GRADLE_DEP_RE = re.compile(
    r"""\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|"""
    r"""androidTestImplementation|debugImplementation|releaseImplementation|kapt|ksp|annotationProcessor|classpath|"""
    r"""compile|testCompile)\s*\(?\s*(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?["']([\w.-]+):([\w.-]+)(?::[^"']*)?["']""")
CATALOG_RE = re.compile(r"""\bmodule\s*=\s*["']([\w.-]+):([\w.-]+)["']|"""
                        r"""\bgroup\s*=\s*["']([\w.-]+)["']\s*,\s*name\s*=\s*["']([\w.-]+)["']""")


def parse_gradle(text):
    """build.gradle(.kts) and the version catalog *.versions.toml."""
    own = set(re.findall(r"""(?m)^\s*group\s*=\s*["']([\w.-]+)["']""", text))
    names = [g + ":" + a for g, a in GRADLE_DEP_RE.findall(text)]
    names += [(m[0] or m[2]) + ":" + (m[1] or m[3]) for m in CATALOG_RE.findall(text)]
    return [(n, "group of this project: not from a registry" if n.split(":")[0] in own else None) for n in names]


def parse_pubspec(text):
    out, section, pkg_indent = [], None, None
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip())
        if ind == 0:
            section, pkg_indent = line.strip().rstrip(":"), None
            continue
        if section not in ("dependencies", "dev_dependencies"):
            continue
        if pkg_indent is None:
            pkg_indent = ind
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*:\s*(.*)$", line)
        if ind == pkg_indent and m:
            local = re.match(r"(?:sdk|path|git|hosted)\b", m.group(2))
            out.append([m.group(1), "{}: not from pub.dev".format(local.group(0)) if local else None])
        elif ind > pkg_indent and out and m and m.group(1) in ("sdk", "path", "git", "hosted"):
            out[-1][1] = "{}: not from pub.dev".format(m.group(1))
    return [tuple(x) for x in out]


MIX_DEP_RE = re.compile(r"\{\s*:(\w+)\s*,([^{}]*)\}")


def parse_mix(text):
    m = re.search(r"(?s)\bdefp?\s+deps\b.*?\bdo\b(.*?)\n\s*end\b", text)
    out = []
    for name, rest in MIX_DEP_RE.findall(m.group(1) if m else text):
        real = re.search(r"\bhex:\s*:(\w+)", rest)
        local = re.search(r"\b(?:path|git|github|in_umbrella|organization|repo):", rest)
        out.append((real.group(1) if real else name, "path, git, umbrella or organization: not from public Hex" if local else None))
    return out


def parse_package_json(text):
    data = json.loads(text)
    out = []
    for section in NPM_SECTIONS:
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            spec = str(spec)
            if spec.startswith(NPM_LINK_PREFIXES) or re.match(r"^[\w.-]+/[\w.-]+(?:#.*)?$", spec):
                out.append((name, "link {}: not from a registry".format(spec.split(":")[0] + ":" if ":" in spec else spec)))
            else:
                out.append((name, None))
    return out


def find_manifests(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in sorted(filenames):
            if re.match(r"^requirements.*\.txt$", f):
                found.append((Path(dirpath) / f, "pypi", parse_requirements))
            elif f in ("pyproject.toml", "Pipfile"):
                found.append((Path(dirpath) / f, "pypi", parse_pyproject))
            elif f == "setup.py":
                found.append((Path(dirpath) / f, "pypi", parse_setup_py))
            elif f == "setup.cfg":
                found.append((Path(dirpath) / f, "pypi", parse_setup_cfg))
            elif f == "package.json":
                found.append((Path(dirpath) / f, "npm", parse_package_json))
            elif f == "Cargo.toml":
                found.append((Path(dirpath) / f, "crates", parse_cargo))
            elif f == "go.mod":
                found.append((Path(dirpath) / f, "go", parse_gomod))
            elif f == "Gemfile" or f.endswith(".gemspec"):
                found.append((Path(dirpath) / f, "rubygems", parse_gemfile))
            elif f == "composer.json":
                found.append((Path(dirpath) / f, "packagist", parse_composer))
            elif f.endswith((".csproj", ".fsproj", ".vbproj")) or f in ("packages.config", "Directory.Packages.props"):
                found.append((Path(dirpath) / f, "nuget", parse_nuget))
            elif f == "pom.xml":
                found.append((Path(dirpath) / f, "maven", parse_pom))
            elif f in ("build.gradle", "build.gradle.kts") or f.endswith(".versions.toml"):
                found.append((Path(dirpath) / f, "maven", parse_gradle))
            elif f == "pubspec.yaml":
                found.append((Path(dirpath) / f, "pub", parse_pubspec))
            elif f == "mix.exs":
                found.append((Path(dirpath) / f, "hex", parse_mix))
    return found


def _get(url, accept="application/json"):
    req = urllib.request.Request(url, headers={"User-Agent": "secure-code-audit", "Accept": accept})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return getattr(resp, "status", 200), resp.read()


def risk(first=None, count=None, downloads=None, period="total"):
    """Signs of slopsquatting: a young name, one release, almost no downloads."""
    out = []
    if first:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(first.replace("Z", "+00:00"))).days
        if age < YOUNG_DAYS:
            out.append("first release {} days ago".format(age))
    if count is not None and count <= 1:
        out.append("releases: {}".format(count))
    if downloads is not None and downloads < LOW_DOWNLOADS:
        out.append("downloads ({}): {}".format(period, downloads))
    return out


def pypi_signals(data, name):
    releases = data.get("releases") or {}
    times = [f["upload_time_iso_8601"] for files in releases.values() for f in files if f.get("upload_time_iso_8601")]
    return risk(first=min(times) if times else None, count=sum(1 for files in releases.values() if files))


def npm_signals(data, name):
    try:
        _, body = _get(NPM_DOWNLOADS_URL.format(urllib.parse.quote(name, safe="@/")))
        downloads = int(json.loads(body).get("downloads") or 0)
    except (urllib.error.URLError, OSError, ValueError, TypeError):
        return risk(count=len(data.get("versions") or {})) + ["downloads not checked"]
    return risk(count=len(data.get("versions") or {}), downloads=downloads, period="last week")


def crates_signals(data, name):
    crate = data["crate"]
    return risk(first=crate.get("created_at"), count=len(data["versions"]) if "versions" in data else None,
                downloads=crate.get("downloads"))


SIGNALS = {
    "pypi": pypi_signals,
    "npm": npm_signals,
    "crates": crates_signals,
    "rubygems": lambda d, n: risk(downloads=d.get("downloads")),
    "hex": lambda d, n: risk(first=d.get("inserted_at"), count=len(d.get("releases") or []),
                             downloads=(d.get("downloads") or {}).get("all")),
    "nuget": lambda d, n: risk(count=len(d.get("versions") or [])),
    "packagist": lambda d, n: risk(count=len((d.get("packages") or {}).get(n.lower()) or [])),
    "pub": lambda d, n: risk(count=len(d.get("versions") or [])),
    "maven": lambda d, n: risk(count=d.count("<version>")),
}


def registry_urls(ecosystem, name):
    """Registry URLs in order. A 404 from all of them means the package does not exist."""
    quote = urllib.parse.quote
    if ecosystem == "pypi":
        return [PYPI_URL.format(quote(name))]
    if ecosystem == "npm":
        return [NPM_URL.format(quote(name, safe="@"))]
    if ecosystem == "go":  # the proxy encodes an upper-case letter in a module path as !letter
        return [REGISTRY_URLS["go"].format(re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name))]
    if ecosystem == "maven":
        group, _, artifact = name.partition(":")
        return [u.format(group.replace(".", "/") + "/" + artifact) for u in MAVEN_URLS]
    if ecosystem in ("nuget", "packagist"):
        return [REGISTRY_URLS[ecosystem].format(quote(name.lower(), safe="/"))]
    return [REGISTRY_URLS[ecosystem].format(quote(name))]


def fetch_status(ecosystem, name):
    """Ask the registry: ('exists'|'missing'|'error', detail, slopsquatting signs)."""
    accept = NPM_ACCEPT if ecosystem == "npm" else "application/json"
    for url in registry_urls(ecosystem, name):
        try:
            status, body = _get(url, accept)
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                continue
            return "error", "registry answered HTTP {}: not checked".format(exc.code), []
        except (urllib.error.URLError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", None) or type(exc).__name__
            return "error", "no answer from the registry ({}): not checked".format(reason), []
        if status != 200:
            return "error", "registry answered HTTP {}: not checked".format(status), []
        signals = SIGNALS.get(ecosystem)
        if not signals:
            return "exists", "", []
        try:
            data = body.decode("utf-8", "replace") if ecosystem == "maven" else json.loads(body)
            return "exists", "", signals(data, name)
        except (ValueError, KeyError, TypeError, AttributeError):
            return "exists", "", ["metadata not parsed: age and popularity not checked"]
    detail = "not found in the public registry {}".format(REGISTRY[ecosystem])
    if ecosystem == "go":
        detail += " (a private module under GOPRIVATE gets the same answer: ask the user)"
    return "missing", detail, []


def _safe_fetch(key):
    try:
        return fetch_status(*key)
    except Exception as exc:  # one failing package must not break the whole report
        return "error", "check failed ({}): not checked".format(type(exc).__name__), []


def _private(url):
    return not any(host in url for host in PUBLIC_INDEX_HOSTS)


def private_indexes(root):
    """Private indexes and registries from the project configs: {<ecosystem>: [url], "npm_scopes": {scope: url}}."""
    # shortcut: only configs inside the repository; ~/.pip/pip.conf and the user's ~/.npmrc are not read, ask the user
    found = {eco: [] for eco in REGISTRY}
    found["npm_scopes"] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in filenames:
            path = Path(dirpath) / f
            if re.match(r"^requirements.*\.txt$", f) or f in ("pip.conf", "pip.ini", "uv.toml"):
                found["pypi"] += PIP_INDEX_RE.findall(read_text(path))
            elif f in ("pyproject.toml", "Pipfile"):
                text = read_text(path)
                found["pypi"] += [u for block in TOML_SOURCE_RE.findall(text) for u in TOML_URL_RE.findall(block)]
                found["pypi"] += PIP_INDEX_RE.findall(text)
            elif f in (".npmrc", ".yarnrc", ".yarnrc.yml"):
                text = read_text(path)
                found["npm_scopes"].update((sc, u) for sc, u in NPMRC_SCOPE_RE.findall(text) if _private(u))
                found["npm"] += NPMRC_REGISTRY_RE.findall(text)
            elif Path(dirpath).name == ".cargo" and f in ("config", "config.toml"):
                text = read_text(path)
                found["crates"] += re.findall(r"(?m)^\s*index\s*=\s*[\"']([^\"']+)", text)
                found["crates"] += ["replace-with: " + r for r in re.findall(r"(?m)^\s*replace-with\s*=\s*[\"']([^\"']+)", text)]
            elif f == "Gemfile":
                found["rubygems"] += re.findall(r"""(?m)(?:^\s*source\s+|\bsource:\s*)["']([^"']+)""", read_text(path))
            elif f == "composer.json":
                try:
                    repos = json.loads(read_text(path)).get("repositories") or []
                except (ValueError, AttributeError):
                    repos = []
                found["packagist"] += [r.get("url", "repositories") for r in (repos.values() if isinstance(repos, dict) else repos)
                                       if isinstance(r, dict)]
            elif f.lower() == "nuget.config":
                found["nuget"] += re.findall(r"""<add\s+key=["'][^"']*["']\s+value=["'](https?://[^"']+)""", read_text(path))
            elif f == "pom.xml":
                found["maven"] += re.findall(r"(?s)<repository>.*?<url>\s*([^<\s]+)", read_text(path))
            elif f in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
                text = read_text(path)
                found["maven"] += re.findall(r"""\bmaven\s*[({][^)}]*?["']([^"']+)["']""", text)
                found["maven"] += ["mavenLocal()"] if "mavenLocal()" in text else []
            elif f == "pubspec.yaml":
                found["pub"] += re.findall(r"""hosted:\s*(?:\n\s*)?(?:url:\s*)?["']?(https?://[^\s"']+)""", read_text(path))
    for eco in REGISTRY:
        found[eco] = sorted({u for u in found[eco] if _private(u)})
    return found


def declared_python(packages):
    names = set()
    for p in packages:
        if p["ecosystem"] != "pypi":
            continue
        low = p["name"].lower()
        names.add(norm(low))
        if low in PY_IMPORT_ALIASES:
            names.add(norm(PY_IMPORT_ALIASES[low]))
        for prefix in ("python-", "py-"):
            if low.startswith(prefix):
                names.add(norm(low[len(prefix):]))
        if low.startswith("google-"):
            names.add("google")
    return names


TS_PATH_ALIAS_RE = re.compile(r"\"(@?[\w.-]+)(?:/\*)?\"\s*:\s*\[")


def local_names(root):
    """(python, js): names of local modules. Python: .py files and their folders. JS: folders, package names
    from package.json (workspaces) and the paths aliases of tsconfig/jsconfig."""
    py, js = set(), set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        js.update(norm(d) for d in dirnames)
        stems = [Path(f).stem for f in filenames if f.endswith((".py", ".pyi", ".pyx"))]
        py.update(norm(st) for st in stems)
        if stems:
            py.add(norm(Path(dirpath).name))
        for f in filenames:
            if f == "package.json":
                try:
                    js.add(norm(str(json.loads(read_text(Path(dirpath) / f)).get("name", "")).split("/")[0]))
                except (ValueError, AttributeError):
                    pass
            elif re.match(r"^[tj]sconfig.*\.json$", f):
                js.update(norm(alias) for alias in TS_PATH_ALIAS_RE.findall(read_text(Path(dirpath) / f)))
    return py, js


def python_imports(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.extend((a.name.split(".")[0], node.lineno) for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            out.append((node.module.split(".")[0], node.lineno))
    return sorted(out, key=lambda x: x[1])


def js_package_name(spec):
    if spec.startswith((".", "/", "~", "#", "@/")) or ":" in spec:
        return None
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]


def undeclared_imports(root, packages):
    """Imports of third-party packages that no manifest declares. With no manifest, all of them count."""
    out, (py_local, js_local) = [], local_names(root)
    py_declared = declared_python(packages)
    npm_declared = {p["name"] for p in packages if p["ecosystem"] == "npm"}
    stdlib = set(getattr(sys, "stdlib_module_names", ())) or STDLIB_FALLBACK
    for path, lang in iter_files([root]):
        seen = set()
        if lang == "python":
            for name, line in python_imports(read_text(path)):
                n = norm(name)
                if name in stdlib or n in py_declared or n in py_local or name in seen:
                    continue
                seen.add(name)
                out.append({"name": name, "ecosystem": "pypi", "registry_name": PY_DIST_BY_IMPORT.get(name, name),
                            "file": str(path), "line": line})
        elif lang in JS_LANGS:
            for lineno, text in enumerate(read_text(path).splitlines(), 1):
                for m in JS_IMPORT_RE.finditer(text):
                    spec = m.group(2)
                    if spec.startswith("node:"):
                        continue
                    name = js_package_name(spec)
                    if (not name or name.split("/")[0] in NODE_BUILTINS or name in npm_declared
                            or norm(name.split("/")[0]) in js_local or name in seen):
                        continue
                    seen.add(name)
                    out.append({"name": name, "ecosystem": "npm", "registry_name": name,
                                "file": str(path), "line": lineno})
    return out


def lookup_skip(private, ecosystem, name, allow_public):
    """Reason not to send the name to a public registry, or None."""
    if ecosystem == "npm" and name.startswith("@") and name.split("/")[0] in private["npm_scopes"]:
        return "scope {} comes from a private registry: not checked in the public one".format(name.split("/")[0])
    if private.get(ecosystem) and not allow_public:
        return ("the project has a private index ({}): the name was not sent to a public registry; "
                "use --allow-public-lookup after the user agrees".format(", ".join(private[ecosystem])))
    return None


def check(root, offline=False, allow_public=False):
    packages = []
    manifests = find_manifests(root)
    for path, ecosystem, parser in manifests:
        try:
            entries = parser(read_text(path))
        except ValueError as exc:
            packages.append({"name": path.name, "ecosystem": ecosystem, "manifest": str(path), "status": "error",
                             "detail": "manifest not parsed: {}".format(exc)})
            continue
        for name, skip in entries:
            packages.append({"name": name, "ecosystem": ecosystem, "manifest": str(path),
                             "status": "skipped" if skip else None, "detail": skip or ""})
    undeclared = undeclared_imports(root, packages)
    private = private_indexes(root)
    # undeclared imports also go to the registry: this catches an invented package in a snippet with no manifest
    targets = [(p, (p["ecosystem"], p["name"])) for p in packages if p["status"] is None]
    targets += [(u, (u["ecosystem"], u["registry_name"])) for u in undeclared]
    for entry, (eco, name) in targets:
        skip = "offline mode: not checked" if offline else lookup_skip(private, eco, name, allow_public)
        if skip:
            entry["status"], entry["detail"] = "skipped", skip
    keys = list(dict.fromkeys(key for entry, key in targets if entry.get("status") is None))
    to_fetch = keys[:MAX_PACKAGES]
    results = {}
    if to_fetch:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results = dict(zip(to_fetch, pool.map(_safe_fetch, to_fetch)))
    for entry, key in targets:
        if entry.get("status") is None:
            status, detail, signals = results.get(
                key, ("skipped", "limit of {} packages: not checked".format(MAX_PACKAGES), []))
            entry["status"], entry["detail"] = status, detail
            if signals:
                entry["signals"] = signals
    return {"manifests": [str(p) for p, _, _ in manifests], "private_indexes": private,
            "packages": packages, "undeclared_imports": undeclared}


def main():
    parser = argparse.ArgumentParser(description="Check dependencies in public registries and find undeclared imports. Output: JSON.")
    parser.add_argument("root", help="project root")
    parser.add_argument("--offline", action="store_true", help="no network: every package gets the status skipped")
    parser.add_argument("--allow-public-lookup", action="store_true",
                        help="also check public registries when a private index is configured (this reveals the names)")
    args = parser.parse_args()
    if not Path(args.root).is_dir():
        fail("Project folder does not exist: {}".format(args.root))
    emit(check(args.root, args.offline, args.allow_public_lookup))


if __name__ == "__main__":
    main_guard(main)
