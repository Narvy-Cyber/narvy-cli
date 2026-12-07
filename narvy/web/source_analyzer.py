"""Web/backend source SAST (JS/TS, Python, PHP, Go, Ruby, Rust, Java/Kotlin, C#)."""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from narvy import externals, own_reports, production_source, code_engine, vendored_ui_component
from narvy.titles import rule_title, split_message
from narvy.pathnorm import canonical_path
from narvy.proc import run_tree

_HERE = os.path.dirname(__file__)
_WEB_RULES_DIR = os.path.join(_HERE, "..", "rules", "web")
_WEB_LOCAL_RULES_DIR = os.path.join(_WEB_RULES_DIR, "local")
_REPO_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))


def _find_pro_rules_root() -> Optional[str]:
    """Locate the optional extended rule tree via NARVY_PRO_RULES_DIR; None when unset."""
    env_dir = os.environ.get("NARVY_PRO_RULES_DIR", "").strip()
    if env_dir and os.path.isdir(os.path.join(env_dir, "web")):
        return env_dir
    return None


_PRO_RULES_ROOT = _find_pro_rules_root()
_PRO_WEB_RULES_DIR = (
    os.path.join(_PRO_RULES_ROOT, "web") if _PRO_RULES_ROOT else ""
)
_PRO_WEB_LOCAL_RULES_DIR = (
    os.path.join(_PRO_WEB_RULES_DIR, "local") if _PRO_RULES_ROOT else ""
)


def pro_rules_available() -> bool:
    return bool(_PRO_WEB_RULES_DIR) and os.path.isdir(_PRO_WEB_RULES_DIR)


# Framework packs not in the free rule set, with their check counts, so a scan
# can say what it didn't run.
PREMIUM_CHECKS: Dict[str, Tuple[str, int]] = {
    "django": ("Django / Django REST framework", 24),
    "flask": ("Flask", 10),
    "fastapi": ("FastAPI", 1),
    "express": ("Express", 2),
    "laravel": ("Laravel", 7),
    "symfony": ("Symfony", 1),
    "rails": ("Ruby on Rails", 6),
    "spring": ("Java (Spring, JPA, MyBatis, JWT, XXE, deserialization)", 32),
    "gin": ("Gin", 1),
    "dotnet": ("C#/.NET", 10),
}

_FRAMEWORK_MARKERS: Tuple[Tuple[str, Tuple[str, ...], "re.Pattern[str]"], ...] = (
    ("django", ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "manage.py"),
     re.compile(r"(?im)^\s*[\"']?django\b|DJANGO_SETTINGS_MODULE")),
    ("flask", ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"),
     re.compile(r"(?im)^\s*[\"']?flask\b")),
    ("fastapi", ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"),
     re.compile(r"(?im)^\s*[\"']?fastapi\b")),
    ("express", ("package.json",), re.compile(r'"express"\s*:')),
    ("laravel", ("composer.json", "artisan"), re.compile(r"laravel/framework|Illuminate\\")),
    ("symfony", ("composer.json",), re.compile(r"symfony/framework-bundle")),
    ("rails", ("Gemfile", "Gemfile.lock"), re.compile(r"(?m)^\s*(gem\s+['\"]rails['\"]|rails \()")),
    ("spring", ("pom.xml", "build.gradle", "build.gradle.kts"), re.compile(r"org\.springframework|spring-boot")),
    ("gin", ("go.mod",), re.compile(r"github\.com/gin-gonic/gin")),
)
_FRAMEWORK_SNIFF_BYTES = 256 * 1024


def detect_premium_frameworks(source_dir: str, max_depth: int = 3) -> Dict[str, int]:
    """Frameworks in the project with extra checks not in the free rule set, and how many."""
    found: Set[str] = set()
    base_depth = source_dir.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(source_dir):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
        dirs[:] = [d for d in dirs if d not in _VENDOR_DIR_NAMES and not d.startswith(".")]
        names = set(files)
        if any(f.endswith((".csproj", ".sln")) for f in files):
            found.add("dotnet")
        for key, markers, rx in _FRAMEWORK_MARKERS:
            if key in found:
                continue
            for m in markers:
                if m not in names:
                    continue
                if m in ("manage.py", "artisan"):
                    found.add(key)
                    break
                try:
                    with open(os.path.join(root, m), "r", encoding="utf-8", errors="ignore") as fh:
                        if rx.search(fh.read(_FRAMEWORK_SNIFF_BYTES)):
                            found.add(key)
                            break
                except OSError:
                    continue
    if pro_rules_available():
        return {}
    return {k: PREMIUM_CHECKS[k][1] for k in sorted(found)}


def premium_checks_note(counts: Dict[str, int], free_tier: bool = True) -> Optional[str]:
    """What the scan did not run. "free rule set" / "paid plan" only for a
    user on the free tier (or not logged in): a paying user is told where
    those checks run instead (they are not in the CLI either way)."""
    if not counts:
        return None
    total = sum(counts.values())
    names = ", ".join(PREMIUM_CHECKS[k][0] for k in counts)
    if not free_tier:
        return (
            f"{total} additional framework check(s) for {names} are not in the CLI "
            "rule set; they run when this project is scanned on narvy.io "
            "(server-side source scan)."
        )
    return (
        f"{total} additional framework check(s) for {names} are not in the free "
        "rule set; they run when this project is scanned on a Narvy paid plan "
        "(https://narvy.io/pricing)."
    )


# C#/.NET gets secrets + NuGet dependency checks in the free rule set; its code
# rules are premium, so the label says so.
SUPPORTED_LANGUAGES_LABEL = (
    "JavaScript/TypeScript, Python, PHP, Go, Ruby, Rust, Java/Kotlin, "
    "C#/.NET (secrets and dependencies)"
)

_ALWAYS_ON_PACKS = ["secrets", "secrets_supplement"]

WEB_PACK_MAP: Dict[str, List[str]] = {
    # javascript.yml is tagged for both languages, so one pack covers both labels.
    "javascript": ["javascript"] + _ALWAYS_ON_PACKS,
    "typescript": ["javascript"] + _ALWAYS_ON_PACKS,
    "python": ["python"] + _ALWAYS_ON_PACKS,
    "php": ["php", "javascript"] + _ALWAYS_ON_PACKS,
    "go": ["go"] + _ALWAYS_ON_PACKS,
    "ruby": ["ruby"] + _ALWAYS_ON_PACKS,
    "rust": ["rust"] + _ALWAYS_ON_PACKS,
    "java": ["java", "kotlin"] + _ALWAYS_ON_PACKS,
    # C# has no <name>.yml; its code rules are premium (see PREMIUM_CHECKS).
    "csharp": list(_ALWAYS_ON_PACKS),
}

_LOW_COVERAGE_STACKS: Dict[str, str] = {
    "rust": (
        "Rust rule coverage is the thinnest of the supported stacks "
        "(12 rules): command injection, MD5/SHA-1, sqlx/diesel/rusqlite/"
        "postgres raw SQL, bincode deserialization, and axum/actix "
        "extractor-to-sink taint for path traversal and process spawning. "
        "TLS-verification-bypass and Trojan-Source bidi-character checks "
        "are NOT in the current pack. Memory safety (use-after-free, "
        "aliasing bugs in "
        "`unsafe`) is NOT covered by any static pattern here and needs "
        "Miri or a manual review; dependency CVEs come from this CLI's "
        "own SCA pass, not from these rules."
    ),
    "csharp": (
        "C#/.NET: the free rule set covers hardcoded secrets and NuGet "
        "dependency CVEs only. The C# code rules (SQL injection, command "
        "injection, path traversal, XXE, unsafe deserialization, weak "
        "crypto, web.config checks) run on Narvy paid plans."
    ),
}

# The same notes for a user who is NOT on the free tier: no "free rule set" /
# "paid plans" wording to someone who pays.
_LOW_COVERAGE_STACKS_PAID: Dict[str, str] = {
    "csharp": (
        "C#/.NET: the CLI rule set covers hardcoded secrets and NuGet "
        "dependency CVEs only. The C# code rules (SQL injection, command "
        "injection, path traversal, XXE, unsafe deserialization, weak "
        "crypto, web.config checks) run when this project is scanned on "
        "narvy.io (server-side source scan)."
    ),
}

if not pro_rules_available():
    _LOW_COVERAGE_STACKS["rust"] = (
        "Rust rule coverage is the thinnest of the supported stacks "
        "(7 rules): command injection, MD5/SHA-1 as a password hash, sqlx "
        "raw SQL, and bincode deserialization. Memory safety "
        "(use-after-free, aliasing bugs in `unsafe`) is NOT covered by any "
        "static pattern here and needs Miri or a manual review; dependency "
        "CVEs come from this CLI's own SCA pass, not from these rules."
    )

_LOCAL_PACK_DIRS: Dict[str, Tuple[str, ...]] = {
    "javascript": ("typescript_narvy",),
    "typescript": ("typescript_narvy",),
    "php": (),
    "python": (),
    "go": (),
    "java": ("java_narvy",),
    "ruby": (),
    "rust": ("rust_narvy",),
    "csharp": ("csharp_narvy",),
}

# Recognized stacks with no dedicated rule pack (zero engine configs).
_UNPORTED_STACK_LABELS = {
    "dotnet": "C#/.NET backend (*.csproj / *.sln)",
}

_UNPORTED_STACK_PARTIAL_NOTE = {
    "dotnet": (
        "Its .cs files were still passed through the always-on cross-language "
        "packs, but those carry ZERO C#-tagged rules - only their "
        "language-agnostic hardcoded-secret patterns apply, which match any "
        "file type. Treat that as partial, best-effort coverage (secrets "
        "only), NOT a .NET security review: no ASP.NET Core framework rules, "
        "no C# injection or deserialization rules, no C# taint analysis."
    ),
}

_VENDOR_DIR_NAMES = frozenset({
    "node_modules", "vendor", "bower_components",
    ".venv", "venv", ".tox", "__pycache__",
    "Pods", "Carthage", "DerivedData",
    ".git", ".gradle", ".idea", ".vscode", ".vs",
    "build", "dist", "target", "out", ".next", ".nuxt", ".cache",
    "coverage", ".pytest_cache", "egg-info",
})

# Content-agnostic build-artifact basename globs. Minified/bundled output is
# machine-generated regardless of location, so these are excluded anywhere.
_BUILD_ARTIFACT_FILE_GLOBS = (
    "*.min.js", "*-min.js", "*.bundle.js", "*-bundle.js", "*.pack.js",
    # React Native / Expo output: the JS bundle shipped in the native shells
    # (android/app/src/main/assets/index.android.bundle, ios/main.jsbundle)
    # and its Hermes bytecode. Generated from the app code and node_modules.
    "*.jsbundle", "*.android.bundle", "*.ios.bundle", "*.hbc",
)

# Vendored JS library names. Only excluded under a served-asset root, since
# src/vue.js may well be app code.
_VENDOR_LIB_FILE_GLOBS = (
    "jquery.js", "jquery-*.js", "jquery.*.js",
    "vue.js", "vue.common*.js", "vue.runtime*.js", "vue.esm*.js",
    "angular.js", "react.js", "react-dom.js", "react.production*.js", "react.development*.js",
    "tinymce.js", "tinymce*.js", "tiny_mce*.js", "wp-tinymce*.js",
    "underscore.js", "underscore-*.js", "lodash.js",
    "leaflet.js", "leaflet-*.js", "leaflet.*.js",
    "d3.js", "d3.v*.js", "d3-*.js",
    "select2.js", "select2.*.js",
    "pdf.js", "pdf.worker*.js", "pdfjs*.js",
    "bootstrap.js", "bootstrap.bundle*.js",
    "cropper.js", "cropper-*.js",
    "raphael.js", "raphael-*.js", "raphael.*.js",
    "popper.js", "moment.js", "moment-*.js",
    "highlight.pack.js", "handlebars.js", "handlebars-*.js",
    "backbone.js", "knockout*.js", "modernizr*.js", "swfobject.js",
    "fabric.js", "Sortable.js", "clipboard.js",
)

# Vendored lib dir names, also only excluded under a served-asset root.
_VENDOR_LIB_DIR_NAMES = ("tinymce", "select2", "leaflet", "pdfjs", "codemirror")

# Roots under which vendored/served third-party assets live. The lib-name globs
# and lib dir-names above only suppress matches nested under one of these.
_SERVED_ASSET_ROOT_DIRS = frozenset({
    "static", "assets", "public", "vendor", "node_modules",
    "wp-includes", "dist", "build",
})

_LANG_EXTS: Dict[str, Tuple[str, ...]] = {
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx"),
    "python": (".py",),
    "php": (".php",),
    "go": (".go",),
    # Template extensions (.erb, .cshtml, .razor, .jsp) excluded: the engine has no analyzer for them.
    "ruby": (".rb", ".rake", ".gemspec"),
    "rust": (".rs",),
    "java": (".java", ".kt", ".kts"),
    "csharp": (".cs",),
}

_DENSITY_THRESHOLD = {
    "javascript": 5, "typescript": 5, "python": 5, "php": 2, "go": 5,
    "ruby": 5, "rust": 5,
    "java": 5,
    "csharp": 5,
}

# Excluded from density counting so stray served assets do not promote an extra rule pack.
_SERVED_ASSET_DIR_NAMES = frozenset({"public", "static", "assets", "templates", "downloads"})

_MAX_DETECT_DEPTH = 8

# Kept intentionally shallow so a deeply-vendored package.json can't promote Node.
_NODE_APP_MAX_DEPTH = 2

# Go toolchain generated-code header convention (protoc-gen-go, codegen, mockgen, stringer).
_GENERATED_CODE_HEADER_RE = re.compile(
    r"^\s*(?://|#)\s*Code generated .* DO NOT EDIT\.\s*$", re.MULTILINE
)
_GENERATED_HEADER_SCAN_BYTES = 2000


# Rule ids that flag the SAME bug (hardcoded secret into a JWT sign/verify call);
# multiple hits on one (file,line) are one finding double-counted.
_JWT_ALIAS_RULE_IDS = frozenset({
    "js-jsonwebtoken-hardcoded-secret",
    "hardcoded-jwt-sign-secret",
})

_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

# Markers of the hardcoded-secret family, the only category down-weighted in test paths.
_SECRET_RULE_MARKERS = (
    "secret", "hardcoded", "api-key", "apikey", "api_key",
    "token", "credential", "password", "private-key", "privatekey",
    "aws", "gcp", "google-", "stripe", "slack", "twilio",
    "entropy", "github", "gitlab",
)

# Path fragments and filename patterns that mark test / fixture / mock code.
_TEST_PATH_DIR_FRAGMENTS = (
    "/test/", "/tests/", "/__tests__/", "/spec/", "/specs/",
    "/mocks/", "/__mocks__/", "/fixtures/", "/fixture/", "/testdata/",
    "/e2e/", "/cypress/", "/testing/",
)
# Basename only; token must sit on a boundary so "latest.js"/"contest.js" are not tests.
_TEST_FILENAME_RE = re.compile(
    r"(?:^|[._-])(?:test|tests|spec|specs|mock|mocks|fixture|fixtures)(?:[._-]|$)"
    r"|^conftest\.py$",
    re.IGNORECASE,
)

LAST_RUN_JWT_DUPLICATES_DROPPED = 0
LAST_RUN_TEST_SECRETS_DOWNWEIGHTED = 0


def _is_secret_finding(finding: Dict[str, Any]) -> bool:
    rid = finding.get("rule_id", "").lower()
    return any(m in rid for m in _SECRET_RULE_MARKERS)


def _is_test_path(rel_path: str) -> bool:
    # Without the app's own package folders below a production source root
    # (src/main/java/com/acme/test/ is a package; narvy/production_source).
    if production_source.source_set_of(rel_path) in ("test", "hidden"):
        return True
    p = "/" + production_source.scope_view(rel_path).replace("\\", "/").lstrip("/")
    if any(frag in p.lower() for frag in _TEST_PATH_DIR_FRAGMENTS):
        return True
    base = p.rsplit("/", 1)[-1]
    return bool(_TEST_FILENAME_RE.search(base))


def _collapse_jwt_aliases(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Drop the lower-severity alias when >1 JWT-secret rule hits one (file,line)."""
    global LAST_RUN_JWT_DUPLICATES_DROPPED
    # Index of alias-rule findings per (file,line).
    by_loc: Dict[Tuple[str, int], List[int]] = {}
    for idx, f in enumerate(findings):
        if f.get("rule_id") in _JWT_ALIAS_RULE_IDS:
            by_loc.setdefault((f.get("file_path"), f.get("line")), []).append(idx)

    drop: Set[int] = set()
    for _loc, idxs in by_loc.items():
        if len(idxs) < 2:
            continue
        # Keep the highest-severity finding; drop the rest of the alias group.
        keep = max(idxs, key=lambda i: _SEVERITY_RANK.get(findings[i].get("severity"), 0))
        for i in idxs:
            if i != keep:
                drop.add(i)
    LAST_RUN_JWT_DUPLICATES_DROPPED = len(drop)
    return [f for i, f in enumerate(findings) if i not in drop]


def _downweight_test_secrets(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Downgrade (never drop) hardcoded-secret findings in test/fixture paths to LOW and tag them."""
    global LAST_RUN_TEST_SECRETS_DOWNWEIGHTED
    n = 0
    for f in findings:
        if (
            _is_secret_finding(f)
            and f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")
            and _is_test_path(f.get("file_path", ""))
        ):
            f["severity"] = "LOW"
            details = f.setdefault("details", {})
            note = (
                " [Narvy: this hit is in a test/fixture path, where a hardcoded "
                "secret is usually a fixture rather than a production credential, "
                "so severity is lowered - confirm it is not a real leaked secret.]"
            )
            if note.strip() not in (details.get("description") or ""):
                details["description"] = (details.get("description") or "") + note
            n += 1
    LAST_RUN_TEST_SECRETS_DOWNWEIGHTED = n
    return findings


LAST_RUN_TEST_FINDINGS_DOWNWEIGHTED = 0


def _downweight_test_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Lower CRITICAL/HIGH/MEDIUM findings in test or fixture paths to LOW."""
    global LAST_RUN_TEST_FINDINGS_DOWNWEIGHTED
    note = (
        " [Narvy: this hit is in a test/fixture path, where such code is usually a "
        "fixture or test harness rather than shipped app code, so severity is "
        "lowered - confirm it is not a real production issue.]"
    )
    n = 0
    for f in findings:
        if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM") and _is_test_path(f.get("file_path", "")):
            f["severity"] = "LOW"
            details = f.setdefault("details", {})
            if isinstance(details, dict) and note.strip() not in (details.get("description") or ""):
                details["description"] = (details.get("description") or "") + note
            n += 1
    LAST_RUN_TEST_FINDINGS_DOWNWEIGHTED = n
    return findings


def _should_prune_dir(name: str) -> bool:
    return name in _VENDOR_DIR_NAMES or name.startswith(".")


def _find_marker(source_dir: str, filenames: Tuple[str, ...], max_depth: int = 1) -> bool:
    """True if any of `filenames` exists up to `max_depth` levels deep."""
    base_depth = source_dir.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(source_dir):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth > max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not _should_prune_dir(d)]
        if any(f in filenames for f in files):
            return True
    return False


def _find_marker_suffix(source_dir: str, suffixes: Tuple[str, ...], max_depth: int = 1) -> bool:
    base_depth = source_dir.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(source_dir):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth > max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not _should_prune_dir(d)]
        if any(f.endswith(suffixes) for f in files):
            return True
    return False


# Sphinx documentation trees carry doc-build .py (conf.py, a custom Pygments
# lexer, the theme) that must not promote a Python rule pack for a non-Python app.
_DOC_ROOT_NAME_RE = re.compile(
    r"^(?:docs?|documentation|user[_-]?guide.*|manual|website|site)$", re.IGNORECASE
)


def _sphinx_doc_roots(source_dir: str) -> Set[str]:
    """Directories to skip for STACK DETECTION only: subtrees that are Sphinx doc builds."""
    roots: Set[str] = set()
    for cur, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if not _should_prune_dir(d)]
        if "conf.py" not in files:
            continue
        try:
            with open(os.path.join(cur, "conf.py"), "r", encoding="utf-8", errors="ignore") as fh:
                head = fh.read(4000)
        except OSError:
            continue
        if "sphinx" not in head.lower():
            continue
        # Only exclude a subtree rooted at a doc-NAMED directory, never the scan
        # root itself, so a real Python project is never blanked out.
        root = None
        node = cur
        while node and node.startswith(source_dir) and node != source_dir:
            if _DOC_ROOT_NAME_RE.match(os.path.basename(node)):
                root = node
            node = os.path.dirname(node)
        if root is not None:
            roots.add(os.path.abspath(root))
    return roots


def _count_density(source_dir: str, exts: Tuple[str, ...]) -> int:
    doc_roots = _sphinx_doc_roots(source_dir)
    n = 0
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if not _should_prune_dir(d) and d not in _SERVED_ASSET_DIR_NAMES]
        if os.path.abspath(root) in doc_roots:
            dirs[:] = []
            continue
        for f in files:
            if f.endswith(exts):
                n += 1
    return n


def _has_real_node_app(source_dir: str, max_depth: int = _NODE_APP_MAX_DEPTH) -> bool:
    """package.json within `max_depth` levels carrying a real dependency key."""
    candidates: List[str] = []
    base_depth = source_dir.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(source_dir):
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        if depth > max_depth:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not _should_prune_dir(d)]
        if "package.json" in files:
            candidates.append(os.path.join(root, "package.json"))
    for candidate in candidates:
        if not os.path.isfile(candidate):
            continue
        try:
            with open(candidate, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and any(
            k in data for k in ("dependencies", "devDependencies", "scripts")
        ):
            return True
    return False


def _has_source(source_dir: str, lang: str) -> bool:
    """True if the tree has at least one real source file of `lang` (no manifest needed)."""
    return _count_density(source_dir, _LANG_EXTS[lang]) >= 1


def detect_web_stacks(source_dir: str) -> Tuple[Set[str], Set[str]]:
    """Returns (ported_stacks, unported_stacks); either may be empty."""
    ported: Set[str] = set()
    unported: Set[str] = set()

    if (
        _find_marker(source_dir, ("requirements.txt", "setup.py", "pyproject.toml", "Pipfile"))
        or _has_source(source_dir, "python")
    ):
        ported.add("python")

    if (
        os.path.isfile(os.path.join(source_dir, "composer.json"))
        or _has_source(source_dir, "php")
    ):
        ported.add("php")

    if (
        _has_real_node_app(source_dir)
        or _has_source(source_dir, "javascript")
        or _has_source(source_dir, "typescript")
    ):
        # Both labels resolve to the same pack; this only sets the label in notes.
        if _count_density(source_dir, _LANG_EXTS["typescript"]) > 0:
            ported.add("typescript")
        else:
            ported.add("javascript")

    if (
        _find_marker(source_dir, ("go.mod", "go.sum"))
        or _has_source(source_dir, "go")
    ):
        ported.add("go")

    if (
        _find_marker(source_dir, ("Gemfile", "Gemfile.lock"))
        or _find_marker_suffix(source_dir, (".gemspec",))
        or _has_source(source_dir, "ruby")
    ):
        ported.add("ruby")

    if (
        _find_marker(source_dir, ("Cargo.toml", "Cargo.lock"))
        or _has_source(source_dir, "rust")
    ):
        ported.add("rust")

    # Android projects are already excluded upstream, so a Gradle/Maven project here is JVM backend/library.
    if (
        _find_marker(source_dir, ("pom.xml", "build.gradle", "build.gradle.kts",
                                  "settings.gradle", "settings.gradle.kts"), max_depth=2)
        or _has_source(source_dir, "java")
    ):
        ported.add("java")

    # Depth 3: a .NET project file is typically src/<Project>/<Project>.csproj, not the root.
    if (
        _find_marker_suffix(source_dir, (".csproj", ".fsproj", ".vbproj", ".sln", ".slnx"), max_depth=3)
        or _find_marker(source_dir, ("packages.config", "Directory.Packages.props"), max_depth=3)
        or _has_source(source_dir, "csharp")
    ):
        ported.add("csharp")

    return ported, unported


def _pack_path(pack_name: str) -> Optional[str]:
    p = os.path.join(_WEB_RULES_DIR, f"{pack_name}.yml")
    return p if os.path.isfile(p) else None


def _pro_pack_path(pack_name: str) -> Optional[str]:
    if not _PRO_WEB_RULES_DIR:
        return None
    p = os.path.join(_PRO_WEB_RULES_DIR, f"{pack_name}_pro.yml")
    return p if os.path.isfile(p) else None


def _local_pack_path(local_dir_name: str) -> Optional[str]:
    """Base tree wins over the extended tree when both carry the name."""
    for parent in (_WEB_LOCAL_RULES_DIR, _PRO_WEB_LOCAL_RULES_DIR):
        if not parent:
            continue
        p = os.path.join(parent, local_dir_name)
        if os.path.isdir(p):
            return p
    return None


def _resolve_configs(ported_stacks: Set[str]) -> List[str]:
    """--config paths for the detected stacks: language packs then local packs."""
    wanted: List[str] = []
    seen: Set[str] = set()
    for stack in sorted(ported_stacks):
        for pack in WEB_PACK_MAP.get(stack, []):
            if pack not in seen:
                wanted.append(pack)
                seen.add(pack)

    configs: List[str] = []
    for pack in wanted:
        path = _pack_path(pack)
        if path:
            configs.append(path)
        pro_path = _pro_pack_path(pack)
        if pro_path:
            configs.append(pro_path)

    local_dirs_added: Set[str] = set()
    for stack in sorted(ported_stacks):
        for local_dir_name in _LOCAL_PACK_DIRS.get(stack, ()):
            if local_dir_name in local_dirs_added:
                continue
            local_path = _local_pack_path(local_dir_name)
            if local_path:
                configs.append(local_path)
                local_dirs_added.add(local_dir_name)

    return configs


def _load_rule_defs_from_yml(path: str) -> List[Dict[str, Any]]:
    try:
        with open(path, "r") as f:
            data = yaml.safe_load(f)
    except (OSError, yaml.YAMLError):
        return []
    defs = []
    for rule in (data or {}).get("rules", []):
        meta = rule.get("metadata", {}) or {}
        desc, rec = split_message(rule.get("message", ""))
        defs.append({
            "id": rule["id"],
            "name": rule_title(rule.get("message"), rule["id"], meta),
            "severity": code_engine.map_severity(rule.get("severity")),
            "details": {
                "cwe": meta.get("cwe", ""),
                "masvs": meta.get("masvs", ""),
                "description": desc,
                "recommendation": rec,
            },
        })
    return defs


def _load_all_rule_defs(configs: List[str]) -> List[Dict[str, Any]]:
    defs: List[Dict[str, Any]] = []
    for cfg in configs:
        if os.path.isdir(cfg):
            for fname in sorted(os.listdir(cfg)):
                if fname.endswith((".yml", ".yaml")):
                    defs.extend(_load_rule_defs_from_yml(os.path.join(cfg, fname)))
        else:
            defs.extend(_load_rule_defs_from_yml(cfg))
    return defs


def _rule_def_from_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Fallback rule def for a rule that fired but was not in any loaded pack."""
    return {
        "id": finding["rule_id"],
        "name": finding["name"],
        "severity": finding["severity"],
        "details": dict(finding["details"]),
    }


def _is_generated_file(abs_path: str, _cache: Dict[str, bool] = {}) -> bool:
    if abs_path in _cache:
        return _cache[abs_path]
    try:
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(_GENERATED_HEADER_SCAN_BYTES)
    except OSError:
        _cache[abs_path] = False
        return False
    result = bool(_GENERATED_CODE_HEADER_RE.search(head))
    _cache[abs_path] = result
    return result


LAST_RUN_SKIPPED_GENERATED = 0
# Minified JavaScript files whose findings were not reported (path relative to
# the scan root), for the coverage note.
LAST_RUN_MINIFIED_FILES: Set[str] = set()

_JS_LIKE_EXTS = (".js", ".mjs", ".cjs", ".jsx")
_MINIFIED_READ_BYTES = 4 * 1024 * 1024


def _is_secret_rule(r: Dict[str, Any]) -> bool:
    """An engine result of a secret rule (secrets packs, hard-coded secret class)."""
    if ".secrets." in "." + str(r.get("check_id", "")):
        return True
    meta = (r.get("extra") or {}).get("metadata") or {}
    blob = " ".join(str(x) for x in (meta.get("technology") or []) + (meta.get("vulnerability_class") or []))
    return "secrets" in blob.lower() or "hard-coded secret" in blob.lower()


_MINIFIED_MEDIAN_MIN_LINES = 5
_MINIFIED_MEDIAN_MIN_BYTES = 10 * 1024


def _is_minified_js(abs_path: str, _cache: Dict[str, bool] = {}) -> bool:
    """A JavaScript file is minified (bundler output) when most of its lines
    are 2000+ characters, or when it has at least 5 lines and 10 KB and its
    median line is over 200 characters. One long data line (an embedded logo)
    in a hand-written file, or a short hand-written file with one long line
    (a config object), does not count."""
    if not abs_path.lower().endswith(_JS_LIKE_EXTS):
        return False
    if abs_path in _cache:
        return _cache[abs_path]
    result = False
    try:
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read(_MINIFIED_READ_BYTES)
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if lines:
            lens = sorted(len(ln) for ln in lines)
            long_lines = sum(1 for n in lens if n >= 2000)
            by_median = (len(lines) >= _MINIFIED_MEDIAN_MIN_LINES
                         and len(text.encode("utf-8", "ignore")) >= _MINIFIED_MEDIAN_MIN_BYTES
                         and lens[len(lens) // 2] > 200)
            result = long_lines * 2 > len(lines) or by_median
    except OSError:
        result = False
    _cache[abs_path] = result
    return result
LAST_RUN_DUPLICATES_DROPPED = 0


def _scoped_vendor_lib_excludes(source_dir: str) -> List[str]:
    """Vendored lib paths, but only under a served-asset root like static/ or public/."""
    import fnmatch
    excludes: List[str] = []
    for dirpath, dirnames, filenames in os.walk(source_dir):
        rel_dir = os.path.relpath(dirpath, source_dir)
        segs = [] if rel_dir == "." else rel_dir.split(os.sep)
        under_served = any(s in _SERVED_ASSET_ROOT_DIRS for s in segs)
        if under_served:
            hit = [d for d in dirnames if d in _VENDOR_LIB_DIR_NAMES]
            for d in hit:
                excludes.append(os.path.join(rel_dir, d) if rel_dir != "." else d)
            # Prune excluded lib dirs so we don't also enumerate their files.
            dirnames[:] = [d for d in dirnames if d not in hit]
        if not under_served:
            continue
        for fn in filenames:
            if any(fnmatch.fnmatch(fn, g) for g in _VENDOR_LIB_FILE_GLOBS):
                rel = os.path.join(rel_dir, fn) if rel_dir != "." else fn
                excludes.append(rel)
    return excludes


def _parse_engine_data(data: Dict[str, Any], source_dir: str,
                        seen_coords: Set[Tuple[str, str, int, int]],
                        seen_keys: Set[Tuple[str, str, int]]) -> Tuple[List[Dict[str, Any]], int, int]:
    """Turn engine JSON into finding dicts, deduping against the shared seen sets."""
    findings: List[Dict[str, Any]] = []
    skipped_generated = 0
    duplicates_dropped = 0
    for r in data.get("results", []):
        abs_path = r.get("path", "")
        coord = (
            r.get("check_id", ""),
            abs_path,
            r.get("start", {}).get("line", 0),
            r.get("start", {}).get("col", 0),
        )
        if coord in seen_coords:
            continue
        seen_coords.add(coord)
        if _is_generated_file(abs_path):
            skipped_generated += 1
            continue
        rel_path = os.path.relpath(abs_path, source_dir)
        # A secret is reported wherever it sits: a key in a bundle shipped to
        # browsers is exposed too. Only code-pattern findings of minified files
        # belong to the sources the bundle was built from.
        if not _is_secret_rule(r) and _is_minified_js(abs_path):
            LAST_RUN_MINIFIED_FILES.add(rel_path)
            continue
        if own_reports.is_own_report(abs_path):
            own_reports.SKIPPED.add(rel_path)
            continue
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        check_id = r.get("check_id", "narvy-code-finding").rsplit(".", 1)[-1]
        line_no = r.get("start", {}).get("line", 1)
        key = (check_id, rel_path, line_no)
        if key in seen_keys:
            duplicates_dropped += 1
            continue
        seen_keys.add(key)
        _desc, _rec = split_message(extra.get("message", ""))
        finding = {
            "rule_id": check_id,
            "file_path": rel_path,
            "name": rule_title(extra.get("message"), r.get("check_id", ""), meta),
            "severity": code_engine.map_severity(extra.get("severity")),
            "line": line_no,
            "details": {
                "cwe": meta.get("cwe", ""),
                "masvs": meta.get("masvs", ""),
                "description": _desc,
                "recommendation": _rec,
            },
            "engine": "narvy-code",
        }
        _apply_view_hint(finding, meta, abs_path)
        findings.append(finding)
    return findings, skipped_generated, duplicates_dropped


def _apply_view_hint(finding: Dict[str, Any], meta: Dict[str, Any], abs_path: str) -> None:
    """Honour a rule's informational hint: lower to LOW and say why.

    `default_view: hidden` marks a rule whose hits are informational (a
    wildcard CORS header without credentials, a server bound to 0.0.0.0).
    `hidden_if_file_matches` lowers a hit when the same file shows the
    mitigating context (a plaintext listener in a file that also sets up TLS).
    """
    if not isinstance(meta, dict):
        return
    if str(meta.get("default_view", "")).lower() == "hidden":
        reason = meta.get("hidden_reason")
    elif meta.get("hidden_if_file_matches") and abs_path:
        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as fh:
                if not re.search(str(meta["hidden_if_file_matches"]), fh.read(2_000_000)):
                    return
        except (OSError, re.error):
            return
        reason = meta.get("hidden_if_file_reason")
    else:
        return
    finding["severity"] = "LOW"
    details = finding.setdefault("details", {})
    # Rule packs shared with the hosted service may word the reason for its
    # dashboard ("shown under show all"); the CLI prints every finding.
    reason = re.sub(r"\s*(?:Informational,\s+s|S)hown\s+under\s+show\s+all\.?", "", str(reason or "")).strip()
    note = f" [Narvy: informational - {reason or 'shown for completeness'}]"
    if isinstance(details, dict):
        details["description"] = (details.get("description") or "") + note


# Cap on explicit test-path targets handed to the secret pass, to bound runtime.
_TEST_SECRET_PASS_MAX_FILES = 3000


def _collect_test_dir_files(source_dir: str) -> List[str]:
    """Scannable files under test/ dirs, which the engine ignores by default."""
    scannable: Tuple[str, ...] = tuple(
        ext for exts in _LANG_EXTS.values() for ext in exts
    )
    targets: List[str] = []
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if d not in _VENDOR_DIR_NAMES]
        rel_root = os.path.relpath(root, source_dir)
        marker = "/" + rel_root.replace(os.sep, "/").lstrip("/") + "/"
        if not any(frag in marker.lower() for frag in _TEST_PATH_DIR_FRAGMENTS):
            continue
        for f in files:
            if f.endswith(scannable):
                targets.append(os.path.join(root, f))
                if len(targets) >= _TEST_SECRET_PASS_MAX_FILES:
                    return targets
    return targets


def _run_test_path_secret_pass(source_dir: str, configs: List[str], timeout: int,
                               seen_coords: Set[Tuple[str, str, int, int]],
                               seen_keys: Set[Tuple[str, str, int]]) -> List[Dict[str, Any]]:
    """Scan test/ dirs again and keep only secret findings, which the engine would otherwise skip."""
    targets = _collect_test_dir_files(source_dir)
    if not targets:
        return []
    cmd = [code_engine.engine_bin() or externals.ENGINE_EXE]
    for cfg in configs:
        cmd += ["--config", cfg]
    cmd += targets
    cmd += ["--json", "--quiet", "--no-git-ignore", "--timeout", "60", "--no-rewrite-rule-ids"]
    cmd += code_engine.resource_args(
        code_engine.engine_jobs(single=any(
            _is_php_config(c) or code_engine.config_has_taint(c) for c in configs)))
    try:
        proc = run_tree(cmd, timeout=timeout, env=code_engine.engine_env())
    except subprocess.TimeoutExpired:
        return []
    if not proc.stdout:
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    findings, _skipped, _dupes = _parse_engine_data(data, source_dir, seen_coords, seen_keys)
    # Only secret-class hits belong here; injection/XSS rules stay ignored in tests.
    return [f for f in findings if _is_secret_finding(f)]


def _is_php_config(cfg: str) -> bool:
    base = os.path.basename(cfg.rstrip(os.sep))
    return base in ("php.yml", "php_pro.yml") or base.startswith("php_")


def _web_engine_cmd(source_dir: str, configs: List[str], jobs: int,
                     targets: Optional[List[str]] = None) -> List[str]:
    cmd = [code_engine.engine_bin() or externals.ENGINE_EXE]
    for cfg in configs:
        cmd += ["--config", cfg]
    cmd += list(targets) if targets else [source_dir]
    cmd += ["--json", "--quiet", "--no-git-ignore", "--timeout", "60"]
    # Otherwise the engine prefixes each rule id with the install-dependent config path.
    cmd += ["--no-rewrite-rule-ids"]
    cmd += code_engine.resource_args(jobs)
    # A bare folder-name exclude (vendor, build, out...) drops a production
    # JVM package of that name (src/main/java/com/acme/vendor/): such a name
    # is excluded only where it is not a package folder, by anchored
    # patterns. Whole-tree run only (batches never descend into those).
    names = sorted(_VENDOR_DIR_NAMES)
    anchored: List[str] = []
    ignore_args: List[str] = []
    if not targets:
        names, anchored = production_source.split_name_excludes(
            source_dir, names, prune=(".git", "node_modules", "Pods", "Carthage"))
        ignore_args = production_source.default_ignore_args(cmd[0], source_dir)
    for vendor_dir in names + anchored:
        cmd += ["--exclude", vendor_dir]
    cmd += ignore_args
    # Build artifacts are machine-generated anywhere, so excluded by broad glob.
    for build_glob in _BUILD_ARTIFACT_FILE_GLOBS:
        cmd += ["--exclude", build_glob]
    # Lib-name globs / lib dir-names only suppress matches under a served-asset
    # root; app code named like a lib (src/vue.js) stays in scope.
    rel_excludes = _scoped_vendor_lib_excludes(source_dir)
    if targets:
        # The engine matches a path exclude relative to each target it was given.
        for tgt in targets:
            if not os.path.isdir(tgt):
                continue
            prefix = os.path.relpath(tgt, source_dir).rstrip(os.sep) + os.sep
            for rel in rel_excludes:
                if rel.startswith(prefix):
                    cmd += ["--exclude", rel[len(prefix):]]
    else:
        for rel in rel_excludes:
            cmd += ["--exclude", rel]
    return cmd


# Above this many files, scan the tree in directory batches one after another
# so the engine's memory stays bounded.
_BATCH_THRESHOLD_FILES = 20000
_BATCH_MAX_FILES = 8000

# the engine's default ignore list. Batches must skip these, because an explicit
# target bypasses the ignore list.
_ENGINE_DEFAULT_IGNORED_DIRS = frozenset({
    ".git", ".svn", "_darcs", "build", "vendor", "dist", ".env", ".tox",
    "node_modules", ".npm", ".yarn", ".venv", "_opam", "_build", "_cargo",
    "test", "tests", "testsuite",
})
_ENGINE_DEFAULT_IGNORED_FILE_GLOBS = ("*.min.js", "*_test.go")


def _batch_limits() -> Tuple[int, int]:
    thr = os.environ.get("NARVY_ENGINE_BATCH_THRESHOLD", "").strip()
    size = os.environ.get("NARVY_ENGINE_BATCH_FILES", "").strip()
    return (int(thr) if thr.isdigit() else _BATCH_THRESHOLD_FILES,
            max(1, int(size)) if size.isdigit() and int(size) > 0 else _BATCH_MAX_FILES)


def _plan_batches(source_dir: str, max_files: int) -> List[List[str]]:
    """Split source_dir into target lists of at most ~max_files files each."""
    import fnmatch

    skip_dirs = _ENGINE_DEFAULT_IGNORED_DIRS | _VENDOR_DIR_NAMES
    own_files: Dict[str, List[str]] = {}
    children: Dict[str, List[str]] = {}
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        children[root] = [os.path.join(root, d) for d in dirs]
        own_files[root] = sorted(os.path.join(root, f) for f in files)

    totals: Dict[str, int] = {}
    for root in sorted(own_files, key=lambda p: p.count(os.sep), reverse=True):
        totals[root] = len(own_files[root]) + sum(totals.get(c, 0) for c in children[root])

    excluded = {os.path.join(source_dir, rel) for rel in _scoped_vendor_lib_excludes(source_dir)}
    file_globs = _ENGINE_DEFAULT_IGNORED_FILE_GLOBS + _BUILD_ARTIFACT_FILE_GLOBS

    units: List[Tuple[str, int]] = []

    def split(d: str) -> None:
        if totals.get(d, 0) <= max_files and d != source_dir:
            units.append((d, totals.get(d, 0)))
            return
        for f in own_files.get(d, []):
            name = os.path.basename(f)
            if f in excluded or any(fnmatch.fnmatch(name, g) for g in file_globs):
                continue
            units.append((f, 1))
        for c in children.get(d, []):
            if totals.get(c, 0):
                split(c)

    split(source_dir)

    batches: List[List[str]] = []
    current: List[str] = []
    size = 0
    for path, n in units:
        if current and size + n > max_files:
            batches.append(current)
            current, size = [], 0
        current.append(path)
        size += n
    if current:
        batches.append(current)
    return batches


def _engine_groups(configs: List[str]) -> List[Tuple[List[str], int]]:
    """Group rule packs into engine runs.

    The engine with more than one worker drops taint results at random and says
    nothing about it, so every pack holding a taint rule gets its own
    single-worker run; the packs then run side by side instead. Pattern-only
    packs share one multi-worker run.
    """
    taint = [c for c in configs if _is_php_config(c) or code_engine.config_has_taint(c)]
    other = [c for c in configs if c not in taint]
    jobs = code_engine.engine_jobs()
    groups: List[Tuple[List[str], int]] = [([c], 1) for c in taint]
    if other:
        groups.append((other, max(1, jobs - len(taint)) if taint else jobs))
    return groups


def _run_engine_groups(source_dir: str, configs: List[str], timeout: int,
                        targets: Optional[List[str]] = None):
    """Run each group concurrently; returns (status, merged_data, message)."""
    from concurrent.futures import ThreadPoolExecutor

    groups = _engine_groups(configs)

    def _one(group):
        cfgs, jobs = group
        try:
            proc = run_tree(_web_engine_cmd(source_dir, cfgs, jobs, targets), timeout=timeout,
                            env=code_engine.engine_env())
        except subprocess.TimeoutExpired:
            return ("timeout", None, None)
        if not proc.stdout:
            if proc.returncode not in (0, 1):
                return ("error", None, code_engine._rc_message(proc))
            return ("ok", {"results": [], "errors": []}, None)
        try:
            return ("ok", json.loads(proc.stdout), None)
        except json.JSONDecodeError:
            return ("error", None, "engine output was not valid JSON")

    if len(groups) == 1:
        outcomes = [_one(groups[0])]
    else:
        workers = max(1, min(len(groups), code_engine.engine_jobs()))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outcomes = list(pool.map(_one, groups))

    merged: Dict[str, Any] = {"results": [], "errors": []}
    status, message = "ok", None
    for st, data, msg in outcomes:
        if st == "timeout":
            status = "timeout"
        elif st == "error" and status != "timeout":
            status, message = "error", msg
        if data:
            merged["results"].extend(data.get("results", []))
            merged["errors"].extend(data.get("errors", []))
    return status, merged, message


def _run_web_engine(source_dir: str, configs: List[str],
                      timeout: Optional[int] = None) -> Optional[List[Dict[str, Any]]]:
    global LAST_RUN_SKIPPED_GENERATED, LAST_RUN_DUPLICATES_DROPPED, LAST_RUN_MEMORY_SKIPPED, LAST_RUN_TIMEOUT_SKIPPED, LAST_RUN_BATCHES
    LAST_RUN_SKIPPED_GENERATED = 0
    LAST_RUN_MINIFIED_FILES.clear()
    LAST_RUN_DUPLICATES_DROPPED = 0
    LAST_RUN_MEMORY_SKIPPED = 0
    LAST_RUN_TIMEOUT_SKIPPED = 0
    if not configs:
        code_engine._record_run("error", message="no rule packs resolved for detected stack(s)")
        return None
    if not code_engine.is_available():
        code_engine._record_run("unavailable")
        return None

    file_count = code_engine.count_source_files(source_dir)
    if timeout is None:
        env_to = os.environ.get("NARVY_ENGINE_TIMEOUT", "").strip()
        timeout = int(env_to) if env_to.isdigit() else code_engine.compute_engine_timeout(source_dir)

    threshold, batch_files = _batch_limits()
    batches = _plan_batches(source_dir, batch_files) if file_count > threshold else [None]
    LAST_RUN_BATCHES = len(batches)

    data: Dict[str, Any] = {"results": [], "errors": []}
    status, message = "ok", None
    for targets in batches:
        b_timeout = timeout
        if targets is not None:
            b_timeout = code_engine.compute_engine_timeout_for_count(
                sum(_count_target_files(t) for t in targets))
        b_status, b_data, b_message = _run_engine_groups(source_dir, configs, b_timeout, targets)
        if b_data:
            data["results"].extend(b_data.get("results", []))
            data["errors"].extend(b_data.get("errors", []))
        if b_status == "timeout":
            status = "timeout"
        elif b_status == "error" and status == "ok":
            status, message = "error", b_message

    if status == "timeout":
        code_engine._record_run("timeout", timeout_s=timeout, file_count=file_count)
    elif status == "error":
        code_engine._record_run("error", timeout_s=timeout, file_count=file_count,
                                    message=message)
    else:
        code_engine._record_run("ok", timeout_s=timeout, file_count=file_count)
    if status != "ok" and not data["results"]:
        return []
    LAST_RUN_MEMORY_SKIPPED = _count_memory_skipped(data)
    LAST_RUN_TIMEOUT_SKIPPED = _count_timeout_skipped(data)

    # Engine can emit one rule at one byte range several times (multiple binding sets);
    # a second key collapses the same rule delivered by two configs.
    seen_coords: Set[Tuple[str, str, int, int]] = set()
    seen_keys: Set[Tuple[str, str, int]] = set()
    findings, skipped_generated, duplicates_dropped = _parse_engine_data(
        data, source_dir, seen_coords, seen_keys)

    # Secret-only pass over literal test/ dirs that the engine's default ignore hides.
    findings += _run_test_path_secret_pass(source_dir, configs, 60, seen_coords, seen_keys)
    LAST_RUN_SKIPPED_GENERATED = skipped_generated
    LAST_RUN_DUPLICATES_DROPPED = duplicates_dropped

    # Collapse overlapping JWT-secret rules, then down-weight secret hits in test paths.
    findings = _collapse_jwt_aliases(findings)
    findings = _downweight_test_secrets(findings)
    findings = _downweight_test_findings(findings)
    return findings


LAST_RUN_MEMORY_SKIPPED = 0
LAST_RUN_TIMEOUT_SKIPPED = 0
LAST_RUN_BATCHES = 1


def _count_target_files(path: str) -> int:
    if not os.path.isdir(path):
        return 1
    return code_engine.count_source_files(path)


def _count_timeout_skipped(data: Dict[str, Any]) -> int:
    """Files where at least one rule hit the per-file --timeout (engine keeps
    rc 0 and drops that rule's findings for the file)."""
    paths: Set[str] = set()
    for err in data.get("errors", []) or []:
        kind = err.get("type", "")
        kind = str(kind[0] if isinstance(kind, list) and kind else kind).lower()
        if "timeout" in kind:
            p = err.get("path")
            if not p:
                m = re.search(r" on (\S+)\s*$", str(err.get("message", "")))
                p = m.group(1) if m else None
            paths.add(p or str(err.get("message", ""))[:80])
    return len(paths)


def _count_memory_skipped(data: Dict[str, Any]) -> int:
    """Files the engine skipped because a rule run hit the --max-memory ceiling."""
    paths: Set[str] = set()
    for err in data.get("errors", []) or []:
        kind = err.get("type", "")
        kind = str(kind[0] if isinstance(kind, list) and kind else kind)
        text = (kind + " " + str(err.get("message", ""))).lower().replace(" ", "")
        if "outofmemory" in text:
            p = err.get("path")
            if p:
                paths.add(p)
    return len(paths)


def _count_scanned_files(source_dir: str, ported_stacks: Set[str]) -> int:
    exts: Set[str] = set()
    for stack in ported_stacks:
        exts.update(_LANG_EXTS.get(stack, ()))
    if not exts:
        return 0
    return _count_density(source_dir, tuple(exts))


VENDORED_UI_TAG = "vendored_ui_component"


def route_vendored_ui_components(findings: List[Dict[str, Any]], source_dir: str) -> int:
    """Report the upstream shadcn/ui chart component's <style> sink as INFO.

    components/ui/chart.tsx is library code copied verbatim into generated
    projects; its dangerouslySetInnerHTML renders CSS built only from a
    constant and the chart colour config. The proof is exact-shape and
    fail-closed (vendored_ui_component.prove_shadcn_chart_style): a modified
    file, a second sink or the same code at another path keeps the rule
    severity. Same decision as the narvy.io source scan. Returns how many
    findings were lowered. Never raises."""
    n = 0
    cache: Dict[str, Optional[List[str]]] = {}
    for f in findings or []:
        try:
            if "react-dangerously-set-innerhtml" not in str(f.get("rule_id") or ""):
                continue
            if f.get("severity_reason") == VENDORED_UI_TAG:
                continue
            rel = str(f.get("file_path") or "")
            if rel not in cache:
                try:
                    with open(os.path.join(source_dir, rel), "r", encoding="utf-8", errors="ignore") as fh:
                        cache[rel] = fh.read(2_000_000).splitlines()
                except OSError:
                    cache[rel] = None
            line = int(f.get("line") or 0)
            reason = vendored_ui_component.prove_shadcn_chart_style(rel, cache[rel], line - 1 if line else None)
            if not reason:
                continue
            f["original_severity"] = str(f.get("severity") or "").upper()
            f["severity"] = "INFO"
            f["severity_reason"] = VENDORED_UI_TAG
            f["severity_reason_text"] = reason
            details = f.get("details")
            if isinstance(details, dict):
                details = dict(details)
                details["description"] = (details.get("description") or "") + f" [Narvy: informational - {reason}]"
                f["details"] = details
            n += 1
        except Exception:  # noqa: BLE001 - a proof error keeps the rule severity
            continue
    return n


def analyze_source(source_dir: str, free_tier: bool = True) -> Dict[str, Any]:
    """Run web/backend source-mode SAST over source_dir, read-only.
    ``free_tier``: the user is on the free tier (or not logged in); picks the
    wording of the coverage notes only, never what runs."""
    empty_stats = {
        "stacks_detected": [], "stacks_unsupported": [], "files_scanned": 0,
    }
    if not source_dir or not os.path.isdir(source_dir):
        return {
            "ok": False, "error": f"Not a directory: {source_dir}",
            "findings": [], "rule_defs": [], "notes": [], **empty_stats,
        }

    source_dir = canonical_path(source_dir)
    notes: List[str] = []
    all_findings: List[Dict[str, Any]] = []
    rules_run: Dict[str, int] = {}
    # The project's flavor / build-type names (an "abTest" flavor is
    # production code, not a test source set).
    production_source.register_gradle_variants(source_dir)

    ported_stacks, unported_stacks = detect_web_stacks(source_dir)

    if unported_stacks:
        labels = ", ".join(sorted(_UNPORTED_STACK_LABELS[s] for s in unported_stacks))
        detail = " ".join(
            _UNPORTED_STACK_PARTIAL_NOTE.get(s, "") for s in sorted(unported_stacks)
        ).strip() if ported_stacks else (
            "That part of the codebase was not scanned by this pass."
        )
        notes.append(
            f"Also detected {labels} in this repo - no DEDICATED rule pack has "
            f"been ported for that yet ({SUPPORTED_LANGUAGES_LABEL} are fully "
            f"covered). {detail}"
        )

    for stack in sorted(ported_stacks):
        if stack in _LOW_COVERAGE_STACKS:
            text = _LOW_COVERAGE_STACKS[stack]
            if not free_tier:
                text = _LOW_COVERAGE_STACKS_PAID.get(stack, text)
            notes.append(f"LIMITED COVERAGE: {text}")

    if not ported_stacks:
        notes.append(
            f"No supported web-source language ({SUPPORTED_LANGUAGES_LABEL}) "
            "was detected in this directory - nothing to scan with the "
            "current rule packs."
        )
        rule_defs = []
    else:
        configs = _resolve_configs(ported_stacks)
        rule_defs = _load_all_rule_defs(configs)

        if code_engine.is_available():
            findings = _run_web_engine(source_dir, configs)
            route_vendored_ui_components(findings, source_dir)
            if code_engine.LAST_RUN.get("status") == "ok":
                rules_run["structural"] = len(rule_defs)
            if findings:
                all_findings.extend(findings)
                known_rule_ids = {d["id"] for d in rule_defs}
                for finding in findings:
                    rid = finding["rule_id"]
                    if rid not in known_rule_ids:
                        rule_defs.append(_rule_def_from_finding(finding))
                        known_rule_ids.add(rid)
            if LAST_RUN_SKIPPED_GENERATED:
                notes.append(
                    f"Skipped {LAST_RUN_SKIPPED_GENERATED} finding(s) inside "
                    "auto-generated code (files carrying a 'Code generated "
                    "... DO NOT EDIT.' header - e.g. protobuf/OpenAPI/mock "
                    "codegen output) - not actionable, not hand-written app "
                    "code."
                )
            if LAST_RUN_MINIFIED_FILES:
                n_min = len(LAST_RUN_MINIFIED_FILES)
                example = sorted(LAST_RUN_MINIFIED_FILES)[0]
                notes.append(
                    f"{n_min} minified JavaScript file{'s' if n_min > 1 else ''} "
                    f"(bundler output, e.g. {example}) {'were' if n_min > 1 else 'was'} "
                    "not reported on for code patterns (secrets in it are still reported): "
                    "generated code, its findings belong to the sources it was built from."
                )
            if LAST_RUN_MEMORY_SKIPPED:
                notes.append(
                    f"{LAST_RUN_MEMORY_SKIPPED} file(s) were skipped by the structural "
                    f"pass because analyzing them needed more than the "
                    f"{code_engine.engine_max_memory_mb()} MB memory ceiling. Raise "
                    "NARVY_ENGINE_MAX_MEMORY_MB (0 = no ceiling) to cover them."
                )
            if LAST_RUN_TIMEOUT_SKIPPED:
                notes.append(
                    f"{LAST_RUN_TIMEOUT_SKIPPED} file(s) were not fully analysed: at "
                    "least one rule hit the 60 s per-file timeout on them, so "
                    "their findings are incomplete, not clean."
                )
            sg_note = code_engine.degraded_coverage_note()
            if sg_note:
                notes.append(sg_note)
        else:
            notes.append(code_engine.unavailable_note(
                "engine not found - install with `pip install --force-reinstall narvy-cli` for "
                "web source-code analysis. No findings from this pass."
            ))

    files_scanned = _count_scanned_files(source_dir, ported_stacks)

    return {
        "ok": True,
        "error": None,
        "findings": all_findings,
        "rule_defs": rule_defs,
        "rules_run": rules_run,
        "stacks_detected": sorted(ported_stacks),
        "stacks_unsupported": sorted(unported_stacks),
        "files_scanned": files_scanned,
        "notes": notes,
    }


# Repository configuration secrets (.env, YAML, .properties, INI, compose): the
# rules of the secrets_supplement pack that read config files. A web-source scan
# runs them with the whole pack; Android and iOS source scans run them here, so
# the same config file is reported whatever the app's platform (as on narvy.io).
CONFIG_SECRET_RULE_IDS = (
    "narvy.secrets.ini-config-secret",
    "narvy.secrets.compose-env-secret",
    "narvy.secrets.dotenv-credential",
    "narvy.secrets.yaml-config-credential",
    "narvy.secrets.properties-credential",
)


# The files the config-secret rules read (their `paths.include`): only these are
# handed to the engine, so the pass costs a few seconds instead of a whole-tree run.
_CONFIG_FILE_NAME_RE = re.compile(
    r"(?i)^(?:\.env(?:\..+)?|.+\.env|.+\.ya?ml|.+\.properties|.+\.ini|.+\.cfg|.+\.conf)$")
_CONFIG_FILE_MAX_BYTES = 2 * 1024 * 1024
_CONFIG_TARGET_CHUNK = 400


# The folders the whole-tree pass never reads: its --exclude list plus
# the engine's default ignore (test/ and tests/ included). A folder named .env/
# is read (the engine reads it), and so are .yarn/, .github/ and _build/.
_CONFIG_SKIP_DIRS = (_VENDOR_DIR_NAMES | frozenset((
    ".svn", "_darcs", "build", "vendor", "dist", ".tox", "node_modules", ".npm", ".venv",
    "_opam", "_cargo", "test", "tests", "testsuite",
))) - frozenset((".env",))


def _engine_ignore_patterns(source_dir: str) -> List[str]:
    """Patterns of the scan root's engine ignore file (gitignore-like, no negation)."""
    try:
        with open(os.path.join(source_dir, externals.ENGINE_IGNORE_FILE), "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith(("#", "!", ":"))]


def _ignored(rel: str, patterns: List[str]) -> bool:
    import fnmatch
    parts = rel.split(os.sep)
    for pat in patterns:
        anchored = pat.startswith("/")
        pat = pat.strip("/")
        if not pat:
            continue
        if anchored or "/" in pat:
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or rel.startswith(pat + "/"):
                return True
        elif any(fnmatch.fnmatch(seg, pat) for seg in parts):
            return True
    return False


def config_file_targets(source_dir: str) -> List[str]:
    """Config files under source_dir (.env, YAML, .properties, INI / conf, and
    any file inside a folder named .env/), at most 2 MB each, in the folders
    the whole-tree pass reads (same skipped folders, the root engine ignore file).
    A symbolic link is not handed to the engine (it rejects a whole batch over
    one); its target is read where it lives, when under the scan root."""
    out: List[str] = []
    patterns = _engine_ignore_patterns(source_dir)
    for root, dirs, files in os.walk(source_dir):
        rel_root = os.path.relpath(root, source_dir)
        rel_root = "" if rel_root == "." else rel_root
        dirs[:] = sorted(d for d in dirs if d not in _CONFIG_SKIP_DIRS and d != ".git"
                         and not os.path.islink(os.path.join(root, d))
                         and not (patterns and _ignored(os.path.join(rel_root, d), patterns)))
        in_env_dir = os.path.basename(root) == ".env"
        for f in sorted(files):
            # a folder named .env/ (.env/local, .env/production) holds env files
            if not (in_env_dir or _CONFIG_FILE_NAME_RE.match(f)):
                continue
            p = os.path.join(root, f)
            if patterns and _ignored(os.path.join(rel_root, f), patterns):
                continue
            try:
                if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > _CONFIG_FILE_MAX_BYTES:
                    continue
            except OSError:
                continue
            out.append(p)
    return out


# The engine reports a problem with its targets or rules in its JSON "errors";
# such a pass did not read what it was given.
# The dotenv rule's own path excludes, applied to the real path of a staged
# .env/ file (templates and test files stay silent).
_STAGED_SKIP_RE = re.compile(r"(?i)example|sample|template|\.dist$|\.tmpl$|test|mock|fixture")


def _fatal_engine_errors(data: Dict[str, Any]) -> List[str]:
    out = []
    for e in (data or {}).get("errors") or []:
        if not isinstance(e, dict):
            continue
        level = str(e.get("level") or "").lower()
        if level in ("error", "fatal") or "invalid" in str(e.get("type") or "").lower():
            out.append(str(e.get("message") or e.get("type") or "engine error")[:200])
    return out


LAST_CONFIG_PASS: Dict[str, Any] = {}


def _run_config_targets(source_dir: str, cfg: str, targets: List[str]) -> List[Dict[str, Any]]:
    """The engine over an explicit file list, in chunks; same parsing and test-path
    down-ranking as the whole-tree pass."""
    timeout = code_engine.compute_engine_timeout_for_count(len(targets))
    seen_coords: Set[Tuple[str, str, int, int]] = set()
    seen_keys: Set[Tuple[str, str, int]] = set()
    findings: List[Dict[str, Any]] = []
    status, message = "ok", None
    # The engine never reads a file inside a folder named .env/ (its built-in
    # ignore): such files are read from a staged copy named *.env and their
    # findings mapped back to the real path.
    staged = [t for t in targets if os.path.basename(os.path.dirname(t)) == ".env"
              and not _STAGED_SKIP_RE.search(os.path.relpath(t, source_dir))]
    targets = [t for t in targets if os.path.basename(os.path.dirname(t)) != ".env"] + staged
    targets = [t for t in targets if t not in staged]
    if staged:
        import shutil
        import tempfile
        stage_dir = tempfile.mkdtemp()
        try:
            back = {}
            for n, t in enumerate(staged):
                copy = os.path.join(stage_dir, f"staged{n}.env")
                shutil.copyfile(t, copy)
                back[f"staged{n}.env"] = os.path.relpath(t, source_dir)
            st, data, msg = _run_engine_groups(stage_dir, [cfg], timeout, sorted(
                os.path.join(stage_dir, k) for k in back))
            if st != "ok":
                status, message = st, msg or message
            if data:
                fatal = _fatal_engine_errors(data)
                if fatal and status == "ok":
                    status, message = "error", fatal[0]
                f, _gen, _dup = _parse_engine_data(data, stage_dir, set(), set())
                for x in f:
                    x["file_path"] = back.get(x.get("file_path"), x.get("file_path"))
                findings.extend(f)
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)
    for i in range(0, len(targets), _CONFIG_TARGET_CHUNK):
        chunk = targets[i:i + _CONFIG_TARGET_CHUNK]
        st, data, msg = _run_engine_groups(source_dir, [cfg], timeout, chunk)
        if st != "ok":
            status, message = st, msg or message
        if data:
            fatal = _fatal_engine_errors(data)
            if fatal and status == "ok":
                status, message = "error", fatal[0]
            f, _gen, _dup = _parse_engine_data(data, source_dir, seen_coords, seen_keys)
            findings.extend(f)
    LAST_CONFIG_PASS.update({"status": status, "message": message, "files": len(targets)})
    code_engine._record_run(status, timeout_s=timeout, file_count=len(targets), message=message)
    findings = _collapse_jwt_aliases(findings)
    findings = _downweight_test_secrets(findings)
    return _downweight_test_findings(findings)


def run_config_secret_rules(source_dir: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(findings, rule_defs) of the config-secret rules over source_dir. Never
    raises; code_engine.LAST_RUN (the platform pass's status) is left as it was."""
    import tempfile
    pack = _pack_path("secrets_supplement")
    if not pack or not code_engine.is_available():
        return [], []
    try:
        with open(pack, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        rules = [r for r in data.get("rules", []) if r.get("id") in CONFIG_SECRET_RULE_IDS]
    except (OSError, yaml.YAMLError):
        return [], []
    if not rules:
        return [], []
    LAST_CONFIG_PASS.clear()
    targets = config_file_targets(source_dir)
    if not targets:
        return [], []
    saved_run = dict(code_engine.LAST_RUN)
    fd, cfg = tempfile.mkstemp(suffix=".yml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.safe_dump({"rules": rules}, fh, sort_keys=False)
        findings = _run_config_targets(source_dir, cfg, targets)
    except Exception as e:  # noqa: BLE001 - an extra pass never breaks the platform scan
        findings = []
        LAST_CONFIG_PASS.update({"status": "error", "message": str(e)[:200], "files": len(targets)})
    finally:
        try:
            os.unlink(cfg)
        except OSError:
            pass
        code_engine.LAST_RUN.clear()
        code_engine.LAST_RUN.update(saved_run)
        # A failed config pass is a degraded scan, never a clean one: it is
        # reported (coverage notice, --fail-on exit 2) unless the platform
        # pass already is.
        if LAST_CONFIG_PASS.get("status") not in (None, "ok") and not saved_run.get("degraded"):
            code_engine._record_run(
                LAST_CONFIG_PASS["status"] if LAST_CONFIG_PASS["status"] == "timeout" else "error",
                timeout_s=saved_run.get("timeout_s"), file_count=LAST_CONFIG_PASS.get("files"),
                message="configuration-file secret pass: " + str(LAST_CONFIG_PASS.get("message") or "failed"))
    defs, seen = [], set()
    for f in findings:
        if f["rule_id"] not in seen:
            seen.add(f["rule_id"])
            defs.append(_rule_def_from_finding(f))
    return findings, defs
