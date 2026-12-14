"""The apps of a source repository, and which one a scan analyses.

Same rule as the hosted engine (narvy.io source scans): one scan analyses ONE
app.

* A cross-platform app (React Native, Capacitor, Cordova, Flutter) is one app:
  its JS / Dart code and its native android/ and ios/ shells are analysed
  together.
* A repository holding two distinct apps (a web app and an iOS app, a native
  Android app and a React Native app...) is two apps: the scan analyses the
  app it was pointed at (or the one its detected mode selects) and prints a
  note naming every other app, which is not analysed and whose findings are
  dropped. Scan the other app with its own `narvy scan <dir>`.
* A Gemfile / package.json that only pins build tooling (fastlane,
  CocoaPods, eslint) is not a web app: an iOS repo with a tooling Gemfile at
  the root and its Xcode projects in sub-folders is an iOS repo.

Pure filesystem reads, no network, never raises to the caller.
"""
from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional, Tuple

# Folders that never hold an app of the repository: vendored code and caches.
_PRUNE_ALWAYS = frozenset((
    "node_modules", "Pods", "Carthage", "vendor", "DerivedData", ".gradle", "__pycache__",
    "venv", ".venv", ".build",
))
# Folders usually holding build output or generated trees (Cordova platforms/,
# plugins/, www/). Skipped unless they hold an app identity themselves (an
# applicationId, an Xcode / XcodeGen project, a web app's package.json): a real
# app kept in www/ or build/ is still an app of the repository.
_PRUNE_UNLESS_APP = frozenset((
    "build", "dist", "platforms", "plugins", "www", "coverage", "target", "fastlane", "out",
))
_PRUNE = _PRUNE_ALWAYS | _PRUNE_UNLESS_APP
# Sample / doc / test trees: an Xcode project or a package.json there is an
# example, not a product app (an SDK repo with an example/ iOS app is the SDK).
NON_PRODUCT_DIR_RE = re.compile(
    r"^(examples?|samples?|demos?|docs?|documentation|tests?|fixtures?|test[-_]?fixtures?|testdata|"
    r"benchmarks?|third[-_]?party|external|deps)$",
    re.IGNORECASE,
)
_IOS_MARKER_PRUNE = frozenset((
    ".git", "node_modules", "build", ".gradle", ".idea", "vendor",
    "Pods", "Carthage", "DerivedData", ".build", "fastlane",
))

FW_LABELS = {"react_native": "React Native", "capacitor": "Capacitor",
             "cordova": "Cordova", "flutter": "Flutter", "kmp": "Kotlin Multiplatform"}
# The app kinds a scan mode analyses.
KIND_OK = {"web-source": ("web", "hybrid"), "android-source": ("android", "hybrid", "kmp"),
           "ios-source": ("ios", "hybrid", "kmp")}

_KMP_PLUGIN_RE = re.compile(
    r"kotlin\(\s*[\"']multiplatform[\"']\s*\)"
    r"|org\.jetbrains\.kotlin\.multiplatform"
    r"|kotlin-multiplatform|kotlinMultiplatform")
_PY_WEB_RE = re.compile(
    r"\b(flask|django|fastapi|tornado|pyramid|bottle|aiohttp|sanic|starlette|falcon)\b", re.I)
# A web APP (server or browser front-end), not a UI library: "react" / "vue"
# alone are shared component packages of a monorepo.
_NODE_WEB_DEPS = frozenset((
    "express", "koa", "fastify", "@nestjs/core", "hapi", "@hapi/hapi", "next", "nuxt",
    "react-dom", "@angular/core", "@sveltejs/kit", "sails", "loopback",
    "@remix-run/node", "astro", "meteor-node-stubs", "vite",
))
_GO_WEB_RE = re.compile(r"github\.com/(?:gin-gonic/gin|labstack/echo|gofiber/fiber|go-chi/chi|gorilla/mux|"
                        r"beego/beego|revel/revel|valyala/fasthttp)")
_RUST_WEB_RE = re.compile(r"(?m)^\s*(?:actix-web|axum|rocket|warp|poem|salvo|tide|leptos|loco-rs)\s*=")
_JAVA_WEB_RE = re.compile(r"spring-boot-starter-web|spring-webmvc|spring-boot-starter-webflux|jakarta\.servlet|"
                          r"javax\.servlet|io\.quarkus|io\.micronaut|io\.ktor:ktor-server|ktor-server-")
_APP_MARKER_FILES = ("package.json", "manage.py", "go.mod", "pom.xml", "Cargo.toml",
                     "composer.json", "Gemfile", "requirements.txt", "pyproject.toml",
                     "config.ru", "build.gradle", "build.gradle.kts")


def _read(path: str, limit: int = 200000) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _package_deps(d: str) -> Tuple[Dict, Dict]:
    try:
        data = json.loads(_read(os.path.join(d, "package.json")) or "{}")
    except ValueError:
        return {}, {}
    if not isinstance(data, dict):
        return {}, {}
    deps = data.get("dependencies") or {}
    dev = data.get("devDependencies") or {}
    return (deps if isinstance(deps, dict) else {}), (dev if isinstance(dev, dict) else {})


def hybrid_framework(d: str) -> Optional[str]:
    """The cross-platform framework of the app at ``d``, or None. React Native
    needs react-native / expo in `dependencies` (a library lists it only in
    peer / dev dependencies)."""
    j = os.path.join
    if os.path.isfile(j(d, "package.json")):
        deps, dev = _package_deps(d)
        if "react-native" in deps or "expo" in deps:
            return "react_native"
        both = set(deps) | set(dev)
        if both & {"@capacitor/core", "@capacitor/android", "@capacitor/ios"}:
            return "capacitor"
        if both & {"cordova-android", "cordova-ios"}:
            return "cordova"
    if os.path.isfile(j(d, "pubspec.yaml")) and re.search(r"sdk:\s*flutter\b", _read(j(d, "pubspec.yaml"))):
        return "flutter"
    for sub in (d, j(d, "shared"), j(d, "composeApp")):
        for fn in ("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle"):
            p = j(sub, fn)
            if os.path.isfile(p) and _KMP_PLUGIN_RE.search(_read(p)):
                return "kmp"
    p = j(d, "gradle", "libs.versions.toml")
    if os.path.isfile(p) and _KMP_PLUGIN_RE.search(_read(p)):
        return "kmp"
    return None


def is_rails_app(d: str) -> bool:
    """A Ruby web application, as opposed to a Gemfile that only pins build
    tooling (fastlane, CocoaPods, danger)."""
    j = os.path.join
    if os.path.exists(j(d, "config", "routes.rb")) and os.path.isdir(j(d, "app")):
        return True
    return os.path.exists(j(d, "config.ru"))


def has_real_web_app(d: str) -> bool:
    """A web application lives at ``d`` (strong markers, never a file count)."""
    j = os.path.join
    if is_rails_app(d):
        return True
    if re.search(r"""gem\s+['"](sinatra|rack|hanami|roda|grape)['"]""", _read(j(d, "Gemfile"))):
        return True
    if os.path.isfile(j(d, "manage.py")):
        return True
    for f in ("requirements.txt", "requirements.in", "pyproject.toml", "Pipfile", "setup.py",
              "app.py", "main.py", "wsgi.py", "asgi.py"):
        if _PY_WEB_RE.search(_read(j(d, f))):
            return True
    deps, _dev = _package_deps(d)  # runtime dependencies only: devDependencies are tooling
    if set(deps) & _NODE_WEB_DEPS:
        return True
    if os.path.isfile(j(d, "composer.json")):
        return True
    # Go / Rust / Java manifests name a web framework: a Cargo.toml or go.mod
    # alone is as often a native library or a build tool of the mobile app
    # (a Rust core built for Android), whose findings belong to that app.
    for f, rx in (("go.mod", _GO_WEB_RE), ("Cargo.toml", _RUST_WEB_RE), ("pom.xml", _JAVA_WEB_RE),
                  ("build.gradle", _JAVA_WEB_RE), ("build.gradle.kts", _JAVA_WEB_RE)):
        if rx.search(_read(j(d, f))):
            return True
    try:
        return any(n.endswith(".php") for n in os.listdir(d))
    except OSError:
        return False


def ios_markers_within(root: str, max_depth: int = 4) -> List[str]:
    """Apple project markers (.xcodeproj / .xcworkspace, Package.swift,
    Podfile) at most ``max_depth`` levels below ``root``. Vendored, build and
    sample / doc / test folders are pruned, and so are project bundles."""
    found: List[str] = []
    base_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
        for d in dirnames:
            if d.endswith((".xcodeproj", ".xcworkspace")):
                found.append(os.path.join(dirpath, d))
        for f in ("Package.swift", "Podfile"):
            if f in filenames:
                found.append(os.path.join(dirpath, f))
        if depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames
                           if d not in _IOS_MARKER_PRUNE and not d.startswith(".")
                           and not d.endswith((".xcodeproj", ".xcworkspace"))
                           and not NON_PRODUCT_DIR_RE.match(d)]
    return found


def ios_below_root_wins(root: str) -> bool:
    """Apple projects below the root decide the scan when the root holds no
    web application (a Gemfile / package.json that only pins build tooling
    does not count). A real Rails / Node / Python / PHP / Go / Java / Rust web
    app at the root keeps the web route; the iOS app is then another app. A
    cross-platform app at the root keeps its JS route (its ios/ is a part)."""
    if hybrid_framework(root) in ("react_native", "capacitor", "cordova", "flutter"):
        return False  # a cross-platform app whose only native shell is ios/
    return bool(ios_markers_within(root)) and not has_real_web_app(root)


_GRADLE_FILES = ("build.gradle", "build.gradle.kts")
_APP_PLUGIN_RE = re.compile(r"com\.android\.application|^\s*applicationId\b", re.M)
_ANDROID_PLUGIN_RE = re.compile(r"com\.android\.|^\s*android\s*\{", re.M)
_APPLICATION_ID_RE = re.compile(r"""\bapplicationId\s*(?:=|\()?\s*["']([A-Za-z0-9_.]+)["']""")
_NAMESPACE_RE = re.compile(r"""\bnamespace\s*(?:=|\()?\s*["']([A-Za-z0-9_.]+)["']""")
_MANIFEST_PKG_RE = re.compile(r"""<manifest\b[^>]*\bpackage\s*=\s*["']([A-Za-z0-9_.]+)["']""")
_PBX_BUNDLE_RE = re.compile(r"PRODUCT_BUNDLE_IDENTIFIER\s*=\s*\"?([A-Za-z0-9_.\-$(){}]+)\"?\s*;")
# Folders below which a package.json is a shared library of a monorepo, not an app.
_LIB_DIR_NAMES = frozenset(("packages", "libs", "lib", "shared", "common", "modules"))
# Upper bound of folders the inventory reads (a performance bound, reported).
INVENTORY_MAX_DIRS = 50000


# Test, demo and sample apps of a repository are not its product apps. A name
# is auxiliary when its LAST word (after a trailing App / UI / iOS) is one of
# these; an identity (bundle id, applicationId) the same way, on its last word
# (com.acme.shop.demo is a demo, com.example.shop is not: com.example is the
# default template prefix).
# Words, not substrings: Contest, Latest, Attestation, TestFlight are names.
_AUX_SUFFIX_WORDS = frozenset((
    "test", "tests", "tester", "testing", "uitests", "demo", "demos", "sample", "samples",
    "example", "examples", "benchmark", "benchmarks", "playground", "host", "hostapp",
    "testhost", "catalog", "showcase", "sandbox",
))
# Same words for an id's last word, without example(s): com.example is the
# default template prefix (com.example.shop is a shop).
_AUX_ID_WORDS = (_AUX_SUFFIX_WORDS | frozenset(("unittests",))) - frozenset(("example", "examples"))
_TRAILING_GENERIC = frozenset(("app", "application", "ui", "ios", "ipados", "tvos", "macos", "watchos",
                               "visionos", "android", "mobile"))
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


_APPLE_OS_RE = re.compile(r"(iOS|iPadOS|tvOS|macOS|watchOS|visionOS)")


def _words(name: str) -> List[str]:
    # iOS / macOS... are one word (Demo-iOS ends with Demo once iOS is dropped)
    name = _APPLE_OS_RE.sub(lambda m: m.group(1).capitalize(), name or "")
    return [w.lower() for w in _WORD_RE.findall(name)]


# A name that STARTS with one of these words is auxiliary too (SampleBrowser,
# DemoShop, ExampleApp, TestHost), whole words only (Samplerate, Tester... are
# not prefixes; Contest, Latest do not start with Test).
_AUX_PREFIX_WORDS = frozenset(("sample", "samples", "demo", "demos", "example", "examples", "test", "tests"))


def _aux_name(name: str) -> bool:
    ws = _words(name)
    # TestFlight is Apple's beta-distribution product name, not a test app
    if ws and ws[0] in _AUX_PREFIX_WORDS and len(ws) > 1 and ws[:2] != ["test", "flight"]:
        return True
    while ws and ws[-1] in _TRAILING_GENERIC:
        ws.pop()
    return bool(ws) and ws[-1] in _AUX_SUFFIX_WORDS


def _aux_identity(ident: str) -> bool:
    # the id's last segment may start with an auxiliary word
    # (org.mozilla.ios.SampleBrowser); `com.example.shop` keeps example as a
    # prefix SEGMENT, not the start of its last one.
    last = _words((ident or "").rsplit(".", 1)[-1])
    if last and last[0] in _AUX_PREFIX_WORDS - {"example", "examples"} and len(last) > 1 \
            and last[:2] != ["test", "flight"]:
        return True
    ws = _words(ident)
    while ws and ws[-1] in _TRAILING_GENERIC | {"debug", "release", "dev", "staging"}:
        ws.pop()
    return bool(ws) and ws[-1] in _AUX_ID_WORDS


def is_aux_app(name: str, ident: Optional[str]) -> bool:
    """A test-host / demo / sample app. With an identity, both its name and its
    id must say so: a `DriverDemo` target
    shipping com.acme.driver is an app, and so is a `rider` module shipping
    com.acme.rider.demo (a second app cannot hide behind one word). Without an
    identity the name decides."""
    if ident:
        return _aux_name(name) and _aux_identity(ident)
    return _aux_name(name)


def _gradle_text(d: str) -> str:
    """The build files of ``d``; plugin lines declared `apply false` (a root
    build that only lists plugin versions) are not applied there."""
    text = "\n".join(_read(os.path.join(d, g), 200000) for g in _GRADLE_FILES)
    return "\n".join(ln for ln in text.splitlines() if "apply false" not in ln)


def _android_app_id(d: str, by_name: bool = True) -> Optional[str]:
    """applicationId of an Android application module at ``d`` (else its
    namespace / manifest package), or None when ``d`` is not an application."""
    t = _gradle_text(d)
    if not _APP_PLUGIN_RE.search(t):
        return None
    m = _APPLICATION_ID_RE.search(t) or _NAMESPACE_RE.search(t)
    if not m:
        m = _MANIFEST_PKG_RE.search(_read(os.path.join(d, "src", "main", "AndroidManifest.xml"), 50000))
    ident = m.group(1) if m else ""
    if is_aux_app(os.path.basename(d) if by_name else "", ident):
        return None
    return ident


_PBX_OBJ_RE = re.compile(r"(?m)^\s*([0-9A-Za-z_]+)\s*(?:/\*.*?\*/)?\s*=\s*\{\s*isa\s*=\s*(\w+);")
_PBX_FIELD = lambda k: re.compile(r"\b" + k + r"\s*=\s*\"?([^\";]+)\"?\s*;")  # noqa: E731
_PBX_NAME_RE, _PBX_TYPE_RE, _PBX_LIST_RE = _PBX_FIELD("name"), _PBX_FIELD("productType"), _PBX_FIELD("buildConfigurationList")
_PBX_CONFIGS_RE = re.compile(r"buildConfigurations\s*=\s*\(([^)]*)\)")
_PBX_ID_RE = re.compile(r"([0-9A-Za-z_]{8,})")


def _pbx_app_targets(text: str) -> Optional[List[Tuple[str, str]]]:
    """[(target name, bundle id or "")] of the application targets of a
    project.pbxproj; None when no target can be read at all (an unreadable
    or unusual project file)."""
    starts = list(_PBX_OBJ_RE.finditer(text))
    if not starts:
        return None
    objs: Dict[str, Tuple[str, str]] = {}
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        objs[m.group(1)] = (m.group(2), re.sub(r"/\*.*?\*/", "", text[m.end():end]))
    targets = [(oid, body) for oid, (isa, body) in objs.items() if isa == "PBXNativeTarget"]
    if not targets:
        return []  # readable, but only legacy / aggregate targets: no app
    out: List[Tuple[str, str]] = []
    for _oid, body in targets:
        ptype = _PBX_TYPE_RE.search(body)
        if not ptype or ptype.group(1) != "com.apple.product-type.application":
            continue
        name = (_PBX_NAME_RE.search(body) or [None, ""])[1]
        bid = ""
        lst = _PBX_LIST_RE.search(body)
        if lst:
            lid = _PBX_ID_RE.match(lst.group(1).strip())
            lbody = objs.get(lid.group(1), ("", ""))[1] if lid else ""
            cm = _PBX_CONFIGS_RE.search(lbody)
            for cid in (_PBX_ID_RE.findall(cm.group(1)) if cm else []):
                bm = _PBX_BUNDLE_RE.search(objs.get(cid, ("", ""))[1])
                if bm and "$" not in bm.group(1):
                    bid = bm.group(1).strip('"')
                    break
        out.append((name, bid))
    return out


_XCODEGEN_SPEC_RE = re.compile(r"(?m)^(?:targets|include)\s*:")
_XCODEGEN_APP_RE = re.compile(r"(?m)^\s*type:\s*application\s*$")
_XCODEGEN_TYPE_RE = re.compile(r"(?m)^\s*type:\s*[\w.\-]+\s*$")
_XCODEGEN_BUNDLE_RE = re.compile(r"PRODUCT_BUNDLE_IDENTIFIER:\s*['\"]?([A-Za-z0-9_.\-]+)")


def _ios_app_ids(d: str) -> Optional[List[str]]:
    """Identities of the product apps of the Xcode / XcodeGen projects directly
    in ``d``: bundle ids, or "" for an app whose identity cannot be read (it
    then counts by its folder). None when every project there is a framework,
    a library or a test-host / demo app."""
    ids: List[str] = []
    found_app = False
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return None
    projects = [n for n in names if n.endswith(".xcodeproj")]
    for n in projects:
        targets = _pbx_app_targets(_read(os.path.join(d, n, "project.pbxproj"), 8 * 1024 * 1024))
        if targets is None:
            # unreadable project file: an app we cannot identify, counted by folder
            found_app = True
            ids.append("")
            continue
        apps = [(nm, bid) for nm, bid in targets if not is_aux_app(nm, bid)]
        if not apps:
            continue
        found_app = True
        bids = [bid for _nm, bid in apps if bid]
        ids.append(min(bids, key=len) if bids else "")  # the app's id; extensions extend it
    if not projects and ("project.yml" in names or "project.yaml" in names):
        spec = _read(os.path.join(d, "project.yml" if "project.yml" in names else "project.yaml"), 2 * 1024 * 1024)
        # an XcodeGen spec has targets: (or include:); any other project.yml
        # (a spaCy / CI / tooling file) is not an Xcode project
        if _XCODEGEN_SPEC_RE.search(spec) and (_XCODEGEN_APP_RE.search(spec) or not _XCODEGEN_TYPE_RE.search(spec)):
            # an XcodeGen app (or a spec we cannot read): identity by bundle id or folder
            bids = [b for b in _XCODEGEN_BUNDLE_RE.findall(spec) if not _aux_identity(b)]
            found_app = True
            ids.append(min(bids, key=len) if bids else "")
    return ids if found_app else None


_HOLDS_MAX_DEPTH = 3
_HOLDS_MAX_DIRS = 300


def _holds_app_identity(d: str) -> bool:
    """A build-output-named folder (www/, build/, dist/...) that holds an app
    identity, at most 3 levels down (300 folders read): an Android
    applicationId, an Xcode / XcodeGen app, or a web app's package.json."""
    todo, seen = [(d, 0)], 0
    while todo and seen < _HOLDS_MAX_DIRS:
        x, depth = todo.pop(0)
        seen += 1
        if depth < _HOLDS_MAX_DEPTH:
            todo.extend((os.path.join(x, c), depth + 1) for c in _listdirs(x)
                        if c not in _PRUNE_ALWAYS and not c.endswith((".xcodeproj", ".xcworkspace")))
        try:
            names = set(os.listdir(x))
        except OSError:
            continue
        if names & set(_GRADLE_FILES) and _android_app_id(x, by_name=False):
            return True
        if any(n.endswith(".xcodeproj") for n in names) or names & {"project.yml", "project.yaml"}:
            if _ios_app_ids(x) is not None:
                return True
        if "package.json" in names and (hybrid_framework(x) or has_real_web_app(x)):
            return True
    return False


def _listdirs(d: str) -> List[str]:
    try:
        return [c for c in os.listdir(d) if os.path.isdir(os.path.join(d, c)) and not c.startswith(".")][:50]
    except OSError:
        return []


def app_inventory(base: str, max_dirs: Optional[int] = None) -> List[Tuple[str, str, str]]:
    """[(abs dir, kind, label)] of the distinct apps of the repository, the
    whole tree (no depth limit; vendored, build and sample / doc / test folders
    pruned). See app_inventory_ex for the identities and the bound."""
    return [(d, k, lbl) for d, k, lbl, _i in app_inventory_ex(base, max_dirs or INVENTORY_MAX_DIRS)[0]]


def app_inventory_ex(base: str, max_dirs: int = INVENTORY_MAX_DIRS):
    """([(dir, kind, label, identity)], truncated). kind: hybrid (React Native
    / Capacitor / Cordova / Flutter, owning android/ and ios/), kmp, android,
    ios, web. Two apps are distinct when their identity differs: Android
    applicationId, iOS bundle id, web package name (else their folder).

    * Android: an application module (com.android.application / applicationId).
      A Gradle build whose application modules share one applicationId (phone
      + Wear, flavors) is one app, its folder the build root; modules with
      different applicationIds are different apps. Library modules are no app.
    * iOS: a folder whose Xcode project builds an application target; a
      framework / Package.swift project is no app. Projects below an app are
      that app's.
    * web: a folder with strong web-app markers, not under packages/ or libs/.
    """
    base = os.path.abspath(base)
    raw: List[Tuple[str, str, str, str]] = []
    owned_shells: List[str] = []
    android_mods: List[Tuple[str, str]] = []   # (module dir, app id)
    gradle_roots: List[str] = []
    seen = 0
    truncated = False

    def _inside(d, kinds):
        return [a for a in raw if a[1] in kinds and (d == a[0] or d.startswith(a[0] + os.sep))]

    for dirpath, dirnames, filenames in os.walk(base):
        seen += 1
        if seen > max_dirs:
            truncated = True
            break
        d = os.path.abspath(dirpath)
        dirnames[:] = sorted(x for x in dirnames if not x.startswith(".")
                             and x not in _PRUNE_ALWAYS and not NON_PRODUCT_DIR_RE.match(x)
                             and not x.endswith((".xcodeproj", ".xcworkspace"))
                             and (x not in _PRUNE_UNLESS_APP or _holds_app_identity(os.path.join(dirpath, x))))
        if any(d == o or d.startswith(o + os.sep) for o in owned_shells):
            continue
        fw = hybrid_framework(d) if (
            "package.json" in filenames or "pubspec.yaml" in filenames
            or any(f.startswith(("build.gradle", "settings.gradle")) for f in filenames)) else None
        if fw in ("react_native", "capacitor", "cordova", "flutter"):
            ident = _android_app_id(os.path.join(d, "android", "app")) or d
            raw.append((d, "hybrid", FW_LABELS[fw], "hybrid:" + ident))
            # the app's native shells and its build output: Cordova's
            # generated platforms/ and plugins/, the web build in www/ or dist/
            owned_shells += [os.path.join(d, x) for x in ("android", "ios", "www", "build", "dist",
                                                          "platforms", "plugins")]
            continue
        if fw == "kmp" and not _inside(d, ("kmp",)):
            raw.append((d, "kmp", FW_LABELS["kmp"], "kmp:" + d))
            continue
        if _inside(d, ("kmp",)):
            continue  # a module or the iOS app of the KMP app
        if any(f.startswith("settings.gradle") for f in filenames):
            gradle_roots.append(d)
        if any(f in _GRADLE_FILES for f in filenames):
            # the scanned folder's own name (a checkout dir) says nothing
            app_id = _android_app_id(d, by_name=(d != base))
            if app_id is not None:
                android_mods.append((d, app_id or d))
                continue
        ios_ids = _ios_app_ids(d)
        if ios_ids is not None:
            if not _inside(d, ("ios",)):
                known = [i for i in ios_ids if i]
                if known:
                    raw.append((d, "ios", "iOS", "ios:" + known[0]))
                else:
                    raw.append((d, "ios", "iOS app, identity not readable", "ios:" + d))
            continue
        if not _inside(d, ("web",)) and any(f in filenames for f in _APP_MARKER_FILES):
            rel_segs = os.path.relpath(d, base).split(os.sep)
            if not any(seg in _LIB_DIR_NAMES for seg in rel_segs[:-1]) and has_real_web_app(d):
                try:
                    name = json.loads(_read(os.path.join(d, "package.json")) or "{}").get("name") or ""
                except (ValueError, AttributeError):
                    name = ""
                raw.append((d, "web", "web", "web:" + (str(name) or d)))

    # Android: group the application modules by Gradle build and applicationId.
    def _build_root(mod):
        roots = [g for g in gradle_roots if mod == g or mod.startswith(g + os.sep)]
        return max(roots, key=len) if roots else mod

    by_build: Dict[str, Dict[str, List[str]]] = {}
    for mod, app_id in android_mods:
        by_build.setdefault(_build_root(mod), {}).setdefault(app_id, []).append(mod)
    for root, ids in sorted(by_build.items()):
        if len(ids) == 1:
            app_id = next(iter(ids))
            raw.append((root, "android", "Android", "android:" + app_id))
        else:
            for app_id, mods in sorted(ids.items(), key=lambda kv: min(kv[1])):
                raw.append((min(mods), "android", "Android", "android:" + app_id))

    # Same identity (the same app in two folders, e.g. a duplicated config) is one app.
    apps: List[Tuple[str, str, str, str]] = []
    seen_ids = set()
    for a in sorted(raw, key=lambda a: (a[0].count(os.sep), a[0])):
        if a[3] in seen_ids:
            continue
        seen_ids.add(a[3])
        apps.append(a)
    return apps, truncated


_SOURCE_EXTS = (".swift", ".m", ".mm", ".kt", ".kts", ".java", ".js", ".jsx", ".ts", ".tsx", ".mjs",
                ".dart", ".py", ".rb", ".php", ".go", ".rs", ".cs", ".c", ".cc", ".cpp", ".h")
_SOURCE_COUNT_CAP = 200000


def _source_file_count(d: str, nested_apps: List[str]) -> int:
    """Source files of the app at ``d``: vendored / build folders and the
    folders of the other apps nested in it left out (bounded walk)."""
    n = 0
    skip = set(nested_apps)
    for root, dirs, files in os.walk(d):
        dirs[:] = [x for x in dirs if not x.startswith(".") and x not in _PRUNE
                   and os.path.join(root, x) not in skip]
        n += sum(1 for f in files if f.endswith(_SOURCE_EXTS))
        if n >= _SOURCE_COUNT_CAP:
            break
    return n


def _under(path: str, d: str) -> bool:
    return path == d or path.startswith(d + os.sep)


# Without an app holding the scan root, the app a mode analyses: its own
# platform's app first (the first in path order), then a cross-platform one.
_PREFERENCE = {"web-source": ("hybrid", "web"), "android-source": ("android", "kmp", "hybrid"),
               "ios-source": ("ios", "kmp", "hybrid")}


def one_app_plan(target: str, scan_mode: str) -> Dict:
    """Which app of ``target`` a ``scan_mode`` scan analyses: ONE app.

    Returns {"chosen": [(dir, kind, label)], "others": [(dir, kind, label)],
    "exclude": [dir], "parts": [(mode, dir)], "framework": label|None,
    "truncated": bool}. ``others``: every other app of the repo (a note each,
    findings there dropped); ``parts``: native shells of the chosen
    cross-platform app, analysed with it; ``truncated``: the inventory stopped
    at its folder bound (reported)."""
    plan: Dict = {"chosen": [], "others": [], "exclude": [], "parts": [], "framework": None,
                  "truncated": False}
    ok = KIND_OK.get(scan_mode)
    if not ok or not os.path.isdir(target):
        return plan
    try:
        root = os.path.abspath(target)
        apps_ex, plan["truncated"] = app_inventory_ex(root, INVENTORY_MAX_DIRS)
    except Exception:  # noqa: BLE001 - detection never breaks a scan
        return plan
    apps = [(d, k, lbl) for d, k, lbl, _i in apps_ex]
    if not apps:
        return plan
    holding = [a for a in apps if a[1] in ok and _under(root, a[0])]
    if holding:
        chosen = [max(holding, key=lambda a: len(a[0]))]
    else:
        below = [a for a in apps if a[1] in ok and a[0].startswith(root + os.sep)]
        # The scanned app is the main one, never the first in path order: an
        # app at a regular place before one in a build-output-named folder
        # (plugins/, dist/...), then the most source files, then a readable
        # identity (bundle id / applicationId), then a name with no auxiliary
        # word, then path order.
        below.sort(key=lambda a: (
            any(seg in _PRUNE_UNLESS_APP for seg in os.path.relpath(a[0], root).split(os.sep)),
            -_source_file_count(a[0], [b[0] for b in apps if b[0] != a[0] and _under(b[0], a[0])]),
            "identity not readable" in a[2],
            _aux_name(os.path.basename(a[0])),
            a[0]))
        chosen = []
        for kind in _PREFERENCE.get(scan_mode, ()):
            same = [a for a in below if a[1] == kind]
            if same:
                chosen = same[:1]
                break
    if not chosen:
        return plan
    chosen_dirs = [a[0] for a in chosen]
    others = [a for a in apps if a not in chosen]
    plan["chosen"] = chosen
    plan["others"] = others
    plan["exclude"] = [d for d, _k, _l in others if not any(_under(c, d) for c in chosen_dirs)]
    if chosen[0][1] == "hybrid":
        hyb, _k, label = chosen[0]
        plan["framework"] = label
        if label in ("React Native", "Capacitor", "Flutter"):
            # Cordova's native trees (platforms/) are generated: not app code.
            andr, ios = os.path.join(hyb, "android"), os.path.join(hyb, "ios")
            if scan_mode != "android-source" and os.path.isdir(andr):
                plan["parts"].append(("android-source", andr))
            if scan_mode != "ios-source" and os.path.isdir(ios):
                plan["parts"].append(("ios-source", ios))
    return plan


def in_other_app(path: str, root: str, plan: Dict) -> bool:
    """The most specific app folder holding ``path`` (relative to the scan
    root, or absolute) is another app's: the finding is not this scan's. An
    app's folder may hold another app's (a native Android app at the root and
    a React Native app in mobile/)."""
    if not path or not plan.get("others"):
        return False
    ap = path if os.path.isabs(path) else os.path.join(os.path.abspath(root), path)
    ap = os.path.normpath(ap)
    hold = [(len(d), mine) for d, mine in
            [(a[0], False) for a in plan["others"]] + [(a[0], True) for a in plan["chosen"]]
            if _under(ap, d)]
    return bool(hold) and not max(hold)[1]
