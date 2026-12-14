"""Run the code engine over the decompiled APK with the Android rule pack."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional

import yaml

from . import externals, tool_log, tool_state
from .proc import run_tree
from .titles import rule_title, split_message
from .pathnorm import canonical_path

from .third_party_filter import THIRD_PARTY_PREFIXES
from .scope_config import ScopeConfig
from . import weak_prng_context
from . import secret_value_grade
from . import production_source

RULES_PATH = os.path.join(os.path.dirname(__file__), 'rules', 'android.yml')
# Third-party prefixes as --exclude globs; leading '**/' de-anchors from the scan root.
_EXCLUDE_ARGS = []
for _p in THIRD_PARTY_PREFIXES:
    _EXCLUDE_ARGS += ['--exclude', f"**/{_p.replace('.', '/').rstrip('/')}/**"]

# Same mapping as the hosted Narvy service: ERROR -> High,
# WARNING -> Medium, INFO -> Low, anything else -> Medium. The platform has no
# per-rule override, so neither does the CLI.
SEVERITY_MAP = {
    'ERROR': 'HIGH',
    'WARNING': 'MEDIUM',
    'INFO': 'LOW',
}


def map_severity(raw) -> str:
    """An engine rule / result severity as a Narvy severity (case-insensitive)."""
    return SEVERITY_MAP.get(str(raw or 'INFO').strip().upper(), 'MEDIUM')

# Whole-run timeout scales with tree size; a timeout is recorded in LAST_RUN.
ENGINE_BASE_TIMEOUT_SEC = 600
ENGINE_MAX_TIMEOUT_SEC = 1800
ENGINE_TIMEOUT_PER_1K_FILES = 120

# Callers read this to tell "0 findings" apart from "never finished".
LAST_RUN: Dict[str, Any] = {
    'status': 'not_run',      # ok | timeout | error | unavailable | not_run
    'timeout_s': None,
    'file_count': None,
    'degraded': False,
    'message': None,
}


def count_source_files(source_dir: str) -> int:
    """Cheap file count used to size the engine timeout."""
    skip = {'.git', 'node_modules', 'build', '.gradle', '.idea', 'Pods',
            'Carthage', '__pycache__', '.venv', 'venv', 'DerivedData'}
    n = 0
    try:
        for dirpath, dirnames, filenames in os.walk(source_dir):
            dirnames[:] = [d for d in dirnames if d not in skip]
            n += len(filenames)
    except OSError:
        return 0
    return n


def compute_engine_timeout(source_dir: str,
                            base: int = ENGINE_BASE_TIMEOUT_SEC) -> int:
    """Scale the whole-run timeout with tree size. Never below `base`."""
    return compute_engine_timeout_for_count(count_source_files(source_dir), base)


def compute_engine_timeout_for_count(files: int,
                                      base: int = ENGINE_BASE_TIMEOUT_SEC) -> int:
    env_to = os.environ.get('NARVY_ENGINE_TIMEOUT', '').strip()
    if env_to.isdigit():
        return int(env_to)
    if files < 2000:
        return base
    extra = ((files - 2000) // 1000) * ENGINE_TIMEOUT_PER_1K_FILES
    return min(base + extra, ENGINE_MAX_TIMEOUT_SEC)


# Resource caps for every engine run. Uncapped, it uses one worker per core
# and passed 13 GB on the Linux kernel tree.
DEFAULT_MAX_JOBS = 4
# Engine --max-memory (MiB). A file that would exceed it is skipped and
# reported as an error.
DEFAULT_MAX_MEMORY_MB = 3072


def _env_int(name: str) -> Optional[int]:
    raw = os.environ.get(name, '').strip()
    if raw.isdigit():
        return int(raw)
    return None


def engine_jobs(single: bool = False) -> int:
    """Engine worker count (NARVY_ENGINE_JOBS overrides). `single` forces 1 for PHP."""
    if single:
        return 1
    env = _env_int('NARVY_ENGINE_JOBS')
    if env:
        return env
    return max(1, min(DEFAULT_MAX_JOBS, os.cpu_count() or 1))


_TAINT_CACHE: Dict[str, bool] = {}


def config_has_taint(path: str) -> bool:
    """True when a rule file holds a `mode: taint` rule (unreadable = True).

    The engine with more than one worker drops taint results at random, with no
    error in its output, so such configs always run with one worker.
    """
    key = os.path.abspath(path)
    if key not in _TAINT_CACHE:
        try:
            with open(key, 'r', encoding='utf-8', errors='ignore') as fh:
                _TAINT_CACHE[key] = bool(re.search(r'(?m)^\s*mode:\s*taint\b', fh.read()))
        except OSError:
            _TAINT_CACHE[key] = True
    return _TAINT_CACHE[key]


def engine_max_memory_mb() -> int:
    """NARVY_ENGINE_MAX_MEMORY_MB overrides; 0 disables the ceiling."""
    env = _env_int('NARVY_ENGINE_MAX_MEMORY_MB')
    return DEFAULT_MAX_MEMORY_MB if env is None else env


def resource_args(jobs: int) -> List[str]:
    return ['--jobs', str(jobs), '--max-memory', str(engine_max_memory_mb())]


def _record_run(status: str, timeout_s: Optional[int] = None,
                file_count: Optional[int] = None,
                message: Optional[str] = None) -> None:
    LAST_RUN.update({
        'status': status,
        'timeout_s': timeout_s,
        'file_count': file_count,
        'degraded': status in ('timeout', 'error'),
        'message': message,
    })


def degraded_coverage_note() -> Optional[str]:
    """User-facing sentence when the last pass did not complete, else None."""
    if not LAST_RUN.get('degraded'):
        return None
    # --upload sends findings only (never code), so it cannot finish this pass;
    # only --upload-binary hands the hosted engine something to scan.
    hosted = ("For an .apk/.aab/.ipa, `narvy scan --upload-binary` (paid plan) also sends "
              "the app itself for a hosted scan without this local limit.")
    if LAST_RUN.get('status') == 'timeout':
        return (
            "The regex, taint and SCA passes completed here with full results. "
            f"The deep structural pass is time-bounded to "
            f"{LAST_RUN.get('timeout_s')}s locally and this target is large "
            f"({LAST_RUN.get('file_count')} files), so it did not finish. Raise "
            "NARVY_ENGINE_TIMEOUT (seconds) or narrow the path to finish it locally. "
            + hosted
        )
    return (
        "The regex, taint and SCA passes completed here with full results. The "
        f"deep structural pass failed ({LAST_RUN.get('message')}). "
        + hosted
    )


def engine_bin() -> Optional[str]:
    """Path to the engine, preferring the copy next to this interpreter (pipx/venv), or None."""
    exe = externals.ENGINE_EXE_WIN if os.name == 'nt' else externals.ENGINE_EXE
    # pip installed the engine next to narvy: in the interpreter's Scripts/bin, or,
    # for `pip install --user`, the user Scripts/bin (%APPDATA%\Python\Python3xx\Scripts,
    # ~/Library/Python/3.x/bin, ~/.local/bin), which is often not on PATH. Run as
    # `python -m narvy`, the PATH lookup alone missed it and the code pass was skipped.
    from .pathhint import _candidate_script_dirs
    dirs = [os.path.dirname(sys.executable or '')]
    try:
        dirs += _candidate_script_dirs()
    except Exception:
        pass
    for d in dirs:
        if not d:
            continue
        cand = os.path.join(d, exe)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which(externals.ENGINE_EXE)


def engine_env() -> Dict[str, str]:
    """Environment for engine runs: no version check, no metrics (no outbound calls),
    and its settings under Narvy's cache folder instead of the user's home."""
    env = os.environ.copy()
    env.update(externals.ENGINE_ENV)
    env.update(externals.engine_state_env(tool_state.state_dir(tool_state.CODE_ENGINE)))
    # The engine is Python: on Windows it would write its JSON in the console code page.
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    # The engine re-execs a helper through PATH; when it sits in a Scripts/bin
    # dir that is not on PATH, that fails with "execvp".
    bin_path = engine_bin()
    if bin_path:
        bin_dir = os.path.dirname(bin_path)
        parts = env.get('PATH', '').split(os.pathsep) if env.get('PATH') else []
        if bin_dir and os.path.normcase(bin_dir) not in {os.path.normcase(p) for p in parts}:
            env['PATH'] = os.pathsep.join([bin_dir] + parts)
    return env


def is_available() -> bool:
    return engine_bin() is not None


def unavailable_note(default: str) -> str:
    """Why the structural pass did not run: the platform has no engine
    build (Windows ARM64, 32-bit Python), else ``default``."""
    from .platform_support import full_support_note
    return full_support_note() or default


def load_rule_defs(rules_path: str = RULES_PATH) -> List[Dict[str, Any]]:
    """Synthesize a rule-def dict per rule id in the YAML pack, for SARIF."""
    try:
        with open(rules_path, 'r') as f:
            data = yaml.safe_load(f)
    except OSError:
        return []
    defs = []
    for rule in (data or {}).get('rules', []):
        meta = rule.get('metadata', {}) or {}
        desc, rec = split_message(rule.get('message', ''))
        defs.append({
            'id': rule['id'],
            'name': rule_title(rule.get('message'), rule['id'], meta),
            'severity': map_severity(rule.get('severity')),
            'details': {
                'cwe': meta.get('cwe', ''),
                'masvs': meta.get('masvs', ''),
                'description': desc,
                'recommendation': rec,
            },
        })
    return defs


def _attempt(cmd: List[str], timeout: int):
    """One engine run: (status, data, message). Raises TimeoutExpired."""
    proc = run_tree(cmd, timeout=timeout, env=engine_env())
    if not proc.stdout:
        if proc.returncode not in (0, 1):
            return 'error', None, _rc_message(proc)
        return 'ok', {'results': []}, None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return 'error', None, "engine output was not valid JSON"
    if not isinstance(data, dict):
        return 'error', None, "engine output was not valid JSON"
    if proc.returncode not in (0, 1) and not data.get('results'):
        # Exit 2+ with a JSON body is a fatal error (bad config, crash), not a clean pass.
        errs = [e.get('message') or e.get('type') for e in data.get('errors') or []
                if isinstance(e, dict)]
        detail = next((str(e) for e in errs if e), None)
        return 'error', None, _rc_message(proc, detail)
    return 'ok', data, None


def _rc_message(proc, detail: Optional[str] = None) -> str:
    log = tool_log.write("code-engine", f"Exit code: {proc.returncode}", detail, proc.stderr)
    return f"the code engine stopped with exit code {proc.returncode}" + (f"; details in {log}" if log else "")


def _scanned_nothing(data: Optional[Dict[str, Any]]) -> bool:
    paths = (data or {}).get('paths')
    return isinstance(paths, dict) and 'scanned' in paths and not paths['scanned']


# Set when the --include scoping matched nothing and the unscoped retry was used.
LAST_RUN_SCOPE: Dict[str, Any] = {'include_fallback': False}


def _source_markers(include_path_prefixes):
    from .third_party_filter import DECOMP_SOURCE_MARKERS, GRADLE_SOURCE_MARKERS
    return DECOMP_SOURCE_MARKERS if include_path_prefixes is None else GRADLE_SOURCE_MARKERS


def _keep_own_results(data: Dict[str, Any], source_dir: str, own_roots,
                      markers) -> Dict[str, Any]:
    from .third_party_filter import is_own_package_path
    kept = [r for r in data.get('results', [])
            if is_own_package_path(os.path.relpath(r.get('path', ''), source_dir),
                                   own_roots, markers)]
    return dict(data, results=kept)


def _own_package_dirs(source_dir: str, own_roots, markers) -> List[str]:
    """Directories holding the app's own packages (e.g. <root>/sources/com/app)."""
    root_paths = sorted({r.replace('.', '/').lower() for r in own_roots if r})
    if not root_paths:
        return []
    marker_re = '(?:' + '|'.join(markers) + ')'
    pat = re.compile(r'(?:^|/)' + marker_re + '(?:' + '|'.join(re.escape(r) for r in root_paths) + r')$')
    found: List[str] = []
    for dirpath, dirnames, _files in os.walk(source_dir):
        rel = os.path.relpath(dirpath, source_dir).replace('\\', '/').lower()
        if rel != '.' and pat.search(rel):
            found.append(dirpath)
            dirnames[:] = []   # its subpackages are scanned with it
    return found


def _count_own_code_files(source_dir: str, own_roots, markers=None) -> int:
    from .third_party_filter import is_own_package_path, DECOMP_SOURCE_MARKERS
    markers = markers or DECOMP_SOURCE_MARKERS
    n = 0
    for dirpath, _dirs, files in os.walk(source_dir):
        for f in files:
            if f.endswith(('.java', '.kt')) and is_own_package_path(
                    os.path.relpath(os.path.join(dirpath, f), source_dir), own_roots, markers):
                n += 1
    return n


def _line_reader(root: str):
    """read_line(rel_path, line_no) over files under root, cached per file."""
    cache: Dict[str, List[str]] = {}

    def read_line(rel_path: str, line_no: int) -> Optional[str]:
        if rel_path not in cache:
            try:
                with open(os.path.join(root, rel_path), 'r', encoding='utf-8', errors='ignore') as fh:
                    cache[rel_path] = fh.read().split('\n')
            except OSError:
                cache[rel_path] = []
        lines = cache[rel_path]
        return lines[line_no - 1] if 0 < line_no <= len(lines) else None
    return read_line


def run_engine(source_dir: str, timeout: Optional[int] = None,
                 own_roots: Optional[set] = None,
                 override_config: Optional[ScopeConfig] = None,
                 include_path_prefixes: Optional[List[str]] = None,
                 decomp_tree: bool = False) -> Optional[List[Dict[str, Any]]]:
    """Run the rule pack against source_dir; findings, or None if engine is unavailable. own_roots scopes --include; include_path_prefixes replaces the 'sources/' anchor."""
    if not is_available():
        _record_run('unavailable')
        return None

    # One spelling of the root for engine and for our relpaths (8.3 names, symlinks).
    source_dir = canonical_path(source_dir)
    file_count = count_source_files(source_dir)
    if timeout is None:
        env_to = os.environ.get('NARVY_ENGINE_TIMEOUT', '').strip()
        timeout = (int(env_to) if env_to.isdigit()
                   else compute_engine_timeout(source_dir))

    override_own = {e for e in (override_config.own if override_config else ())
                     if not e.endswith('*')}
    override_vendor = {e for e in (override_config.vendor if override_config else ())
                        if not e.endswith('*')}

    if own_roots or override_own:
        scope_args = []
        prefixes = include_path_prefixes if include_path_prefixes is not None else ["sources/"]
        # Always '**/'-anchored: the engine matches --include against the path from
        # the project root it picks, which is an ancestor of the scan dir whenever
        # one holds .git/.hg/.svn (then 'sources/...' matches nothing).
        for root in (set(own_roots or ()) | override_own):
            root_path = root.replace('.', '/')
            for prefix in prefixes:
                scope_args += ['--include', f"**/{prefix}{root_path}/**"]
    else:
        scope_args = list(_EXCLUDE_ARGS)

    vendor_args: List[str] = []
    for entry in override_vendor:
        # --exclude wins over --include in the engine's path filtering, so this
        # suppresses a vendor entry nested inside an included own_root.
        vendor_args += ['--exclude', f"**/{entry.replace('.', '/')}/**"]
    scope_args += vendor_args

    def _cmd(jobs: int, scope: List[str], targets: Optional[List[str]] = None) -> List[str]:
        tg = targets or [source_dir]
        # A package folder named test/ or vendor/ under src/main/java is not
        # dropped by the engine's default ignore list (narvy/production_source).
        # decomp_tree: a decompiled APK/AAB; every folder below
        # sources/ is a package (an APK has no test source set).
        ignore = (production_source.default_ignore_args(
                      engine_bin(), tg[0], decomp_root=source_dir if decomp_tree else None)
                  if len(tg) == 1 else [])
        return (
            [engine_bin() or externals.ENGINE_EXE, '--config', RULES_PATH] + tg +
            ['--json', '--quiet', '--no-git-ignore', '--no-rewrite-rule-ids',
             '--timeout', '60']  # per-file timeout, not the whole run
            + resource_args(jobs)
            + ignore
            + scope
        )

    LAST_RUN_SCOPE['include_fallback'] = False
    jobs = engine_jobs()
    try:
        status, data, message = _attempt(_cmd(jobs, scope_args), timeout)
        if status == 'error' and jobs > 1:
            # A crashed multi-worker run is retried once with one worker before
            # the pass is reported as incomplete.
            status, data, message = _attempt(_cmd(1, scope_args), timeout)
    except subprocess.TimeoutExpired:
        # LAST_RUN stops the caller presenting the empty list as a clean pass.
        _record_run('timeout', timeout_s=timeout, file_count=file_count)
        return []

    if status == 'ok' and own_roots and _scanned_nothing(data):
        markers = _source_markers(include_path_prefixes)
        expected = _count_own_code_files(source_dir, own_roots, markers)
        if expected:
            # The --include globs matched none of the app's own files. Run once
            # more with the app's own package directories as explicit scan
            # roots (no path globs involved), instead of reporting a pass over
            # nothing.
            own_dirs = _own_package_dirs(source_dir, set(own_roots) | override_own, markers)
            fb_status, fb_data, fb_message = 'error', None, "no app package directory found"
            if own_dirs:
                try:
                    fb_status, fb_data, fb_message = _attempt(
                        _cmd(jobs, vendor_args, targets=own_dirs), timeout)
                except subprocess.TimeoutExpired:
                    _record_run('timeout', timeout_s=timeout, file_count=file_count)
                    return []
            if fb_status == 'ok' and not _scanned_nothing(fb_data):
                LAST_RUN_SCOPE['include_fallback'] = True
                data = _keep_own_results(fb_data, source_dir,
                                         set(own_roots) | override_own, markers)
            else:
                status, message = 'error', (
                    f"the structural pass matched none of the {expected} app source files"
                    + (f"; {fb_message}" if fb_message else
                       "; engine scanned 0 files even without path filters"))

    if status != 'ok':
        _record_run('error', timeout_s=timeout, file_count=file_count, message=message)
        return []

    _record_run('ok', timeout_s=timeout, file_count=file_count)
    findings = []
    for r in data.get('results', []):
        rel_path = os.path.relpath(r.get('path', ''), source_dir)
        extra = r.get('extra', {})
        meta = extra.get('metadata', {})
        # Strip the engine's dotted config namespace; our own ids never contain dots.
        check_id = r.get('check_id', 'narvy-code-finding').rsplit('.', 1)[-1]
        _desc, _rec = split_message(extra.get('message', ''))
        findings.append({
            'rule_id': check_id,
            'file_path': rel_path,
            'name': rule_title(extra.get('message'), r.get('check_id', ''), meta),
            'severity': map_severity(extra.get('severity')),
            'line': r.get('start', {}).get('line', 1),
            # The last line of the match: a secret assigned inside a call that
            # starts on an earlier line (express-session `session({` on line
            # 23, `secret: '...'` on 24) is read from the whole match, so the
            # card states its masked value (secret_output._matched_text).
            'end_line': r.get('end', {}).get('line'),
            'details': {
                'cwe': meta.get('cwe', ''),
                'masvs': meta.get('masvs', ''),
                'description': _desc,
                'recommendation': _rec,
            },
            'engine': 'narvy-code',
        })

    findings = secret_value_grade.regrade_findings_from_files(
        findings, source_dir, _line_reader(source_dir))
    # Dedupe before grading: one source line can hold several Random calls.
    findings = weak_prng_context.dedupe_by_location(findings)
    weak_prng_context.apply(findings, source_dir)
    return findings
