from dataclasses import dataclass, field
import json
import os
import shutil
import time
from pathlib import Path

SCAN_ROOTS = [Path('/home'), Path('/tmp'), Path('/var/log')]
RESULTS_DIR = Path('results')
MANIFEST_NAME = 'discovery_manifest.json'
TARGET_IP = '192.168.1.50'
OS_NAME = 'Ubuntu 22.04'

MAX_KEYWORD_SCAN_BYTES = 1024 * 1024
CHUNK_SIZE = 64 * 1024
KEYWORDS = [
    'password',
    'passwd',
    'secret',
    'token',
    'api_key',
    'apikey',
    'private_key',
    'credential',
    'auth',
    'bearer',
    'session',
    'access_key',
    'secret_key',
    'ssh-rsa',
    'ssh-ed25519',
]
MAX_KEYWORD_LEN = max((len(keyword) for keyword in KEYWORDS), default=0)


@dataclass
class SensitiveFileFinding:
    source_path: str
    root: str
    relative_path: str
    size: int
    readable: bool
    mtime: float
    ctime: float
    matched_reasons: list[str] = field(default_factory=list)
    copied_to: str | None = None


def ignore(error: OSError | None) -> None:
    return None


def _name_reasons(filename: str) -> list[str]:
    lower = filename.lower()
    if lower == 'id_rsa':
        return ['id_rsa']
    if lower == 'id_ed25519':
        return ['id_ed25519']
    if lower.endswith('.conf'):
        return ['.conf']
    if lower.endswith('.cfg'):
        return ['.cfg']
    if lower == '.bash_history':
        return ['.bash_history']
    if lower == '.zsh_history':
        return ['.zsh_history']
    return []


def _short_hash(text: str) -> str:
    value = 0xCBF29CE484222325
    for byte in text.encode('utf-8', 'ignore'):
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return format(value, '016x')


def _keyword_reasons(path: Path) -> list[str]:
    found: list[str] = []
    try:
        with open(path, 'rb') as handle:
            tail = b''
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                buffer = tail + chunk
                text = buffer.decode('utf-8', errors='ignore').lower()
                for keyword in KEYWORDS:
                    if keyword not in found and keyword in text:
                        found.append(keyword)
                if len(found) == len(KEYWORDS):
                    break
                tail = buffer[-(MAX_KEYWORD_LEN + 1):]
    except OSError:
        return found
    return found


def _is_under_results(path: Path, results_root: Path) -> bool:
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError, ValueError):
        resolved = Path(os.path.abspath(str(path)))
    return resolved == results_root or results_root in resolved.parents


def _flatten_name(root: Path, relative_path: str) -> str:
    flattened_relative = relative_path.replace(os.sep, '_').replace('/', '_')
    return f'{root.name}_{flattened_relative}'.replace(os.sep, '_')


def _unique_target(results_root: Path, base_name: str, source_path: str) -> Path:
    target = results_root / base_name
    try:
        if not target.exists():
            return target
    except (OSError, ValueError):
        return target

    hashed_name = f'{base_name}_{_short_hash(source_path)}'
    target = results_root / hashed_name
    try:
        if not target.exists():
            return target
    except (OSError, ValueError):
        return target

    counter = 1
    while True:
        target = results_root / f'{hashed_name}_{counter}'
        try:
            if not target.exists():
                return target
        except (OSError, ValueError):
            return target
        counter += 1


def _copy_finding(finding: SensitiveFileFinding, results_root: Path) -> None:
    if not finding.readable:
        return

    try:
        source = Path(finding.source_path)
    except (OSError, TypeError, ValueError):
        finding.copied_to = None
        return

    try:
        results_root.mkdir(parents=True, exist_ok=True)
    except OSError:
        finding.copied_to = None
        return

    try:
        root = Path(finding.root)
    except (OSError, TypeError, ValueError):
        root = Path('/')

    base_name = _flatten_name(root, finding.relative_path)
    target = _unique_target(results_root, base_name, finding.source_path)

    try:
        shutil.copyfile(source, target)
        finding.copied_to = str(target)
    except OSError:
        finding.copied_to = None


def _build_manifest(
    findings: list[SensitiveFileFinding],
    scan_roots: list[Path],
    results_root: Path,
) -> dict:
    return {
        'target_ip': TARGET_IP,
        'os': OS_NAME,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'scan_roots': [str(root) for root in scan_roots],
        'results_dir': str(results_root),
        'findings': [
            {
                'source_path': finding.source_path,
                'size': finding.size,
                'readable': finding.readable,
                'mtime': finding.mtime,
                'ctime': finding.ctime,
                'matched_reasons': finding.matched_reasons,
                'copied_to': finding.copied_to,
            }
            for finding in findings
        ],
    }


def collect_sensitive_files(
    scan_roots: list[Path] | None = None,
    results_dir: Path | None = None,
) -> list[SensitiveFileFinding]:
    if scan_roots is None:
        roots = [Path(root) for root in SCAN_ROOTS]
    elif isinstance(scan_roots, (str, Path)):
        roots = [Path(scan_roots)]
    else:
        roots = [Path(root) for root in scan_roots]

    results_root = Path(results_dir) if results_dir is not None else RESULTS_DIR
    try:
        results_resolved = results_root.resolve()
    except (OSError, RuntimeError, ValueError):
        results_resolved = Path(os.path.abspath(str(results_root)))

    findings: list[SensitiveFileFinding] = []
    seen_sources: set[str] = set()

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=ignore):
            current_dir = Path(dirpath)

            if _is_under_results(current_dir, results_resolved):
                dirnames[:] = []
                continue

            dirnames[:] = [
                dirname
                for dirname in dirnames
                if not _is_under_results(current_dir / dirname, results_resolved)
            ]

            for filename in filenames:
                path = current_dir / filename

                try:
                    if not path.is_file():
                        continue
                except OSError:
                    continue

                if _is_under_results(path, results_resolved):
                    continue

                source_key = str(path)
                if source_key in seen_sources:
                    continue

                try:
                    stat_result = os.stat(path)
                except OSError:
                    stat_result = None

                reasons = _name_reasons(filename)

                if stat_result is not None and stat_result.st_size <= MAX_KEYWORD_SCAN_BYTES:
                    for reason in _keyword_reasons(path):
                        if reason not in reasons:
                            reasons.append(reason)

                if not reasons:
                    continue

                seen_sources.add(source_key)

                try:
                    relative_path = path.relative_to(root).as_posix()
                except ValueError:
                    relative_path = path.name

                if stat_result is not None:
                    size = int(stat_result.st_size)
                    mtime = float(stat_result.st_mtime)
                    ctime = float(stat_result.st_ctime)
                else:
                    size = 0
                    mtime = 0.0
                    ctime = 0.0

                try:
                    readable = os.access(path, os.R_OK)
                except OSError:
                    readable = False

                finding = SensitiveFileFinding(
                    source_path=source_key,
                    root=str(root),
                    relative_path=relative_path,
                    size=size,
                    readable=readable,
                    mtime=mtime,
                    ctime=ctime,
                    matched_reasons=reasons,
                )

                _copy_finding(finding, results_root)
                findings.append(finding)

    findings.sort(key=lambda finding: finding.source_path)
    manifest = _build_manifest(findings, roots, results_root)

    try:
        results_root.mkdir(parents=True, exist_ok=True)
        manifest_path = results_root / MANIFEST_NAME
        with open(manifest_path, 'w', encoding='utf-8') as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True)
            handle.write('\n')
    except OSError:
        pass

    return findings


def main() -> None:
    collect_sensitive_files()


if __name__ == '__main__':
    main()
