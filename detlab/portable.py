"""Windows executable entry point and GitHub Releases updater."""

import argparse
import hashlib
from http.client import HTTPException
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from detlab import __version__
from detlab.web import create_server, serve

REPOSITORY = 'jeerawatwongkhamchan-ops/detection-readiness-lab'
ASSET = 'DetectionReadinessLab-Windows-x64.exe'
RELEASE_API = f'https://api.github.com/repos/{REPOSITORY}/releases/latest'
MAX_EXE = 128 * 1024 * 1024
MAX_METADATA = 256 * 1024


class GitHubRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != 'https' or target.netloc not in {
            'release-assets.githubusercontent.com', 'objects.githubusercontent.com', 'github.com', 'api.github.com',
        }:
            raise ValueError('Unexpected release redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def request(url: str):
    return build_opener(GitHubRedirects()).open(Request(url, headers={'User-Agent': 'DetectionReadinessLab'}), timeout=5)


def version_tuple(version: str) -> tuple[int, ...]:
    if not re.fullmatch(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}', version):
        raise ValueError('Unexpected release version')
    return tuple(int(part) for part in version.split('.'))


def release_asset(release: dict, current: str) -> tuple[str, str, int, str] | None:
    tag = release['tag_name']
    if release['draft'] or release['prerelease'] or not tag.startswith('v'):
        return None
    version = tag[1:]
    if version_tuple(version) <= version_tuple(current):
        return None
    for asset in release['assets']:
        if asset['name'] != ASSET:
            continue
        url = f'https://github.com/{REPOSITORY}/releases/download/{tag}/{ASSET}'
        digest = re.fullmatch(r'sha256:([a-f0-9]{64})', asset.get('digest') or '')
        size = asset['size']
        if asset['browser_download_url'] != url or not digest or type(size) is not int or not 0 < size <= MAX_EXE:
            raise ValueError('Invalid release asset metadata')
        return version, url, size, digest[1]
    return None


def cached_executable(cache: Path) -> tuple[str, Path] | None:
    try:
        with (cache / 'latest.json').open('rb') as marker:
            data = json.loads(marker.read(1024))
        version, digest = data['version'], data['sha256']
        if version_tuple(version) <= version_tuple(__version__) or not re.fullmatch(r'[a-f0-9]{64}', digest):
            return None
        binary = cache / f'Detlab-{version}-{digest}.exe'
        if not 0 < binary.stat().st_size <= MAX_EXE:
            return None
        with binary.open('rb') as stream:
            checksum = hashlib.sha256()
            while chunk := stream.read(64 * 1024):
                checksum.update(chunk)
            if checksum.hexdigest() == digest:
                return version, binary
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def frozen_env() -> dict:
    return {**os.environ, 'PYINSTALLER_RESET_ENVIRONMENT': '1'}


def install_update(cache: Path, version: str, url: str, size: int, digest: str) -> Path:
    cache.mkdir(parents=True, exist_ok=True)
    destination = cache / f'Detlab-{version}-{digest}.exe'
    with tempfile.TemporaryDirectory(dir=cache) as folder:
        staging = Path(folder)
        download = staging / 'update.exe'
        sha = hashlib.sha256()
        count = 0
        with request(url) as response, download.open('wb') as output:
            while chunk := response.read(64 * 1024):
                count += len(chunk)
                if count > size:
                    raise ValueError('Release download exceeds its declared size')
                sha.update(chunk)
                output.write(chunk)
        if count != size or sha.hexdigest() != digest:
            raise ValueError('Release download does not match GitHub SHA-256')
        subprocess.run([str(download), '--self-test', '--expect-version', version],
                       env=frozen_env(), check=True, timeout=45,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        download.replace(destination)
        marker = staging / 'latest.json'
        marker.write_text(json.dumps({'version': version, 'sha256': digest}), encoding='utf-8')
        marker.replace(cache / 'latest.json')
    return destination


def update_candidate(cache: Path) -> Path | None:
    previous = cached_executable(cache)
    try:
        with request(RELEASE_API) as response:
            raw = response.read(MAX_METADATA + 1)
        if len(raw) > MAX_METADATA:
            raise ValueError('Release metadata exceeds size limit')
        asset = release_asset(json.loads(raw), previous[0] if previous else __version__)
        if asset:
            print(f'Downloading Detection Readiness Lab {asset[0]}...', flush=True)
            return install_update(cache, *asset)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, HTTPException, subprocess.SubprocessError):
        print('Update unavailable. Opening the available version.', flush=True)
    return previous[1] if previous else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-update', action='store_true')
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--self-test', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--expect-version', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('--port must be between 0 and 65535')
    project = Path(__file__).resolve().parents[1]
    if args.self_test:
        if args.expect_version and args.expect_version != __version__:
            return 1
        with create_server(project, 0) as server:
            if not server.rules or not (project / 'samples/multi/events.jsonl').is_file():
                return 1
        print(f'Detection Readiness Lab {__version__}', flush=True)
        return 0
    if not args.no_update and os.environ.get('LOCALAPPDATA') and getattr(sys, 'frozen', False):
        cache = Path(os.environ['LOCALAPPDATA']) / 'DetectionReadinessLab' / 'updates'
        candidate = update_candidate(cache)
        if candidate:
            command = [str(candidate), '--no-update', '--port', str(args.port)]
            if args.no_browser:
                command.append('--no-browser')
            try:
                subprocess.Popen(command, env=frozen_env())
                return 0
            except OSError:
                print('Could not open the cached update. Opening the downloaded version.', flush=True)
    serve(project, args.port, not args.no_browser)
    return 0
