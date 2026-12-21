"""Update an official checkout, then open the local web workspace."""

import argparse
import os
from pathlib import Path
import subprocess
import sys


OFFICIAL_REPOSITORY = 'https://github.com/jeerawatwongkhamchan-ops/detection-readiness-lab.git'
UPDATE_REF = 'refs/detlab/update-candidate'


def update_checkout(project: Path) -> str:
    def git(*args):
        return subprocess.run(
            ['git', '-C', str(project), *args], capture_output=True,
            encoding='utf-8', errors='replace', timeout=12,
            env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GCM_INTERACTIVE': 'Never'},
        )

    try:
        root = git('rev-parse', '--show-toplevel')
        if root.returncode or Path(root.stdout.strip()).resolve() != project.resolve():
            return 'Update skipped: automatic updates require a Git clone of this project.'
        origin = git('config', '--local', '--get', 'remote.origin.url')
        if origin.stdout.strip() not in (OFFICIAL_REPOSITORY, OFFICIAL_REPOSITORY.removesuffix('.git')):
            return 'Update skipped: origin is not the official GitHub repository.'
        branch = git('symbolic-ref', '--quiet', '--short', 'HEAD')
        if branch.stdout.strip() != 'main':
            return 'Update skipped: switch to main for automatic updates.'
        status = git('status', '--porcelain', '--untracked-files=no')
        if status.returncode or status.stdout.strip():
            return 'Update skipped: local changes need to be saved first.'

        fetched = git('fetch', '--no-tags', '--no-recurse-submodules', '--no-write-fetch-head',
                      OFFICIAL_REPOSITORY, f'+refs/heads/main:{UPDATE_REF}')
        if fetched.returncode:
            return 'Update check unavailable. Opening the installed workspace.'
        head = git('rev-parse', 'HEAD').stdout.strip()
        candidate = git('rev-parse', '--verify', f'{UPDATE_REF}^{{commit}}').stdout.strip()
        if not head or not candidate:
            return 'Update check unavailable. Opening the installed workspace.'
        if head == candidate:
            return 'Workspace is up to date.'
        if git('merge-base', '--is-ancestor', head, candidate).returncode:
            return 'Update skipped: local main has a different history.'
        dependencies = git('diff', '--name-only', head, candidate, '--', 'pyproject.toml', 'requirements.txt')
        if dependencies.returncode or dependencies.stdout.strip():
            return 'Update skipped: dependencies changed. Update manually and reinstall with pip install .'
        merged = git('merge', '--ff-only', '--no-overwrite-ignore', candidate)
        if merged.returncode:
            return 'Update could not be applied. Opening the installed workspace.'
        return f'Updated workspace to {candidate[:7]}.'
    except (OSError, subprocess.TimeoutExpired):
        return 'Update check unavailable. Opening the installed workspace.'


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-update', action='store_true', help='Open without checking GitHub')
    parser.add_argument('--port', type=int, default=8765, help='Local web port')
    parser.add_argument('--no-browser', action='store_true', help='Print the address without opening a browser')
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error('--port must be between 0 and 65535')
    project = Path(__file__).resolve().parents[1]
    if not args.no_update:
        print('Checking for updates from GitHub...', flush=True)
        print(update_checkout(project), flush=True)

    # Import the workspace in a new process so it loads the just-updated files.
    command = [sys.executable, '-m', 'detlab', 'web', '--port', str(args.port)]
    if args.no_browser:
        command.append('--no-browser')
    try:
        return subprocess.call(command, cwd=project)
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
