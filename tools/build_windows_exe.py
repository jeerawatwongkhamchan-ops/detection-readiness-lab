"""Build the Windows x64 portable release from the source checkout."""

import os
import platform
import subprocess
import sys
from pathlib import Path

from detlab.portable import ASSET
from detlab.web import catalog


def main():
    if os.name != 'nt' or platform.machine().upper() != 'AMD64' or sys.maxsize <= 2**32:
        raise SystemExit('Build this executable using x64 Python on Windows.')
    root = Path(__file__).resolve().parents[1]
    output = root / 'output/windows-release'
    work = root / '.local-tmp/pyinstaller'
    output.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, '-m', 'PyInstaller', '--onefile', '--noconfirm', '--noupx',
               '--name', Path(ASSET).stem, '--paths', str(root), '--distpath', str(output),
               '--workpath', str(work), '--specpath', str(work)]
    for rule in catalog(root).values():
        command.extend(['--add-data', f'{rule["path"]}:rules'])
    for source, destination in [('detlab/templates', 'detlab/templates'),
                                ('samples/multi/events.jsonl', 'samples/multi'),
                                ('samples/multi/labels.json', 'samples/multi'),
                                ('LICENSE', '.')]:
        command.extend(['--add-data', f'{root / source}:{destination}'])
    subprocess.run([*command, str(root / 'tools/portable_entry.py')], check=True, cwd=root)
    print(output / ASSET)


if __name__ == '__main__':
    main()
