#!/usr/bin/env python3
"""Install Fissionfield or update an existing AppImage in place."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

REPO = 'bkbariskucuk/fissionfield'
APPIMAGE = 'Fissionfield.AppImage'
LEGACY_APPIMAGE = 'Serpent.Studio.AppImage'
UPDATER_URL = f'https://raw.githubusercontent.com/{REPO}/v2.4.86.101/tools/fissionfield-update.py'
UPDATER_HASH = '00da0bdb1798ac8574ae9788176371102640edce9471d5b256e9103cfbb167dd'
MARKER = re.compile(rb'gh-releases-zsync\|bkbariskucuk\|(?:fissionfield|serpent-studio)\|', re.I)
STANDARD = re.compile(r'(?:fissionfield|serpent[. _-]?studio)(?:[-_. ](?:x86_64|latest|v?[0-9]+(?:\.[0-9]+)*))*'
                      r'(?: ?\([0-9]+\))?(?:\.appimage)?',re.I)


def data_home():
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    if not data.is_absolute():
        raise ValueError('XDG_DATA_HOME mutlak yol olmalı.')
    return data


def discover():
    """Find probable installations. The verified updater checks the selected
    file's release marker or published digest again before modifying it."""
    data = data_home()
    dirs = {Path.cwd(), Path.home()/'.local/bin', Path.home()/'Applications',
            data/'fissionfield/application', data/'serpent-studio/application'}
    matches = set()
    for folder in dirs:
        try:
            entries = list(folder.iterdir())
        except FileNotFoundError:
            continue
        for path in entries:
            named = STANDARD.fullmatch(path.name)
            image = path.suffix.lower() == '.appimage'
            if not (named or image):
                continue
            if not path.is_file():
                if named and image:
                    raise ValueError(f'Paket okunamıyor. Dosya yolunu denetleyin. {path}')
                continue
            with path.open('rb') as src:
                header = src.read(20)
                if header[:6]!=b'\x7fELF\x02\x01' or header[8:11]!=b'AI\x02' or header[18:20]!=b'>\0':
                    if named and image:
                        raise ValueError(f'Geçersiz AppImage. Dosyayı denetleyin. {path}')
                    continue
                if named or MARKER.search(src.read(2*1024*1024)):
                    matches.add(path.resolve(strict=True))
    if len(matches)>1:
        paths='\n'.join('  '+repr(str(p)) for p in sorted(matches))
        raise ValueError('Birden fazla kurulum bulundu. Dosyalar değiştirilmedi.\n'+paths+
                         '\nPython satırına güncellenecek dosyanın tam yolunu tırnak içinde ekleyin.')
    return next(iter(matches), None)


def update_existing(path, options):
    path = path.expanduser().absolute()
    if not path.is_file():
        raise ValueError(f'Dosya bulunamadı. {path}')
    print(f'Mevcut uygulama bulundu. {path}',flush=True)
    with tempfile.TemporaryDirectory(prefix='fissionfield-updater-') as folder:
        script = Path(folder)/'update.py'
        fetch(UPDATER_URL,script)
        if sha256(script) != UPDATER_HASH:
            raise ValueError('Güncelleyici doğrulanamadı. Kurulum korundu.')
        return subprocess.run([sys.executable,'-I',str(script),*options,'--',str(path)]).returncode


def fetch(url, target=None):
    request = urllib.request.Request(url, headers={'User-Agent': 'Fissionfield-Installer'})
    with urllib.request.urlopen(request, timeout=120) as response:
        if target is None:
            return response.read()
        with open(target, 'wb') as output:
            shutil.copyfileobj(response, output)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def desktop_string(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('\r', '\\r')


def exec_argument(path):
    value = str(path).replace('%', '%%')
    for char in ('\\', '"', '`', '$'):
        value = value.replace(char, '\\' + char)
    return desktop_string('"' + value + '"')


def atomic_copy(source, destination, *, new_only=False):
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.fissionfield-install-', dir=destination.parent)
    os.close(fd)
    try:
        shutil.copy2(source, name)
        if new_only:
            # Do not overwrite a concurrent installation after discovery.
            os.link(name, destination)
        else:
            os.replace(name, destination)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def validate_bundle(extracted):
    assets = extracted / 'usr/bin/ui/assets'
    manifest = json.loads((assets / 'icons/manifest.json').read_text())
    assert sha256(assets / 'splash_logo.svg') == manifest['source_sha256'], 'Invalid icon source'
    for relative, expected in manifest['files'].items():
        path = Path(relative)
        if path.is_absolute() or '..' in path.parts or path.parts[0] != 'hicolor':
            raise ValueError('Invalid icon path')
        source = assets / 'icons' / path
        if sha256(source) != expected:
            raise ValueError('Invalid icon: ' + relative)
    return assets, manifest


def register(image, extracted, data):
    assets, manifest = validate_bundle(extracted)
    # Replace ALL old icon sizes, not just the desktop entry's preferred PNG.
    for relative in manifest['files']:
        atomic_copy(assets / 'icons' / relative, data / 'icons' / relative)
    rebranded = image.name == APPIMAGE
    desktop_id = 'fissionfield' if rebranded else 'serpentstudio'
    app_name = 'Fissionfield' if rebranded else 'Serpent Studio'
    wm_class = 'fissionfield' if rebranded else 'serpent-studio'
    icon = data / f'icons/hicolor/256x256/apps/{desktop_id}.png'
    entry = data / f'applications/{desktop_id}.desktop'
    if not icon.is_file():
        raise ValueError('Downloaded release has no desktop icon')
    if entry.exists():
        backup = data / 'fissionfield/launcher-backups/before-appimage-install.desktop'
        if not backup.exists():
            atomic_copy(entry, backup)
    content = f'''[Desktop Entry]
Type=Application
Name={app_name}
Comment=Reactor Modelling
Exec={exec_argument(image)} %F
Icon={desktop_string(icon)}
Terminal=false
StartupNotify=true
StartupWMClass={wm_class}
Categories=Science;Physics;Engineering;
MimeType=text/x-serpent;text/plain;
Keywords=Serpent;Monte Carlo;Reactor;Nuclear;
X-Fissionfield-Managed=true
Actions=SafeMode;

[Desktop Action SafeMode]
Name=Open without splash
Name[tr]=Açılış ekranı olmadan aç
Exec={exec_argument(image)} --no-splash %F
Icon={desktop_string(icon)}
'''
    entry.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fissionfield-entry-') as temp:
        staged = Path(temp) / entry.name
        staged.write_text(content)
        if shutil.which('desktop-file-validate'):
            subprocess.run(['desktop-file-validate', str(staged)], check=True)
        atomic_copy(staged, entry)
    entry.chmod(0o644)
    for command in (['update-desktop-database', str(entry.parent)],
                    ['gtk-update-icon-cache', '-f', '-t', str(data / 'icons/hicolor')],
                    ['kbuildsycoca6', '--noincremental'] if shutil.which('kbuildsycoca6') else
                    ['kbuildsycoca5', '--noincremental']):
        if shutil.which(command[0]):
            subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    return entry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target',nargs='?',type=Path,help='Güncellenecek mevcut dosyanın yolu')
    parser.add_argument('--check',action='store_true',help='Kurulum yapmadan denetle')
    method = parser.add_mutually_exclusive_group()
    method.add_argument('--full',action='store_true')
    method.add_argument('--delta-only',action='store_true')
    parser.add_argument('--appimage', type=Path, help='Use a downloaded official AppImage; hash is still verified online')
    parser.add_argument('--version', default='latest')
    args = parser.parse_args(argv)
    if args.version != 'latest' and not re.fullmatch(r'v\d+\.\d+\.\d+\.\d+', args.version):
        parser.error('Invalid version')
    explicit_install = args.appimage is not None or args.version != 'latest'
    options = [flag for flag, enabled in (('--check',args.check),('--full',args.full),('--delta-only',args.delta_only)) if enabled]
    if explicit_install and (args.target or options):
        parser.error('Kurulum ve güncelleme seçenekleri birlikte kullanılamaz.')
    if not explicit_install:
        target = args.target if args.target is not None else discover()
        if target is not None:
            return update_existing(target, options)
        if args.check:
            print('Aranan klasörlerde kurulum bulunamadı. Dosyalar değiştirilmedi.')
            return 0
        if args.delta_only:
            raise ValueError('Delta için mevcut dosyanın yolunu belirtin.')
        print('Aranan klasörlerde kurulum bulunamadı. İlk kurulum yapılıyor.',flush=True)
    return install(args, new_only=not explicit_install)


def install(args, *, new_only):
    endpoint = 'latest' if args.version == 'latest' else 'tags/' + args.version
    release = json.loads(fetch(f'https://api.github.com/repos/{REPO}/releases/{endpoint}'))
    if release['draft'] or release['prerelease']:
        raise ValueError('Expected a published stable release')
    release_assets = {asset['name']: asset for asset in release['assets']}
    asset = release_assets.get(APPIMAGE) or release_assets[LEGACY_APPIMAGE]
    sums = next(a for a in release['assets'] if a['name'] == 'SHA256SUMS.txt')
    expected = None
    for line in fetch(sums['browser_download_url']).decode().splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].lstrip('*') == asset['name']:
            expected = fields[0]
    if not expected or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('Missing release checksum')
    if asset.get('digest') and asset['digest'] != 'sha256:' + expected:
        raise ValueError('Release checksums disagree')
    data = data_home()
    directory = 'fissionfield' if asset['name'] == APPIMAGE else 'serpent-studio'
    image = data / directory / 'application' / asset['name']
    with tempfile.TemporaryDirectory(prefix='fissionfield-appimage-install-') as temp:
        temp = Path(temp)
        source = temp / asset['name']
        print('Preparing ' + release['tag_name'], flush=True)
        if args.appimage:
            shutil.copy2(args.appimage, source)
        else:
            fetch(asset['browser_download_url'], source)
        if source.stat().st_size != asset['size'] or sha256(source) != expected:
            raise ValueError('Downloaded AppImage checksum/size mismatch; installation unchanged')
        source.chmod(0o755)
        subprocess.run([str(source), '--appimage-extract'], cwd=temp, stdout=subprocess.DEVNULL, check=True)
        extracted = temp / 'squashfs-root'
        if (extracted / 'usr/bin/VERSION').read_text().strip() != release['tag_name']:
            raise ValueError('Embedded version mismatch')
        validate_bundle(extracted)
        atomic_copy(source, image, new_only=new_only)
        image.chmod(0o755)
        entry = register(image, extracted, data)
    print('Installed: ' + str(image))
    print('Application menu entry: ' + str(entry))
    print('Projects and settings were preserved.')


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        sys.exit(str(error))
