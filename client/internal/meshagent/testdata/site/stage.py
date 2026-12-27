# stage.py|client/internal/meshagent/testdata/site/stage.py|rev 5.0.0
"""Copy the installed Debian browser and its runtime libraries into fresh media."""
from pathlib import Path
import re
import shutil
import subprocess
import sys

out = Path(sys.argv[1])
out.mkdir(mode=0o700)
lib = Path('/usr/lib/x86_64-linux-gnu')
copied = set()


def stage(src):
    if src in copied:
        return
    copied.add(src)
    dst = out / src.relative_to('/')
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        for child in src.iterdir():
            stage(child)
        return
    shutil.copy(src, dst)
    with src.open('rb') as file:
        if file.read(4) != b'\x7fELF':
            return
    elf = subprocess.check_output(['readelf', '-d', src], text=True)
    for name in re.findall(r'\(NEEDED\).*?\[(.*?)\]', elf):
        stage(lib / ('libproxy' if name == 'libpxbackend-1.0.so' else '.') / name)


for path in ('bin/xauth', 'bin/xkbcomp', 'lib/xorg/Xorg', 'lib/xorg/modules', 'share/X11/xkb',
             'bin/bwrap', 'bin/xdg-dbus-proxy', 'bin/dbus-run-session', 'bin/dbus-daemon',
             'share/glib-2.0/schemas', 'share/fonts/truetype/dejavu/DejaVuSans.ttf',
             'share/fonts/truetype/dejavu/DejaVuSansMono.ttf', 'share/fontconfig/conf.avail',
             'share/dbus-1/session.conf', 'bin/ssh', 'sbin/sshd', 'lib/openssh/sshd-session'):
    stage(Path('/usr') / path)
stage(Path('/etc/fonts'))
for name in ('libwebkit2gtk-4.1.so.0', 'webkit2gtk-4.1', 'gio/modules', 'gdk-pixbuf-2.0',
             'libgtk-3.so.0', 'libEGL.so.1', 'libgbm.so.1'):
    stage(lib / name)
