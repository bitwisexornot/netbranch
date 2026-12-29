#!/usr/bin/python3 -I
# packages.py|tools/pki/nb-cert/packages.py|rev 1.0.0
"""Import or check immutable Debian packages for one or more offline roles."""
import argparse
import concurrent.futures
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import tempfile

LOCK=Path(__file__).resolve().with_name('debian-amd64.lock')
ROLES={'build','operator','portal','peer'}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def select(roles):
    chosen={}
    for line in LOCK.read_text(encoding='ascii').splitlines():
        if line.startswith('#'):
            continue
        name,version,arch,groups,size,sha,path=line.split()
        owners=set(groups.split(','))
        require(owners <= ROLES and re.fullmatch(r'[a-z0-9+.-]+',name)
                and arch in ('all','amd64') and re.fullmatch(r'[a-f0-9]{64}',sha)
                and re.fullmatch(r'debian(?:/pool/main/|-security/pool/updates/main/)[A-Za-z0-9+/_.~-]+\.deb',path)
                and '..' not in path and 0 < int(size) < 128*1024*1024,
                f'invalid package lock record for {name}')
        if not owners & roles:
            continue
        filename=Path(path).name
        require(filename not in chosen and filename.startswith(name+'_'), 'duplicate package or path')
        chosen[filename]=(name,version,arch,int(size),sha,path)
    require(chosen,'empty package selection')
    return chosen

def check(file,record):
    name,version,arch,size,sha,_=record
    st=file.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size==size, f'{name} size or file type mismatch')
    with file.open('rb') as f:
        require(hashlib.file_digest(f,'sha256').hexdigest()==sha, f'{name} digest mismatch')
    # Run the Debian parser only after the file matches its checked-in pin.
    metadata=sp.check_output(['/usr/bin/dpkg-deb','--field',file,'Package','Version','Architecture'],
                             text=True,env={})
    fields=dict(line.split(': ',1) for line in metadata.splitlines())
    require(fields==dict(Package=name,Version=version,Architecture=arch),f'{name} metadata mismatch')

def stage(dest,item):
    filename,record=item
    file=dest/filename
    if file.exists() or file.is_symlink():
        check(file,record)
        return
    with tempfile.TemporaryDirectory(dir=dest) as temp:
        candidate=Path(temp)/filename
        sp.run(['/usr/bin/curl','--disable','--proto','=https','--proto-redir','=https','--fail',
                '--location','--silent','--show-error','--retry','2','--max-time','150',
                '--max-filesize',str(record[3]),'--output',candidate,
                'https://deb.debian.org/'+record[5]],check=True)
        check(candidate,record)
        os.link(candidate,file)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('fetch','check','plan'))
    p.add_argument('directory',type=Path)
    p.add_argument('--role',action='append',choices=sorted(ROLES))
    a=p.parse_args()
    chosen=select(set(a.role or ROLES))
    d=a.directory.absolute()
    if a.action=='fetch':
        d.mkdir(mode=0o755,exist_ok=True)
    require(d.is_dir() and d.resolve()==d and not d.stat().st_mode & 0o022,
            'use a dedicated directory with no symbolic links or group/other write access')
    if a.action=='fetch':
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda item:stage(d,item),chosen.items()))
    require(set(f.name for f in d.iterdir())==set(chosen),'missing or unexpected files for requested roles')
    for filename,record in chosen.items():
        check(d/filename,record)
    print(f'PASS {len(chosen)} Debian package digests, lengths and binary metadata',flush=True)
    if a.action=='plan':
        sp.run(['/usr/bin/apt-get','--simulate','--no-download','--no-remove','--no-install-recommends',
                'install',*(d/f for f in chosen)],check=True)

if __name__=='__main__':
    try:
        main()
    except (ValueError,OSError,sp.SubprocessError) as error:
        sys.exit(f'package stage refused: {error}')
