from pathlib import Path
from zipfile import ZipFile
import shutil

manifest = dict(line.split('=',1) for line in Path('ci/source-manifest.txt').read_text().splitlines())
revision = manifest['r1'][:8]
source = Path('out/release.apk')
with ZipFile(source) as apk:
    assert apk.testzip() is None
    names = apk.namelist()
    assert 'AndroidManifest.xml' in names
    libraries = [n for n in names if n.startswith('lib/') and n.endswith('.so')]
    assert {n.split('/')[1] for n in libraries} == {'arm64-v8a'}
    assert not any('ngtcp2' in n.lower() or 'mirzaquic' in n.lower() for n in libraries)
    core = apk.read('lib/arm64-v8a/libbox.so')
    assert b'Zeptun R1 active on ' in core and ('shared TCP/UDP '+revision).encode() in core
    for marker in (b'mirzaquic/ngtcp2', b'with_ngtcp2', b'ngtcp2_conn_client_new', b'libngtcp2.so'):
        assert marker not in core, marker
Path('dist').mkdir(exist_ok=True)
dst = Path(f'dist/SFA-Zeptun-R1-{revision}-arm64-v8a.apk')
shutil.copy2(source, dst)
print('APK bytes:', dst.stat().st_size)
