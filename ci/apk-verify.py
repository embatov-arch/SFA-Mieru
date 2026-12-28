from pathlib import Path
from zipfile import ZipFile
import shutil
apks=list(Path('sing-box-for-android/app/build/outputs/apk/other/release').glob('*.apk'))
assert len(apks)==1,apks
with ZipFile(apks[0]) as z:
    assert z.testzip() is None
    names=z.namelist()
    assert 'AndroidManifest.xml' in names
    abis={n.split('/')[1] for n in names if n.startswith('lib/') and n.endswith('.so')}
    assert abis=={'arm64-v8a'},abis
    assert 'lib/arm64-v8a/libbox.so' in names
    assert b'Zeptun R1 active on ' in z.read('lib/arm64-v8a/libbox.so')
Path('dist').mkdir(exist_ok=True)
dst=Path('dist/SFA-MirzaQUIC-Zeptun-R1-1.15.0-alpha.17-arm64-v8a.apk')
shutil.copy2(apks[0],dst)
print('APK bytes:',dst.stat().st_size)
