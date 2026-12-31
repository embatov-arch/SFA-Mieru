"""Plan the Android dependency graph from pinned inputs and the full push."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

pins = dict(line.split('=', 1) for line in Path('ci/source-manifest.txt').read_text().splitlines())

def emit(name, value):
    if isinstance(value, bool):
        value = str(value).lower()
    print(f'{name}={value}')

def key(name, values, files):
    h = hashlib.sha256()
    for value in values:
        h.update(str(value).encode() + b'\0')
    for f in files:
        h.update(str(f).encode() + b'\0')
        h.update(hashlib.sha256(Path(f).read_bytes()).digest())
    return f'sfa-{name}-{h.hexdigest()}'

if sys.argv[1] == 'plan':
    for name, value in pins.items():
        emit(name.replace('-', ''), value)
    emit('short', pins['r1'][:8])
    mode = os.getenv('MODE', 'push')
    # A change to the AAR verifier needs no APK or signing credentials.
    only_aar = mode == 'aar'
    force_aar = mode in ('aar', 'all')
    if mode == 'push':
        result = subprocess.run(['git', 'diff', '--name-only', '--no-renames',
                                 os.getenv('BEFORE', ''), 'HEAD', '--'], capture_output=True, text=True)
        changed = set(result.stdout.splitlines())
        if result.returncode:
            force_aar = True
        else:
            changed = {s for s in changed if s.startswith(('ci/', 'modules/', '.github/workflows/'))}
            only_aar = changed == {'ci/verify-aar.sh'}
            force_aar = 'ci/verify-aar.sh' in changed
    emit('apk_needed', not only_aar)
    emit('force_aar', force_aar)
elif sys.argv[1] == 'keys':
    rev = subprocess.check_output(['git', '-C', 'r1', 'rev-parse', 'HEAD'], text=True).strip()
    if rev != pins['r1']:
        raise SystemExit('R1 checkout mismatch')
    native = key('native', [pins[k] for k in ('zeptun','zig','ndk','abi')],
                 ['r1/r1.patch','ci/android-native.sh'])
    aar = key('aar', [native, pins['sing-box'], pins['go'], pins['java'], pins['sdk'], rev[:8]],
              ['ci/android-builder.py','ci/zeptun-android.sh','ci/r1-android.patch',
               'r1/core.patch','r1/dns.patch','r1/selection.go','r1/inbound.go',
               'r1/router.go','r1/exchange.go','r1/stream.go','r1/batch.go',
               'r1/mmsg.go','r1/bind.c','r1/r1udp.go', *sorted(Path('r1/packetpath').glob('*')), *sorted(Path('modules/zeptun').glob('*.go'))])
    apk = key('apk', [aar, pins['sfa'], pins['version_code'], os.getenv('CERT','')],
              ['ci/android-app.py','ci/package.sh'])
    emit('native', native)
    emit('aar', aar)
    emit('apk', apk)
else:
    raise SystemExit('expected plan or keys')
