from pathlib import Path
root=Path('sing-box-for-android')
p=root/'app/build.gradle.kts'
s=p.read_text()
old='applicationId = "io.nekohasekai.sfa"'
assert s.count(old)==1
s=s.replace(old,'applicationId = "io.nekohasekai.sfa.quicv2.release"',1)
old='include("armeabi-v7a", "arm64-v8a", "x86", "x86_64")'
assert s.count(old)==1
s=s.replace(old,'include("arm64-v8a")',1)
assert s.count('isUniversalApk = true')==1
s=s.replace('isUniversalApk = true','isUniversalApk = false',1)
assert 'isMinifyEnabled = true' in s and 'useLegacyPackaging = true' in s
p.write_text(s)
p=root/'version.properties'
s=p.read_text()
old='VERSION_NAME=1.15.0-alpha.17'
assert s.count(old)==1
assert s.count('VERSION_CODE=755')==1
s=s.replace('VERSION_CODE=755','VERSION_CODE=756',1)
p.write_text(s.replace(old,old+'-mirzaquic-zeptun-r1',1))
