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
p.write_text(s.replace(old,old+'-mirzaquic-v1',1))

# Disable retired Bridge and legacy AutoRedirect services.
p = root/'app/src/main/java/io/nekohasekai/sfa/bg/RootServer.kt'
s = p.read_text()

start = s.index('            val options = BridgeOptions()')
end = s.index('        // Binder only marshals', start)

s = s[:start] + '''            throw IllegalStateException("Bridge is disabled")
        }

''' + s[end:]

start = s.index('            val session = Libbox.newAutoRedirectService(')
end = s.index('        override fun lookupSFTPServer()', start)

s = s[:start] + '''            throw IllegalStateException("Legacy AutoRedirect is disabled")
        }

''' + s[end:]

assert 'Libbox.newBridgeService(' not in s
assert 'Libbox.newAutoRedirectService(' not in s

p.write_text(s)
print("ANDROID_LEGACY_SERVICES_DISABLED=OK")
