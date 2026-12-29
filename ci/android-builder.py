from pathlib import Path

# Use the upstream SDK 24 tags, including Naive and standard QUIC.
# The APK uses only libbox.aar, so skip the separate SDK 21 build.
p = Path('sing-box/cmd/internal/build_libbox/main.go')
s = p.read_text()
assert '"with_quic"' in s and '"with_naive_outbound"' in s
assert 'with_ngtcp2' not in s
start = s.index('\n\t// Build legacy variant (SDK 21, no naive outbound)')
end = s.index('\n}\n\nfunc buildApple()', start)
p.write_text(s[:start] + s[end:])
