from pathlib import Path
p=Path('sing-box/cmd/internal/build_libbox/main.go')
s=p.read_text()
old='"with_quic", "with_wireguard"'
assert s.count(old)==1
s=s.replace(old,'"with_quic", "with_ngtcp2", "with_zeptun", "with_zeptun_native"')
marker='\n\t// Build legacy variant (SDK 21, no naive outbound)'
assert s.count(marker)==1
start=s.index(marker)
end=s.index('\n}\n\nfunc buildApple()',start)
p.write_text(s[:start]+s[end:])
