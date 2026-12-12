#!/usr/bin/env python3
# The pinned BoringSSL source already implements a null function-pointer
# fallback on platforms without weak symbols. Use that fallback for these
# three optional process-wide hooks only; ordinary OPENSSL_malloc/free stay.
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
pairs = [
    ('WEAK_SYMBOL_FUNC(void *, OPENSSL_memory_alloc, (size_t size))',
     'static void *(*const OPENSSL_memory_alloc)(size_t size) = nullptr;'),
    ('WEAK_SYMBOL_FUNC(void, OPENSSL_memory_free, (void *ptr))',
     'static void (*const OPENSSL_memory_free)(void *ptr) = nullptr;'),
    ('WEAK_SYMBOL_FUNC(size_t, OPENSSL_memory_get_size, (void *ptr))',
     'static size_t (*const OPENSSL_memory_get_size)(void *ptr) = nullptr;'),
]
for old, new in pairs:
    if s.count(old) == 1:
        s = s.replace(old, new, 1)
    elif s.count(old) == 0 and s.count(new) == 1:
        pass
    else:
        raise SystemExit('Unexpected BoringSSL allocator source: ' + old)
p.write_text(s)
print('BORINGSSL_PRIVATE_ALLOCATOR=OK')
