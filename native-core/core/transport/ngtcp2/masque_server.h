/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 mp0rta and mqvpn contributors.
 * Extracted from mqvpn_server.c.
 */
#ifndef MIRZA_MASQUE_SERVER_H
#define MIRZA_MASQUE_SERVER_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "../../../third_party/mqvpn/addr_pool.h"
#include "../../../third_party/mqvpn/auth.h"
#include "masque_wire.h"

static size_t
svr_put_assigned_addr(uint8_t *p, uint8_t ip_ver, const void *addr, uint8_t prefix)
{
    const size_t alen = ip_ver == 4 ? 4 : 16;
    p[0] = 0x00; /* request_id=0 */
    p[1] = ip_ver;
    memcpy(p + 2, addr, alen);
    p[2 + alen] = prefix;
    return alen + 3;
}

static size_t
svr_put_route_all(uint8_t *p, uint8_t ip_ver)
{
    const size_t alen = ip_ver == 4 ? 4 : 16;
    p[0] = ip_ver;
    memset(p + 1, 0x00, alen);
    memset(p + 1 + alen, 0xFF, alen);
    p[1 + 2 * alen] = 0;
    return 2 * alen + 2;
}

#endif
