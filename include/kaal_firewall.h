/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_FIREWALL_H
#define KAAL_FIREWALL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KAAL_FW_NFTABLES = 0,
    KAAL_FW_IPTABLES = 1,
    KAAL_FW_PF = 2,
    KAAL_FW_NETSH = 3
} kaal_fw_backend_t;

#define KAAL_FW_MAX_ENTRIES 32

typedef struct {
    kaal_fw_backend_t backend;
    bool allow_ssh;
    bool allow_dns_egress;
    bool allow_http_https_egress;
    bool default_drop_inbound;
    bool default_drop_outbound;
    char blocked_ips[KAAL_FW_MAX_ENTRIES][64];
    size_t blocked_ip_count;
    uint32_t isolated_uids[KAAL_FW_MAX_ENTRIES];
    size_t isolated_uid_count;
} kaal_fw_policy_t;

void kaal_fw_policy_default(kaal_fw_policy_t *policy);
bool kaal_fw_validate_ip_or_cidr(const char *ip);
bool kaal_fw_policy_add_blocked_ip(kaal_fw_policy_t *policy, const char *ip_or_cidr);
bool kaal_fw_policy_add_isolated_uid(kaal_fw_policy_t *policy, uint32_t uid);
bool kaal_fw_render(const kaal_fw_policy_t *policy, char *out, size_t out_sz);
bool kaal_fw_apply(const kaal_fw_policy_t *policy, char *err, size_t err_sz);
bool kaal_fw_rollback(kaal_fw_backend_t backend, char *err, size_t err_sz);
const char *kaal_fw_backend_name(kaal_fw_backend_t backend);

#ifdef __cplusplus
}
#endif
#endif
