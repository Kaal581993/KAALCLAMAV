/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_firewall.h"
#include "kaalclam.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

const char *kaal_fw_backend_name(kaal_fw_backend_t backend) {
    switch (backend) {
    case KAAL_FW_NFTABLES:
        return "nftables";
    case KAAL_FW_IPTABLES:
        return "iptables";
    case KAAL_FW_PF:
        return "pf";
    case KAAL_FW_NETSH:
        return "netsh";
    default:
        return "unknown";
    }
}

void kaal_fw_policy_default(kaal_fw_policy_t *policy) {
    if (!policy)
        return;
    memset(policy, 0, sizeof(*policy));
#if defined(_WIN32)
    policy->backend = KAAL_FW_NETSH;
#elif defined(__APPLE__)
    policy->backend = KAAL_FW_PF;
#else
    policy->backend = KAAL_FW_NFTABLES;
#endif
    policy->allow_ssh = true;
    policy->allow_dns_egress = true;
    policy->allow_http_https_egress = true;
    policy->default_drop_inbound = true;
    policy->default_drop_outbound = false;
}

#ifndef KAAL_HAVE_RUST_BRIDGE
bool kaal_fw_validate_ip_or_cidr(const char *ip) {
    if (!ip || !*ip || strlen(ip) > 63)
        return false;
    bool has_slash = false;
    for (const char *p = ip; *p; ++p) {
        if (*p == '/') {
            if (has_slash)
                return false;
            has_slash = true;
        } else if (!isxdigit((unsigned char)*p) && *p != '.' && *p != ':') {
            return false;
        }
    }
    return true;
}
#endif

bool kaal_fw_policy_add_blocked_ip(kaal_fw_policy_t *policy, const char *ip_or_cidr) {
    if (!policy || policy->blocked_ip_count >= KAAL_FW_MAX_ENTRIES)
        return false;
    if (!kaal_fw_validate_ip_or_cidr(ip_or_cidr))
        return false;
    snprintf(policy->blocked_ips[policy->blocked_ip_count++], 64, "%s", ip_or_cidr);
    return true;
}

bool kaal_fw_policy_add_isolated_uid(kaal_fw_policy_t *policy, uint32_t uid) {
    if (!policy || uid == 0 || policy->isolated_uid_count >= KAAL_FW_MAX_ENTRIES)
        return false;
    policy->isolated_uids[policy->isolated_uid_count++] = uid;
    return true;
}

static size_t append_fmt(char *out, size_t out_sz, size_t pos, const char *line) {
    if (pos + 1 >= out_sz)
        return pos;
    int n = snprintf(out + pos, out_sz - pos, "%s", line);
    if (n <= 0)
        return pos;
    size_t adv = (size_t)n;
    return adv < (out_sz - pos) ? pos + adv : out_sz - 1;
}

bool kaal_fw_render(const kaal_fw_policy_t *policy, char *out, size_t out_sz) {
    if (!policy || !out || out_sz < 256)
        return false;
    out[0] = '\0';
    size_t pos = 0;
    char tmp[256];

    if (policy->backend == KAAL_FW_NFTABLES) {
        pos = append_fmt(out, out_sz, pos,
                         "# KAALCLAMAV atomic nftables ruleset (isolated table: inet kaalclamav)\n"
                         "table inet kaalclamav\n"
                         "delete table inet kaalclamav\n"
                         "table inet kaalclamav {\n"
                         "  chain input {\n");
        pos = append_fmt(out, out_sz, pos,
                         policy->default_drop_inbound
                             ? "    type filter hook input priority 0; policy drop;\n"
                             : "    type filter hook input priority 0; policy accept;\n");
        pos = append_fmt(out, out_sz, pos,
                         "    iifname \"lo\" accept\n"
                         "    ct state established,related accept\n"
                         "    ct state invalid drop\n");
        if (policy->allow_ssh)
            pos = append_fmt(out, out_sz, pos, "    tcp dport 22 ct state new accept\n");
        for (size_t i = 0; i < policy->blocked_ip_count; ++i) {
            if (!kaal_fw_validate_ip_or_cidr(policy->blocked_ips[i]))
                return false;
            snprintf(tmp, sizeof(tmp),
                     strchr(policy->blocked_ips[i], ':') ? "    ip6 saddr %s drop\n"
                                                         : "    ip saddr %s drop\n",
                     policy->blocked_ips[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        pos = append_fmt(out, out_sz, pos, "  }\n  chain output {\n");
        pos = append_fmt(out, out_sz, pos,
                         policy->default_drop_outbound
                             ? "    type filter hook output priority 0; policy drop;\n"
                             : "    type filter hook output priority 0; policy accept;\n");
        pos = append_fmt(out, out_sz, pos,
                         "    oifname \"lo\" accept\n"
                         "    ct state established,related accept\n");
        for (size_t i = 0; i < policy->isolated_uid_count; ++i) {
            snprintf(tmp, sizeof(tmp), "    meta skuid %u drop\n", policy->isolated_uids[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        for (size_t i = 0; i < policy->blocked_ip_count; ++i) {
            snprintf(tmp, sizeof(tmp),
                     strchr(policy->blocked_ips[i], ':') ? "    ip6 daddr %s drop\n"
                                                         : "    ip daddr %s drop\n",
                     policy->blocked_ips[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        if (policy->default_drop_outbound) {
            if (policy->allow_dns_egress)
                pos = append_fmt(out, out_sz, pos, "    udp dport 53 accept\n    tcp dport 53 accept\n");
            if (policy->allow_http_https_egress)
                pos = append_fmt(out, out_sz, pos,
                                 "    tcp dport { 80, 443 } accept\n");
        }
        pos = append_fmt(out, out_sz, pos, "  }\n}\n");
        return true;
    }

    if (policy->backend == KAAL_FW_IPTABLES) {
        pos = append_fmt(out, out_sz, pos,
                         "# KAALCLAMAV iptables ruleset\n"
                         "iptables -N KAALCLAMAV_OUT 2>/dev/null || iptables -F KAALCLAMAV_OUT\n"
                         "iptables -A KAALCLAMAV_OUT -o lo -j ACCEPT\n"
                         "iptables -A KAALCLAMAV_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n");
        for (size_t i = 0; i < policy->isolated_uid_count; ++i) {
            snprintf(tmp, sizeof(tmp),
                     "iptables -A KAALCLAMAV_OUT -m owner --uid-owner %u -j DROP\n",
                     policy->isolated_uids[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        for (size_t i = 0; i < policy->blocked_ip_count; ++i) {
            if (!kaal_fw_validate_ip_or_cidr(policy->blocked_ips[i]))
                return false;
            if (!strchr(policy->blocked_ips[i], ':')) {
                snprintf(tmp, sizeof(tmp), "iptables -A KAALCLAMAV_OUT -d %s -j DROP\n",
                         policy->blocked_ips[i]);
                pos = append_fmt(out, out_sz, pos, tmp);
            }
        }
        if (policy->default_drop_outbound) {
            if (policy->allow_dns_egress)
                pos = append_fmt(out, out_sz, pos,
                                 "iptables -A KAALCLAMAV_OUT -p udp --dport 53 -j ACCEPT\n"
                                 "iptables -A KAALCLAMAV_OUT -p tcp --dport 53 -j ACCEPT\n");
            if (policy->allow_http_https_egress)
                pos = append_fmt(out, out_sz, pos,
                                 "iptables -A KAALCLAMAV_OUT -p tcp --dport 443 -j ACCEPT\n");
            pos = append_fmt(out, out_sz, pos, "iptables -A KAALCLAMAV_OUT -j DROP\n");
        }
        pos = append_fmt(out, out_sz, pos, "iptables -C OUTPUT -j KAALCLAMAV_OUT 2>/dev/null || iptables -I OUTPUT 1 -j KAALCLAMAV_OUT\n");
        return true;
    }

    if (policy->backend == KAAL_FW_PF) {
        pos = append_fmt(out, out_sz, pos,
                         "# KAALCLAMAV macOS pf anchor (com.kaalclamav)\n"
                         "pass quick on lo0 all\n");
        if (policy->allow_ssh)
            pos = append_fmt(out, out_sz, pos, "pass in proto tcp to any port 22 keep state\n");
        for (size_t i = 0; i < policy->blocked_ip_count; ++i) {
            if (!kaal_fw_validate_ip_or_cidr(policy->blocked_ips[i]))
                return false;
            snprintf(tmp, sizeof(tmp), "block drop out quick to %s\n", policy->blocked_ips[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        for (size_t i = 0; i < policy->isolated_uid_count; ++i) {
            snprintf(tmp, sizeof(tmp), "block drop out quick user %u\n", policy->isolated_uids[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        if (policy->default_drop_inbound)
            pos = append_fmt(out, out_sz, pos, "block drop in all\n");
        return true;
    }

    if (policy->backend == KAAL_FW_NETSH) {
        pos = append_fmt(out, out_sz, pos,
                         "# KAALCLAMAV Windows Defender Firewall (netsh advfirewall)\n");
        if (policy->default_drop_inbound)
            pos = append_fmt(out, out_sz, pos,
                             "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound\n");
        for (size_t i = 0; i < policy->blocked_ip_count; ++i) {
            if (!kaal_fw_validate_ip_or_cidr(policy->blocked_ips[i]))
                return false;
            snprintf(tmp, sizeof(tmp),
                     "netsh advfirewall firewall add rule name=\"KAALCLAMAV_BLOCK_%zu\" dir=out "
                     "action=block remoteip=%s\n",
                     i + 1, policy->blocked_ips[i]);
            pos = append_fmt(out, out_sz, pos, tmp);
        }
        return true;
    }
    return false;
}

bool kaal_fw_apply(const kaal_fw_policy_t *policy, char *err, size_t err_sz) {
#if defined(__linux__)
    if (!policy || policy->backend != KAAL_FW_NFTABLES) {
        if (err && err_sz)
            snprintf(err, err_sz, "Direct apply currently executes atomic nftables only; use "
                                  "--firewall-print for manual review on other backends.");
        return false;
    }
    if (geteuid() != 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Applying firewall rules requires root/CAP_NET_ADMIN.");
        return false;
    }
    char rules[8192];
    if (!kaal_fw_render(policy, rules, sizeof(rules))) {
        if (err && err_sz)
            snprintf(err, err_sz, "Firewall policy validation failed.");
        return false;
    }
    char tmp_path[] = "/tmp/kaal-nft-XXXXXX";
    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Cannot create temp rules file.");
        return false;
    }
    bool ok = kc_write_all(fd, rules, strlen(rules));
    close(fd);
    if (!ok) {
        unlink(tmp_path);
        return false;
    }
    char *argv[] = {"/usr/bin/nft", "-f", tmp_path, NULL};
    int rc = kc_run_child("/usr/bin/nft", argv, -1, 15, 0, 0);
    unlink(tmp_path);
    if (rc != 0 && err && err_sz)
        snprintf(err, err_sz, "nft -f failed with exit_status=%d", rc);
    return rc == 0;
#else
    (void)policy;
    if (err && err_sz)
        snprintf(err, err_sz, "Direct apply not enabled on this OS; review rendered policy via "
                              "--firewall-print.");
    return false;
#endif
}

bool kaal_fw_rollback(kaal_fw_backend_t backend, char *err, size_t err_sz) {
#if defined(__linux__)
    if (backend != KAAL_FW_NFTABLES || geteuid() != 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Rollback requires root/CAP_NET_ADMIN and nftables backend.");
        return false;
    }
    char *argv[] = {"/usr/bin/nft", "delete", "table", "inet", "kaalclamav", NULL};
    int rc = kc_run_child("/usr/bin/nft", argv, -1, 15, 0, 0);
    if (rc != 0 && err && err_sz)
        snprintf(err, err_sz, "nft delete table failed with exit_status=%d", rc);
    return rc == 0;
#else
    (void)backend;
    if (err && err_sz)
        snprintf(err, err_sz, "Rollback not enabled on this OS.");
    return false;
#endif
}
