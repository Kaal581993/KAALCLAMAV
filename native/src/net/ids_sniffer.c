/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_ids.h"
#include "kaal_quarantine.h"
#include "kaal_ransomware.h"
#include "kaalclam.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/socket.h>
#endif

#define IDS_SCAN_SLOTS 256
#define IDS_SCAN_PORTS_TRACKED 16
#define IDS_SCAN_WINDOW_MS 10000ULL
#define IDS_SCAN_THRESHOLD 12U

#define IDS_ARP_SLOTS 256
#define IDS_ARP_WINDOW_MS 60000ULL

#define IDS_MAX_DNS_JUMPS 8
#define IDS_MAX_EXT_HOPS 4
#define IDS_MAX_PCAP_SNAPLEN 65535U

typedef struct {
    char src_ip[64];
    uint64_t window_start_ms;
    uint16_t ports[IDS_SCAN_PORTS_TRACKED];
    size_t port_count;
    bool alerted;
} ids_scan_slot_t;

typedef struct {
    uint8_t ip[4];
    uint8_t mac[6];
    uint64_t last_ms;
    bool used;
} ids_arp_slot_t;

struct kaal_ids_ctx {
    struct kc_context *ctx;
    const kaal_ioc_store_t *iocs;
    ids_scan_slot_t scans[IDS_SCAN_SLOTS];
    size_t scan_evict;
    ids_arp_slot_t arps[IDS_ARP_SLOTS];
    size_t arp_evict;
};

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static bool contains_ci_slice(const uint8_t *hay, size_t hlen, const char *needle) {
    if (!hay || !needle || !*needle)
        return false;
    size_t nlen = strlen(needle);
    if (nlen > hlen)
        return false;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        size_t j = 0;
        while (j < nlen && tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j]))
            ++j;
        if (j == nlen)
            return true;
    }
    return false;
}

const char *kaal_ids_alert_name(kaal_ids_alert_t kind) {
    switch (kind) {
    case KAAL_IDS_NONE:
        return "none";
    case KAAL_IDS_MALFORMED_FRAME:
        return "malformed_frame";
    case KAAL_IDS_SYN_SCAN:
        return "syn_scan";
    case KAAL_IDS_ARP_SPOOF:
        return "arp_spoof";
    case KAAL_IDS_DNS_TUNNEL:
        return "dns_tunnel";
    case KAAL_IDS_CRED_LEAK:
        return "cred_leak";
    case KAAL_IDS_SHELL_PAYLOAD:
        return "shell_payload";
    case KAAL_IDS_IOC_MATCH:
        return "ioc_match";
    case KAAL_IDS_PROMISC_SNIFFER:
        return "promisc_sniffer";
    case KAAL_IDS_ROOTKIT_INDICATOR:
        return "rootkit_indicator";
    default:
        return "unknown";
    }
}

kaal_ids_ctx_t *kaal_ids_create(struct kc_context *ctx, const kaal_ioc_store_t *iocs) {
    kaal_ids_ctx_t *ids = calloc(1, sizeof(*ids));
    if (!ids)
        return NULL;
    ids->ctx = ctx;
    ids->iocs = iocs;
    return ids;
}

void kaal_ids_destroy(kaal_ids_ctx_t *ids) {
    free(ids);
}

double kaal_ids_entropy(const uint8_t *buf, size_t len) {
    if (!buf || len == 0)
        return 0.0;
    return kaal_shannon_entropy(buf, len);
}

static void record_finding(kaal_ids_ctx_t *ids, kaal_ids_alert_t kind, bool is_alert,
                           const char *code, const char *subject, const char *detail,
                           kaal_ids_finding_t *out) {
    if (out) {
        memset(out, 0, sizeof(*out));
        out->kind = kind;
        out->is_alert = is_alert;
        snprintf(out->code, sizeof(out->code), "%s", code ? code : "");
        snprintf(out->subject, sizeof(out->subject), "%s", subject ? subject : "");
        snprintf(out->detail, sizeof(out->detail), "%s", detail ? detail : "");
    }
    if (ids && ids->ctx) {
        kc_emit(ids->ctx, is_alert ? KC_ALERT : KC_REVIEW, code ? code : "ids.event",
                subject ? subject : "net", "%s", detail ? detail : "");
    }
}

/* Strictly bounded DNS qname decoder with compression-pointer loop protection. */
static bool decode_dns_qname(const uint8_t *dns, size_t dns_len, size_t start_off, char *out,
                             size_t out_sz, size_t *out_max_label) {
    if (!dns || dns_len < 12 || start_off >= dns_len || !out || out_sz < 2)
        return false;
    size_t off = start_off;
    size_t pos = 0;
    size_t max_lbl = 0;
    unsigned jumps = 0;
    unsigned labels = 0;

    while (off < dns_len) {
        uint8_t b = dns[off];
        if (b == 0)
            break;
        if ((b & 0xC0U) == 0xC0U) {
            if (off + 1 >= dns_len)
                return false;
            if (++jumps > IDS_MAX_DNS_JUMPS)
                return false;
            size_t ptr = (((size_t)(b & 0x3FU)) << 8) | (size_t)dns[off + 1];
            if (ptr >= dns_len || ptr == off)
                return false;
            off = ptr;
            continue;
        }
        if ((b & 0xC0U) != 0)
            return false; /* reserved label bits */
        size_t llen = (size_t)b;
        if (llen > 63 || off + 1 + llen > dns_len)
            return false;
        if (++labels > 128)
            return false;
        if (llen > max_lbl)
            max_lbl = llen;
        if (pos > 0) {
            if (pos + 1 >= out_sz)
                return false;
            out[pos++] = '.';
        }
        if (pos + llen >= out_sz)
            return false;
        for (size_t i = 0; i < llen; ++i) {
            uint8_t ch = dns[off + 1 + i];
            out[pos++] = (ch >= 0x20 && ch <= 0x7E) ? (char)ch : '?';
        }
        off += 1 + llen;
    }
    out[pos] = '\0';
    if (out_max_label)
        *out_max_label = max_lbl;
    return pos > 0;
}

/* Strictly bounded TLS ClientHello SNI extractor (never decrypts traffic). */
static bool extract_tls_sni(const uint8_t *p, size_t len, char *out, size_t out_sz) {
    if (!p || len < 43 || !out || out_sz < 2)
        return false;
    if (p[0] != 0x16) /* Handshake */
        return false;
    size_t rec_len = (size_t)be16(p + 3);
    if (rec_len > len - 5)
        rec_len = len - 5;
    if (rec_len < 38)
        return false;
    const uint8_t *hs = p + 5;
    if (hs[0] != 0x01) /* ClientHello */
        return false;
    size_t hs_len = ((size_t)hs[1] << 16) | ((size_t)hs[2] << 8) | (size_t)hs[3];
    if (hs_len + 4 > rec_len)
        hs_len = rec_len - 4;
    size_t off = 4 + 2 + 32; /* hdr + version + random */
    if (off >= 4 + hs_len)
        return false;
    size_t sid_len = hs[off];
    off += 1 + sid_len;
    if (off + 2 > 4 + hs_len)
        return false;
    size_t cs_len = be16(hs + off);
    off += 2 + cs_len;
    if (off + 1 > 4 + hs_len)
        return false;
    size_t comp_len = hs[off];
    off += 1 + comp_len;
    if (off + 2 > 4 + hs_len)
        return false;
    size_t ext_total = be16(hs + off);
    off += 2;
    if (off + ext_total > 4 + hs_len)
        ext_total = (4 + hs_len > off) ? (4 + hs_len - off) : 0;
    size_t ext_end = off + ext_total;
    while (off + 4 <= ext_end) {
        uint16_t etype = be16(hs + off);
        size_t elen = be16(hs + off + 2);
        off += 4;
        if (off + elen > ext_end)
            break;
        if (etype == 0x0000 && elen >= 5) { /* server_name */
            size_t list_len = be16(hs + off);
            size_t spos = off + 2;
            size_t send = (spos + list_len <= off + elen) ? spos + list_len : off + elen;
            while (spos + 3 <= send) {
                uint8_t ntype = hs[spos];
                size_t nlen = be16(hs + spos + 1);
                spos += 3;
                if (spos + nlen > send)
                    break;
                if (ntype == 0x00 && nlen > 0 && nlen < out_sz) {
                    for (size_t i = 0; i < nlen; ++i) {
                        uint8_t c = hs[spos + i];
                        out[i] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
                    }
                    out[nlen] = '\0';
                    return true;
                }
                spos += nlen;
            }
        }
        off += elen;
    }
    return false;
}

static bool extract_http_host(const uint8_t *p, size_t len, char *out, size_t out_sz) {
    if (!p || len < 10 || !out || out_sz < 2)
        return false;
    if (!(contains_ci_slice(p, len > 16 ? 16 : len, "GET ") ||
          contains_ci_slice(p, len > 16 ? 16 : len, "POST ") ||
          contains_ci_slice(p, len > 16 ? 16 : len, "PUT ") ||
          contains_ci_slice(p, len > 16 ? 16 : len, "HEAD ")))
        return false;
    for (size_t i = 0; i + 6 < len; ++i) {
        if ((i == 0 || p[i - 1] == '\n') && tolower(p[i]) == 'h' && tolower(p[i + 1]) == 'o' &&
            tolower(p[i + 2]) == 's' && tolower(p[i + 3]) == 't' && p[i + 4] == ':') {
            size_t s = i + 5;
            while (s < len && (p[s] == ' ' || p[s] == '\t'))
                ++s;
            size_t k = 0;
            while (s + k < len && p[s + k] != '\r' && p[s + k] != '\n' && k + 1 < out_sz) {
                uint8_t c = p[s + k];
                out[k] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
                ++k;
            }
            out[k] = '\0';
            return k > 0;
        }
    }
    return false;
}

static void format_ipv4(const uint8_t *p, char out[64]) {
    snprintf(out, 64, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
}

static void format_ipv6(const uint8_t *p, char out[64]) {
    snprintf(out, 64, "%x:%x:%x:%x:%x:%x:%x:%x", be16(p), be16(p + 2), be16(p + 4), be16(p + 6),
             be16(p + 8), be16(p + 10), be16(p + 12), be16(p + 14));
}

bool kaal_ids_parse_frame(const uint8_t *frame, size_t len, kaal_ids_frame_info_t *out) {
    if (!frame || !out)
        return false;
    memset(out, 0, sizeof(*out));
    if (len < 14)
        return false;

    size_t off = 12;
    uint16_t etype = be16(frame + off);
    off += 2;
    /* Support up to 2 stacked 802.1Q / QinQ VLAN tags cleanly. */
    for (int v = 0; v < 2 && (etype == 0x8100 || etype == 0x88A8); ++v) {
        if (off + 4 > len)
            return false;
        etype = be16(frame + off + 2);
        off += 4;
    }
    out->ethertype = etype;

    if (etype == 0x0806) { /* ARP */
        if (off + 28 > len)
            return false;
        out->valid = true;
        return true;
    }

    size_t l4_off = 0, l4_end = len;
    if (etype == 0x0800) { /* IPv4 */
        if (off + 20 > len)
            return false;
        uint8_t ver = (uint8_t)(frame[off] >> 4);
        uint8_t ihl = (uint8_t)(frame[off] & 0x0FU);
        if (ver != 4 || ihl < 5)
            return false;
        size_t hdr_len = (size_t)ihl * 4U;
        if (off + hdr_len > len)
            return false;
        uint16_t tot = be16(frame + off + 2);
        if (tot < hdr_len || off + (size_t)tot > len)
            return false;
        out->ip_version = 4;
        out->proto = frame[off + 9];
        format_ipv4(frame + off + 12, out->src_ip);
        format_ipv4(frame + off + 16, out->dst_ip);
        l4_off = off + hdr_len;
        l4_end = off + (size_t)tot;
    } else if (etype == 0x86DD) { /* IPv6 */
        if (off + 40 > len)
            return false;
        uint8_t ver = (uint8_t)(frame[off] >> 4);
        if (ver != 6)
            return false;
        size_t plen = be16(frame + off + 4);
        if (off + 40 + plen > len)
            return false;
        out->ip_version = 6;
        uint8_t next = frame[off + 6];
        format_ipv6(frame + off + 8, out->src_ip);
        format_ipv6(frame + off + 24, out->dst_ip);
        l4_off = off + 40;
        l4_end = off + 40 + plen;
        /* Skip bounded IPv6 extension headers (hop-by-hop, routing, dest-opts). */
        for (int h = 0; h < IDS_MAX_EXT_HOPS && (next == 0 || next == 43 || next == 60); ++h) {
            if (l4_off + 8 > l4_end)
                return false;
            size_t elen = ((size_t)frame[l4_off + 1] + 1U) * 8U;
            if (l4_off + elen > l4_end)
                return false;
            next = frame[l4_off];
            l4_off += elen;
        }
        out->proto = next;
    } else {
        out->valid = true;
        return true;
    }

    if (out->proto == 6) { /* TCP */
        if (l4_off + 20 > l4_end)
            return false;
        out->src_port = be16(frame + l4_off);
        out->dst_port = be16(frame + l4_off + 2);
        uint8_t doff = (uint8_t)(frame[l4_off + 12] >> 4);
        if (doff < 5)
            return false;
        size_t thdr = (size_t)doff * 4U;
        if (l4_off + thdr > l4_end)
            return false;
        out->tcp_flags = frame[l4_off + 13];
        out->payload = frame + l4_off + thdr;
        out->payload_len = l4_end - (l4_off + thdr);
        if (out->payload_len > 0) {
            (void)extract_tls_sni(out->payload, out->payload_len, out->tls_sni,
                                  sizeof(out->tls_sni));
            (void)extract_http_host(out->payload, out->payload_len, out->http_host,
                                    sizeof(out->http_host));
        }
    } else if (out->proto == 17) { /* UDP */
        if (l4_off + 8 > l4_end)
            return false;
        out->src_port = be16(frame + l4_off);
        out->dst_port = be16(frame + l4_off + 2);
        uint16_t ulen = be16(frame + l4_off + 4);
        if (ulen < 8 || l4_off + (size_t)ulen > l4_end)
            return false;
        out->payload = frame + l4_off + 8;
        out->payload_len = (size_t)ulen - 8;
        if ((out->dst_port == 53 || out->src_port == 53) && out->payload_len >= 12) {
            uint16_t qdcount = be16(out->payload + 4);
            if (qdcount > 0) {
                (void)decode_dns_qname(out->payload, out->payload_len, 12, out->dns_qname,
                                       sizeof(out->dns_qname), NULL);
            }
        }
    }

    out->valid = true;
    return true;
}

static bool has_cred_leak(const uint8_t *p, size_t len, const char **out_label) {
    if (!p || len < 8)
        return false;
    if (contains_ci_slice(p, len, "authorization: basic ")) {
        *out_label = "HTTP Basic auth header";
        return true;
    }
    if (contains_ci_slice(p, len, "-----begin ") && contains_ci_slice(p, len, "private key")) {
        *out_label = "PEM private key";
        return true;
    }
    /* Match AWS access key prefix `AKIA` + 16 [A-Z0-9] */
    for (size_t i = 0; i + 20 <= len; ++i) {
        if (!memcmp(p + i, "AKIA", 4)) {
            bool ok = true;
            for (size_t j = 4; j < 20; ++j) {
                if (!isupper(p[i + j]) && !isdigit(p[i + j])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                *out_label = "AWS access key (AKIA...)";
                return true;
            }
        }
        if (!memcmp(p + i, "ghp_", 4)) {
            size_t run = 4;
            while (i + run < len && isalnum(p[i + run]))
                ++run;
            if (run >= 20) {
                *out_label = "GitHub PAT (ghp_...)";
                return true;
            }
        }
    }
    return false;
}

static bool has_shell_payload(const uint8_t *p, size_t len, const char **out_sig) {
    static const char *const sigs[] = {
        "bash -i >& /dev/tcp/",
        "nc -e /bin/sh",
        "nc -e /bin/bash",
        "powershell -enc ",
        "python -c 'import socket",
        "python3 -c 'import socket",
        "curl ",
        "wget ",
    };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); ++i) {
        if (contains_ci_slice(p, len, sigs[i])) {
            /* Require pipe-to-shell for curl/wget to avoid benign HTTP text hits. */
            if ((!strcmp(sigs[i], "curl ") || !strcmp(sigs[i], "wget ")) &&
                !(contains_ci_slice(p, len, "| sh") || contains_ci_slice(p, len, "|sh") ||
                  contains_ci_slice(p, len, "| bash") || contains_ci_slice(p, len, "|bash")))
                continue;
            *out_sig = sigs[i];
            return true;
        }
    }
    return false;
}

kaal_ids_alert_t kaal_ids_inspect_packet(kaal_ids_ctx_t *ids, const uint8_t *frame, size_t len,
                                         uint64_t now_ms, kaal_ids_finding_t *out_finding) {
    if (out_finding)
        memset(out_finding, 0, sizeof(*out_finding));
    if (!ids || !frame)
        return KAAL_IDS_NONE;

    kaal_ids_frame_info_t info;
    if (!kaal_ids_parse_frame(frame, len, &info)) {
        record_finding(ids, KAAL_IDS_MALFORMED_FRAME, false, "ids.malformed_frame", "frame",
                       "Truncated or invalid Ethernet/IP/L4 header dropped safely.", out_finding);
        return KAAL_IDS_MALFORMED_FRAME;
    }

    /* 1. ARP spoofing check (Ethernet + IPv4 ARP reply/request mapping) */
    if (info.ethertype == 0x0806) {
        size_t aoff = 14;
        for (int v = 0; v < 2 && (be16(frame + 12 + v * 4) == 0x8100 ||
                                  be16(frame + 12 + v * 4) == 0x88A8);
             ++v)
            aoff += 4;
        if (aoff + 28 <= len && be16(frame + aoff) == 1 && be16(frame + aoff + 2) == 0x0800 &&
            frame[aoff + 4] == 6 && frame[aoff + 5] == 4) {
            const uint8_t *smac = frame + aoff + 8;
            const uint8_t *sip = frame + aoff + 14;
            bool zero_ip = (sip[0] | sip[1] | sip[2] | sip[3]) == 0;
            bool zero_mac = (smac[0] | smac[1] | smac[2] | smac[3] | smac[4] | smac[5]) == 0;
            if (!zero_ip && !zero_mac) {
                ids_arp_slot_t *slot = NULL;
                for (size_t i = 0; i < IDS_ARP_SLOTS; ++i) {
                    if (ids->arps[i].used && !memcmp(ids->arps[i].ip, sip, 4)) {
                        slot = &ids->arps[i];
                        break;
                    }
                    if (!slot && !ids->arps[i].used)
                        slot = &ids->arps[i];
                }
                if (!slot)
                    slot = &ids->arps[ids->arp_evict++ % IDS_ARP_SLOTS];
                if (slot->used && !memcmp(slot->ip, sip, 4)) {
                    if (memcmp(slot->mac, smac, 6) != 0 && now_ms >= slot->last_ms &&
                        (now_ms - slot->last_ms) <= IDS_ARP_WINDOW_MS) {
                        char ip_s[64], det[256];
                        format_ipv4(sip, ip_s);
                        snprintf(det, sizeof(det),
                                 "ARP IP %s changed MAC %02x:%02x:%02x:%02x:%02x:%02x -> "
                                 "%02x:%02x:%02x:%02x:%02x:%02x within 60s (possible ARP spoof).",
                                 ip_s, slot->mac[0], slot->mac[1], slot->mac[2], slot->mac[3],
                                 slot->mac[4], slot->mac[5], smac[0], smac[1], smac[2], smac[3],
                                 smac[4], smac[5]);
                        memcpy(slot->mac, smac, 6);
                        slot->last_ms = now_ms;
                        record_finding(ids, KAAL_IDS_ARP_SPOOF, true, "ids.arp_spoof", ip_s, det,
                                       out_finding);
                        return KAAL_IDS_ARP_SPOOF;
                    }
                    memcpy(slot->mac, smac, 6);
                    slot->last_ms = now_ms;
                } else {
                    slot->used = true;
                    memcpy(slot->ip, sip, 4);
                    memcpy(slot->mac, smac, 6);
                    slot->last_ms = now_ms;
                }
            }
        }
        return KAAL_IDS_NONE;
    }

    /* 2. IOC check on DNS qname / TLS SNI / HTTP Host (covers Pegasus/spyware public IOC feeds) */
    if (ids->iocs) {
        const char *host_candidates[3] = {info.dns_qname, info.tls_sni, info.http_host};
        for (int i = 0; i < 3; ++i) {
            if (!host_candidates[i][0])
                continue;
            const kaal_ioc_record_t *hit =
                kaal_ioc_match_text(ids->iocs, KAAL_IOC_DOMAIN, host_candidates[i]);
            if (hit) {
                char det[512];
                snprintf(det, sizeof(det),
                         "Matched IOC %.48s (%.96s, category=%.32s) in network host '%.96s' "
                         "(src=%.32s dst=%.32s).",
                         hit->id, hit->name, hit->category, host_candidates[i], info.src_ip,
                         info.dst_ip);
                record_finding(ids, KAAL_IDS_IOC_MATCH, strcmp(hit->severity, "review") != 0,
                               "ids.ioc_domain_match", host_candidates[i], det, out_finding);
                return KAAL_IDS_IOC_MATCH;
            }
        }
        if (info.dst_ip[0]) {
            const kaal_ioc_record_t *iphit =
                kaal_ioc_match_text(ids->iocs, KAAL_IOC_IP, info.dst_ip);
            if (iphit) {
                char det[384];
                snprintf(det, sizeof(det), "Matched IOC IP %s (%s, category=%s) from src=%s.",
                         iphit->id, iphit->name, iphit->category, info.src_ip);
                record_finding(ids, KAAL_IDS_IOC_MATCH, strcmp(iphit->severity, "review") != 0,
                               "ids.ioc_ip_match", info.dst_ip, det, out_finding);
                return KAAL_IDS_IOC_MATCH;
            }
        }
    }

    /* 3. DNS tunneling heuristic (long high-entropy label or oversized qname) */
    if (info.dns_qname[0]) {
        size_t max_lbl = 0;
        const char *p = info.dns_qname;
        while (*p) {
            const char *dot = strchr(p, '.');
            size_t llen = dot ? (size_t)(dot - p) : strlen(p);
            if (llen > max_lbl)
                max_lbl = llen;
            if (!dot)
                break;
            p = dot + 1;
        }
        double ent = kaal_ids_entropy((const uint8_t *)info.dns_qname, strlen(info.dns_qname));
        if ((max_lbl >= 48 && ent >= 3.6) || (strlen(info.dns_qname) >= 120 && ent >= 3.6)) {
            char det[384];
            snprintf(det, sizeof(det),
                     "Possible DNS tunneling/exfil from %s: max_label=%zu total_len=%zu "
                     "entropy=%.2f qname=%.120s",
                     info.src_ip, max_lbl, strlen(info.dns_qname), ent, info.dns_qname);
            record_finding(ids, KAAL_IDS_DNS_TUNNEL, true, "ids.dns_tunnel", info.src_ip, det,
                           out_finding);
            return KAAL_IDS_DNS_TUNNEL;
        }
    }

    /* 4. TCP SYN port-scan detector (SYN set, ACK clear) */
    if (info.proto == 6 && (info.tcp_flags & 0x02U) && !(info.tcp_flags & 0x10U) &&
        info.src_ip[0]) {
        ids_scan_slot_t *slot = NULL;
        for (size_t i = 0; i < IDS_SCAN_SLOTS; ++i) {
            if (ids->scans[i].src_ip[0] && !strcmp(ids->scans[i].src_ip, info.src_ip)) {
                slot = &ids->scans[i];
                break;
            }
            if (!slot && !ids->scans[i].src_ip[0])
                slot = &ids->scans[i];
        }
        if (!slot)
            slot = &ids->scans[ids->scan_evict++ % IDS_SCAN_SLOTS];
        if (strcmp(slot->src_ip, info.src_ip) != 0 || now_ms < slot->window_start_ms ||
            (now_ms - slot->window_start_ms) > IDS_SCAN_WINDOW_MS) {
            memset(slot, 0, sizeof(*slot));
            snprintf(slot->src_ip, sizeof(slot->src_ip), "%s", info.src_ip);
            slot->window_start_ms = now_ms;
        }
        bool seen_port = false;
        for (size_t i = 0; i < slot->port_count; ++i) {
            if (slot->ports[i] == info.dst_port) {
                seen_port = true;
                break;
            }
        }
        if (!seen_port && slot->port_count < IDS_SCAN_PORTS_TRACKED)
            slot->ports[slot->port_count++] = info.dst_port;
        if (!slot->alerted && slot->port_count >= IDS_SCAN_THRESHOLD) {
            slot->alerted = true;
            char det[256];
            snprintf(det, sizeof(det),
                     "TCP SYN port scan detected from %s (%zu unique dst ports in <=10s).",
                     info.src_ip, slot->port_count);
            record_finding(ids, KAAL_IDS_SYN_SCAN, true, "ids.syn_port_scan", info.src_ip, det,
                           out_finding);
            return KAAL_IDS_SYN_SCAN;
        }
    }

    /* 5. Cleartext credential / secret leak in packet payload (value redacted!) */
    if (info.proto == 6 && info.payload_len > 0) {
        const char *label = NULL;
        if (has_cred_leak(info.payload, info.payload_len, &label)) {
            char det[256];
            snprintf(det, sizeof(det),
                     "Cleartext %s detected in TCP traffic %s:%u -> %s:%u (value redacted).", label,
                     info.src_ip, info.src_port, info.dst_ip, info.dst_port);
            record_finding(ids, KAAL_IDS_CRED_LEAK, true, "ids.cleartext_cred_leak", info.dst_ip,
                           det, out_finding);
            return KAAL_IDS_CRED_LEAK;
        }
        const char *sig = NULL;
        if (has_shell_payload(info.payload, info.payload_len, &sig)) {
            char det[256];
            snprintf(det, sizeof(det),
                     "Reverse-shell/dropper payload signature '%s' in TCP traffic %s:%u -> %s:%u.",
                     sig, info.src_ip, info.src_port, info.dst_ip, info.dst_port);
            record_finding(ids, KAAL_IDS_SHELL_PAYLOAD, true, "ids.shell_payload", info.dst_ip, det,
                           out_finding);
            return KAAL_IDS_SHELL_PAYLOAD;
        }
    }

    return KAAL_IDS_NONE;
}

bool kaal_ids_replay_pcap(kaal_ids_ctx_t *ids, const char *pcap_path, kaal_tbw_tracker_t *tbw,
                          uint64_t *out_packets, uint64_t *out_alerts, char *err, size_t err_sz) {
    if (out_packets)
        *out_packets = 0;
    if (out_alerts)
        *out_alerts = 0;
    if (!ids || !pcap_path || !*pcap_path) {
        if (err && err_sz)
            snprintf(err, err_sz, "Missing ids context or pcap path");
        return false;
    }
    int fd = open(pcap_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Cannot open PCAP '%s': %s", pcap_path, strerror(errno));
        return false;
    }
    uint8_t ghdr[24];
    ssize_t gn = read(fd, ghdr, sizeof(ghdr));
    if (gn != (ssize_t)sizeof(ghdr)) {
        close(fd);
        if (err && err_sz)
            snprintf(err, err_sz, "Truncated PCAP global header");
        return false;
    }
    uint32_t magic_le = le32(ghdr);
    bool swap_be = false;
    if (magic_le == 0xa1b2c3d4U || magic_le == 0xa1b23c4dU)
        swap_be = false;
    else if (magic_le == 0xd4c3b2a1U || magic_le == 0x4d3cb2a1U)
        swap_be = true;
    else {
        close(fd);
        if (err && err_sz)
            snprintf(err, err_sz, "Unsupported or corrupt PCAP magic 0x%08x", magic_le);
        return false;
    }
    uint32_t linktype = swap_be ? be32(ghdr + 20) : le32(ghdr + 20);
    if (linktype != 1U) { /* LINKTYPE_ETHERNET */
        close(fd);
        if (err && err_sz)
            snprintf(err, err_sz, "Unsupported PCAP linktype %u (expected Ethernet=1)", linktype);
        return false;
    }

    uint8_t *buf = malloc(IDS_MAX_PCAP_SNAPLEN);
    if (!buf) {
        close(fd);
        return false;
    }
    uint64_t pkts = 0, alerts = 0, total_read = sizeof(ghdr);
    uint8_t phdr[16];
    while (read(fd, phdr, sizeof(phdr)) == (ssize_t)sizeof(phdr)) {
        total_read += sizeof(phdr);
        uint32_t ts_sec = swap_be ? be32(phdr) : le32(phdr);
        uint32_t ts_sub = swap_be ? be32(phdr + 4) : le32(phdr + 4);
        uint32_t incl_len = swap_be ? be32(phdr + 8) : le32(phdr + 8);
        if (incl_len == 0 || incl_len > IDS_MAX_PCAP_SNAPLEN) {
            if (err && err_sz)
                snprintf(err, err_sz, "Invalid PCAP packet incl_len=%u", incl_len);
            free(buf);
            close(fd);
            return false;
        }
        size_t got = 0;
        while (got < incl_len) {
            ssize_t r = read(fd, buf + got, incl_len - got);
            if (r <= 0) {
                free(buf);
                close(fd);
                if (err && err_sz)
                    snprintf(err, err_sz, "Truncated PCAP packet payload");
                return false;
            }
            got += (size_t)r;
        }
        total_read += got;
        uint64_t now_ms = (uint64_t)ts_sec * 1000ULL + (uint64_t)(ts_sub / 1000U);
        kaal_ids_finding_t f;
        kaal_ids_alert_t res = kaal_ids_inspect_packet(ids, buf, got, now_ms, &f);
        ++pkts;
        if (res != KAAL_IDS_NONE && f.is_alert)
            ++alerts;
    }
    if (tbw)
        kaal_tbw_record_read(tbw, total_read);
    free(buf);
    close(fd);
    if (out_packets)
        *out_packets = pkts;
    if (out_alerts)
        *out_alerts = alerts;
    return true;
}

bool kaal_ids_sniff_live(kaal_ids_ctx_t *ids, const char *iface, unsigned duration_sec,
                         uint64_t max_packets, uint64_t *out_packets, uint64_t *out_alerts,
                         char *err, size_t err_sz) {
    if (out_packets)
        *out_packets = 0;
    if (out_alerts)
        *out_alerts = 0;
#ifdef __linux__
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        int e = errno;
        if (ids && ids->ctx) {
            kc_emit(ids->ctx, KC_GAP, "ids.capture_unavailable", iface ? iface : "all",
                    "AF_PACKET raw capture unavailable (%s); requires root or CAP_NET_RAW. Use "
                    "--pcap FILE for unprivileged offline replay.",
                    strerror(e));
        }
        if (err && err_sz)
            snprintf(err, err_sz, "AF_PACKET requires CAP_NET_RAW/root: %s", strerror(e));
        return false;
    }
    if (iface && *iface) {
        unsigned ifidx = if_nametoindex(iface);
        if (ifidx == 0) {
            close(sock);
            if (err && err_sz)
                snprintf(err, err_sz, "Unknown network interface '%s'", iface);
            return false;
        }
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex = (int)ifidx;
        if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
            int e = errno;
            close(sock);
            if (err && err_sz)
                snprintf(err, err_sz, "bind(%s) failed: %s", iface, strerror(e));
            return false;
        }
    }
    struct timeval tv = {.tv_sec = 0, .tv_usec = 500000};
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t *buf = malloc(IDS_MAX_PCAP_SNAPLEN);
    if (!buf) {
        close(sock);
        return false;
    }
    uint64_t end_ms = kc_mono_ms() + (uint64_t)(duration_sec ? duration_sec : 10U) * 1000ULL;
    uint64_t pkts = 0, alerts = 0;
    while (!kc_stop && kc_mono_ms() < end_ms && (!max_packets || pkts < max_packets)) {
        ssize_t n = recv(sock, buf, IDS_MAX_PCAP_SNAPLEN, 0);
        if (n <= 0)
            continue;
        kaal_ids_finding_t f;
        kaal_ids_alert_t res = kaal_ids_inspect_packet(ids, buf, (size_t)n, kc_mono_ms(), &f);
        ++pkts;
        if (res != KAAL_IDS_NONE && f.is_alert)
            ++alerts;
    }
    free(buf);
    close(sock);
    if (out_packets)
        *out_packets = pkts;
    if (out_alerts)
        *out_alerts = alerts;
    return true;
#else
    (void)iface;
    (void)duration_sec;
    (void)max_packets;
    if (ids && ids->ctx) {
        kc_emit(ids->ctx, KC_GAP, "ids.capture_unavailable", "platform",
                "Live AF_PACKET capture is Linux-only; use --pcap FILE for offline analysis.");
    }
    if (err && err_sz)
        snprintf(err, err_sz, "Live capture unsupported on this OS (use --pcap)");
    return false;
#endif
}

bool kaal_ids_is_known_rootkit_module(const char *mod_name) {
    if (!mod_name || !*mod_name)
        return false;
    static const char *const bad[] = {
        "diamorphine", "reptile", "suterusu", "bdvl", "beurk",
        "azazel",      "jynx",    "adore_ng", "knark", "mood_nt",
        "kbeast",      "rootkit", "sneaky",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        if (!strcasecmp(mod_name, bad[i]))
            return true;
    }
    return false;
}

unsigned kaal_ids_audit_sniffers(kaal_ids_ctx_t *ids) {
    unsigned found = 0;
#ifdef __linux__
    DIR *d = opendir("/sys/class/net");
    if (!d) {
        if (ids && ids->ctx)
            kc_emit(ids->ctx, KC_GAP, "ids.sniffer_audit_unavailable", "/sys/class/net", "%s",
                    strerror(errno));
        return 0;
    }
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.')
            continue;
        char flag_path[PATH_MAX];
        snprintf(flag_path, sizeof(flag_path), "/sys/class/net/%s/flags", e->d_name);
        size_t flen = 0;
        char *txt = kc_read_text(flag_path, 64, &flen);
        if (!txt)
            continue;
        unsigned long flags = strtoul(txt, NULL, 16);
        free(txt);
        if (flags & 0x100UL) { /* IFF_PROMISC */
            ++found;
            char det[256];
            snprintf(det, sizeof(det),
                     "Interface '%.48s' is in PROMISCUOUS mode (flags=0x%lx). Legitimate packet "
                     "captures (tcpdump/Wireshark) or bridges set this too — verify.",
                     e->d_name, flags);
            record_finding(ids, KAAL_IDS_PROMISC_SNIFFER, false, "ids.promiscuous_interface",
                           e->d_name, det, NULL);
        }
    }
    closedir(d);

    size_t plen = 0;
    char *pkt = kc_read_text("/proc/net/packet", 65536, &plen);
    if (!pkt) {
        if (ids && ids->ctx)
            kc_emit(ids->ctx, KC_GAP, "ids.packet_socket_unavailable", "/proc/net/packet",
                    "Cannot read /proc/net/packet without elevated privileges.");
    } else {
        unsigned raw_socks = 0;
        for (char *ln = strchr(pkt, '\n'); ln && *ln; ln = strchr(ln + 1, '\n')) {
            if (ln[1] != '\0')
                ++raw_socks;
        }
        if (raw_socks > 0) {
            char det[256];
            snprintf(det, sizeof(det),
                     "Detected %u open AF_PACKET raw socket(s) (common for DHCP clients, "
                     "NetworkManager, tcpdump, or sniffers).",
                     raw_socks);
            record_finding(ids, KAAL_IDS_PROMISC_SNIFFER, false, "ids.raw_packet_sockets",
                           "/proc/net/packet", det, NULL);
        }
        free(pkt);
    }
#else
    if (ids && ids->ctx)
        kc_emit(ids->ctx, KC_GAP, "ids.sniffer_audit_unavailable", "platform",
                "Promiscuous/AF_PACKET audit is Linux-only.");
#endif
    return found;
}

unsigned kaal_ids_audit_rootkit_and_spyware(kaal_ids_ctx_t *ids, const char *ld_preload_override) {
    unsigned findings = 0;
    const char *preload_path = (ld_preload_override && *ld_preload_override)
                                   ? ld_preload_override
                                   : "/etc/ld.so.preload";
    size_t len = 0;
    char *preload = kc_read_text(preload_path, 65536, &len);
    if (preload) {
        const char *p = preload;
        while (*p && isspace((unsigned char)*p))
            ++p;
        if (*p) {
            ++findings;
            char det[384];
            snprintf(det, sizeof(det),
                     "Non-empty %s detected (userland rootkit persistence technique): %.180s",
                     preload_path, p);
            record_finding(ids, KAAL_IDS_ROOTKIT_INDICATOR, true, "rootkit.ld_so_preload",
                           preload_path, det, NULL);
        }
        free(preload);
    }

#ifdef __linux__
    size_t mlen = 0;
    char *mods = kc_read_text("/proc/modules", 262144, &mlen);
    if (mods) {
        char *line = mods;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl)
                *nl = '\0';
            char *sp = strchr(line, ' ');
            if (sp)
                *sp = '\0';
            if (kaal_ids_is_known_rootkit_module(line)) {
                ++findings;
                char det[256];
                snprintf(det, sizeof(det), "Loaded kernel module matches known rootkit name '%s'.",
                         line);
                record_finding(ids, KAAL_IDS_ROOTKIT_INDICATOR, true, "rootkit.known_lkm", line,
                               det, NULL);
            }
            line = nl ? nl + 1 : NULL;
        }
        free(mods);
    } else if (ids && ids->ctx) {
        kc_emit(ids->ctx, KC_GAP, "rootkit.modules_unavailable", "/proc/modules",
                "Cannot inspect loaded kernel modules (check kernel permissions).");
    }

    /* Check running processes for memfd: or (deleted) executables (fileless/implant heuristic). */
    DIR *pd = opendir("/proc");
    if (pd) {
        struct dirent *e;
        while ((e = readdir(pd))) {
            if (!isdigit((unsigned char)e->d_name[0]))
                continue;
            char lpath[PATH_MAX], target[PATH_MAX];
            snprintf(lpath, sizeof(lpath), "/proc/%s/exe", e->d_name);
            ssize_t rl = readlink(lpath, target, sizeof(target) - 1);
            if (rl <= 0)
                continue;
            target[rl] = '\0';
            if (!strncmp(target, "/memfd:", 7) || !strncmp(target, "memfd:", 6)) {
                ++findings;
                char det[384];
                snprintf(det, sizeof(det),
                         "PID %.16s runs from anonymous memory (%.180s). JIT/flatpak helpers can use "
                         "memfd; verify provenance (fileless malware also uses this).",
                         e->d_name, target);
                record_finding(ids, KAAL_IDS_ROOTKIT_INDICATOR, false, "rootkit.memfd_exec",
                               lpath, det, NULL);
            }
        }
        closedir(pd);
    }
#endif
    return findings;
}

bool kaal_ids_quarantine_artifact(const char *state_dir, const char *path, const char *reason,
                                  bool is_confirmed_alert, kaal_tbw_tracker_t *tbw,
                                  char *out_id, size_t out_id_sz, char *err, size_t err_sz) {
    if (!is_confirmed_alert) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to quarantine non-alert (review/info) finding");
        return false;
    }
    if (!state_dir || !*state_dir || !path || !*path) {
        if (err && err_sz)
            snprintf(err, err_sz, "Missing state_dir or path");
        return false;
    }
    char real[PATH_MAX];
    if (!realpath(path, real)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Cannot resolve '%s': %s", path, strerror(errno));
        return false;
    }
    /* Never quarantine core OS binaries/directories or root. */
    if (!strcmp(real, "/") || !strncmp(real, "/usr/", 5) || !strncmp(real, "/bin/", 5) ||
        !strncmp(real, "/sbin/", 6) || !strncmp(real, "/lib/", 5) || !strncmp(real, "/etc/", 5) ||
        !strncmp(real, "/proc/", 6) || !strncmp(real, "/sys/", 5)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to quarantine protected system path '%s'", real);
        return false;
    }
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Target must be a non-symlink regular file");
        return false;
    }
    kaal_quarantine_entry_t qe;
    if (!kaal_quarantine_seal(state_dir, real, reason ? reason : "IDS.ConfirmedThreat", tbw, &qe,
                              err, err_sz))
        return false;
    if (out_id && out_id_sz)
        snprintf(out_id, out_id_sz, "%s", qe.id);
    return true;
}

unsigned kaal_ids_audit_artifact_dir(kaal_ids_ctx_t *ids, const char *dir_path,
                                     bool quarantine_confirmed, const char *state_dir,
                                     kaal_tbw_tracker_t *tbw, unsigned *out_quarantined) {
    if (out_quarantined)
        *out_quarantined = 0;
    if (!ids || !dir_path || !*dir_path || !ids->iocs)
        return 0;
    DIR *d = opendir(dir_path);
    if (!d)
        return 0;
    unsigned hits = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        char full[PATH_MAX];
        if (!kc_path(full, dir_path, e->d_name))
            continue;
        struct stat st;
        if (lstat(full, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            unsigned subq = 0;
            hits += kaal_ids_audit_artifact_dir(ids, full, quarantine_confirmed, state_dir, tbw,
                                                &subq);
            if (out_quarantined)
                *out_quarantined += subq;
            continue;
        }
        if (!S_ISREG(st.st_mode) || st.st_size > 16 * 1024 * 1024)
            continue;
        char sha[65], why[128];
        bool matched_alert = false;
        char reason[128] = {0};
        if (kc_sha256(full, sha, why, sizeof(why))) {
            const kaal_ioc_record_t *sh = kaal_ioc_match_sha256(ids->iocs, sha);
            if (sh) {
                matched_alert = strcmp(sh->severity, "review") != 0;
                snprintf(reason, sizeof(reason), "%s", sh->id);
                record_finding(ids, KAAL_IDS_IOC_MATCH, matched_alert, "ids.artifact_sha256_ioc",
                               full, sh->name, NULL);
                if (matched_alert)
                    ++hits;
            }
        }
        if (!matched_alert && st.st_size <= 2 * 1024 * 1024) {
            size_t flen = 0;
            char *txt = kc_read_text(full, 2 * 1024 * 1024, &flen);
            if (txt) {
                if (tbw)
                    kaal_tbw_record_read(tbw, (uint64_t)flen);
                const kaal_ioc_record_t *dh =
                    kaal_ioc_match_text(ids->iocs, KAAL_IOC_DOMAIN, txt);
                if (dh) {
                    matched_alert = strcmp(dh->severity, "review") != 0;
                    snprintf(reason, sizeof(reason), "%s", dh->id);
                    record_finding(ids, KAAL_IDS_IOC_MATCH, matched_alert,
                                   "ids.artifact_domain_ioc", full, dh->name, NULL);
                    if (matched_alert)
                        ++hits;
                }
                free(txt);
            }
        }
        if (matched_alert && quarantine_confirmed && state_dir && *state_dir) {
            char qid[64] = {0}, qerr[256] = {0};
            if (kaal_ids_quarantine_artifact(state_dir, full, reason, true, tbw, qid, sizeof(qid),
                                             qerr, sizeof(qerr))) {
                if (out_quarantined)
                    ++(*out_quarantined);
            } else if (ids->ctx) {
                kc_emit(ids->ctx, KC_GAP, "ids.quarantine_failed", full, "%s", qerr);
            }
        }
    }
    closedir(d);
    return hits;
}
