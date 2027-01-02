/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_IDS_H
#define KAAL_IDS_H

#include "kaal_rules.h"
#include "kaal_tbw.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kc_context;

typedef enum {
    KAAL_IDS_NONE = 0,
    KAAL_IDS_MALFORMED_FRAME = 1,
    KAAL_IDS_SYN_SCAN = 2,
    KAAL_IDS_ARP_SPOOF = 3,
    KAAL_IDS_DNS_TUNNEL = 4,
    KAAL_IDS_CRED_LEAK = 5,
    KAAL_IDS_SHELL_PAYLOAD = 6,
    KAAL_IDS_IOC_MATCH = 7,
    KAAL_IDS_PROMISC_SNIFFER = 8,
    KAAL_IDS_ROOTKIT_INDICATOR = 9
} kaal_ids_alert_t;

typedef struct {
    bool valid;
    uint16_t ethertype;
    uint8_t ip_version; /* 4, 6, or 0 */
    uint8_t proto;      /* IPPROTO_TCP/UDP/ICMP/ICMPV6 or 0 */
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tcp_flags;
    char src_ip[64];
    char dst_ip[64];
    char dns_qname[256];
    char tls_sni[256];
    char http_host[256];
    const uint8_t *payload;
    size_t payload_len;
} kaal_ids_frame_info_t;

typedef struct {
    kaal_ids_alert_t kind;
    bool is_alert; /* true = alert severity; false = review/info */
    char code[64];
    char subject[256];
    char detail[512];
} kaal_ids_finding_t;

typedef struct kaal_ids_ctx kaal_ids_ctx_t;

const char *kaal_ids_alert_name(kaal_ids_alert_t kind);

kaal_ids_ctx_t *kaal_ids_create(struct kc_context *ctx, const kaal_ioc_store_t *iocs);
void kaal_ids_destroy(kaal_ids_ctx_t *ids);

/* Strict bounds-checked Ethernet (incl. 802.1Q) / IPv4 / IPv6 / ARP / TCP / UDP / DNS / TLS SNI
 * / HTTP Host parser. Safe on arbitrary/mutated inputs. */
bool kaal_ids_parse_frame(const uint8_t *frame, size_t len, kaal_ids_frame_info_t *out);

/* Inspect a single Ethernet frame for intrusion, packet-sniffing malware, DNS tunneling,
 * cleartext credential leaks, shell payloads, ARP spoofing, SYN port scans, and IOC hits. */
kaal_ids_alert_t kaal_ids_inspect_packet(kaal_ids_ctx_t *ids, const uint8_t *frame, size_t len,
                                         uint64_t now_ms, kaal_ids_finding_t *out_finding);

/* Replay an offline libpcap (.pcap) capture file through kaal_ids_inspect_packet (unprivileged). */
bool kaal_ids_replay_pcap(kaal_ids_ctx_t *ids, const char *pcap_path, kaal_tbw_tracker_t *tbw,
                          uint64_t *out_packets, uint64_t *out_alerts, char *err, size_t err_sz);

/* Live Linux AF_PACKET capture (requires CAP_NET_RAW/root; emits honest KC_GAP otherwise). */
bool kaal_ids_sniff_live(kaal_ids_ctx_t *ids, const char *iface, unsigned duration_sec,
                         uint64_t max_packets, uint64_t *out_packets, uint64_t *out_alerts,
                         char *err, size_t err_sz);

/* Detect active promiscuous packet sniffers on Linux (/sys/class/net/<iface>/flags,
 * /proc/net/packet). Emits KC_GAP if unreadable. */
unsigned kaal_ids_audit_sniffers(kaal_ids_ctx_t *ids);

/* Audit known rootkit & spyware indicators on Linux: /etc/ld.so.preload, known LKM rootkit names,
 * /proc/modules vs /sys/module mismatch, deleted/memfd executables. Clearly labeled heuristic/IOC
 * checks (not a zero-day kernel implant guarantee). */
unsigned kaal_ids_audit_rootkit_and_spyware(kaal_ids_ctx_t *ids, const char *ld_preload_override);

/* Scan a directory (e.g. mobile backup or dropped artifact folder) for known spyware/Pegasus IOCs
 * (SHA-256 / domain / pattern matches in `iocs`). Returns number of confirmed alert hits. */
unsigned kaal_ids_audit_artifact_dir(kaal_ids_ctx_t *ids, const char *dir_path,
                                     bool quarantine_confirmed, const char *state_dir,
                                     kaal_tbw_tracker_t *tbw, unsigned *out_quarantined);

/* Safely quarantine a confirmed malicious regular file (never OS dirs, symlinks, or review hits). */
bool kaal_ids_quarantine_artifact(const char *state_dir, const char *path, const char *reason,
                                  bool is_confirmed_alert, kaal_tbw_tracker_t *tbw,
                                  char *out_id, size_t out_id_sz, char *err, size_t err_sz);

/* Helper exposed for unit/boundary testing: compute Shannon entropy of ASCII/binary slice. */
double kaal_ids_entropy(const uint8_t *buf, size_t len);

/* Helper exposed for unit/boundary testing: check known rootkit LKM module name. */
bool kaal_ids_is_known_rootkit_module(const char *mod_name);

#ifdef __cplusplus
}
#endif
#endif
