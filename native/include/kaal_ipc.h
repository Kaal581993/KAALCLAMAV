/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_IPC_H
#define KAAL_IPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KAAL_IPC_DEFAULT_SOCK_NAME "kaalclamav.sock"
#define KAAL_IPC_WIN_PIPE "\\\\.\\pipe\\kaalclamav"

typedef struct kaal_ipc_server kaal_ipc_server_t;

/* Callback handles incoming JSON-RPC line and returns heap-allocated JSON reply line (without \n). */
typedef char *(*kaal_ipc_handler_cb)(const char *request_json, void *user_data);

void kaal_ipc_default_endpoint(char *out, size_t out_sz);

kaal_ipc_server_t *kaal_ipc_server_start(const char *endpoint, kaal_ipc_handler_cb handler,
                                         void *user_data);
void kaal_ipc_server_poll(kaal_ipc_server_t *srv, int timeout_ms);
void kaal_ipc_server_broadcast(kaal_ipc_server_t *srv, const char *event_json);
void kaal_ipc_server_stop(kaal_ipc_server_t *srv);

/* Client helper for CLI / tests / UI */
char *kaal_ipc_call(const char *endpoint, const char *request_json, int timeout_ms);

#ifdef __cplusplus
}
#endif
#endif
