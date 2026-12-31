/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include "kaal_ipc.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct kaal_ipc_server {
    HANDLE pipe;
    char endpoint[256];
    kaal_ipc_handler_cb handler;
    void *user_data;
};

void kaal_ipc_default_endpoint(char *out, size_t out_sz) {
    snprintf(out, out_sz, "%s", KAAL_IPC_WIN_PIPE);
}

kaal_ipc_server_t *kaal_ipc_server_start(const char *endpoint, kaal_ipc_handler_cb handler,
                                         void *user_data) {
    kaal_ipc_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv)
        return NULL;
    snprintf(srv->endpoint, sizeof(srv->endpoint), "%s",
             endpoint && *endpoint ? endpoint : KAAL_IPC_WIN_PIPE);
    srv->handler = handler;
    srv->user_data = user_data;
    srv->pipe = CreateNamedPipeA(srv->endpoint, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT, 4, 65536,
                                 65536, 0, NULL);
    if (srv->pipe == INVALID_HANDLE_VALUE) {
        free(srv);
        return NULL;
    }
    return srv;
}

void kaal_ipc_server_poll(kaal_ipc_server_t *srv, int timeout_ms) {
    if (!srv || srv->pipe == INVALID_HANDLE_VALUE)
        return;
    (void)ConnectNamedPipe(srv->pipe, NULL);
    char buf[16384];
    DWORD read_n = 0;
    if (ReadFile(srv->pipe, buf, sizeof(buf) - 1, &read_n, NULL) && read_n > 0) {
        buf[read_n] = '\0';
        char *reply = srv->handler(buf, srv->user_data);
        if (reply) {
            DWORD w = 0;
            WriteFile(srv->pipe, reply, (DWORD)strlen(reply), &w, NULL);
            WriteFile(srv->pipe, "\n", 1, &w, NULL);
            free(reply);
        }
        FlushFileBuffers(srv->pipe);
        DisconnectNamedPipe(srv->pipe);
    } else {
        Sleep((DWORD)(timeout_ms > 0 ? timeout_ms : 20));
    }
}

void kaal_ipc_server_broadcast(kaal_ipc_server_t *srv, const char *event_json) {
    (void)srv;
    (void)event_json;
}

void kaal_ipc_server_stop(kaal_ipc_server_t *srv) {
    if (!srv)
        return;
    if (srv->pipe != INVALID_HANDLE_VALUE)
        CloseHandle(srv->pipe);
    free(srv);
}

char *kaal_ipc_call(const char *endpoint, const char *request_json, int timeout_ms) {
    (void)timeout_ms;
    HANDLE h = CreateFileA(endpoint ? endpoint : KAAL_IPC_WIN_PIPE, GENERIC_READ | GENERIC_WRITE,
                           0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return NULL;
    DWORD w = 0, r = 0;
    WriteFile(h, request_json, (DWORD)strlen(request_json), &w, NULL);
    WriteFile(h, "\n", 1, &w, NULL);
    char *out = malloc(65536);
    if (!out || !ReadFile(h, out, 65535, &r, NULL)) {
        free(out);
        CloseHandle(h);
        return NULL;
    }
    out[r] = '\0';
    CloseHandle(h);
    return out;
}
#endif
