/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _WIN32
#include "kaal_ipc.h"
#include "kaalclam.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_IPC_CLIENTS 16

struct kaal_ipc_server {
    int listen_fd;
    int clients[MAX_IPC_CLIENTS];
    char endpoint[256];
    kaal_ipc_handler_cb handler;
    void *user_data;
};

void kaal_ipc_default_endpoint(char *out, size_t out_sz) {
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (geteuid() == 0)
        snprintf(out, out_sz, "/run/kaalclamav/%s", KAAL_IPC_DEFAULT_SOCK_NAME);
    else if (xdg && *xdg)
        snprintf(out, out_sz, "%s/%s", xdg, KAAL_IPC_DEFAULT_SOCK_NAME);
    else
        snprintf(out, out_sz, "/tmp/kaalclamav-%lu.sock", (unsigned long)getuid());
}

static bool set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

kaal_ipc_server_t *kaal_ipc_server_start(const char *endpoint, kaal_ipc_handler_cb handler,
                                         void *user_data) {
    if (!endpoint || !*endpoint || !handler)
        return NULL;
    kaal_ipc_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv)
        return NULL;
    for (int i = 0; i < MAX_IPC_CLIENTS; ++i)
        srv->clients[i] = -1;
    snprintf(srv->endpoint, sizeof(srv->endpoint), "%s", endpoint);
    srv->handler = handler;
    srv->user_data = user_data;

    /* Create parent dir if needed (e.g. /run/kaalclamav) */
    char dir[256];
    snprintf(dir, sizeof(dir), "%s", endpoint);
    char *slash = strrchr(dir, '/');
    if (slash && slash != dir) {
        *slash = '\0';
        (void)mkdir(dir, 0755);
    }

#ifdef SOCK_CLOEXEC
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0)
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    if (fd < 0) {
        free(srv);
        return NULL;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(endpoint) >= sizeof(addr.sun_path)) {
        close(fd);
        free(srv);
        return NULL;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", endpoint);
    (void)unlink(endpoint);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 8) < 0 ||
        !set_nonblock(fd)) {
        close(fd);
        free(srv);
        return NULL;
    }
    (void)chmod(endpoint, 0600);
    srv->listen_fd = fd;
    return srv;
}

void kaal_ipc_server_poll(kaal_ipc_server_t *srv, int timeout_ms) {
    if (!srv || srv->listen_fd < 0)
        return;
    struct pollfd pfds[MAX_IPC_CLIENTS + 1];
    nfds_t nfds = 0;
    pfds[nfds].fd = srv->listen_fd;
    pfds[nfds].events = POLLIN;
    ++nfds;
    for (int i = 0; i < MAX_IPC_CLIENTS; ++i) {
        if (srv->clients[i] >= 0) {
            pfds[nfds].fd = srv->clients[i];
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
    }
    int r = poll(pfds, nfds, timeout_ms);
    if (r <= 0)
        return;

    if (pfds[0].revents & POLLIN) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd >= 0) {
            (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
            (void)set_nonblock(cfd);
            bool placed = false;
            for (int i = 0; i < MAX_IPC_CLIENTS; ++i) {
                if (srv->clients[i] < 0) {
                    srv->clients[i] = cfd;
                    placed = true;
                    break;
                }
            }
            if (!placed)
                close(cfd);
        }
    }

    for (nfds_t p = 1; p < nfds; ++p) {
        if (!(pfds[p].revents & (POLLIN | POLLHUP | POLLERR)))
            continue;
        int cfd = pfds[p].fd;
        char buf[16384];
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                continue;
            close(cfd);
            for (int i = 0; i < MAX_IPC_CLIENTS; ++i)
                if (srv->clients[i] == cfd)
                    srv->clients[i] = -1;
            continue;
        }
        buf[n] = '\0';
        char *save = NULL;
        for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
            if (!*line)
                continue;
            char *reply = srv->handler(line, srv->user_data);
            if (reply) {
                size_t rlen = strlen(reply);
                (void)kc_write_all(cfd, reply, rlen);
                (void)kc_write_all(cfd, "\n", 1);
                free(reply);
            }
        }
    }
}

void kaal_ipc_server_broadcast(kaal_ipc_server_t *srv, const char *event_json) {
    if (!srv || !event_json)
        return;
    size_t len = strlen(event_json);
    for (int i = 0; i < MAX_IPC_CLIENTS; ++i) {
        int cfd = srv->clients[i];
        if (cfd >= 0) {
            if (!kc_write_all(cfd, event_json, len) || !kc_write_all(cfd, "\n", 1)) {
                close(cfd);
                srv->clients[i] = -1;
            }
        }
    }
}

void kaal_ipc_server_stop(kaal_ipc_server_t *srv) {
    if (!srv)
        return;
    for (int i = 0; i < MAX_IPC_CLIENTS; ++i) {
        if (srv->clients[i] >= 0)
            close(srv->clients[i]);
    }
    if (srv->listen_fd >= 0)
        close(srv->listen_fd);
    if (srv->endpoint[0])
        (void)unlink(srv->endpoint);
    free(srv);
}

char *kaal_ipc_call(const char *endpoint, const char *request_json, int timeout_ms) {
    if (!endpoint || !request_json)
        return NULL;
#ifdef SOCK_CLOEXEC
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0)
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    if (fd < 0)
        return NULL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(endpoint) >= sizeof(addr.sun_path)) {
        close(fd);
        return NULL;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", endpoint);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return NULL;
    }
    (void)kc_write_all(fd, request_json, strlen(request_json));
    (void)kc_write_all(fd, "\n", 1);

    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    if (poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 2000) <= 0) {
        close(fd);
        return NULL;
    }
    char *out = malloc(65536);
    if (!out) {
        close(fd);
        return NULL;
    }
    ssize_t n = read(fd, out, 65535);
    close(fd);
    if (n <= 0) {
        free(out);
        return NULL;
    }
    out[n] = '\0';
    char *nl = strchr(out, '\n');
    if (nl)
        *nl = '\0';
    return out;
}
#endif
