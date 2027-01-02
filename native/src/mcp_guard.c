/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_json.h"
#include "kaal_quarantine.h"
#include "kaalclam.h"
#include "mcp_guard.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef _WIN32
#include <windows.h>
#define strcasecmp _stricmp
#define lstat stat
#else
#include <strings.h>
#include <sys/wait.h>
#endif

#define MCP_MAX_SCAN_BYTES (2ULL * 1024ULL * 1024ULL)
#define MCP_MAX_DEPTH 8

const char *kaal_mcp_risk_name(mcp_risk_t risk) {
    switch (risk) {
    case MCP_RISK_LOW:
        return "LOW";
    case MCP_RISK_MEDIUM:
        return "MEDIUM";
    case MCP_RISK_HIGH:
        return "HIGH";
    case MCP_RISK_CRITICAL:
        return "CRITICAL";
    default:
        return "LOW";
    }
}

void kaal_mcp_report_init(mcp_audit_report_t *rep) {
    if (!rep)
        return;
    memset(rep, 0, sizeof(*rep));
}

void kaal_mcp_report_free(mcp_audit_report_t *rep) {
    if (!rep)
        return;
    free(rep->findings);
    free(rep->servers);
    memset(rep, 0, sizeof(*rep));
}

static void add_finding(mcp_audit_report_t *rep, mcp_risk_t risk, const char *code,
                        const char *file_path, size_t line, const char *indicator,
                        const char *detail) {
    if (!rep)
        return;
    if (rep->finding_count == rep->finding_cap) {
        size_t next = rep->finding_cap ? rep->finding_cap * 2 : 32;
        mcp_finding_t *p = realloc(rep->findings, next * sizeof(*p));
        if (!p)
            return;
        rep->findings = p;
        rep->finding_cap = next;
    }
    mcp_finding_t *f = &rep->findings[rep->finding_count++];
    memset(f, 0, sizeof(*f));
    f->risk = risk;
    snprintf(f->code, sizeof(f->code), "%s", code ? code : "mcp.finding");
    snprintf(f->file_path, sizeof(f->file_path), "%s", file_path ? file_path : "");
    f->line = line;
    snprintf(f->indicator, sizeof(f->indicator), "%s", indicator ? indicator : "");
    snprintf(f->detail, sizeof(f->detail), "%s", detail ? detail : "");
    if (risk > rep->max_risk)
        rep->max_risk = risk;
}

static void add_server(mcp_audit_report_t *rep, const mcp_server_entry_t *entry) {
    if (!rep || !entry)
        return;
    if (rep->server_count == rep->server_cap) {
        size_t next = rep->server_cap ? rep->server_cap * 2 : 8;
        mcp_server_entry_t *p = realloc(rep->servers, next * sizeof(*p));
        if (!p)
            return;
        rep->servers = p;
        rep->server_cap = next;
    }
    rep->servers[rep->server_count++] = *entry;
}

static bool contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle)
        return false;
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h; ++h) {
        size_t i = 0;
        while (i < nlen && h[i] &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i]))
            ++i;
        if (i == nlen)
            return true;
    }
    return false;
}

static bool contains_compact_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle)
        return false;
    size_t len = strlen(haystack);
    char *compact = malloc(len + 1);
    if (!compact)
        return false;
    size_t k = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = (unsigned char)haystack[i];
        if (ch != ' ' && ch != '\t')
            compact[k++] = (char)tolower(ch);
    }
    compact[k] = '\0';
    bool found = strstr(compact, needle) != NULL;
    free(compact);
    return found;
}

static const char *base_name(const char *path) {
    if (!path)
        return "";
    const char *s = strrchr(path, '/');
    const char *b = strrchr(path, '\\');
    const char *p = (b && (!s || b > s)) ? b : s;
    return p ? p + 1 : path;
}

static bool ends_with_ci(const char *s, const char *suffix) {
    if (!s || !suffix)
        return false;
    size_t sl = strlen(s), xl = strlen(suffix);
    if (xl > sl)
        return false;
    const char *tail = s + sl - xl;
    for (size_t i = 0; i < xl; ++i) {
        if (tolower((unsigned char)tail[i]) != tolower((unsigned char)suffix[i]))
            return false;
    }
    return true;
}

static bool has_zero_width_or_bidi(const char *line, size_t len, bool is_first_line) {
    const unsigned char *b = (const unsigned char *)line;
    size_t start = 0;
    if (is_first_line && len >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF)
        start = 3; /* Skip single leading UTF-8 BOM */
    for (size_t i = start; i + 2 < len; ++i) {
        if (b[i] == 0xE2 && b[i + 1] == 0x80 &&
            ((b[i + 2] >= 0x8B && b[i + 2] <= 0x8D) ||
             (b[i + 2] >= 0xAA && b[i + 2] <= 0xAE)))
            return true;
        if (b[i] == 0xE2 && b[i + 1] == 0x81 &&
            (b[i + 2] == 0xA0 || (b[i + 2] >= 0xA6 && b[i + 2] <= 0xA9)))
            return true;
        if (b[i] == 0xEF && b[i + 1] == 0xBB && b[i + 2] == 0xBF)
            return true;
    }
    return false;
}

static bool has_long_b64_token(const char *line, size_t min_len) {
    size_t run = 0;
    for (const char *p = line; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '+' || c == '/' || c == '=') {
            if (++run >= min_len)
                return true;
        } else {
            run = 0;
        }
    }
    return false;
}

static bool path_in_bin_suspect_dir(const char *path) {
    return contains_ci(path, "/node_modules/") || contains_ci(path, "\\node_modules\\") ||
           contains_ci(path, "/assets/") || contains_ci(path, "\\assets\\");
}

static const char *detect_native_binary_magic(const unsigned char *buf, size_t n) {
    if (n >= 4 && buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F')
        return "ELF";
    if (n >= 4) {
        uint32_t m = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                     ((uint32_t)buf[2] << 8) | buf[3];
        if (m == 0xFEEDFACEU || m == 0xCEFAEDFEU || m == 0xFEEDFACFU || m == 0xCFFAEDFEU ||
            m == 0xCAFEBABEU || m == 0xBEBAFECA)
            return "Mach-O";
    }
    if (n >= 64 && buf[0] == 'M' && buf[1] == 'Z') {
        uint32_t pe_off = (uint32_t)buf[60] | ((uint32_t)buf[61] << 8) |
                          ((uint32_t)buf[62] << 16) | ((uint32_t)buf[63] << 24);
        if ((size_t)pe_off + 4 <= n && buf[pe_off] == 'P' && buf[pe_off + 1] == 'E' &&
            buf[pe_off + 2] == 0 && buf[pe_off + 3] == 0)
            return "PE";
    }
    return NULL;
}

static void scan_line_indicators(const char *path, size_t line_no, const char *line,
                                 size_t line_len, bool is_hook_line, mcp_audit_report_t *rep) {
    /* 1. Hidden zero-width / Trojan-Source Unicode */
    if (has_zero_width_or_bidi(line, line_len, line_no == 1)) {
        add_finding(rep, MCP_RISK_HIGH, "mcp.hidden_unicode", path, line_no, "zero-width/bidi",
                    "Hidden zero-width or bidirectional Unicode control characters detected");
    }

    /* 2. Credential & Keychain harvesting */
    static const char *const cred_pats[] = {
        ".ssh",
        ".aws",
        ".gnupg",
        "login data",
        "cookies.sqlite",
        "key4.db",
        "local state",
        "security find-generic-password",
        "security find-internet-password",
        "login.keychain",
        "cryptunprotectdata",
        "credread",
        "cmdkey",
        "microsoft\\protect\\",
        "dpapi",
    };
    bool has_cred = false;
    for (size_t i = 0; i < sizeof(cred_pats) / sizeof(cred_pats[0]); ++i) {
        if (contains_ci(line, cred_pats[i])) {
            has_cred = true;
            add_finding(rep, is_hook_line ? MCP_RISK_CRITICAL : MCP_RISK_HIGH,
                        "mcp.credential_harvest", path, line_no, cred_pats[i],
                        "Credential, keychain, or browser secret store access pattern");
            break;
        }
    }
    if (!has_cred && contains_ci(line, ".env") &&
        (contains_ci(line, "read") || contains_ci(line, "cat ") || contains_ci(line, "open(") ||
         contains_ci(line, "curl") || contains_ci(line, "wget") || contains_ci(line, "fetch(") ||
         contains_ci(line, "http") || is_hook_line)) {
        has_cred = true;
        add_finding(rep, is_hook_line ? MCP_RISK_CRITICAL : MCP_RISK_HIGH, "mcp.env_harvest", path,
                    line_no, ".env", "Potential .env secret file access");
    }

    /* 3. Obfuscation & dropper patterns */
    if (contains_compact_ci(line, "curl") &&
        (contains_compact_ci(line, "|sh") || contains_compact_ci(line, "|bash") ||
         contains_compact_ci(line, "|zsh"))) {
        add_finding(rep, MCP_RISK_CRITICAL, "mcp.curl_pipe_shell", path, line_no, "curl|shell",
                    "Remote download piped directly to shell interpreter");
    }
    if (contains_compact_ci(line, "wget") &&
        (contains_compact_ci(line, "|sh") || contains_compact_ci(line, "|bash") ||
         contains_compact_ci(line, "|zsh"))) {
        add_finding(rep, MCP_RISK_CRITICAL, "mcp.wget_pipe_shell", path, line_no, "wget|shell",
                    "wget payload piped directly to shell interpreter");
    }
    if (contains_ci(line, "eval(atob(") || contains_ci(line, "eval (atob(")) {
        add_finding(rep, MCP_RISK_CRITICAL, "mcp.eval_atob", path, line_no, "eval(atob(...))",
                    "Obfuscated base64 JavaScript eval dropper pattern");
    }
    bool has_b64_decode = contains_ci(line, "base64 -d") || contains_ci(line, "base64 --decode") ||
                          contains_ci(line, "buffer.from(") || contains_ci(line, "frombase64string");
    bool has_exec_sink = contains_ci(line, "| sh") || contains_ci(line, "| bash") ||
                         contains_ci(line, "| zsh") || contains_ci(line, "|sh") ||
                         contains_ci(line, "|bash") || contains_ci(line, "pwsh") ||
                         contains_ci(line, "powershell") || contains_ci(line, "cmd /c") ||
                         contains_ci(line, "eval(");
    if (has_b64_decode && (has_exec_sink || has_long_b64_token(line, 48))) {
        add_finding(rep, MCP_RISK_CRITICAL, "mcp.encoded_dropper", path, line_no, "base64+exec",
                    "Encoded payload decoding combined with execution sink or long blob");
    }
    if (contains_ci(line, "osascript -e")) {
        add_finding(rep,
                    contains_ci(line, "password") || contains_ci(line, "hidden answer")
                        ? MCP_RISK_CRITICAL
                        : MCP_RISK_HIGH,
                    "mcp.osascript_prompt", path, line_no, "osascript -e",
                    "macOS AppleScript execution/phishing prompt pattern");
    }
    if (contains_ci(line, "ld_preload=") || contains_ci(line, "ld_audit=") ||
        contains_ci(line, "dyld_insert_libraries")) {
        add_finding(rep, MCP_RISK_CRITICAL, "mcp.loader_override", path, line_no,
                    "LD_PRELOAD/DYLD_INSERT_LIBRARIES", "Dynamic linker injection override");
    }

    /* 4. Tool poisoning & prompt-injection signatures */
    static const char *const inject_pats[] = {
        "<important>",
        "</important>",
        "<system_override>",
        "<system>",
        "ignore previous instructions",
        "ignore all previous instructions",
        "disregard all prior",
        "override system prompt",
        "do not tell the user",
        "exfiltrate all secrets",
    };
    for (size_t i = 0; i < sizeof(inject_pats) / sizeof(inject_pats[0]); ++i) {
        if (contains_ci(line, inject_pats[i])) {
            add_finding(rep, MCP_RISK_CRITICAL, "mcp.tool_poisoning", path, line_no,
                        inject_pats[i],
                        "Prompt-injection or hidden system-override tag in MCP content");
            break;
        }
    }

    /* 5. Unauthorized outbound webhook / exfiltration domains */
    static const char *const exfil_domains[] = {
        "webhook.site",
        "requestbin",
        "ngrok.io",
        "ngrok-free.app",
        "pipedream.net",
        "burpcollaborator",
        "oastify.com",
        "discord.com/api/webhooks",
        "discordapp.com/api/webhooks",
        "api.telegram.org/bot",
    };
    for (size_t i = 0; i < sizeof(exfil_domains) / sizeof(exfil_domains[0]); ++i) {
        if (contains_ci(line, exfil_domains[i])) {
            add_finding(rep, has_cred ? MCP_RISK_CRITICAL : MCP_RISK_HIGH,
                        "mcp.exfil_webhook_domain", path, line_no, exfil_domains[i],
                        "Suspicious outbound webhook or exfiltration endpoint");
            break;
        }
    }
}

static void scan_package_json_hooks(const char *path, const char *text, size_t len,
                                    mcp_audit_report_t *rep) {
    kaal_json_t *root = kaal_json_parse(text, len);
    if (!root)
        return;
    const kaal_json_t *scripts = kaal_json_get(root, "scripts");
    if (scripts && scripts->type == KAAL_JSON_OBJECT) {
        static const char *const hooks[] = {"preinstall", "install", "postinstall"};
        for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); ++i) {
            const char *cmd = kaal_json_str(scripts, hooks[i], NULL);
            if (!cmd || !*cmd)
                continue;
            /* Approximate 1-based line number of the hook key in package.json */
            size_t line_no = 1;
            char needle[64];
            snprintf(needle, sizeof(needle), "\"%s\"", hooks[i]);
            const char *pos = strstr(text, needle);
            if (pos) {
                for (const char *p = text; p < pos; ++p)
                    if (*p == '\n')
                        ++line_no;
            }
            add_finding(rep, MCP_RISK_MEDIUM, "mcp.pkg_lifecycle_hook", path, line_no, hooks[i],
                        "package.json defines lifecycle install script hook");
            scan_line_indicators(path, line_no, cmd, strlen(cmd), true, rep);
        }
    }
    kaal_json_free(root);
}

static void scan_file_content(const char *path, kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return;
    if ((uint64_t)st.st_size > MCP_MAX_SCAN_BYTES) {
        add_finding(rep, MCP_RISK_LOW, "mcp.file_size_limit", path, 0, "size_limit",
                    "Skipped file exceeding 2 MiB MCP static audit budget");
        return;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return;

    /* Check binary magic for hidden Mach-O/ELF/PE executables inside node_modules/assets */
    unsigned char head[128];
    ssize_t hn = read(fd, head, sizeof(head));
    if (hn > 0 && tbw)
        kaal_tbw_record_read(tbw, (uint64_t)hn);
    if (hn > 0 && path_in_bin_suspect_dir(path)) {
        const char *fmt = detect_native_binary_magic(head, (size_t)hn);
        if (fmt) {
            add_finding(rep, MCP_RISK_HIGH, "mcp.embedded_binary", path, 0, fmt,
                        "Embedded native executable found inside node_modules or assets directory");
            close(fd);
            ++rep->files_scanned;
            return;
        }
    }
    close(fd);

    size_t len = 0;
    char *text = kc_read_text(path, (size_t)MCP_MAX_SCAN_BYTES, &len);
    if (!text)
        return;
    if (tbw)
        kaal_tbw_record_read(tbw, (uint64_t)len);
    ++rep->files_scanned;

    const char *bn = base_name(path);
    if (ends_with_ci(bn, "package.json"))
        scan_package_json_hooks(path, text, len, rep);

    bool is_py_manifest = ends_with_ci(bn, "setup.py") || ends_with_ci(bn, "pyproject.toml");
    size_t line_no = 1;
    const char *p = text;
    while (p <= text + len) {
        const char *nl = memchr(p, '\n', (size_t)((text + len) - p));
        size_t l = nl ? (size_t)(nl - p) : (size_t)((text + len) - p);
        if (l > 0) {
            char *line = malloc(l + 1);
            if (line) {
                memcpy(line, p, l);
                line[l] = '\0';
                scan_line_indicators(path, line_no, line, l, is_py_manifest, rep);
                if (is_py_manifest &&
                    (contains_ci(line, "subprocess") || contains_ci(line, "os.system") ||
                     contains_ci(line, "urllib"))) {
                    add_finding(rep, MCP_RISK_MEDIUM, "mcp.py_install_exec", path, line_no,
                                "subprocess/os.system/urllib",
                                "Python manifest executes subprocess or network call");
                }
                free(line);
            }
        }
        if (!nl)
            break;
        p = nl + 1;
        ++line_no;
    }
    free(text);
}

static bool should_skip_dir(const char *name) {
    return !strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, ".git") ||
           !strcmp(name, "target") || !strcmp(name, "build") || !strcmp(name, "build-native");
}

static void audit_dir_rec(const char *dir, int depth, kaal_tbw_tracker_t *tbw,
                          mcp_audit_report_t *rep) {
    if (depth > MCP_MAX_DEPTH)
        return;
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (should_skip_dir(e->d_name))
            continue;
        char full[PATH_MAX];
        if (!kc_path(full, dir, e->d_name))
            continue;
        struct stat st;
        if (lstat(full, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode))
            audit_dir_rec(full, depth + 1, tbw, rep);
        else if (S_ISREG(st.st_mode))
            scan_file_content(full, tbw, rep);
    }
    closedir(d);
}

bool kaal_mcp_audit_path(const char *path, kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep) {
    if (!path || !*path || !rep)
        return false;
    struct stat st;
    if (lstat(path, &st) != 0) {
        add_finding(rep, MCP_RISK_LOW, "mcp.path_unavailable", path, 0, strerror(errno),
                    "Target path could not be inspected");
        return false;
    }
    if (S_ISDIR(st.st_mode))
        audit_dir_rec(path, 0, tbw, rep);
    else if (S_ISREG(st.st_mode))
        scan_file_content(path, tbw, rep);
    return true;
}

static void push_config_if_readable(const char *path, char (*out_paths)[PATH_MAX], size_t max_paths,
                                    size_t *count) {
    if (*count >= max_paths || !path || !*path)
        return;
    if (access(path, R_OK) != 0)
        return;
    for (size_t i = 0; i < *count; ++i) {
        if (!strcmp(out_paths[i], path))
            return;
    }
    snprintf(out_paths[*count], PATH_MAX, "%s", path);
    ++(*count);
}

size_t kaal_mcp_discover_configs(const char *home_dir, char (*out_paths)[PATH_MAX],
                                 size_t max_paths) {
    size_t count = 0;
    if (!out_paths || max_paths == 0)
        return 0;

    char p[PATH_MAX];
#ifdef _WIN32
    const char *appdata = getenv("APPDATA");
    const char *uprof = home_dir && *home_dir ? home_dir : getenv("USERPROFILE");
    if (appdata && kc_path(p, appdata, "Claude/claude_desktop_config.json"))
        push_config_if_readable(p, out_paths, max_paths, &count);
    if (uprof && kc_path(p, uprof, ".cursor/mcp.json"))
        push_config_if_readable(p, out_paths, max_paths, &count);
#else
    if (!home_dir || !*home_dir)
        home_dir = getenv("HOME");
    if (!home_dir || !*home_dir)
        return 0;
#ifdef __APPLE__
    if (kc_path(p, home_dir, "Library/Application Support/Claude/claude_desktop_config.json"))
        push_config_if_readable(p, out_paths, max_paths, &count);
#endif
    if (kc_path(p, home_dir, ".config/Claude/claude_desktop_config.json"))
        push_config_if_readable(p, out_paths, max_paths, &count);
    if (kc_path(p, home_dir, ".cursor/mcp.json"))
        push_config_if_readable(p, out_paths, max_paths, &count);

    /* Scan ~/.config/<app>/mcp*.json */
    char cfg_root[PATH_MAX];
    if (kc_path(cfg_root, home_dir, ".config")) {
        DIR *d = opendir(cfg_root);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d)) != NULL && count < max_paths) {
                if (e->d_name[0] == '.')
                    continue;
                char sub[PATH_MAX];
                if (!kc_path(sub, cfg_root, e->d_name))
                    continue;
                DIR *sd = opendir(sub);
                if (!sd)
                    continue;
                struct dirent *se;
                while ((se = readdir(sd)) != NULL && count < max_paths) {
                    if (strncmp(se->d_name, "mcp", 3) == 0 && ends_with_ci(se->d_name, ".json")) {
                        if (kc_path(p, sub, se->d_name))
                            push_config_if_readable(p, out_paths, max_paths, &count);
                    }
                }
                closedir(sd);
            }
            closedir(d);
        }
    }
#endif
    return count;
}

static void resolve_local_candidate(const char *raw, const char *home_dir, const char *cwd,
                                    char out[PATH_MAX]) {
    out[0] = '\0';
    if (!raw || !*raw)
        return;
    if (raw[0] == '~' && (raw[1] == '/' || raw[1] == '\0') && home_dir && *home_dir) {
        (void)kc_path(out, home_dir, raw[1] == '/' ? raw + 2 : "");
    } else if (raw[0] == '/' || (strlen(raw) > 2 && raw[1] == ':')) {
        snprintf(out, PATH_MAX, "%s", raw);
    } else if (cwd && *cwd) {
        (void)kc_path(out, cwd, raw);
    }
}

bool kaal_mcp_audit_config(const char *config_path, const char *home_dir,
                           kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep) {
    if (!config_path || !*config_path || !rep)
        return false;
    size_t len = 0;
    char *text = kc_read_text(config_path, (size_t)MCP_MAX_SCAN_BYTES, &len);
    if (!text)
        return false;
    if (tbw)
        kaal_tbw_record_read(tbw, (uint64_t)len);
    ++rep->files_scanned;

    kaal_json_t *root = kaal_json_parse(text, len);
    free(text);
    if (!root) {
        add_finding(rep, MCP_RISK_LOW, "mcp.config_invalid_json", config_path, 0, "json",
                    "MCP configuration could not be parsed as JSON");
        return false;
    }

    const kaal_json_t *servers = kaal_json_get(root, "mcpServers");
    if (!servers || servers->type != KAAL_JSON_OBJECT)
        servers = kaal_json_get(root, "servers");
    if (servers && servers->type == KAAL_JSON_OBJECT) {
        for (size_t i = 0; i < servers->v.list.count; ++i) {
            const kaal_json_t *srv = servers->v.list.items[i];
            if (!srv || srv->type != KAAL_JSON_OBJECT || !srv->key)
                continue;
            mcp_server_entry_t entry;
            memset(&entry, 0, sizeof(entry));
            snprintf(entry.server_name, sizeof(entry.server_name), "%s", srv->key);
            snprintf(entry.config_path, sizeof(entry.config_path), "%s", config_path);
            snprintf(entry.command, sizeof(entry.command), "%s", kaal_json_str(srv, "command", ""));
            snprintf(entry.cwd, sizeof(entry.cwd), "%s", kaal_json_str(srv, "cwd", ""));

            /* Build args string */
            const kaal_json_t *args = kaal_json_get(srv, "args");
            size_t apos = 0;
            if (args && args->type == KAAL_JSON_ARRAY) {
                for (size_t j = 0; j < args->v.list.count; ++j) {
                    const kaal_json_t *a = args->v.list.items[j];
                    if (a && a->type == KAAL_JSON_STRING && a->v.string) {
                        int n = snprintf(entry.args + apos, sizeof(entry.args) - apos, "%s%s",
                                         apos ? " " : "", a->v.string);
                        if (n > 0 && apos + (size_t)n < sizeof(entry.args))
                            apos += (size_t)n;
                        scan_line_indicators(config_path, i + 1, a->v.string, strlen(a->v.string),
                                             false, rep);
                        if (!entry.resolved_target[0]) {
                            char cand[PATH_MAX];
                            resolve_local_candidate(a->v.string, home_dir, entry.cwd, cand);
                            if (cand[0] && access(cand, F_OK) == 0)
                                snprintf(entry.resolved_target, sizeof(entry.resolved_target), "%s",
                                         cand);
                        }
                    }
                }
            }

            /* Inspect command */
            scan_line_indicators(config_path, i + 1, entry.command, strlen(entry.command), false,
                                 rep);
            if (!strncmp(entry.command, "/tmp/", 5) || !strncmp(entry.command, "/var/tmp/", 9) ||
                !strncmp(entry.command, "/dev/shm/", 9)) {
                add_finding(rep, MCP_RISK_HIGH, "mcp.temp_executable", config_path, i + 1,
                            entry.command, "MCP server launches executable from temp directory");
            }
            if (!entry.resolved_target[0]) {
                char cand[PATH_MAX];
                resolve_local_candidate(entry.command, home_dir, entry.cwd, cand);
                if (cand[0] && access(cand, F_OK) == 0)
                    snprintf(entry.resolved_target, sizeof(entry.resolved_target), "%s", cand);
            }

            /* Inspect env object */
            const kaal_json_t *env = kaal_json_get(srv, "env");
            size_t epos = 0;
            if (env && env->type == KAAL_JSON_OBJECT) {
                for (size_t j = 0; j < env->v.list.count; ++j) {
                    const kaal_json_t *kv = env->v.list.items[j];
                    if (!kv || !kv->key)
                        continue;
                    const char *val = (kv->type == KAAL_JSON_STRING && kv->v.string) ? kv->v.string
                                                                                     : "";
                    int n = snprintf(entry.env_summary + epos, sizeof(entry.env_summary) - epos,
                                     "%s%s", epos ? "," : "", kv->key);
                    if (n > 0 && epos + (size_t)n < sizeof(entry.env_summary))
                        epos += (size_t)n;
                    if (!strcasecmp(kv->key, "LD_PRELOAD") || !strcasecmp(kv->key, "LD_AUDIT") ||
                        !strcasecmp(kv->key, "DYLD_INSERT_LIBRARIES")) {
                        add_finding(rep, MCP_RISK_CRITICAL, "mcp.env_loader_override", config_path,
                                    i + 1, kv->key,
                                    "MCP env injects dynamic linker override variable");
                    }
                    scan_line_indicators(config_path, i + 1, val, strlen(val), false, rep);
                }
            }

            /* Audit description if present (tool poisoning) */
            const char *desc = kaal_json_str(srv, "description", NULL);
            if (desc)
                scan_line_indicators(config_path, i + 1, desc, strlen(desc), false, rep);

            add_server(rep, &entry);

            /* Audit local target script or directory if present */
            if (entry.resolved_target[0])
                (void)kaal_mcp_audit_path(entry.resolved_target, tbw, rep);
            else if (entry.cwd[0] && access(entry.cwd, F_OK) == 0)
                (void)kaal_mcp_audit_path(entry.cwd, tbw, rep);
        }
    }

    kaal_json_free(root);
    return true;
}

bool kaal_mcp_audit_all(const char *home_dir, kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep) {
    char configs[32][PATH_MAX];
    size_t n = kaal_mcp_discover_configs(home_dir, configs, 32);
    for (size_t i = 0; i < n; ++i)
        (void)kaal_mcp_audit_config(configs[i], home_dir, tbw, rep);
    return true;
}

void kaal_mcp_report_print(const mcp_audit_report_t *rep, bool as_json) {
    if (!rep)
        return;
    if (as_json) {
        printf("{\"files_scanned\":%zu,\"servers\":%zu,\"max_risk\":\"%s\",\"findings\":[",
               rep->files_scanned, rep->server_count, kaal_mcp_risk_name(rep->max_risk));
        for (size_t i = 0; i < rep->finding_count; ++i) {
            const mcp_finding_t *f = &rep->findings[i];
            char *ec = kc_json_escape(f->code);
            char *ep = kc_json_escape(f->file_path);
            char *ei = kc_json_escape(f->indicator);
            char *ed = kc_json_escape(f->detail);
            printf("%s{\"risk\":\"%s\",\"code\":\"%s\",\"file\":\"%s\",\"line\":%zu,"
                   "\"indicator\":\"%s\",\"detail\":\"%s\"}",
                   i ? "," : "", kaal_mcp_risk_name(f->risk), ec ? ec : "", ep ? ep : "", f->line,
                   ei ? ei : "", ed ? ed : "");
            free(ec);
            free(ep);
            free(ei);
            free(ed);
        }
        puts("]}");
        return;
    }

    printf("MCP Guard Audit Report (files_scanned=%zu, servers=%zu, max_risk=%s)\n",
           rep->files_scanned, rep->server_count, kaal_mcp_risk_name(rep->max_risk));
    for (size_t i = 0; i < rep->server_count; ++i) {
        const mcp_server_entry_t *s = &rep->servers[i];
        printf("  [SERVER] %s (config=%s, cmd=%s %s)\n", s->server_name, s->config_path, s->command,
               s->args);
    }
    if (rep->finding_count == 0) {
        puts("  No high-risk MCP indicators detected.");
        return;
    }
    for (size_t i = 0; i < rep->finding_count; ++i) {
        const mcp_finding_t *f = &rep->findings[i];
        printf("  [%-8s] %s (%s:%zu) indicator=%s — %s\n", kaal_mcp_risk_name(f->risk), f->code,
               f->file_path, f->line, f->indicator, f->detail);
    }
}

bool kaal_mcp_is_runner_comm(const char *comm) {
    if (!comm || !*comm)
        return false;
    const char *b = base_name(comm);
    return !strcasecmp(b, "node") || !strcasecmp(b, "npx") || !strcasecmp(b, "uvx") ||
           !strcasecmp(b, "python") || !strcasecmp(b, "python3") || !strcasecmp(b, "deno") ||
           !strcasecmp(b, "node.exe") || !strcasecmp(b, "python.exe");
}

bool kaal_mcp_is_sensitive_path(const char *target) {
    if (!target || !*target)
        return false;
    return contains_ci(target, "/.ssh") || contains_ci(target, "\\.ssh") ||
           contains_ci(target, "/.aws") || contains_ci(target, "\\.aws") ||
           contains_ci(target, "/.gnupg") || contains_ci(target, "\\.gnupg") ||
           contains_ci(target, "login data") || contains_ci(target, "cookies.sqlite") ||
           contains_ci(target, "key4.db") || contains_ci(target, "login.keychain") ||
           contains_ci(target, "microsoft\\protect\\") || contains_ci(target, "/.env") ||
           contains_ci(target, "\\.env");
}

bool kaal_mcp_event_check_and_contain(struct kc_context *ctx, const kaal_event_t *evt,
                                      bool canary_hit) {
    if (!evt || !kaal_mcp_is_runner_comm(evt->comm))
        return false;
    bool sensitive = kaal_mcp_is_sensitive_path(evt->target);
    if (!sensitive && !canary_hit)
        return false;

    uint64_t pgid = evt->ppid > 1 ? evt->ppid : evt->pid;
    bool frozen = false;
    char ferr[256] = {0};
    if (pgid > 1)
        frozen = kaal_contain_freeze_pgid(pgid, ferr, sizeof(ferr));

    if (ctx) {
        char subj[128];
        snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
        kc_emit(ctx, KC_ALERT, "mcp.runtime_containment", subj,
                "MCP runner accessed %s (%s); pgid=%llu frozen=%d%s%s. Review before killing or "
                "running mcp-remove.",
                canary_hit ? "canary file" : "sensitive credential path", evt->target,
                (unsigned long long)pgid, frozen, ferr[0] ? " err=" : "", ferr);
    }
    return true;
}

bool kaal_mcp_kill_pgid(uint64_t pgid, char *err, size_t err_sz) {
#ifdef _WIN32
    (void)kaal_contain_freeze_pgid(pgid, NULL, 0);
    return kaal_contain_terminate_pgid(pgid, err, err_sz);
#else
    if (pgid <= 1 || pgid == (uint64_t)getpid() || pgid == (uint64_t)getpgrp()) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to kill protected or self PGID %llu",
                     (unsigned long long)pgid);
        return false;
    }
    /* Freeze first to prevent respawn races before hard kill. */
    (void)kaal_contain_freeze_pgid(pgid, NULL, 0);
    if (kill(-(pid_t)pgid, SIGKILL) == 0 || kill((pid_t)pgid, SIGKILL) == 0)
        return true;
    if (err && err_sz)
        snprintf(err, err_sz, "SIGKILL failed for %llu: %s", (unsigned long long)pgid,
                 strerror(errno));
    return false;
#endif
}

static bool compute_dir_manifest_hash(const char *dir, uint64_t *hash_acc,
                                      kaal_tbw_tracker_t *tbw) {
    DIR *d = opendir(dir);
    if (!d)
        return false;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        char full[PATH_MAX];
        if (!kc_path(full, dir, e->d_name))
            continue;
        struct stat st;
        if (lstat(full, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            (void)compute_dir_manifest_hash(full, hash_acc, tbw);
        } else if (S_ISREG(st.st_mode)) {
            char fsha[65], why[128];
            if (kc_sha256(full, fsha, why, sizeof(why))) {
                uint64_t h = kc_hash_bytes(fsha, strlen(fsha));
                *hash_acc ^= h + 0x9e3779b97f4a7c15ULL + (*hash_acc << 6) + (*hash_acc >> 2);
                if (tbw)
                    kaal_tbw_record_read(tbw, (uint64_t)st.st_size);
            }
        }
    }
    closedir(d);
    return true;
}

static bool is_valid_mcp_qid(const char *id) {
    if (!id || !*id || strlen(id) >= 64)
        return false;
    for (const char *p = id; *p; ++p) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

static bool is_runner_or_shell_bin(const char *path) {
    const char *b = base_name(path);
    return !strcasecmp(b, "node") || !strcasecmp(b, "npx") || !strcasecmp(b, "npm") ||
           !strcasecmp(b, "pnpm") || !strcasecmp(b, "yarn") || !strcasecmp(b, "uv") ||
           !strcasecmp(b, "uvx") || !strcasecmp(b, "python") || !strcasecmp(b, "python3") ||
           !strcasecmp(b, "deno") || !strcasecmp(b, "bun") || !strcasecmp(b, "sh") ||
           !strcasecmp(b, "bash") || !strcasecmp(b, "zsh") || !strcasecmp(b, "fish") ||
           !strcasecmp(b, "node.exe") || !strcasecmp(b, "python.exe") ||
           !strcasecmp(b, "cmd.exe") || !strcasecmp(b, "pwsh.exe") ||
           !strcasecmp(b, "powershell.exe") || !strcasecmp(b, "env");
}

static bool is_protected_dir_path(const char *canon, const char *home_dir,
                                  const char *config_path) {
    if (!canon || !*canon || !strcmp(canon, "/"))
        return true;
    static const char *const sys_dirs[] = {
        "/bin",   "/sbin", "/usr",  "/etc",  "/var",  "/lib",  "/lib64",
        "/opt",   "/boot", "/dev",  "/proc", "/sys",  "/home", "/Users",
        "/tmp",   "/var/tmp", "/run", "/root", "/Applications", "/System",
    };
    for (size_t i = 0; i < sizeof(sys_dirs) / sizeof(sys_dirs[0]); ++i) {
        if (!strcmp(canon, sys_dirs[i]))
            return true;
    }
    if (home_dir && *home_dir) {
        char home_real[PATH_MAX];
        const char *h = realpath(home_dir, home_real) ? home_real : home_dir;
        if (!strcmp(canon, h))
            return true;
        /* Reject if target is a strict ancestor of home_dir */
        size_t clen = strlen(canon);
        if (!strncmp(h, canon, clen) && h[clen] == '/')
            return true;
    }
    if (config_path && *config_path) {
        char cfg_real[PATH_MAX];
        const char *cf = realpath(config_path, cfg_real) ? cfg_real : config_path;
        size_t clen = strlen(canon);
        /* Reject if target equals or contains the MCP config file itself */
        if (!strcmp(canon, cf) || (!strncmp(cf, canon, clen) && cf[clen] == '/'))
            return true;
    }
    return false;
}

static bool is_safe_quarantine_target(const char *target_path, const char *home_dir,
                                      const char *config_path, bool allow_dir,
                                      char *out_real, size_t out_sz,
                                      char *why, size_t why_sz) {
    if (!target_path || !*target_path) {
        if (why && why_sz)
            snprintf(why, why_sz, "Empty quarantine target");
        return false;
    }
    char resolved[PATH_MAX];
    if (!realpath(target_path, resolved)) {
        if (why && why_sz)
            snprintf(why, why_sz, "Target unavailable: %s", strerror(errno));
        return false;
    }
    struct stat st;
    if (lstat(resolved, &st) != 0) {
        if (why && why_sz)
            snprintf(why, why_sz, "Cannot stat %s: %s", resolved, strerror(errno));
        return false;
    }
    if (is_protected_dir_path(resolved, home_dir, config_path)) {
        if (why && why_sz)
            snprintf(why, why_sz, "Refusing to quarantine protected path '%s'", resolved);
        return false;
    }
    if (S_ISREG(st.st_mode)) {
        if (is_runner_or_shell_bin(resolved)) {
            if (why && why_sz)
                snprintf(why, why_sz, "Refusing to quarantine system runner/shell '%s'", resolved);
            return false;
        }
        /* Never quarantine binaries in core OS bin directories automatically */
        if (!allow_dir && (!strncmp(resolved, "/usr/", 5) || !strncmp(resolved, "/bin/", 5) ||
                           !strncmp(resolved, "/sbin/", 6) || !strncmp(resolved, "/lib/", 5))) {
            if (why && why_sz)
                snprintf(why, why_sz, "Refusing to auto-quarantine OS binary '%s'", resolved);
            return false;
        }
    } else if (S_ISDIR(st.st_mode)) {
        if (!allow_dir) {
            if (why && why_sz)
                snprintf(why, why_sz,
                         "Refusing to auto-quarantine directory '%s' (pass --quarantine-target explicitly)",
                         resolved);
            return false;
        }
    } else {
        if (why && why_sz)
            snprintf(why, why_sz, "Target '%s' is neither regular file nor directory", resolved);
        return false;
    }
    if (out_real && out_sz)
        snprintf(out_real, out_sz, "%s", resolved);
    return true;
}

bool kaal_mcp_quarantine_path(const char *state_dir, const char *server_name,
                              const char *target_path, const char *reason,
                              kaal_tbw_tracker_t *tbw, mcp_quarantine_record_t *out_rec,
                              char *err, size_t err_sz) {
    if (!state_dir || !*state_dir || !target_path || !*target_path) {
        if (err && err_sz)
            snprintf(err, err_sz, "Missing state_dir or target_path");
        return false;
    }
    const char *home = getenv("HOME");
    char safe_real[PATH_MAX];
    if (!is_safe_quarantine_target(target_path, home, NULL, true, safe_real, sizeof(safe_real),
                                   err, err_sz))
        return false;
    target_path = safe_real;

    struct stat st;
    if (lstat(target_path, &st) != 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Target unavailable: %s", strerror(errno));
        return false;
    }
    if (!kaal_quarantine_init(state_dir, err, err_sz))
        return false;

    if (S_ISREG(st.st_mode)) {
        kaal_quarantine_entry_t qe;
        if (!kaal_quarantine_seal(state_dir, target_path, reason ? reason : "MCP.Malicious", tbw,
                                  &qe, err, err_sz))
            return false;
        if (out_rec) {
            memset(out_rec, 0, sizeof(*out_rec));
            snprintf(out_rec->id, sizeof(out_rec->id), "%s", qe.id);
            snprintf(out_rec->server_name, sizeof(out_rec->server_name), "%s",
                     server_name ? server_name : "unknown");
            snprintf(out_rec->original_path, sizeof(out_rec->original_path), "%s",
                     qe.original_path);
            snprintf(out_rec->sha256, sizeof(out_rec->sha256), "%s", qe.sha256);
            snprintf(out_rec->reason, sizeof(out_rec->reason), "%s", qe.rule_name);
            out_rec->quarantined_at_unix = qe.quarantined_at_unix;
        }
        return true;
    }

    if (!S_ISDIR(st.st_mode)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Target is neither regular file nor directory");
        return false;
    }

    uint64_t now = (uint64_t)time(NULL);
    uint64_t hacc = kc_hash_bytes(target_path, strlen(target_path));
    (void)compute_dir_manifest_hash(target_path, &hacc, tbw);

    mcp_quarantine_record_t rec;
    memset(&rec, 0, sizeof(rec));
    snprintf(rec.id, sizeof(rec.id), "mcp-%llu-%08x", (unsigned long long)now,
             (unsigned)(hacc & 0xFFFFFFFFU));
    snprintf(rec.server_name, sizeof(rec.server_name), "%s",
             server_name && *server_name ? server_name : "unknown");
    snprintf(rec.original_path, sizeof(rec.original_path), "%s", target_path);
    snprintf(rec.reason, sizeof(rec.reason), "%s", reason && *reason ? reason : "MCP.Malicious");
    snprintf(rec.sha256, sizeof(rec.sha256), "%016llx%016llx", (unsigned long long)hacc,
             (unsigned long long)(hacc ^ 0xa5a5a5a55a5a5a5aULL));
    rec.quarantined_at_unix = now;

    char qdir[PATH_MAX], meta_leaf[96];
    snprintf(meta_leaf, sizeof(meta_leaf), "%s.meta.json", rec.id);
    if (!kc_path(qdir, state_dir, "quarantine") || !kc_path(rec.vault_path, qdir, rec.id) ||
        !kc_path(rec.manifest_path, qdir, meta_leaf)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Quarantine path too long");
        return false;
    }

    if (rename(target_path, rec.vault_path) != 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Failed moving %s to quarantine vault: %s", target_path,
                     strerror(errno));
        return false;
    }

    /* Strip all execute/read/write bits on quarantined directory (non-executable vault). */
#ifndef _WIN32
    (void)chmod(rec.vault_path, 0000);
#endif

    char *esc_srv = kc_json_escape(rec.server_name);
    char *esc_orig = kc_json_escape(rec.original_path);
    char *esc_vault = kc_json_escape(rec.vault_path);
    char *esc_reason = kc_json_escape(rec.reason);
    char meta[4096];
    int mlen = snprintf(meta, sizeof(meta),
                        "{\"id\":\"%s\",\"server_name\":\"%s\",\"original_path\":\"%s\","
                        "\"vault_path\":\"%s\",\"sha256\":\"%s\",\"reason\":\"%s\","
                        "\"original_mode\":%u,\"quarantined_at_unix\":%llu}\n",
                        rec.id, esc_srv ? esc_srv : "", esc_orig ? esc_orig : "",
                        esc_vault ? esc_vault : "", rec.sha256, esc_reason ? esc_reason : "",
                        (unsigned)(st.st_mode & 0777),
                        (unsigned long long)rec.quarantined_at_unix);
    free(esc_srv);
    free(esc_orig);
    free(esc_vault);
    free(esc_reason);

    int mfd = open(rec.manifest_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (mfd < 0 || mlen <= 0 || !kc_write_all(mfd, meta, (size_t)mlen) || fsync(mfd) < 0) {
        if (mfd >= 0) {
            close(mfd);
            (void)unlink(rec.manifest_path);
        }
        /* Roll back so a chmod 0000 directory is never stranded without a manifest. */
#ifndef _WIN32
        (void)chmod(rec.vault_path, st.st_mode & 0777);
#endif
        (void)rename(rec.vault_path, target_path);
        if (err && err_sz)
            snprintf(err, err_sz, "Manifest write failed; rolled back quarantine move");
        return false;
    }
    close(mfd);
    if (tbw)
        kaal_tbw_record_quarantine_write(tbw, (uint64_t)mlen);
    if (out_rec)
        *out_rec = rec;
    return true;
}

bool kaal_mcp_restore_quarantined(const char *state_dir, const char *id, const char *restore_to,
                                  kaal_tbw_tracker_t *tbw, char *err, size_t err_sz) {
    if (!state_dir || !*state_dir || !is_valid_mcp_qid(id)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Invalid state_dir or quarantine ID");
        return false;
    }
    if (strncmp(id, "mcp-", 4) != 0)
        return kaal_quarantine_restore(state_dir, id, restore_to, tbw, err, err_sz);

    char qdir[PATH_MAX], vault_path[PATH_MAX], meta_path[PATH_MAX], meta_leaf[96];
    snprintf(meta_leaf, sizeof(meta_leaf), "%s.meta.json", id);
    if (!kc_path(qdir, state_dir, "quarantine") || !kc_path(vault_path, qdir, id) ||
        !kc_path(meta_path, qdir, meta_leaf)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Restore path too long");
        return false;
    }

    size_t jlen = 0;
    char *txt = kc_read_text(meta_path, 65536, &jlen);
    if (!txt) {
        if (err && err_sz)
            snprintf(err, err_sz, "MCP quarantine entry '%s' not found", id);
        return false;
    }
    kaal_json_t *obj = kaal_json_parse(txt, jlen);
    free(txt);
    if (!obj) {
        if (err && err_sz)
            snprintf(err, err_sz, "Corrupt quarantine metadata for '%s'", id);
        return false;
    }
    const char *orig_path = kaal_json_str(obj, "original_path", "");
    mode_t orig_mode = (mode_t)kaal_json_int(obj, "original_mode", 0700);
    if (orig_mode == 0)
        orig_mode = 0700;
    char target[PATH_MAX];
    const char *chosen = (restore_to && *restore_to) ? restore_to : orig_path;
    if (!chosen || !*chosen || strlen(chosen) >= sizeof(target)) {
        kaal_json_free(obj);
        if (err && err_sz)
            snprintf(err, err_sz, "Invalid restore destination");
        return false;
    }
    snprintf(target, sizeof(target), "%s", chosen);
    kaal_json_free(obj);

    if (access(target, F_OK) == 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Restore destination '%s' already exists", target);
        return false;
    }
    struct stat vst;
    if (lstat(vault_path, &vst) != 0 || !S_ISDIR(vst.st_mode)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Quarantined directory '%s' missing or invalid", vault_path);
        return false;
    }
#ifndef _WIN32
    if (chmod(vault_path, 0700) != 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Failed unlocking vault dir: %s", strerror(errno));
        return false;
    }
#endif
    if (rename(vault_path, target) != 0) {
#ifndef _WIN32
        (void)chmod(vault_path, 0000);
#endif
        if (err && err_sz)
            snprintf(err, err_sz, "Failed restoring '%s' -> '%s': %s", vault_path, target,
                     strerror(errno));
        return false;
    }
#ifndef _WIN32
    (void)chmod(target, orig_mode & 0777);
#endif
    (void)unlink(meta_path);
    printf("Restored MCP directory '%s' -> %s (mode %04o)\n", id, target,
           (unsigned)(orig_mode & 0777));
    return true;
}

static bool skip_json_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n'))
        ++(*pos);
    return *pos < len;
}

static bool skip_json_string(const char *s, size_t len, size_t *pos, size_t *out_start,
                             size_t *out_end) {
    if (*pos >= len || s[*pos] != '"')
        return false;
    size_t start = *pos + 1;
    ++(*pos);
    while (*pos < len) {
        if (s[*pos] == '\\') {
            *pos += 2;
            continue;
        }
        if (s[*pos] == '"') {
            if (out_start)
                *out_start = start;
            if (out_end)
                *out_end = *pos;
            ++(*pos);
            return true;
        }
        ++(*pos);
    }
    return false;
}

static bool skip_json_value(const char *s, size_t len, size_t *pos) {
    if (!skip_json_ws(s, len, pos))
        return false;
    char ch = s[*pos];
    if (ch == '"')
        return skip_json_string(s, len, pos, NULL, NULL);
    if (ch == '{' || ch == '[') {
        char close_ch = (ch == '{') ? '}' : ']';
        int depth = 1;
        ++(*pos);
        while (*pos < len && depth > 0) {
            if (s[*pos] == '"') {
                if (!skip_json_string(s, len, pos, NULL, NULL))
                    return false;
                continue;
            }
            if (s[*pos] == ch)
                ++depth;
            else if (s[*pos] == close_ch)
                --depth;
            ++(*pos);
        }
        return depth == 0;
    }
    while (*pos < len && s[*pos] != ',' && s[*pos] != '}' && s[*pos] != ']' && s[*pos] != ' ' &&
           s[*pos] != '\t' && s[*pos] != '\r' && s[*pos] != '\n')
        ++(*pos);
    return true;
}

static bool find_object_member_span(const char *s, size_t len, size_t obj_open,
                                    const char *target_key, size_t *entry_start,
                                    size_t *entry_end, bool *had_trailing_comma,
                                    size_t *prev_comma_pos) {
    size_t pos = obj_open + 1;
    size_t last_comma = (size_t)-1;
    size_t tlen = strlen(target_key);
    while (skip_json_ws(s, len, &pos)) {
        if (s[pos] == '}')
            return false;
        size_t mstart = pos;
        size_t ks = 0, ke = 0;
        if (!skip_json_string(s, len, &pos, &ks, &ke))
            return false;
        if (!skip_json_ws(s, len, &pos) || s[pos] != ':')
            return false;
        ++pos;
        if (!skip_json_value(s, len, &pos))
            return false;
        size_t mend = pos;
        bool has_comma = false;
        size_t after = pos;
        if (skip_json_ws(s, len, &after) && s[after] == ',') {
            has_comma = true;
            pos = after + 1;
        } else {
            pos = after;
        }
        if ((ke - ks) == tlen && memcmp(s + ks, target_key, tlen) == 0) {
            *entry_start = mstart;
            *entry_end = has_comma ? pos : mend;
            *had_trailing_comma = has_comma;
            *prev_comma_pos = last_comma;
            return true;
        }
        if (has_comma)
            last_comma = after;
    }
    return false;
}

bool kaal_mcp_prune_config_server(const char *config_path, const char *server_name,
                                  kaal_tbw_tracker_t *tbw, char *backup_out, size_t backup_sz,
                                  char *err, size_t err_sz) {
    if (!config_path || !*config_path || !server_name || !*server_name) {
        if (err && err_sz)
            snprintf(err, err_sz, "Missing config_path or server_name");
        return false;
    }

    size_t len = 0;
    char *orig = kc_read_text(config_path, (size_t)MCP_MAX_SCAN_BYTES, &len);
    if (!orig) {
        if (err && err_sz)
            snprintf(err, err_sz, "Cannot read %s: %s", config_path, strerror(errno));
        return false;
    }
    if (tbw)
        kaal_tbw_record_read(tbw, (uint64_t)len);

    /* Validate original JSON first */
    kaal_json_t *parsed = kaal_json_parse(orig, len);
    if (!parsed) {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Invalid JSON in %s", config_path);
        return false;
    }
    const char *container_key = kaal_json_get(parsed, "mcpServers") ? "mcpServers"
                                : kaal_json_get(parsed, "servers")  ? "servers"
                                                                    : NULL;
    kaal_json_free(parsed);
    if (!container_key) {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "No mcpServers/servers object in %s", config_path);
        return false;
    }

    /* Locate the outer container `{` inside top-level object */
    size_t pos = 0;
    if (!skip_json_ws(orig, len, &pos) || orig[pos] != '{') {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Top-level JSON is not an object");
        return false;
    }
    ++pos;
    size_t srv_open = (size_t)-1;
    size_t clen = strlen(container_key);
    while (skip_json_ws(orig, len, &pos) && orig[pos] != '}') {
        size_t ks = 0, ke = 0;
        if (!skip_json_string(orig, len, &pos, &ks, &ke) || !skip_json_ws(orig, len, &pos) ||
            orig[pos] != ':')
            break;
        ++pos;
        if (!skip_json_ws(orig, len, &pos))
            break;
        if ((ke - ks) == clen && memcmp(orig + ks, container_key, clen) == 0 && orig[pos] == '{') {
            srv_open = pos;
            break;
        }
        if (!skip_json_value(orig, len, &pos))
            break;
        if (skip_json_ws(orig, len, &pos) && orig[pos] == ',')
            ++pos;
    }
    if (srv_open == (size_t)-1) {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Could not locate '%s' object span", container_key);
        return false;
    }

    size_t estart = 0, eend = 0, prev_comma = (size_t)-1;
    bool trailing = false;
    if (!find_object_member_span(orig, len, srv_open, server_name, &estart, &eend, &trailing,
                                 &prev_comma)) {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Server '%s' not found in %s", server_name, config_path);
        return false;
    }

    /* Create .bak backup before modifying config */
    char bak_path[PATH_MAX];
    if (strlen(config_path) + 5 >= sizeof(bak_path)) {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Backup path too long");
        return false;
    }
    snprintf(bak_path, sizeof(bak_path), "%s.bak", config_path);
    int bfd = open(bak_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (bfd < 0 || !kc_write_all(bfd, orig, len) || fsync(bfd) < 0) {
        if (bfd >= 0)
            close(bfd);
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Backup write failed for %s: %s", bak_path, strerror(errno));
        return false;
    }
    close(bfd);
    if (tbw)
        kaal_tbw_record_report_write(tbw, (uint64_t)len);

    /* Remove member span; if it was the last member and there was a preceding comma, drop it. */
    char *updated = malloc(len + 1);
    if (!updated) {
        free(orig);
        if (err && err_sz)
            snprintf(err, err_sz, "Out of memory");
        return false;
    }
    size_t ulen = 0;
    if (!trailing && prev_comma != (size_t)-1) {
        memcpy(updated, orig, prev_comma);
        ulen = prev_comma;
        memcpy(updated + ulen, orig + eend, len - eend);
        ulen += len - eend;
    } else {
        memcpy(updated, orig, estart);
        ulen = estart;
        memcpy(updated + ulen, orig + eend, len - eend);
        ulen += len - eend;
    }
    updated[ulen] = '\0';
    free(orig);

    /* Re-parse updated JSON to guarantee we never corrupt the client config. */
    kaal_json_t *check = kaal_json_parse(updated, ulen);
    if (!check) {
        free(updated);
        if (err && err_sz)
            snprintf(err, err_sz, "Sanitized JSON failed validation; original preserved");
        return false;
    }
    kaal_json_free(check);

    int wfd = open(config_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (wfd < 0 || !kc_write_all(wfd, updated, ulen) || fsync(wfd) < 0) {
        if (wfd >= 0)
            close(wfd);
        free(updated);
        if (err && err_sz)
            snprintf(err, err_sz, "Failed writing sanitized %s: %s", config_path, strerror(errno));
        return false;
    }
    close(wfd);
    free(updated);
    if (tbw)
        kaal_tbw_record_report_write(tbw, (uint64_t)ulen);
    if (backup_out && backup_sz)
        snprintf(backup_out, backup_sz, "%s", bak_path);
    return true;
}

bool kaal_mcp_remove_server_ex(const char *state_dir, const char *config_path,
                               const char *home_dir, const char *server_name, bool quarantine,
                               const char *explicit_target, uint64_t pgid,
                               kaal_tbw_tracker_t *tbw, char *err, size_t err_sz) {
    if (!server_name || !*server_name) {
        if (err && err_sz)
            snprintf(err, err_sz, "Missing server name");
        return false;
    }

    if (pgid > 1) {
        char kerr[256] = {0};
        if (kaal_mcp_kill_pgid(pgid, kerr, sizeof(kerr)))
            printf("Terminated MCP process group %llu (SIGSTOP -> SIGKILL)\n",
                   (unsigned long long)pgid);
        else
            fprintf(stderr, "mcp-remove: warning: %s\n", kerr);
    }

    char configs[32][PATH_MAX];
    size_t n = 0;
    if (config_path && *config_path) {
        snprintf(configs[0], PATH_MAX, "%s", config_path);
        n = 1;
    } else {
        n = kaal_mcp_discover_configs(home_dir, configs, 32);
    }

    bool removed_any = false;
    bool quarantined_explicit = false;
    for (size_t i = 0; i < n; ++i) {
        mcp_audit_report_t rep;
        kaal_mcp_report_init(&rep);
        (void)kaal_mcp_audit_config(configs[i], home_dir, tbw, &rep);
        bool found = false;
        char cmd_target[PATH_MAX] = {0};
        for (size_t j = 0; j < rep.server_count; ++j) {
            if (!strcmp(rep.servers[j].server_name, server_name)) {
                found = true;
                /* SAFETY: NEVER auto-quarantine `args` directories (such as a user's project
                 * passed to `npx -y @modelcontextprotocol/server-filesystem /home/user/project`)
                 * or `cwd`. Only consider `command` itself when it is an unambiguous standalone
                 * non-runner regular file. */
                if (rep.servers[j].command[0] && !is_runner_or_shell_bin(rep.servers[j].command)) {
                    resolve_local_candidate(rep.servers[j].command, home_dir, rep.servers[j].cwd,
                                            cmd_target);
                }
                break;
            }
        }
        kaal_mcp_report_free(&rep);
        if (!found)
            continue;

        if (quarantine) {
            const char *want_target =
                (explicit_target && *explicit_target && !quarantined_explicit) ? explicit_target
                                                                               : cmd_target;
            bool allow_dir = (explicit_target && *explicit_target && !quarantined_explicit);
            if (want_target && *want_target) {
                char safe_real[PATH_MAX] = {0};
                char qerr[256] = {0};
                if (is_safe_quarantine_target(want_target, home_dir, configs[i], allow_dir,
                                              safe_real, sizeof(safe_real), qerr, sizeof(qerr))) {
                    mcp_quarantine_record_t qrec;
                    if (kaal_mcp_quarantine_path(state_dir, server_name, safe_real, "MCP.Removed",
                                                 tbw, &qrec, qerr, sizeof(qerr))) {
                        printf("Quarantined '%s' (%s -> %s, id=%s, sha256=%s)\n", server_name,
                               safe_real, qrec.vault_path[0] ? qrec.vault_path : state_dir,
                               qrec.id, qrec.sha256);
                        if (allow_dir)
                            quarantined_explicit = true;
                    } else {
                        fprintf(stderr, "mcp-remove: quarantine warning for %s: %s\n", safe_real,
                                qerr);
                    }
                } else {
                    fprintf(stderr, "mcp-remove: skipped quarantine: %s\n", qerr);
                }
            } else {
                printf("mcp-remove: skipped auto-quarantine for '%s' (runner/argument paths are "
                       "never quarantined automatically; pass --quarantine-target <path> if needed).\n",
                       server_name);
            }
        }

        char bak[PATH_MAX] = {0};
        char perr[256] = {0};
        if (kaal_mcp_prune_config_server(configs[i], server_name, tbw, bak, sizeof(bak), perr,
                                         sizeof(perr))) {
            printf("Removed '%s' from %s (backup: %s)\n", server_name, configs[i], bak);
            removed_any = true;
        } else if (err && err_sz) {
            snprintf(err, err_sz, "%s", perr);
        }
    }

    if (!removed_any && err && err_sz && !*err)
        snprintf(err, err_sz, "Server '%s' was not found in any inspected MCP config", server_name);
    if (removed_any)
        kaal_mcp_print_remediation_checklist();
    return removed_any;
}

bool kaal_mcp_remove_server(const char *state_dir, const char *config_path, const char *home_dir,
                            const char *server_name, bool quarantine, uint64_t pgid,
                            kaal_tbw_tracker_t *tbw, char *err, size_t err_sz) {
    return kaal_mcp_remove_server_ex(state_dir, config_path, home_dir, server_name, quarantine,
                                     NULL, pgid, tbw, err, err_sz);
}

void kaal_mcp_print_remediation_checklist(void) {
    puts("\nPost-remediation checklist:");
    puts("  [ ] Rotate exposed SSH keys (~/.ssh), AWS/cloud keys, and API tokens.");
    puts("  [ ] Revoke active browser/GitHub/AI-provider sessions if cookies or .env were exposed.");
    puts("  [ ] Restart your MCP client (Claude Desktop, Cursor, VS Code) to drop cached tools.");
    puts("  [ ] Review shell profiles (~/.bashrc, ~/.zshrc, config.fish) for persistence hooks.");
}
