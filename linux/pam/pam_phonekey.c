/* pam_phonekey: minimal PAM auth module. Asks phonekeyd (over a Unix socket) whether the user approved this request
 * with a phone fingerprint. No crypto and no networking here; the daemon verifies the signed challenge.
 *
 * Intended use: "auth sufficient pam_phonekey.so" -- it can only ADD a way in; any error falls through to the next module
 * (password). Module arguments: socket=PATH  server_uid=N  timeout=SECS
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#if defined(__has_include) && __has_include(<security/pam_modules.h>)
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#else
#include "pam_compat.h"
#endif

#define DEFAULT_SOCKET "/run/phonekey/auth.sock"
#define DEFAULT_TIMEOUT 35
#define PK_EXPORT __attribute__((visibility("default")))

static long now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000L + t.tv_nsec / 1000000L; }

static void info(pam_handle_t *h, const char *text) {
    const void *c = NULL;
    if (pam_get_item(h, PAM_CONV, &c) != PAM_SUCCESS || !c) return;
    const struct pam_conv *conv = c;
    if (!conv->conv) return;
    struct pam_message m = { PAM_TEXT_INFO, text };
    const struct pam_message *pm = &m;
    struct pam_response *resp = NULL;
    if (conv->conv(1, &pm, &resp, conv->appdata_ptr) == PAM_SUCCESS && resp) { free(resp->resp); free(resp); }
}

static int write_all(int fd, const void *b, size_t n) {
    const char *p = b;
    while (n) { ssize_t w = write(fd, p, n); if (w < 0) { if (errno == EINTR) continue; return -1; } p += w; n -= (size_t)w; }
    return 0;
}

/* Read exactly n bytes before deadline. Returns 0 ok, -1 error/closed, -2 timeout. Calls hook once after hook_ms. */
static int read_deadline(int fd, void *buf, size_t n, long deadline, pam_handle_t *h, int *told) {
    char *p = buf;
    while (n) {
        long left = deadline - now_ms();
        if (left <= 0) return -2;
        long slice = (!*told && left > 1500) ? 1000 : left;     /* after 1s of silence, tell the user to look at the phone */
        struct pollfd pf = { fd, POLLIN, 0 };
        int r = poll(&pf, 1, (int)slice);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) { if (!*told) { *told = 1; info(h, "PhoneKey: approve this request on your phone (or wait to use your password)"); } continue; }
        ssize_t g = read(fd, p, n);
        if (g <= 0) { if (g < 0 && errno == EINTR) continue; return -1; }
        p += g; n -= (size_t)g;
    }
    return 0;
}

static int valid_name(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > 32) return 0;
    for (; *s; s++) if ((unsigned char)*s < 0x21 || (unsigned char)*s > 0x7e || *s == '"' || *s == '\\') return 0;
    return 1;
}

/* Display-only context for the phone: this process's own command line (for sudo: "sudo apt update").
 * Written JSON-safe: only printable ASCII, no quotes/backslashes. The daemon sanitises again and signs it into the request. */
static size_t cmdline_text(char *out, size_t cap) {
    char raw[400]; size_t n = 0, o = 0;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { ssize_t r = read(fd, raw, sizeof raw); n = r > 0 ? (size_t)r : 0; close(fd); }
    for (size_t i = 0; i < n && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == 0) c = ' ';
        out[o++] = (c < 0x20 || c > 0x7e || c == '"' || c == '\\') ? '?' : (char)c;
    }
    out[o] = 0;
    return o;
}

/* Is `user` already logged in graphically? (then the gdm-password prompt is the lock screen, not the login screen) */
static int has_gui_session(const char *user) {
    struct passwd *pw = getpwnam(user);
    if (!pw) return 0;
    char p[128];
    snprintf(p, sizeof p, "/run/user/%lu/gnome-session-leader-fifo", (unsigned long)pw->pw_uid);
    return access(p, F_OK) == 0;
}

PK_EXPORT PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags;
    const char *sockpath = DEFAULT_SOCKET;
    int timeout = DEFAULT_TIMEOUT;
    long server_uid = -1;
    for (int i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "socket=", 7)) sockpath = argv[i] + 7;
        else if (!strncmp(argv[i], "server_uid=", 11)) server_uid = atol(argv[i] + 11);
        else if (!strncmp(argv[i], "timeout=", 8)) { timeout = atoi(argv[i] + 8); if (timeout < 1 || timeout > 120) timeout = DEFAULT_TIMEOUT; }
    }
    if (server_uid < 0) {                                   /* default: the dedicated 'phonekey' system user */
        struct passwd *pw = getpwnam("phonekey");
        if (!pw) return PAM_AUTHINFO_UNAVAIL;
        server_uid = pw->pw_uid;
    }
    const char *user = NULL, *service = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !valid_name(user)) return PAM_IGNORE;
    if (pam_get_item(pamh, PAM_SERVICE, (const void **)&service) != PAM_SUCCESS || !valid_name(service)) return PAM_IGNORE;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return PAM_AUTHINFO_UNAVAIL;
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    if (strlen(sockpath) >= sizeof sa.sun_path) { close(fd); return PAM_AUTHINFO_UNAVAIL; }
    strcpy(sa.sun_path, sockpath);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { close(fd); return PAM_AUTHINFO_UNAVAIL; }   /* daemon down -> password */

    struct ucred cr; socklen_t cl = sizeof cr;                /* never talk to a socket not served by the real daemon */
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) < 0 || (long)cr.uid != server_uid) { close(fd); return PAM_AUTHINFO_UNAVAIL; }

    char detail[400], body[768];
    cmdline_text(detail, sizeof detail);
    int n = snprintf(body, sizeof body, "{\"op\":\"auth\",\"user\":\"%s\",\"service\":\"%s\",\"detail\":\"%s\",\"session\":%s}",
                     user, service, detail, has_gui_session(user) ? "true" : "false");
    if (n <= 0 || n >= (int)sizeof body) { close(fd); return PAM_IGNORE; }
    uint32_t hdr = htonl((uint32_t)n);
    if (write_all(fd, &hdr, 4) || write_all(fd, body, (size_t)n)) { close(fd); return PAM_AUTHINFO_UNAVAIL; }

    long deadline = now_ms() + timeout * 1000L;
    int told = 0;
    uint32_t rl;
    int rc = read_deadline(fd, &rl, 4, deadline, pamh, &told);
    char resp[64];
    if (rc == 0) {
        rl = ntohl(rl);
        if (rl == 0 || rl >= sizeof resp) rc = -1;
        else if ((rc = read_deadline(fd, resp, rl, deadline, pamh, &told)) == 0) resp[rl] = 0;
    }
    close(fd);
    if (rc != 0) return PAM_AUTHINFO_UNAVAIL;                 /* timeout / daemon died mid-request -> password */
    if (!strcmp(resp, "{\"result\":\"ok\"}")) return PAM_SUCCESS;   /* the ONLY success path: exact reply from the verified daemon */
    if (!strcmp(resp, "{\"result\":\"unsupported\"}")) return PAM_IGNORE;
    if (!strcmp(resp, "{\"result\":\"denied\"}") || !strcmp(resp, "{\"result\":\"ratelimited\"}")) return PAM_AUTH_ERR;
    return PAM_AUTHINFO_UNAVAIL;
}

PK_EXPORT PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
