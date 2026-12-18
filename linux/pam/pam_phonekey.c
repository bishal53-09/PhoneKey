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
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#if defined(__has_include) && __has_include(<security/pam_modules.h>)
#include <security/pam_modules.h>
#if __has_include(<security/pam_appl.h>)
#include <security/pam_appl.h>
#endif
#if __has_include(<security/pam_ext.h>)
#include <security/pam_ext.h>
#endif
#else
#include "pam_compat.h"
#endif
#ifdef __APPLE__
#include <sys/sysctl.h>
#define DEFAULT_SOCKET "/var/db/phonekey/run/auth.sock"
#define SERVER_USER "_phonekey"
#else
#define DEFAULT_SOCKET "/run/phonekey/auth.sock"
#define SERVER_USER "phonekey"
#endif
#define DEFAULT_TIMEOUT 35
#ifdef MSG_NOSIGNAL
#define PK_NOSIGNAL MSG_NOSIGNAL
#else
#define PK_NOSIGNAL 0          /* macOS: SO_NOSIGPIPE is set on the socket instead */
#endif
#define PK_EXPORT __attribute__((visibility("default")))

/* Diagnostics only: never the user, command line or anything secret. Failures at NOTICE, normal entry at DEBUG
 * (Linux: journalctl -t sudo | grep pam_phonekey;  macOS: log show --predicate 'eventMessage CONTAINS "pam_phonekey"' --info --debug). */
static void plog(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void plog(int prio, const char *fmt, ...) { va_list ap; va_start(ap, fmt); vsyslog(LOG_AUTHPRIV | prio, fmt, ap); va_end(ap); }

static long now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000L + t.tv_nsec / 1000000L; }

static void info(pam_handle_t *h, const char *text) {
    const void *c = NULL;
    if (pam_get_item(h, PAM_CONV, &c) != PAM_SUCCESS || !c) return;
    const struct pam_conv *conv = c;
    if (!conv->conv) return;
    char buf[160];                                  /* OpenPAM's struct wants a mutable char *, Linux-PAM a const one */
    snprintf(buf, sizeof buf, "%s", text);
    struct pam_message m = { PAM_TEXT_INFO, buf };
    const struct pam_message *pm = &m;
    struct pam_response *resp = NULL;
    if (conv->conv(1, &pm, &resp, conv->appdata_ptr) == PAM_SUCCESS && resp) { free(resp->resp); free(resp); }
}

static int write_all(int fd, const void *b, size_t n) {
    const char *p = b;
    while (n) { ssize_t w = send(fd, p, n, PK_NOSIGNAL);   /* never die of SIGPIPE inside sudo/login if the daemon vanishes */ if (w < 0) { if (errno == EINTR) continue; return -1; } p += w; n -= (size_t)w; }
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
static char safe_char(unsigned char c) { return (c < 0x20 || c > 0x7e || c == '"' || c == '\\') ? '?' : (char)c; }

#ifdef __APPLE__
static size_t cmdline_text(char *out, size_t cap) {
    int mib[3] = { CTL_KERN, KERN_PROCARGS2, (int)getpid() };
    char buf[8192]; size_t len = sizeof buf, o = 0;
    out[0] = 0;
    if (sysctl(mib, 3, buf, &len, NULL, 0) != 0 || len < sizeof(int)) return 0;
    int argc; memcpy(&argc, buf, sizeof argc);
    const char *p = buf + sizeof argc, *end = buf + len;
    while (p < end && *p) p++;                       /* executable path */
    while (p < end && !*p) p++;                      /* NUL padding */
    for (int a = 0; a < argc && p < end && o + 1 < cap; a++) {
        if (a) out[o++] = ' ';
        while (p < end && *p && o + 1 < cap) out[o++] = safe_char((unsigned char)*p++);
        while (p < end && *p) p++;                   /* rest of a truncated argument */
        p++;
    }
    out[o] = 0;
    return o;
}
#else
static size_t cmdline_text(char *out, size_t cap) {
    char raw[400]; size_t n = 0, o = 0;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { ssize_t r = read(fd, raw, sizeof raw); n = r > 0 ? (size_t)r : 0; close(fd); }
    for (size_t i = 0; i < n && o + 1 < cap; i++) out[o++] = raw[i] ? safe_char((unsigned char)raw[i]) : ' ';
    out[o] = 0;
    return o;
}
#endif

/* Is `user` already logged in graphically? (then the gdm-password prompt is the lock screen, not the login screen) */
static int has_gui_session(const char *user) {
#ifdef __APPLE__
    (void)user; return 0;      /* the daemon only uses this for the Linux gdm-password service */
#else
    struct passwd *pw = getpwnam(user);
    if (!pw) return 0;
    char p[128];
    snprintf(p, sizeof p, "/run/user/%lu/gnome-session-leader-fifo", (unsigned long)pw->pw_uid);
    return access(p, F_OK) == 0;
#endif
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
    if (server_uid < 0) {                                   /* default: the dedicated daemon system user */
        struct passwd *pw = getpwnam(SERVER_USER);
        if (!pw) { plog(LOG_NOTICE, "pam_phonekey: service user %s not found", SERVER_USER); return PAM_AUTHINFO_UNAVAIL; }
        server_uid = pw->pw_uid;
    }
    const char *user = NULL, *service = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !valid_name(user)) return PAM_IGNORE;
    if (pam_get_item(pamh, PAM_SERVICE, (const void **)&service) != PAM_SUCCESS || !valid_name(service)) return PAM_IGNORE;

    plog(LOG_DEBUG, "pam_phonekey: called for service %s (server_uid %ld)", service, server_uid);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return PAM_AUTHINFO_UNAVAIL;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    { int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one); }
#endif
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    if (strlen(sockpath) >= sizeof sa.sun_path) { close(fd); return PAM_AUTHINFO_UNAVAIL; }
    strcpy(sa.sun_path, sockpath);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { plog(LOG_NOTICE, "pam_phonekey: cannot connect to %s: %s (password fallback)", sockpath, strerror(errno)); close(fd); return PAM_AUTHINFO_UNAVAIL; }   /* daemon down -> password */

    /* never talk to a socket not served by the real daemon */
#ifdef __APPLE__
    uid_t peer_euid; gid_t peer_egid;
    if (getpeereid(fd, &peer_euid, &peer_egid) < 0 || (long)peer_euid != server_uid) { plog(LOG_NOTICE, "pam_phonekey: socket owner uid %ld, expected %ld: refusing", (long)peer_euid, server_uid); close(fd); return PAM_AUTHINFO_UNAVAIL; }
#else
    struct ucred cr; socklen_t cl = sizeof cr;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) < 0 || (long)cr.uid != server_uid) { plog(LOG_NOTICE, "pam_phonekey: socket owner uid %ld, expected %ld: refusing", (long)cr.uid, server_uid); close(fd); return PAM_AUTHINFO_UNAVAIL; }
#endif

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
    if (rc != 0) { plog(LOG_NOTICE, "pam_phonekey: no answer (%s); password fallback", rc == -2 ? "timeout" : "connection lost"); return PAM_AUTHINFO_UNAVAIL; }   /* timeout / daemon died mid-request -> password */
    if (!strcmp(resp, "{\"result\":\"ok\"}")) return PAM_SUCCESS;   /* the ONLY success path: exact reply from the verified daemon */
    plog(LOG_NOTICE, "pam_phonekey: daemon replied %s", resp);
    if (!strcmp(resp, "{\"result\":\"unsupported\"}")) return PAM_IGNORE;
    if (!strcmp(resp, "{\"result\":\"denied\"}") || !strcmp(resp, "{\"result\":\"ratelimited\"}")) return PAM_AUTH_ERR;
    return PAM_AUTHINFO_UNAVAIL;
}

PK_EXPORT PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
