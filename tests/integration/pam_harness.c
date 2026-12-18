/* Drives pam_authenticate() through real libpam with a private config dir. usage: pam_harness CONFDIR SERVICE USER
 * exit code = PAM return value of pam_authenticate. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <security/pam_appl.h>       /* OpenPAM: service files are read from /etc/pam.d, CONFDIR is ignored */
#else
#include "../../linux/pam/pam_compat.h"
int pam_start_confdir(const char *, const char *, const struct pam_conv *, const char *, pam_handle_t **);
int pam_authenticate(pam_handle_t *, int);
int pam_end(pam_handle_t *, int);
#endif
static int conv(int n, const struct pam_message **m, struct pam_response **r, void *d) {
    (void)d; *r = calloc(n, sizeof **r);
    for (int i = 0; i < n; i++) if (m[i]->msg_style == PAM_TEXT_INFO) fprintf(stderr, "[conv-info] %s\n", m[i]->msg);
    return PAM_SUCCESS;
}
int main(int c, char **v) {
    if (c != 4) return 99;
    struct pam_conv pc = { conv, NULL }; pam_handle_t *h;
#ifdef __APPLE__
    if (pam_start(v[2], v[3], &pc, &h) != PAM_SUCCESS) return 98;
#else
    if (pam_start_confdir(v[2], v[3], &pc, v[1], &h) != PAM_SUCCESS) return 98;
#endif
    int rc = pam_authenticate(h, 0); pam_end(h, rc); return rc;
}
