/* Minimal Linux-PAM ABI declarations, used ONLY when <security/pam_modules.h> (libpam0g-dev) is not installed.
 * Values/layouts are the stable Linux-PAM ABI. */
#ifndef PK_PAM_COMPAT_H
#define PK_PAM_COMPAT_H
typedef struct pam_handle pam_handle_t;
struct pam_message { int msg_style; const char *msg; };
struct pam_response { char *resp; int resp_retcode; };
struct pam_conv { int (*conv)(int, const struct pam_message **, struct pam_response **, void *); void *appdata_ptr; };
#define PAM_SUCCESS 0
#define PAM_AUTH_ERR 7
#define PAM_AUTHINFO_UNAVAIL 9
#define PAM_IGNORE 25
#define PAM_SERVICE 1
#define PAM_CONV 5
#define PAM_TEXT_INFO 4
#define PAM_EXTERN
int pam_get_user(pam_handle_t *, const char **, const char *);
int pam_get_item(const pam_handle_t *, int, const void **);
#endif
