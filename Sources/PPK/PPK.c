#include <libssh2.h>
#include "putty.h"
#include "ssh.h"

#include <stdint.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define AIR_PPK_INVALID (-10001)
#define AIR_PPK_PASSPHRASE (-10002)
#define AIR_PPK_ALGORITHM (-10003)

/* PuTTY lazily initializes shared key algorithm data. */
static pthread_mutex_t putty_lock = PTHREAD_MUTEX_INITIALIZER;

static bool supported_key(const char *name)
{
    return !strcmp(name, "ssh-rsa") || !strcmp(name, "ssh-ed25519") ||
           !strcmp(name, "ecdsa-sha2-nistp256") || !strcmp(name, "ecdsa-sha2-nistp384") ||
           !strcmp(name, "ecdsa-sha2-nistp521");
}

/* Limit work requested by imported, untrusted PPK headers before invoking PuTTY. */
static bool acceptable_cost(const char *text)
{
    static const char *const names[] = {"Argon2-Memory: ", "Argon2-Passes: ", "Argon2-Parallelism: "};
    const uint64_t limits[] = {262144, 1024, 16};
    uint64_t values[] = {0, 0, 0};
    for (const char *line = text; *line;) {
        for (size_t i = 0; i < 3; i++) {
            size_t prefix = strlen(names[i]);
            if (!strncmp(line, names[i], prefix)) {
                const char *start = line + prefix;
                char *end;
                if (*start < '0' || *start > '9') return false;
                unsigned long value = strtoul(start, &end, 10);
                if (!value || value > limits[i] || (*end && *end != '\r' && *end != '\n')) return false;
                if (values[i]) return false;
                values[i] = value;
            }
        }
        const char *newline = strpbrk(line, "\r\n");
        if (!newline) break;
        line = newline + 1;
    }
    return values[0] * values[1] <= 8 * 1024 * 1024;
}

static LIBSSH2_USERAUTH_PUBLICKEY_SIGN_FUNC(sign_ppk)
{
    (void)session;
    ssh_key *key = *abstract;
    BinarySource request[1];
    BinarySource_BARE_INIT(request, data, data_len);
    get_string(request); /* session identifier */
    if (get_byte(request) != 50) return -1;
    get_string(request); /* user */
    get_string(request); /* service */
    if (!ptrlen_eq_string(get_string(request), "publickey") || !get_bool(request)) return -1;
    ptrlen method = get_string(request);
    if (get_err(request)) return -1;

    unsigned flags = 0;
    const char *name = ssh_key_alg(key)->ssh_id;
    if (!strcmp(name, "ssh-rsa")) {
        if (ptrlen_eq_string(method, "rsa-sha2-512")) flags = SSH_AGENT_RSA_SHA2_512;
        else if (ptrlen_eq_string(method, "rsa-sha2-256")) flags = SSH_AGENT_RSA_SHA2_256;
        else return -1;
    } else if (!ptrlen_eq_string(method, name)) {
        return -1;
    }

    strbuf *encoded = strbuf_new();
    pthread_mutex_lock(&putty_lock);
    char *invalid = ssh_key_invalid(key, flags);
    if (invalid) {
        sfree(invalid);
        pthread_mutex_unlock(&putty_lock);
        strbuf_free(encoded);
        return -1;
    }
    ssh_key_sign(key, make_ptrlen(data, data_len), flags, BinarySink_UPCAST(encoded));
    pthread_mutex_unlock(&putty_lock);
    BinarySource result[1];
    BinarySource_BARE_INIT(result, encoded->u, encoded->len);
    ptrlen algorithm = get_string(result);
    ptrlen raw = get_string(result);
    int rc = -1;
    if (!get_err(result) && raw.len && algorithm.len == method.len &&
        memcmp(algorithm.ptr, method.ptr, method.len) == 0) {
        /* AirFile initializes libssh2 with its default malloc/free allocator. */
        *sig = malloc(raw.len);
        if (*sig) {
            memcpy(*sig, raw.ptr, raw.len);
            *sig_len = raw.len;
            rc = 0;
        }
    }
    strbuf_free(encoded);
    return rc;
}

static int load_ppk(const char *text, const char *phrase, void **key, const unsigned char **public_key,
                    size_t *public_size, void **public_buffer)
{
    if ((!strstartswith(text, "PuTTY-User-Key-File-2: ") &&
         !strstartswith(text, "PuTTY-User-Key-File-3: ")) || !acceptable_cost(text))
        return AIR_PPK_INVALID;
    BinarySource source[1];
    BinarySource_BARE_INIT(source, text, strlen(text));
    const char *error = NULL;
    ssh2_userkey *loaded = ppk_load_s(source, phrase, &error);
    if (loaded == SSH2_WRONG_PASSPHRASE) return AIR_PPK_PASSPHRASE;
    if (!loaded) return AIR_PPK_INVALID;
    ssh_key *private_key = loaded->key;
    sfree(loaded->comment);
    sfree(loaded);
    if (!supported_key(ssh_key_alg(private_key)->ssh_id)) {
        ssh_key_free(private_key);
        return AIR_PPK_ALGORITHM;
    }
    strbuf *blob = strbuf_new();
    ssh_key_public_blob(private_key, BinarySink_UPCAST(blob));
    *key = private_key;
    *public_key = blob->u;
    *public_size = blob->len;
    *public_buffer = blob;
    return 0;
}

int air_ppk_start(const char *text, const char *phrase, void **key, const unsigned char **public_key,
                  size_t *public_size, void **public_buffer)
{
    pthread_mutex_lock(&putty_lock);
    int rc = load_ppk(text, phrase, key, public_key, public_size, public_buffer);
    pthread_mutex_unlock(&putty_lock);
    return rc;
}

void air_ppk_end(void *key, void *public_buffer)
{
    pthread_mutex_lock(&putty_lock);
    ssh_key_free(key);
    strbuf_free(public_buffer);
    pthread_mutex_unlock(&putty_lock);
}

int air_ppk_auth(LIBSSH2_SESSION *session, const char *user, const unsigned char *public_key,
                 size_t size, void *key)
{
    return libssh2_userauth_publickey(session, user, public_key, size, sign_ppk, &key);
}

/* PuTTY's key-only platform hooks, as in its puttygen target. */
char *x_get_default(const char *name)
{
    (void)name;
    return NULL;
}

void sk_cleanup(void)
{
}
