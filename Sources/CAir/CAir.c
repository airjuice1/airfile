#include "CAir.h"
#include <curl/curl.h>
#include "../../.deps/include/libssh2.h"
#include "../../.deps/include/libssh2_sftp.h"
#include <sys/socket.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

int air_ppk_start(const char *, const char *, void **, const unsigned char **, size_t *, void **);
int air_ppk_auth(LIBSSH2_SESSION *, const char *, const unsigned char *, size_t, void *);
void air_ppk_end(void *, void *);

struct AirSSH {
    int fd, timeout, timed_out;
    LIBSSH2_SESSION *session;
    LIBSSH2_SFTP *sftp;
};
static pthread_once_t once = PTHREAD_ONCE_INIT;
static void initialize(void) { libssh2_init(0); }
static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000; }
static int operation_error(AirSSH *s, int code) {
    if (s->sftp && code == LIBSSH2_ERROR_SFTP_PROTOCOL) {
        unsigned long status = libssh2_sftp_last_error(s->sftp);
        if (status == LIBSSH2_FX_NO_CONNECTION || status == LIBSSH2_FX_CONNECTION_LOST)
            return LIBSSH2_ERROR_SOCKET_DISCONNECT;
    }
    return code;
}
static int ready(AirSSH *s, uint64_t deadline) {
    int direction = libssh2_session_block_directions(s->session);
    short events = 0;
    if (direction & LIBSSH2_SESSION_BLOCK_INBOUND) events |= POLLIN;
    if (direction & LIBSSH2_SESSION_BLOCK_OUTBOUND) events |= POLLOUT;
    struct pollfd p = {s->fd, events ? events : POLLIN, 0};
    uint64_t t = now();
    return t < deadline && poll(&p, 1, (int)(deadline - t)) > 0 &&
           !(p.revents & (POLLERR | POLLHUP | POLLNVAL));
}
#define RUN(result, expression) do { \
    uint64_t deadline = now() + s->timeout; \
    while (((result) = (expression)) == LIBSSH2_ERROR_EAGAIN) { \
        if (!ready(s, deadline)) { shutdown(s->fd, SHUT_RDWR); (result) = LIBSSH2_ERROR_TIMEOUT; break; } \
    } \
} while (0)
#define OPEN(result, expression) do { \
    uint64_t deadline = now() + s->timeout; \
    while (!((result) = (expression)) && libssh2_session_last_errno(s->session) == LIBSSH2_ERROR_EAGAIN) { \
        if (!ready(s, deadline)) { s->timed_out = 1; shutdown(s->fd, SHUT_RDWR); break; } \
    } \
} while (0)

AirSSH *air_connect(const char *host, unsigned port, int timeout, unsigned char *hash) {
    pthread_once(&once, initialize);
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *addresses;
    char service[8];
    snprintf(service, sizeof(service), "%u", port);
    if (getaddrinfo(host, service, &hints, &addresses)) return NULL;
    int fd = -1;
    for (struct addrinfo *a = addresses; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        if (fcntl(fd, F_SETFL, O_NONBLOCK) == 0) {
            if (!connect(fd, a->ai_addr, a->ai_addrlen)) break;
            struct pollfd p = {fd, POLLOUT, 0};
            int error = 0;
            socklen_t size = sizeof(error);
            if (errno == EINPROGRESS && poll(&p, 1, timeout) > 0 &&
                !getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) && !error) break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(addresses);
    if (fd < 0) return NULL;
    AirSSH *s = calloc(1, sizeof(*s));
    if (!s) { close(fd); return NULL; }
    s->fd = fd;
    s->timeout = timeout;
    s->session = libssh2_session_init();
    if (!s->session) { air_close(s); return NULL; }
    libssh2_session_set_blocking(s->session, 0);
    if (libssh2_session_method_pref(s->session, LIBSSH2_METHOD_HOSTKEY,
        "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256") ||
        libssh2_session_method_pref(s->session, LIBSSH2_METHOD_KEX,
        "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256")) {
        air_close(s);
        return NULL;
    }
    if (libssh2_session_method_pref(s->session, LIBSSH2_METHOD_SIGN_ALGO,
        "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256")) {
        air_close(s);
        return NULL;
    }
    for (int method = LIBSSH2_METHOD_CRYPT_CS; method <= LIBSSH2_METHOD_MAC_SC; method++) {
        const char *algorithms = method <= LIBSSH2_METHOD_CRYPT_SC ?
            "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr" :
            "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512";
        if (libssh2_session_method_pref(s->session, method, algorithms)) { air_close(s); return NULL; }
    }
    int rc;
    RUN(rc, libssh2_session_handshake(s->session, fd));
    const char *fingerprint = rc ? NULL : libssh2_hostkey_hash(s->session, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (!fingerprint) { air_close(s); return NULL; }
    memcpy(hash, fingerprint, 32);
    return s;
}

int air_auth(AirSSH *s, const char *user, const char *password, const char *key, const char *phrase) {
    int rc;
    if (!strncmp(key, "PuTTY-User-Key-File-", sizeof("PuTTY-User-Key-File-") - 1)) {
        void *private_key, *public_buffer;
        const unsigned char *public_key;
        size_t public_size;
        rc = air_ppk_start(key, phrase, &private_key, &public_key, &public_size, &public_buffer);
        if (rc) return rc;
        RUN(rc, air_ppk_auth(s->session, user, public_key, public_size, private_key));
        air_ppk_end(private_key, public_buffer);
    } else if (*key) {
        RUN(rc, libssh2_userauth_publickey_frommemory(s->session, user, strlen(user), NULL, 0,
                                                     key, strlen(key), phrase));
    } else {
        RUN(rc, libssh2_userauth_password(s->session, user, password));
    }
    if (rc) return rc;
    OPEN(s->sftp, libssh2_sftp_init(s->session));
    if (!s->sftp) return air_last_error(s);
    libssh2_keepalive_config(s->session, 1, 15);
    return 0;
}
void air_close(AirSSH *s) {
    shutdown(s->fd, SHUT_RDWR);
    if (s->sftp) libssh2_sftp_shutdown(s->sftp);
    if (s->session) libssh2_session_free(s->session);
    close(s->fd);
    free(s);
}
void *air_open(AirSSH *s, const char *path, int kind) {
    LIBSSH2_SFTP_HANDLE *handle;
    unsigned long flags = kind == 2 ? LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_EXCL : LIBSSH2_FXF_READ;
    OPEN(handle, libssh2_sftp_open_ex(s->sftp, path, (unsigned)strlen(path), flags, 0600,
         kind == 0 ? LIBSSH2_SFTP_OPENDIR : LIBSSH2_SFTP_OPENFILE));
    return handle;
}
int air_last_error(AirSSH *s) {
    return s->timed_out ? LIBSSH2_ERROR_TIMEOUT : operation_error(s, libssh2_session_last_errno(s->session));
}
int air_transport_error(int code) {
    switch (code) {
        case LIBSSH2_ERROR_SOCKET_SEND:
        case LIBSSH2_ERROR_SOCKET_RECV:
        case LIBSSH2_ERROR_SOCKET_DISCONNECT:
        case LIBSSH2_ERROR_SOCKET_TIMEOUT:
        case LIBSSH2_ERROR_TIMEOUT:
        case LIBSSH2_ERROR_CHANNEL_CLOSED:
            return 1;
        default:
            return 0;
    }
}
int air_end(AirSSH *s, void *handle) {
    int rc;
    RUN(rc, libssh2_sftp_close_handle(handle));
    return operation_error(s, rc);
}
static void attributes(AirStat *out, LIBSSH2_SFTP_ATTRIBUTES a) {
    *out = (AirStat){a.filesize, a.permissions, a.mtime};
}
int air_next(AirSSH *s, void *handle, char *name, size_t cap, AirStat *out) {
    int rc;
    LIBSSH2_SFTP_ATTRIBUTES a = {0};
    RUN(rc, libssh2_sftp_readdir_ex(handle, name, cap, NULL, 0, &a));
    if (rc > 0) attributes(out, a);
    return operation_error(s, rc);
}
int air_stat(AirSSH *s, const char *path, AirStat *out) {
    int rc;
    LIBSSH2_SFTP_ATTRIBUTES a = {0};
    RUN(rc, libssh2_sftp_lstat(s->sftp, path, &a));
    if (!rc) attributes(out, a);
    if (rc == LIBSSH2_ERROR_SFTP_PROTOCOL) {
        unsigned long status = libssh2_sftp_last_error(s->sftp);
        if (status == LIBSSH2_FX_NO_SUCH_FILE || status == LIBSSH2_FX_NO_SUCH_PATH) return 1;
    }
    return operation_error(s, rc);
}
int air_readlink(AirSSH *s, const char *path, char *target, unsigned capacity) {
    int rc;
    RUN(rc, libssh2_sftp_readlink(s->sftp, path, target, capacity));
    return operation_error(s, rc);
}

int air_symlink(AirSSH *s, const char *path, const char *target, unsigned length) {
    int rc;
    RUN(rc, libssh2_sftp_symlink_ex(s->sftp, target, length, (char *)path,
                                   (unsigned)strlen(path), LIBSSH2_SFTP_SYMLINK));
    return operation_error(s, rc);
}

int air_op(AirSSH *s, int op, const char *path, const char *dest, unsigned long value) {
    int rc = -1;
    LIBSSH2_SFTP_ATTRIBUTES a = {0};
    switch (op) {
        case 0: RUN(rc, libssh2_sftp_mkdir(s->sftp, path, 0755)); break;
        case 1: RUN(rc, libssh2_sftp_unlink(s->sftp, path)); break;
        case 2: RUN(rc, libssh2_sftp_rmdir(s->sftp, path)); break;
        case 3:
            if (value) {
                RUN(rc, libssh2_sftp_posix_rename(s->sftp, path, dest));
            } else {
                RUN(rc, libssh2_sftp_rename_ex(s->sftp, path, (unsigned)strlen(path), dest, (unsigned)strlen(dest), 0));
            }
            break;
        case 4:
            a.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
            a.permissions = value;
            RUN(rc, libssh2_sftp_setstat(s->sftp, path, &a)); break;
        case 5:
            a.flags = LIBSSH2_SFTP_ATTR_ACMODTIME;
            a.atime = a.mtime = value;
            RUN(rc, libssh2_sftp_setstat(s->sftp, path, &a)); break;
        case 6: {
            char byte;
            ssize_t count = recv(s->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
            if (count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                rc = LIBSSH2_ERROR_SOCKET_DISCONNECT;
                break;
            }
            int next;
            RUN(rc, libssh2_keepalive_send(s->session, &next));
            if (!rc) {
                /* Require a reply so idle, silently dropped sockets hit the timeout. */
                LIBSSH2_SFTP_ATTRIBUTES attributes = {0};
                RUN(rc, libssh2_sftp_lstat(s->sftp, ".", &attributes));
                rc = operation_error(s, rc);
                if (rc == LIBSSH2_ERROR_SFTP_PROTOCOL) rc = 0;
            }
            break;
        }
    }
    return operation_error(s, rc);
}
long air_io(AirSSH *s, void *handle, void *bytes, size_t count, int write) {
    long rc;
    RUN(rc, write ? libssh2_sftp_write(handle, bytes, count) : libssh2_sftp_read(handle, bytes, count));
    return rc < 0 ? operation_error(s, (int)rc) : rc;
}

#include <dirent.h>
#include <sys/stat.h>

static int remove_entry(int parent, const char *name) {
    struct stat info;
    if (fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW)) return errno;
    if (!S_ISDIR(info.st_mode)) return unlinkat(parent, name, 0) ? errno : 0;

    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno;
    DIR *directory = fdopendir(fd);
    if (!directory) {
        int error = errno;
        close(fd);
        return error;
    }
    int error = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (!entry) { error = errno; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        error = remove_entry(fd, entry->d_name);
        if (error) break;
    }
    closedir(directory);
    if (!error && unlinkat(parent, name, AT_REMOVEDIR)) error = errno;
    return error;
}

int air_remove_tree(const char *path) {
    char *copy = strdup(path);
    if (!copy) return ENOMEM;
    char *name = strrchr(copy, '/');
    const char *parent = ".";
    if (name) {
        *name++ = '\0';
        parent = *copy ? copy : "/";
    } else {
        name = copy;
    }
    int rc = EINVAL;
    if (*name && strcmp(name, ".") && strcmp(name, "..")) {
        int fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) rc = errno;
        else {
            rc = remove_entry(fd, name);
            close(fd);
        }
    }
    free(copy);
    return rc;
}


static size_t ftp_write(char *bytes, size_t size, size_t count, void *context) {
    int fd = *(int *)context;
    size_t total = size * count;
    size_t sent = 0;
    while (sent < total) {
        ssize_t n = write(fd, bytes + sent, total - sent);
        if (n <= 0) return 0;
        sent += (size_t)n;
    }
    return total;
}

static size_t ftp_read(char *bytes, size_t size, size_t count, void *context) {
    ssize_t n = read(*(int *)context, bytes, size * count);
    return n < 0 ? CURL_READFUNC_ABORT : (size_t)n;
}

struct ftp_reply {
    char *buffer;
    size_t capacity;
};

static size_t ftp_header(char *bytes, size_t size, size_t count, void *context) {
    struct ftp_reply *reply = context;
    size_t length = size * count;
    if (length >= 4 && (bytes[0] == '4' || bytes[0] == '5') &&
        bytes[1] >= '0' && bytes[1] <= '9' && bytes[2] >= '0' && bytes[2] <= '9' &&
        bytes[3] == ' ' && reply->capacity > 0) {
        size_t copy = length < reply->capacity ? length : reply->capacity - 1;
        memcpy(reply->buffer, bytes, copy);
        reply->buffer[copy] = 0;
    }
    return length;
}

int air_ftp(const char *url, const char *user, const char *password, int timeout,
            int fd, int upload, const char *first, const char *second, int listing, char *reply, size_t capacity) {
    CURL *curl = curl_easy_init();
    if (!curl) return CURLE_FAILED_INIT;
    struct ftp_reply response = {reply, capacity};
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, ftp_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &response);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_USERNAME, user);
    curl_easy_setopt(curl, CURLOPT_PASSWORD, password);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long)timeout);
    curl_easy_setopt(curl, CURLOPT_FTP_RESPONSE_TIMEOUT, (long)timeout);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, (long)timeout);
    curl_easy_setopt(curl, CURLOPT_FTP_SKIP_PASV_IP, 1L);
    curl_easy_setopt(curl, CURLOPT_PATH_AS_IS, 1L);
    struct curl_slist *commands = NULL;
    CURLcode result = CURLE_OUT_OF_MEMORY;
    if (first) {
        commands = curl_slist_append(NULL, first);
        if (!commands) goto cleanup;
        if (second) {
            struct curl_slist *pair = curl_slist_append(commands, second);
            if (!pair) goto cleanup;
            commands = pair;
        }
        curl_easy_setopt(curl, CURLOPT_QUOTE, commands);
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    } else if (upload) {
        curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
        curl_easy_setopt(curl, CURLOPT_READFUNCTION, ftp_read);
        curl_easy_setopt(curl, CURLOPT_READDATA, &fd);
    } else {
        if (listing) curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "MLSD");
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ftp_write);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &fd);
    }
    result = curl_easy_perform(curl);
cleanup:
    curl_easy_cleanup(curl);
    curl_slist_free_all(commands);
    return result;
}
