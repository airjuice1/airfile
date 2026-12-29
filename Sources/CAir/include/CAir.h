#include <stdint.h>
#include <stddef.h>
typedef struct AirSSH AirSSH;
enum {
    AIR_PPK_INVALID = -10001,
    AIR_PPK_PASSPHRASE = -10002,
    AIR_PPK_ALGORITHM = -10003,
};
typedef struct {
    uint64_t size;
    unsigned long mode, modified;
} AirStat;
AirSSH *air_connect(const char *, unsigned, int, unsigned char *);
int air_auth(AirSSH *, const char *, const char *, const char *, const char *);
void air_close(AirSSH *);
void *air_open(AirSSH *, const char *, int);
int air_last_error(AirSSH *);
int air_transport_error(int);
int air_end(AirSSH *, void *);
int air_next(AirSSH *, void *, char *, size_t, AirStat *);
int air_stat(AirSSH *, const char *, AirStat *);
int air_op(AirSSH *, int, const char *, const char *, unsigned long);
long air_io(AirSSH *, void *, void *, size_t, int);
int air_remove_tree(const char *);
int air_readlink(AirSSH *, const char *, char *, unsigned);
int air_symlink(AirSSH *, const char *, const char *, unsigned);

int air_ftp(const char *url, const char *user, const char *password, int timeout,
            int fd, int upload, const char *first, const char *second, int listing, char *reply, size_t capacity);
