#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

static void fail_if_called(void) {
    static const char message[] = "OZMA_UNAVAILABLE_QUIC_STUB_CALLED\n";
    const int marker = open("/tmp/ozma-unavailable-quic-stub-called",
                            O_WRONLY | O_CREAT | O_TRUNC, 0600);
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    if (marker >= 0) {
        (void)write(marker, message, sizeof(message) - 1);
        (void)close(marker);
    }
}

int quic_client_authenticated_handshake(
    int socket_fd,
    const char *hostname,
    const char *expected_alpn,
    const uint8_t *expected_spki_sha256,
    void *evidence) {
    (void)socket_fd;
    (void)hostname;
    (void)expected_alpn;
    (void)expected_spki_sha256;
    (void)evidence;
    fail_if_called();
    return -1;
}

ssize_t quic_sendmsg(int fd, const void *data, size_t len, int64_t sid,
                     uint32_t flags) {
    (void)fd;
    (void)data;
    (void)len;
    (void)sid;
    (void)flags;
    fail_if_called();
    return -1;
}

ssize_t quic_recvmsg(int fd, void *data, size_t len, int64_t *sid,
                     uint32_t *flags) {
    (void)fd;
    (void)data;
    (void)len;
    (void)sid;
    (void)flags;
    fail_if_called();
    return -1;
}
