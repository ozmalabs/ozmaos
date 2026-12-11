#include <arpa/inet.h>
#include <errno.h>
#include <linux/quic.h>
#include <netinet/quic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
	int listenfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_QUIC);
	if (listenfd < 0) { perror("socket"); return 1; }
	struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons(4444), .sin_addr.s_addr = htonl(INADDR_ANY) };
	if (bind(listenfd, (struct sockaddr *)&local, sizeof(local)) < 0) { perror("bind"); return 2; }
	if (listen(listenfd, 1) < 0) { perror("listen"); return 3; }
	puts("kernel_server_listening=passed"); fflush(stdout);
	struct sockaddr_in peer = {0}; socklen_t peer_len = sizeof(peer);
	int fd = accept(listenfd, (struct sockaddr *)&peer, &peer_len);
	if (fd < 0) { perror("accept"); return 4; }
	struct quic_transport_param param = { .max_datagram_frame_size = 1400 };
	if (setsockopt(fd, SOL_QUIC, QUIC_SOCKOPT_TRANSPORT_PARAM, &param, sizeof(param)) < 0) { perror("transport params"); return 5; }
	if (quic_server_handshake(fd, "/server-key.pem", "/server-cert.pem", "ozma/1") != 0) { perror("quic_server_handshake"); return 6; }
	puts("kernel_server_handshake=passed"); fflush(stdout);
	char buf[256] = {0}; int64_t sid = 0; uint32_t flags = 0;
	ssize_t n = quic_recvmsg(fd, buf, sizeof(buf), &sid, &flags);
	if (n != 11 || memcmp(buf, "PING-STREAM", 11) != 0) { fprintf(stderr, "stream recv failed n=%zd errno=%d sid=%lld flags=%u\n", n, errno, (long long)sid, flags); return 7; }
	puts("kernel_server_stream_recv=passed"); fflush(stdout);
	if (quic_sendmsg(fd, "PONG-STREAM", 11, sid, MSG_QUIC_STREAM_FIN) != 11) { perror("stream send"); return 8; }
	puts("kernel_server_stream_send=passed"); fflush(stdout);
	memset(buf, 0, sizeof(buf)); sid = 0; flags = 0;
	n = quic_recvmsg(fd, buf, sizeof(buf), &sid, &flags);
	if (n != 10 || memcmp(buf, "PING-DGRAM", 10) != 0 || !(flags & MSG_QUIC_DATAGRAM)) { fprintf(stderr, "datagram recv failed n=%zd errno=%d flags=%u\n", n, errno, flags); return 9; }
	puts("kernel_server_datagram_recv=passed"); fflush(stdout);
	if (quic_sendmsg(fd, "PONG-DGRAM", 10, sid, MSG_QUIC_DATAGRAM) != 10) { perror("datagram send"); return 10; }
	puts("kernel_server_datagram_send=passed"); fflush(stdout);
	close(fd); close(listenfd);
	return 0;
}
