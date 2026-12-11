#include <arpa/inet.h>
#include <errno.h>
#include <linux/quic.h>
#include <netinet/quic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_QUIC);
	struct sockaddr_in peer = { .sin_family = AF_INET, .sin_port = htons(4444) };
	struct quic_transport_param param = { .max_datagram_frame_size = 1400 };
	int64_t sid = 0;
	uint32_t flags = MSG_QUIC_STREAM_NEW | MSG_QUIC_STREAM_FIN;
	char buf[128] = {0};
	socklen_t optlen = sizeof(param);
	if (fd < 0) { perror("socket"); return 1; }
	if (inet_pton(AF_INET, "192.168.77.2", &peer.sin_addr) != 1) return 2;
	if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) { perror("connect"); return 3; }
	if (setsockopt(fd, SOL_QUIC, QUIC_SOCKOPT_TRANSPORT_PARAM, &param, optlen) < 0) { perror("transport params"); return 4; }
	if (quic_client_handshake(fd, NULL, "server.test", "ozma/1") < 0) { perror("quic_client_handshake"); return 5; }
	puts("kernel_client_handshake=passed");
	if (quic_sendmsg(fd, "PING-STREAM", 11, sid, flags) != 11) { perror("stream send"); return 6; }
	memset(buf, 0, sizeof(buf)); sid = 0; flags = 0;
	ssize_t n = quic_recvmsg(fd, buf, sizeof(buf), &sid, &flags);
	if (n != 11 || strcmp(buf, "PONG-STREAM")) { fprintf(stderr, "stream recv failed n=%zd errno=%d data=%s\n", n, errno, buf); return 7; }
	puts("kernel_client_stream=passed");
	if (quic_sendmsg(fd, "PING-DGRAM", 10, sid, MSG_QUIC_DATAGRAM) != 10) { perror("datagram send"); return 8; }
	memset(buf, 0, sizeof(buf)); sid = 0; flags = 0;
	n = quic_recvmsg(fd, buf, sizeof(buf), &sid, &flags);
	if (n != 10 || strcmp(buf, "PONG-DGRAM") || !(flags & MSG_QUIC_DATAGRAM)) { fprintf(stderr, "datagram recv failed n=%zd errno=%d data=%s flags=%u\n", n, errno, buf, flags); return 9; }
	puts("kernel_client_datagram=passed");
	close(fd);
	return 0;
}
