#include <arpa/inet.h>
#include <errno.h>
#include <linux/quic.h>
#include <netinet/quic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long long monotonic_milliseconds(void) {
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return -1;
	return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void retry_pause(void) {
	struct timespec pause = { .tv_sec = 0, .tv_nsec = 100 * 1000 * 1000 };
	while (nanosleep(&pause, &pause) < 0 && errno == EINTR) {}
}

int main(void) {
	int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_QUIC);
	struct sockaddr_in peer = { .sin_family = AF_INET, .sin_port = htons(4444) };
	struct quic_transport_param param = { .max_datagram_frame_size = 1400 };
	int64_t sid = 0;
	uint32_t flags = MSG_QUIC_STREAM_NEW;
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
	long long deadline = monotonic_milliseconds();
	if (deadline < 0) { perror("clock_gettime"); return 8; }
	deadline += 10000;
	int datagram_seen = 0;
	int completion_seen = 0;
	int server_ack_seen = 0;
	int acknowledged = 0;
	int64_t completion_sid = -1;
	for (;;) {
		long long now = monotonic_milliseconds();
		if (now < 0) { perror("clock_gettime"); return 8; }
		if (now >= deadline) break;
		memset(buf, 0, sizeof(buf)); sid = 0; flags = MSG_DONTWAIT;
		n = quic_recvmsg(fd, buf, sizeof(buf), &sid, &flags);
		if (n == 0 && !(flags & MSG_QUIC_DATAGRAM)) {
			if (server_ack_seen && sid == completion_sid) {
				acknowledged = 1;
				break;
			}
			retry_pause();
			continue;
		}
		if (n > 0) {
			if (flags & MSG_QUIC_DATAGRAM) {
				if (n != 10 || memcmp(buf, "PONG-DGRAM", 10) != 0) {
					fprintf(stderr, "unexpected datagram n=%zd data=%.*s flags=%u\n", n, (int)n, buf, flags);
					return 9;
				}
				datagram_seen = 1;
				if (quic_sendmsg(fd, "ACK-DGRAM", 9, sid, MSG_QUIC_DATAGRAM) != 9) { perror("datagram acknowledgement send"); return 10; }
			} else {
				if (n == 10 && memcmp(buf, "SERVER-ACK", 10) == 0) {
					struct quic_stream_info completion_stream = { .stream_id = -1 };
					socklen_t completion_stream_len = sizeof(completion_stream);
					if (getsockopt(fd, SOL_QUIC, QUIC_SOCKOPT_STREAM_OPEN, &completion_stream, &completion_stream_len) < 0) {
						perror("completion stream open");
						return 12;
					}
					completion_sid = completion_stream.stream_id;
					if (quic_sendmsg(fd, "CLIENT-ACK", 10, completion_sid, MSG_QUIC_STREAM_FIN) != 10) {
						perror("stream completion acknowledgement send");
						return 12;
					}
					server_ack_seen = 1;
					continue;
				}
				if (n == 11 && memcmp(buf, "SERVER-DONE", 11) == 0) {
					completion_seen = 1;
					if (quic_sendmsg(fd, "DGRAM-DONE-ACK", 14, 0, MSG_QUIC_DATAGRAM) != 14) {
						perror("completion acknowledgement send");
						return 12;
					}
					continue;
				}
				if (n != 11 || memcmp(buf, "DGRAM-ACKED", 11) != 0) {
					fprintf(stderr, "unexpected stream data n=%zd data=%.*s flags=%u\n", n, (int)n, buf, flags);
					return 11;
				}
				if (quic_sendmsg(fd, "DGRAM-DONE", 10, sid, MSG_QUIC_STREAM_FIN) != 10) {
					perror("stream completion acknowledgement");
					return 12;
				}
			}
			continue;
		}
		if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			perror("datagram receive");
			return 13;
		}
		if (completion_seen && !server_ack_seen) {
			if (quic_sendmsg(fd, "DGRAM-DONE-ACK", 14, 0, MSG_QUIC_DATAGRAM) != 14) {
				perror("completion acknowledgement retry send");
				return 14;
			}
		} else if (!datagram_seen && quic_sendmsg(fd, "PING-DGRAM", 10, sid, MSG_QUIC_DATAGRAM) != 10) {
			perror("datagram retry send");
			return 14;
		}
		retry_pause();
	}
	if (!acknowledged) {
		fprintf(stderr, "datagram acknowledgement timed out (received=%d)\n", datagram_seen);
		return 15;
	}
	puts("kernel_client_datagram=passed");
	close(fd);
	return 0;
}
