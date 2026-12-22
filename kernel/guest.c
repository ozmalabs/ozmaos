// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <ozma/native_socket.h>

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

int main(int argc, char **argv)
{
	int fd, other, role;
	uint8_t node[32];
	struct sockaddr_ozma local, remote, source;
	struct timeval timeout = { .tv_sec = 15 };
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(4433) };
	char payload[16];

	CHECK(argc == 2);
	role = atoi(argv[1]);
	CHECK(role == 1 || role == 2);
	for (int i = 0; i < 2; i++) {
		fd = socket(AF_INET, i ? SOCK_DGRAM : SOCK_STREAM, 261);
		CHECK(fd >= 0);
		CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 && errno == EOPNOTSUPP);
		close(fd);
	}
	puts("QUIC BLOCKED: bind EOPNOTSUPP for stream and datagram");
	memset(node, role, sizeof(node));
	CHECK(!ozma_address(&local, node, 8000 + role));
	memset(node, 3 - role, sizeof(node));
	CHECK(!ozma_address(&remote, node, 8003 - role));
	fd = ozma_socket();
	other = ozma_socket();
	CHECK(fd >= 0 && other >= 0);
	CHECK(ozma_bind(fd, &remote) < 0 && errno == EADDRNOTAVAIL);
	CHECK(!ozma_bind(fd, &local));
	CHECK(ozma_bind(other, &local) < 0 && errno == EADDRINUSE);
	close(other);
	CHECK(ozma_send(fd, &local, "no", 2) < 0 && errno == EHOSTUNREACH);
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
	puts("native socket ready");
	fflush(stdout);
	{
		if (role == 1)
			CHECK(ozma_send(fd, &remote, "ping", 4) == 4);
		ssize_t n = ozma_recv(fd, &source, payload, sizeof(payload));
		CHECK(n == 4 && !memcmp(&remote, &source, sizeof(remote)));
		CHECK(!memcmp(payload, role == 1 ? "pong" : "ping", 4));
		if (role == 2)
			CHECK(ozma_send(fd, &source, "pong", 4) == 4);
	}
	timeout.tv_sec = 0;
	timeout.tv_usec = 300000;
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
	/* The relay repeats this same authenticated packet. */
	CHECK(ozma_recv(fd, &source, payload, sizeof(payload)) < 0 && errno == EAGAIN);
	close(fd);
	printf("AF_OZMA peer %d verified\n", role);
	return 0;
}
