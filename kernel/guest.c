// SPDX-License-Identifier: GPL-2.0
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <ozma/native_socket.h>
#include <ozma/native_reliable.h>

#define CHECK(x)                    \
	do {                        \
		if (!(x)) {         \
			perror(#x); \
			exit(1);    \
		}                   \
	} while (0)

int main(int argc, char **argv)
{
	int fd, other, role;
	uint8_t node[32];
	struct sockaddr_ozma local, remote, source;
	struct timeval timeout = { .tv_sec = 15 };
	struct sockaddr_in addr = { .sin_family = AF_INET,
				    .sin_port = htons(4433) };
	char payload[16];

	CHECK(argc == 3);
	role = atoi(argv[1]);
	CHECK(role == 1 || role == 2);
	for (int i = 0; i < 2; i++) {
		fd = socket(AF_INET, i ? SOCK_DGRAM : SOCK_STREAM, 261);
		CHECK(fd >= 0);
		CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 &&
		      errno == EOPNOTSUPP);
		close(fd);
	}
	puts("QUIC BLOCKED: bind EOPNOTSUPP for stream and datagram");
	FILE *ids = fopen("/nodes", "rb");
	CHECK(ids && fread(node, sizeof(node), 1, ids) == 1);
	CHECK(!ozma_address(&local, node, 8000 + role));
	CHECK(fread(node, sizeof(node), 1, ids) == 1);
	fclose(ids);
	CHECK(!ozma_address(&remote, node, 8003 - role));
	fd = ozma_socket();
	other = ozma_socket();
	CHECK(fd >= 0 && other >= 0);
	CHECK(ozma_bind(fd, &remote) < 0 && errno == EADDRNOTAVAIL);
	struct sockaddr_ozma wrong = local;
	wrong.service = htons(9999);
	CHECK(ozma_bind(fd, &wrong) < 0 && errno == EADDRNOTAVAIL);
	CHECK(!ozma_bind(fd, &local));
	if (!strcmp(argv[2], "2")) {
		char oversized[513] = { 0 };
		CHECK(ozma_send(fd, &remote, oversized, sizeof(oversized)) <
			      0 &&
		      errno == EPROTO);
	}
	CHECK(ozma_bind(other, &local) < 0 && errno == EADDRINUSE);
	close(other);
	CHECK(ozma_send(fd, &local, "no", 2) < 0 && errno == EHOSTUNREACH);
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
			  sizeof(timeout)));
	printf("native socket ready %s\n", argv[2]);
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
	struct ozma_reliable session;
	CHECK(!ozma_reliable_init(&session, fd, &remote, 250, 1000));
	static unsigned char transfer[4097];
	if (role == 1) {
		for (size_t i = 0; i < sizeof(transfer); i++)
			transfer[i] = (unsigned char)(i * 31 + 7);
		CHECK(!ozma_transfer_send(&session, transfer, sizeof(transfer),
					  8000));
		CHECK(!ozma_transfer_send(&session, NULL, 0, 8000));
		CHECK(!ozma_reliable_send(&session, "receipt", 7, 8000));
	} else {
		CHECK(ozma_transfer_receive(&session, transfer,
					    sizeof(transfer),
					    8000) == sizeof(transfer));
		for (size_t i = 0; i < sizeof(transfer); i++)
			CHECK(transfer[i] == (unsigned char)(i * 31 + 7));
		CHECK(ozma_transfer_receive(&session, NULL, 0, 8000) == 0);
		CHECK(ozma_reliable_receive(&session, payload, sizeof(payload),
					    8000) == 7);
		CHECK(!memcmp(payload, "receipt", 7));
		CHECK(!ozma_reliable_linger(&session, 1000));
	}
	puts("ordered transfer verified");
	puts("record delivery verified");
	if (role == 2 && !strcmp(argv[2], "1")) {
		FILE *retire = fopen("/retire", "wx");
		CHECK(retire && !fclose(retire));
	} else if (role == 2) {
		FILE *revoked = fopen("/revoked", "w");
		CHECK(revoked);
		for (int i = 0; i < 32; i++)
			fprintf(revoked, "%02x", remote.node[i]);
		CHECK(!fclose(revoked));
	}
	CHECK(ozma_recv(fd, &source, payload, sizeof(payload)) < 0 &&
	      errno == EKEYREVOKED);
	CHECK(ozma_send(fd, &remote, "late", 4) < 0 && errno == EKEYREVOKED);
	CHECK(ozma_socket() < 0 && errno == EKEYREVOKED);
	puts("active socket revoked");
	close(fd);
	printf("AF_OZMA peer %d verified\n", role);
	return 0;
}
