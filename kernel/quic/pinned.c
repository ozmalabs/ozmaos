// SPDX-License-Identifier: GPL-2.0
/* A local certificate-authenticated kernel QUIC endpoint pair. */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/quic.h>
#include <netinet/quic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REQUIRE(x) do { if (!(x)) { perror(#x); return 1; } } while (0)

int main(int argc, char **argv)
{
	REQUIRE(argc == 2);
	int server = !strcmp(argv[1], "server");
	int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_QUIC);
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(4433),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct quic_transport_param param = { .max_datagram_frame_size = 1400 };
	REQUIRE(fd >= 0);
	if (server) {
		REQUIRE(!bind(fd, (void *)&addr, sizeof(addr)) && !listen(fd, 1));
		puts("listening"); fflush(stdout);
		int accepted = accept(fd, NULL, NULL);
		REQUIRE(accepted >= 0);
		fd = accepted;
	} else {
		REQUIRE(!connect(fd, (void *)&addr, sizeof(addr)));
	}
	REQUIRE(!setsockopt(fd, SOL_QUIC, QUIC_SOCKOPT_TRANSPORT_PARAM, &param, sizeof(param)));
	if (server) {
		REQUIRE(!quic_server_handshake(fd, "/key.pem", "/cert.pem", "ozma/1"));
	} else {
		unsigned char pin[32];
		struct quic_authenticated_peer_evidence peer;
		FILE *f = fopen("/pin", "rb");
		REQUIRE(f && fread(pin, sizeof(pin), 1, f) == 1);
		fclose(f);
		int deny = !strcmp(argv[1], "wrong-pin");
		if (deny) pin[0] ^= 1;
		int result = quic_client_authenticated_handshake(fd, "server.test", "ozma/1", pin, &peer);
		printf("authenticated handshake result: %d\n", result); fflush(stdout);
		if (deny) {
			REQUIRE(result == -EKEYREJECTED && !peer.version);
			puts("wrong pin rejected");
			return 0;
		}
		REQUIRE(!result && peer.version == 1 && !strcmp(peer.alpn, "ozma/1") &&
			!memcmp(peer.peer_spki_sha256, pin, sizeof(pin)));
	}
	for (int dgram = 0; dgram <= 1; dgram++) {
		int64_t sid = 0;
		uint32_t flags = 0;
		char buf[32];
		if (!server)
			REQUIRE(quic_sendmsg(fd, "read", 4, sid, dgram ? MSG_QUIC_DATAGRAM : MSG_QUIC_STREAM_NEW) == 4);
		int n = quic_recvmsg(fd, buf, sizeof(buf), &sid, &flags);
		REQUIRE(n == 4 && !memcmp(buf, server ? "read" : "data", 4));
		REQUIRE(!!(flags & MSG_QUIC_DATAGRAM) == dgram);
		if (server)
			REQUIRE(quic_sendmsg(fd, "data", 4, dgram ? 0 : sid, dgram ? MSG_QUIC_DATAGRAM : 0) == 4);
	}
	printf("kernel %s stream and datagram passed\n", argv[1]);
	if (server) sleep(1);
	return 0;
}
