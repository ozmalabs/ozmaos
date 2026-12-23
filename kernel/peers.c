// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <ozma/native_socket.h>
#define CHECK(x)                    \
	do {                        \
		if (!(x)) {         \
			perror(#x); \
			exit(1);    \
		}                   \
	} while (0)

static struct sockaddr_ozma address(const char *path, int peer, int service)
{
	struct sockaddr_ozma addr;
	unsigned char node[32];
	FILE *f = fopen(path, "rb");
	CHECK(f && !fseek(f, 32 * peer, SEEK_SET) &&
	      fread(node, 32, 1, f) == 1);
	fclose(f);
	CHECK(!ozma_address(&addr, node, service));
	return addr;
}

static void exchange(int fd, struct sockaddr_ozma *peer, char value, int first)
{
	struct sockaddr_ozma source;
	char received;
	if (first)
		CHECK(ozma_send(fd, peer, &value, 1) == 1);
	CHECK(ozma_recv(fd, &source, &received, 1) == 1 && received == value);
	CHECK(!memcmp(peer, &source, sizeof(source)));
	if (!first)
		CHECK(ozma_send(fd, peer, &value, 1) == 1);
}

int main(int argc, char **argv)
{
	CHECK(argc == 2 || argc == 3);
	int role = atoi(argv[1]), fd = ozma_socket();
	struct timeval timeout = { .tv_sec = 12 };
	struct sockaddr_ozma local = address("/nodes", 0, role ? 8002 : 8001);
	struct sockaddr_ozma peer = address("/nodes", 1, role ? 8001 : 8002);
	CHECK(fd >= 0 && !ozma_bind(fd, &local));
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
			  sizeof(timeout)));
	puts("peer socket ready");
	fflush(stdout);
	if (!role) {
		struct sockaddr_ozma other = address("/second/nodes", 1, 8002);
		struct sockaddr_ozma third = address("/third/nodes", 1, 8002);
		exchange(fd, &peer, 'a', 1);
		exchange(fd, &other, 'b', 1);
		exchange(fd, &third, 'd', 1);
		FILE *rotate = fopen("/second/retire", "wx");
		CHECK(rotate && !fclose(rotate));
		for (int i = 0; i < 300 && access("/reconnected", F_OK); i++)
			usleep(50000);
		CHECK(!access("/reconnected", F_OK));
		exchange(fd, &other, 'r', 1);
		exchange(fd, &third, 'e', 1);
		puts("route replacement passed");
		FILE *retire = fopen("/retire", "wx");
		CHECK(retire && !fclose(retire));
		usleep(500000);
		CHECK(ozma_send(fd, &peer, "x", 1) == -1 &&
		      errno == EKEYREVOKED);
		exchange(fd, &other, 'c', 1);
		retire = fopen("/second/retire", "wx");
		CHECK(retire && !fclose(retire));
		retire = fopen("/third/retire", "wx");
		CHECK(retire && !fclose(retire));
	} else {
		if (role == 1)
			exchange(fd, &peer, 'a', 0);
		else if (role == 3) {
			exchange(fd, &peer, 'd', 0);
			exchange(fd, &peer, 'e', 0);
		} else if (argc == 3) {
			exchange(fd, &peer, 'r', 0);
			exchange(fd, &peer, 'c', 0);
		} else
			exchange(fd, &peer, 'b', 0);
	}
	char end;
	CHECK(ozma_recv(fd, &peer, &end, 1) == -1 && errno == EKEYREVOKED);
	close(fd);
	puts("independent route retirement passed");
}
