// SPDX-License-Identifier: GPL-2.0
/* Run only in the disposable guest. vcan0 is created by its init script. */
#include <linux/can/raw.h>
#include <net/if.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <ozma/native_canfd.h>

#define REQUIRE(x) do { if (!(x)) { perror(#x); return 1; } } while (0)

int main(void)
{
	int pair[2], enabled = 1;
	struct timeval timeout = { .tv_sec = 2 };
	struct sockaddr_can addr = { .can_family = AF_CAN, .can_ifindex = if_nametoindex("vcan0") };
	struct ozma_canfd_rx rx;
	uint8_t input[OZMA_CARRIER_MAX_PAYLOAD], output[sizeof(input)];
	REQUIRE(addr.can_ifindex);
	for (int i = 0; i < 2; ++i) {
		pair[i] = socket(AF_CAN, SOCK_RAW, CAN_RAW);
		REQUIRE(pair[i] >= 0);
		REQUIRE(!setsockopt(pair[i], SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &enabled, sizeof(enabled)));
		REQUIRE(!setsockopt(pair[i], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
		REQUIRE(!bind(pair[i], (struct sockaddr *)&addr, sizeof(addr)));
	}
	ozma_canfd_rx_init(&rx, 1);
	for (size_t i = 0; i < sizeof(input); i++) input[i] = i * 31;
	for (int seq = 1; seq <= 2; seq++) {
		size_t n = seq == 1 ? OZMA_CARRIER_MIN_PAYLOAD : sizeof(input), received = 0;
		for (size_t pos = 0; pos < n; pos += OZMA_CANFD_MAX_CHUNK) {
			struct canfd_frame frame;
			REQUIRE(!ozma_canfd_write_frame(pair[0], seq, pos, input, n));
			REQUIRE(ozma_canfd_read_frame(pair[1], &frame) > 0);
			REQUIRE(ozma_canfd_rx_feed(&rx, seq, frame.data, frame.len, output,
					     sizeof(output), &received) == (pos + OZMA_CANFD_MAX_CHUNK >= n));
		}
		REQUIRE(received == n && !memcmp(input, output, n));
	}
	puts("SocketCAN FD min/max records verified");
	return 0;
}
