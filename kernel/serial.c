// SPDX-License-Identifier: GPL-2.0
/* Transparently exercise the SDK carrier over a private raw terminal pair. */
#include <ozma/native_device.h>
#include <fcntl.h>
#include <time.h>
#include <pty.h>
#include <termios.h>
#include <string.h>

int main(void)
{
	int master, slave;
	struct termios settings;
	uint8_t in[OZMA_CARRIER_MAX_PAYLOAD], out[sizeof(in)];
	if (openpty(&master, &slave, NULL, NULL, NULL) || tcgetattr(slave, &settings))
		return 1;
	cfmakeraw(&settings);
	if (tcsetattr(slave, TCSANOW, &settings))
		return 1;
	struct ozma_native_device tx, rx;
	if (fcntl(master, F_SETFL, O_NONBLOCK) || fcntl(slave, F_SETFL, O_NONBLOCK) ||
	    ozma_native_device_init(&tx, master, -1, OZMA_NATIVE_DEVICE_SERIAL) ||
	    ozma_native_device_init(&rx, slave, -1, OZMA_NATIVE_DEVICE_SERIAL))
		return 1;
	for (;;) {
		ssize_t n = ozma_carrier_stream_recv(STDIN_FILENO, in, sizeof(in));
		if (n < 0)
			return errno == EPIPE ? 0 : 1;
		struct timespec t;
		if (clock_gettime(CLOCK_MONOTONIC, &t)) return 1;
		int64_t end = t.tv_sec * 1000LL + t.tv_nsec / 1000000 + 2000;
		if (ozma_native_device_send(&tx, in, n, end) ||
		    ozma_native_device_recv(&rx, out, sizeof(out), end) != n ||
		    memcmp(in, out, n) || ozma_carrier_stream_send(STDOUT_FILENO, out, n))
			return 1;
	}
}
