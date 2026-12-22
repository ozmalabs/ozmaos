// SPDX-License-Identifier: GPL-2.0
/* Transparently exercise the SDK carrier over a private raw terminal pair. */
#include <ozma/native_carrier.h>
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
	for (;;) {
		ssize_t n = ozma_carrier_stream_recv(STDIN_FILENO, in, sizeof(in));
		if (n < 0)
			return errno == EPIPE ? 0 : 1;
		if (ozma_carrier_stream_send(master, in, n) ||
		    ozma_carrier_stream_recv(slave, out, sizeof(out)) != n ||
		    memcmp(in, out, n) || ozma_carrier_stream_send(STDOUT_FILENO, out, n))
			return 1;
	}
}
