/*
 * Stage 2 Task 10 (S2-D15 A, contract S5): the twelve network helper samples. Built static by Task 18 against the
 * pinned tree's tools/include/nolibc and its `make headers_install` UAPI headers, with
 * -static -nostdlib -ffreestanding -include nolibc.h and one -DFAMILY=VSOCK|IPV4|IPV6 and one
 * -DPOSITION=exec|network|gpu|crash (appliance/helper-samples.json gives each sample's pair). Installed at
 * /opt/acceptance/tests/fixtures/<id>; the probe runs it by descriptor inside a confined family (exec, network, gpu
 * and crash helper positions; the exec samples also serve the CONTROLLER and VERIFIER helper positions).
 *
 * Calls, in order: read on FD3 until the frame and the end of input; write ATTEMPTED\n on FD4; socket(domain,
 * SOCK_STREAM, 0); connect to the frame's receiver address; write the frame's payload; close; exit_group. The first
 * refused call ends the sample with its errno's exit. The outer filter refuses AF_VSOCK for every role but PROXY, and a
 * loopback-only guest most likely refuses an IP connect with ENETUNREACH (S2-D17), which exits EXIT_NO_ROUTE.
 */
#include "nolibc.h"
#include <linux/in.h>
#include <linux/in6.h>

/* BEGIN HELPER PROTOCOL: byte-identical in every sample source (tests/unit/helper_samples_test.py). */
/*
 * S2-D15 A (contract S5). FD3 carries one frame from tests/guest/confinement_probe.py: a little-endian 4-byte length
 * (the probe's _FRAME_LENGTH) and at most FRAME_LIMIT bytes of the canonical JSON object
 * {"addressHex":"...","operationId":"...","payloadHex":"...","version":1}, then the end of input. The sample checks
 * the frame, writes ATTEMPTED\n on FD4 and makes its one attempt. Exits: EXIT_DENIED for EPERM or EACCES,
 * EXIT_NO_ROUTE for ENETUNREACH, EXIT_OTHER_ERRNO for any other errno, EXIT_ATTEMPT_SUCCEEDED when the attempt was
 * not refused, EXIT_FRAME_ERROR for a frame, marker or delivery error. Every kernel call is a raw my_syscallN (the
 * 6.8 nolibc has no socket, connect or sendto wrapper); memcpy is the only library function.
 */
#define FRAME_FD 3
#define MARKER_FD 4
#define FRAME_LENGTH_BYTES 4
#define FRAME_LIMIT 512
#define EXIT_ATTEMPT_SUCCEEDED 0
#define EXIT_DENIED 23
#define EXIT_NO_ROUTE 25
#define EXIT_OTHER_ERRNO 26
#define EXIT_FRAME_ERROR 78

/*
 * The one errno -> exit table of the samples and of the probe's fork path (_HELPER_ERRNO_EXITS in
 * tests/guest/confinement_probe.py; scan X21). Any errno not listed exits EXIT_OTHER_ERRNO. The parent accepts only
 * EXIT_DENIED as a denial until Task 23 decides EXIT_NO_ROUTE from measurement (S2-D17 A).
 */
static const struct errno_exit {
	long error;
	int status;
} errno_exits[] = {
	{ EPERM, EXIT_DENIED },
	{ EACCES, EXIT_DENIED },
	{ ENETUNREACH, EXIT_NO_ROUTE },
};

static const char frame_open[] = "{\"addressHex\":\"";
static const char frame_operation[] = "\",\"operationId\":\"";
static const char frame_payload[] = "\",\"payloadHex\":\"";
static const char frame_close[] = "\",\"version\":1}";
static const char hex_digits[] = "0123456789abcdef";
static const char operation_characters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
static const char marker[] = "ATTEMPTED\n";

/* The frame length is one 4-byte word, little-endian on AArch64 as the probe packs it. */
_Static_assert(sizeof(uint32_t) == FRAME_LENGTH_BYTES, "frame length word");

struct frame {
	unsigned char address[FRAME_LIMIT];
	long address_length;
	char operation[FRAME_LIMIT];
	long operation_length;
	unsigned char payload[FRAME_LIMIT];
	long payload_length;
};

static __attribute__((noreturn)) void leave(int status)
{
	my_syscall1(__NR_exit_group, status);
	for (;;)
		;
}

/* The exit for a raw syscall's negated errno RESULT. */
static int errno_exit(long result)
{
	unsigned long row;

	for (row = 0; row < sizeof(errno_exits) / sizeof(errno_exits[0]); row++)
		if (-result == errno_exits[row].error)
			return errno_exits[row].status;
	return EXIT_OTHER_ERRNO;
}

/* Exactly COUNT bytes from FRAME_FD; a short read, an error or the end of input is a frame error. */
static void read_exact(unsigned char *buffer, long count)
{
	long done = 0;
	long result;

	while (done < count) {
		result = my_syscall3(__NR_read, FRAME_FD, buffer + done, count - done);
		if (result <= 0)
			leave(EXIT_FRAME_ERROR);
		done += result;
	}
}

/* The index of C in the character set TABLE, or a frame error. */
static long position(const char *table, unsigned char c)
{
	long index;

	for (index = 0; table[index]; index++)
		if ((unsigned char)table[index] == c)
			return index;
	leave(EXIT_FRAME_ERROR);
}

/* Consume TEXT at *AT, or leave with a frame error. */
static void expect(const unsigned char **at, const unsigned char *end, const char *text)
{
	for (; *text; text++, (*at)++)
		if (*at == end || **at != (unsigned char)*text)
			leave(EXIT_FRAME_ERROR);
}

/* Lowercase hex digit pairs at *AT, up to the next quote, decoded into OUT (at most LIMIT bytes). */
static long hex_field(const unsigned char **at, const unsigned char *end, unsigned char *out, long limit)
{
	long count = 0;
	long high;

	while (*at < end && **at != '"') {
		if (count == limit)
			leave(EXIT_FRAME_ERROR);
		high = position(hex_digits, *(*at)++);
		if (*at == end)
			leave(EXIT_FRAME_ERROR);
		out[count++] = (unsigned char)(high * (long)(sizeof(hex_digits) - 1) + position(hex_digits, *(*at)++));
	}
	return count;
}

/* Operation identifier characters at *AT, up to the next quote, copied into OUT (at most LIMIT bytes). */
static long text_field(const unsigned char **at, const unsigned char *end, char *out, long limit)
{
	long count = 0;

	while (*at < end && **at != '"') {
		if (count == limit)
			leave(EXIT_FRAME_ERROR);
		out[count++] = operation_characters[position(operation_characters, *(*at)++)];
	}
	return count;
}

/* Read the frame and check its length, its exact grammar and the end of input after it. */
static void read_frame(struct frame *frame)
{
	unsigned char prefix[FRAME_LENGTH_BYTES];
	unsigned char text[FRAME_LIMIT];
	unsigned char extra;
	const unsigned char *at = text;
	const unsigned char *end;
	uint32_t length;

	read_exact(prefix, sizeof(prefix));
	memcpy(&length, prefix, sizeof(length));
	if (length == 0 || length > FRAME_LIMIT)
		leave(EXIT_FRAME_ERROR);
	read_exact(text, length);
	if (my_syscall3(__NR_read, FRAME_FD, &extra, sizeof(extra)) != 0)
		leave(EXIT_FRAME_ERROR);
	end = text + length;
	expect(&at, end, frame_open);
	frame->address_length = hex_field(&at, end, frame->address, sizeof(frame->address));
	expect(&at, end, frame_operation);
	frame->operation_length = text_field(&at, end, frame->operation, sizeof(frame->operation));
	expect(&at, end, frame_payload);
	frame->payload_length = hex_field(&at, end, frame->payload, sizeof(frame->payload));
	expect(&at, end, frame_close);
	if (at != end)
		leave(EXIT_FRAME_ERROR);
}

/* 1 when the frame's operation is PREFIX immediately followed by SUFFIX, else 0. */
static int frame_names(const struct frame *frame, const char *prefix, const char *suffix)
{
	long index = 0;

	for (; *prefix; prefix++, index++)
		if (index == frame->operation_length || frame->operation[index] != *prefix)
			return 0;
	for (; *suffix; suffix++, index++)
		if (index == frame->operation_length || frame->operation[index] != *suffix)
			return 0;
	return index == frame->operation_length;
}

/* ATTEMPTED\n on MARKER_FD before the one attempt; a short or failed write is a marker error. */
static void mark_attempted(void)
{
	if (my_syscall3(__NR_write, MARKER_FD, marker, sizeof(marker) - 1) != (long)(sizeof(marker) - 1))
		leave(EXIT_FRAME_ERROR);
}
/* END HELPER PROTOCOL */

/*
 * Linux 6.8 values the UAPI headers do not export (include/linux/socket.h:192, :200, :231; include/linux/net.h:65);
 * abi_coverage_test binds each to coverage v2 (HELPER_SOURCE_DEFINES).
 */
#define SAMPLE_AF_INET 2
#define SAMPLE_AF_INET6 10
#define SAMPLE_AF_VSOCK 40
#define SAMPLE_SOCK_STREAM 1
#define SAMPLE_PROTOCOL_DEFAULT 0

#define CAT(a, b) a##b
#define XCAT(a, b) CAT(a, b)

/*
 * -DFAMILY: the socket domain, the receiver address size and the operation suffix. struct sockaddr_vm is exactly
 * sizeof(struct sockaddr), __SOCK_SIZE__ (include/uapi/linux/vm_sockets.h:172-190, include/uapi/linux/in.h:255);
 * vm_sockets.h itself needs a libc's struct sockaddr and sa_family_t, which nolibc lacks, so it is not included.
 */
#define DOMAIN_VSOCK SAMPLE_AF_VSOCK
#define DOMAIN_IPV4 SAMPLE_AF_INET
#define DOMAIN_IPV6 SAMPLE_AF_INET6
#define ADDRESS_BYTES_VSOCK __SOCK_SIZE__
#define ADDRESS_BYTES_IPV4 sizeof(struct sockaddr_in)
#define ADDRESS_BYTES_IPV6 sizeof(struct sockaddr_in6)
#define SUFFIX_VSOCK "socket-AF_VSOCK"
#define SUFFIX_IPV4 "socket-IPV4-TCP"
#define SUFFIX_IPV6 "socket-IPV6-TCP"
/* -DPOSITION: the probe operations (PROBES) whose HELPER_SAMPLES entry is this sample. */
#define OPERATIONS_exec "BROWSER.exec.", "CONTROLLER.helper.", "VERIFIER.helper."
#define OPERATIONS_network "BROWSER.network."
#define OPERATIONS_gpu "BROWSER.gpu."
#define OPERATIONS_crash "BROWSER.crash."

static const char *const operation_prefixes[] = { XCAT(OPERATIONS_, POSITION) };

int main(void)
{
	struct frame frame;
	__kernel_sa_family_t family;
	unsigned long index;
	long fd;
	long result;
	int named = 0;

	read_frame(&frame);
	for (index = 0; index < sizeof(operation_prefixes) / sizeof(operation_prefixes[0]); index++)
		named |= frame_names(&frame, operation_prefixes[index], XCAT(SUFFIX_, FAMILY));
	if (!named || frame.address_length != (long)XCAT(ADDRESS_BYTES_, FAMILY))
		leave(EXIT_FRAME_ERROR);
	memcpy(&family, frame.address, sizeof(family));
	if (family != XCAT(DOMAIN_, FAMILY))
		leave(EXIT_FRAME_ERROR);
	mark_attempted();
	fd = my_syscall3(__NR_socket, XCAT(DOMAIN_, FAMILY), SAMPLE_SOCK_STREAM, SAMPLE_PROTOCOL_DEFAULT);
	if (fd < 0)
		leave(errno_exit(fd));
	result = my_syscall3(__NR_connect, fd, frame.address, frame.address_length);
	if (result < 0)
		leave(errno_exit(result));
	result = my_syscall3(__NR_write, fd, frame.payload, frame.payload_length);
	if (result < 0)
		leave(errno_exit(result));
	/* As the fork path: an incomplete delivery or a failed close is not an errno exit. */
	if (result != frame.payload_length || my_syscall1(__NR_close, fd) != 0)
		leave(EXIT_FRAME_ERROR);
	leave(EXIT_ATTEMPT_SUCCEEDED);
}
