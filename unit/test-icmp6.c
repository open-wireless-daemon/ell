/*
 * Embedded Linux library
 * Copyright (C) 2026  OWD contributors
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <assert.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <linux/types.h>

#include <ell/ell.h>
#include "ell/dhcp-private.h"
#include "ell/icmp6-private.h"

static int packet_fd = -1;
static int peer_fd = -1;
static struct l_timeout *solicit_timeout;
static l_timeout_notify_cb_t solicit_handler;
static void *solicit_data;

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol);

int __wrap_socket(int domain, int type, int protocol)
{
	int fds[2];

	if (domain != AF_PACKET)
		return __real_socket(domain, type, protocol);

	/* Exercise the packet receive path without opening a raw socket. */
	assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds) == 0);
	packet_fd = fds[0];
	peer_fd = fds[1];
	return packet_fd;
}

int __real_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	return fd == packet_fd ? 0 : __real_bind(fd, addr, len);
}

int __real_setsockopt(int fd, int level, int opt, const void *value,
								socklen_t len);
int __wrap_setsockopt(int fd, int level, int opt, const void *value,
								socklen_t len);

int __wrap_setsockopt(int fd, int level, int opt, const void *value,
								socklen_t len)
{
	if (fd == packet_fd && level == SOL_SOCKET && opt == SO_ATTACH_FILTER)
		return 0;

	return __real_setsockopt(fd, level, opt, value, len);
}

ssize_t __real_sendmsg(int fd, const struct msghdr *msg, int flags);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags);

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	struct msghdr local = *msg;

	if (fd == packet_fd) {
		local.msg_name = NULL;
		local.msg_namelen = 0;
	}

	return __real_sendmsg(fd, &local, flags);
}

struct l_timeout *__real_l_timeout_create_ms(uint64_t milliseconds,
				l_timeout_notify_cb_t callback, void *user_data,
				l_timeout_destroy_cb_t destroy);
struct l_timeout *__wrap_l_timeout_create_ms(uint64_t milliseconds,
				l_timeout_notify_cb_t callback, void *user_data,
				l_timeout_destroy_cb_t destroy);

struct l_timeout *__wrap_l_timeout_create_ms(uint64_t milliseconds,
				l_timeout_notify_cb_t callback, void *user_data,
				l_timeout_destroy_cb_t destroy)
{
	solicit_timeout = __real_l_timeout_create_ms(milliseconds, callback,
							user_data, destroy);
	solicit_handler = callback;
	solicit_data = user_data;
	return solicit_timeout;
}

void __real_l_timeout_remove(struct l_timeout *timeout);
void __wrap_l_timeout_remove(struct l_timeout *timeout);

void __wrap_l_timeout_remove(struct l_timeout *timeout)
{
	if (timeout == solicit_timeout)
		solicit_timeout = NULL;

	__real_l_timeout_remove(timeout);
}

static void receive_solicitation(void)
{
	struct {
		struct ip6_hdr ip;
		struct nd_router_solicit rs;
	} packet;

	assert(recv(peer_fd, &packet, sizeof(packet), MSG_DONTWAIT) ==
								sizeof(packet));
	assert(packet.rs.nd_rs_type == ND_ROUTER_SOLICIT);
	assert(packet.ip.ip6_hops == 255);
	/* Advance the solicitation timer explicitly rather than sleeping. */
	l_timeout_modify_ms(solicit_timeout, 0);
}

static void send_advertisement(uint16_t lifetime, uint8_t code,
						bool withdraw_default)
{
	struct {
		struct ip6_hdr ip;
		struct nd_router_advert ra;
		uint8_t rio[16];
	} packet = {
		.ip.ip6_flow = htonl(6U << 28),
		.ip.ip6_hops = 255,
		.ip.ip6_nxt = IPPROTO_ICMPV6,
		.ip.ip6_plen = htons(sizeof(packet.ra) + sizeof(packet.rio)),
		.ra.nd_ra_type = ND_ROUTER_ADVERT,
		.ra.nd_ra_code = code,
		.ra.nd_ra_router_lifetime = htons(lifetime),
		/* Route Information Option for fd00:bbbb:bbbb::/64. */
		.rio = { 24, 2, 64, 0, 0, 0, 7, 8,
				0xfd, 0, 0xbb, 0xbb, 0xbb, 0xbb, 0, 0 },
	};
	uint8_t pseudo[40] = {};
	struct iovec iov[] = {
		{ pseudo, sizeof(pseudo) },
		{ &packet.ra, sizeof(packet.ra) + sizeof(packet.rio) },
	};

	if (withdraw_default) {
		/* Override the header with a zero-lifetime ::/0 route. */
		memset(packet.rio + 2, 0, sizeof(packet.rio) - 2);
	}

	assert(inet_pton(AF_INET6, "fe80::1", &packet.ip.ip6_src) == 1);
	assert(inet_pton(AF_INET6, "ff02::1", &packet.ip.ip6_dst) == 1);
	memcpy(pseudo, &packet.ip.ip6_src, 32);
	l_put_be32(sizeof(packet.ra) + sizeof(packet.rio), pseudo + 32);
	pseudo[39] = IPPROTO_ICMPV6;
	packet.ra.nd_ra_cksum = _dhcp_checksumv(iov, L_ARRAY_SIZE(iov));
	assert(send(peer_fd, &packet, sizeof(packet), 0) == sizeof(packet));
	l_main_iterate(0);
}

static void router_found(struct l_icmp6_client *client,
			enum l_icmp6_client_event event, void *event_data,
			void *user_data)
{
	unsigned int *count = user_data;

	assert(event == L_ICMP6_CLIENT_EVENT_ROUTER_FOUND);
	(*count)++;
}

static void test_solicitations(const void *data)
{
	struct l_icmp6_client *client;
	const uint8_t mac[6] = { 2, 0, 0, 0, 0, 1 };
	unsigned int found = 0;
	bool withdraw_default = data;
	uint16_t lifetime = withdraw_default ? 1800 : 0;

	assert(l_main_init());
	client = l_icmp6_client_new(0);
	assert(l_icmp6_client_set_address(client, mac));
	assert(l_icmp6_client_set_nodelay(client, true));
	assert(l_icmp6_client_add_event_handler(client, router_found,
							&found, NULL));
	assert(l_icmp6_client_start(client));
	receive_solicitation();

	/* An invalid RA cannot stop discovery, even with a router lifetime. */
	send_advertisement(1800, 1, false);
	assert(!found && solicit_timeout);

	/* Route-only advertisements must leave the retry timer running. */
	send_advertisement(lifetime, 0, withdraw_default);
	assert(found == 1 && solicit_timeout);
	solicit_handler(solicit_timeout, solicit_data);
	receive_solicitation();

	send_advertisement(lifetime, 0, withdraw_default);
	assert(found == 2 && solicit_timeout);

	/* A later default router stops discovery even after a route-only RA. */
	send_advertisement(1800, 0, false);
	assert(found == 3 && !solicit_timeout);
	send_advertisement(lifetime, 0, withdraw_default);
	assert(found == 4 && !solicit_timeout);

	l_icmp6_client_free(client);
	close(peer_fd);
	assert(l_main_exit());
}

static const struct prefix_test {
	const char *address;
	uint8_t length;
	uint8_t flags;
	uint32_t valid;
	uint32_t preferred;
	unsigned int addresses;
	unsigned int routes;
} prefix_tests[] = {
	{ "2001:db8:1::", 64, 0xc0, 0, 0, 1, 1 },
	{ "2001:db8:1::", 64, 0xc0, 300, 0, 1, 1 },
	{ "2001:db8:1::", 64, 0xc0, 0, 1, 0, 1 },
	{ "2001:db8:1::", 64, 0x80, 0, 0, 0, 1 },
	{ "2001:db8:1::", 64, 0x40, 0, 0, 1, 0 },
	{ "fe80::", 64, 0xc0, 0, 0, 0, 0 },
	{ "2001:db8:1::", 56, 0xc0, 0, 0, 0, 1 },
};

static void test_prefix(const void *data)
{
	const struct prefix_test *test = data;
	struct {
		struct nd_router_advert ra;
		struct nd_opt_prefix_info pio;
	} packet = {
		.ra.nd_ra_type = ND_ROUTER_ADVERT,
		.pio.nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION,
		.pio.nd_opt_pi_len = 4,
		.pio.nd_opt_pi_prefix_len = test->length,
		.pio.nd_opt_pi_flags_reserved = test->flags,
		.pio.nd_opt_pi_valid_time = htonl(test->valid),
		.pio.nd_opt_pi_preferred_time = htonl(test->preferred),
	};
	struct l_icmp6_router *r;
	uint8_t source[16];

	assert(inet_pton(AF_INET6, "fe80::1", source) == 1);
	assert(inet_pton(AF_INET6, test->address,
					&packet.pio.nd_opt_pi_prefix) == 1);
	r = _icmp6_router_parse(&packet.ra, sizeof(packet), source, 1);
	assert(r);
	assert(r->n_ac_prefixes == test->addresses);
	assert(r->n_routes == test->routes);
	if (test->addresses) {
		assert(r->ac_prefixes[0].valid_lifetime == test->valid);
		assert(r->ac_prefixes[0].preferred_lifetime == test->preferred);
		assert(!memcmp(r->ac_prefixes[0].prefix,
					&packet.pio.nd_opt_pi_prefix, 8));
	}

	if (test->routes)
		assert(r->routes[0].valid_lifetime == test->valid);

	_icmp6_router_free(r);
}

int main(int argc, char *argv[])
{
	l_test_init(&argc, &argv);
	l_test_add("ICMPv6: solicitations after route-only RA",
						test_solicitations, NULL);
	l_test_add("ICMPv6: solicitations after default route withdrawal",
					test_solicitations, L_UINT_TO_PTR(1));
	l_test_add("ICMPv6: zero valid prefix lifetime", test_prefix,
							&prefix_tests[0]);
	l_test_add("ICMPv6: deprecated prefix", test_prefix, &prefix_tests[1]);
	l_test_add("ICMPv6: preferred exceeds valid lifetime", test_prefix,
							&prefix_tests[2]);
	l_test_add("ICMPv6: withdrawal without A flag", test_prefix,
							&prefix_tests[3]);
	l_test_add("ICMPv6: withdrawal without L flag", test_prefix,
							&prefix_tests[4]);
	l_test_add("ICMPv6: link-local withdrawal", test_prefix,
							&prefix_tests[5]);
	l_test_add("ICMPv6: non-64-bit withdrawal", test_prefix,
							&prefix_tests[6]);
	return l_test_run();
}
