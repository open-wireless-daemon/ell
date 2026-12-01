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

int main(int argc, char *argv[])
{
	l_test_init(&argc, &argv);
	l_test_add("ICMPv6: solicitations after route-only RA",
						test_solicitations, NULL);
	l_test_add("ICMPv6: solicitations after default route withdrawal",
					test_solicitations, L_UINT_TO_PTR(1));
	return l_test_run();
}
