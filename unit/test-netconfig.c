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
#include <arpa/inet.h>
#include <netinet/icmp6.h>
#include <linux/types.h>

#include <ell/ell.h>
#include "ell/dhcp-private.h"
#include "ell/dhcp6-private.h"
#include "ell/icmp6-private.h"

static l_icmp6_client_event_cb_t router_handler;
static void *router_data;
static uint64_t test_time;
static l_dhcp_client_event_cb_t dhcp_handler;
static void *dhcp_data;
static struct l_dhcp_lease *dhcp_lease;
static bool dhcp_start_result;
static l_dhcp6_client_event_cb_t dhcp6_handler;
static void *dhcp6_data;
static struct l_dhcp6_lease *dhcp6_lease;
static bool dhcp6_start_result = true;
static struct l_timeout *ra_timeout;
static l_timeout_notify_cb_t timeout_handler;
static void *timeout_data;

uint64_t __real_l_time_now(void);
uint64_t __wrap_l_time_now(void);

uint64_t __wrap_l_time_now(void)
{
	return test_time ? test_time : __real_l_time_now();
}

bool __wrap_l_icmp6_client_add_event_handler(struct l_icmp6_client *client,
					l_icmp6_client_event_cb_t handler,
					void *user_data,
					l_icmp6_destroy_cb_t destroy);

/* Inject advertisements without opening sockets or configuring an interface. */
bool __wrap_l_icmp6_client_add_event_handler(struct l_icmp6_client *client,
					l_icmp6_client_event_cb_t handler,
					void *user_data,
					l_icmp6_destroy_cb_t destroy)
{
	router_handler = handler;
	router_data = user_data;
	return true;
}

bool __wrap_l_dhcp6_client_set_event_handler(struct l_dhcp6_client *client,
					l_dhcp6_client_event_cb_t handler,
					void *user_data,
					l_dhcp6_destroy_cb_t destroy);

bool __wrap_l_dhcp6_client_set_event_handler(struct l_dhcp6_client *client,
					l_dhcp6_client_event_cb_t handler,
					void *user_data,
					l_dhcp6_destroy_cb_t destroy)
{
	dhcp6_handler = handler;
	dhcp6_data = user_data;
	return true;
}

const struct l_dhcp6_lease *__wrap_l_dhcp6_client_get_lease(
						struct l_dhcp6_client *client);

const struct l_dhcp6_lease *__wrap_l_dhcp6_client_get_lease(
						struct l_dhcp6_client *client)
{
	return dhcp6_lease;
}

bool __wrap_l_dhcp6_client_start(struct l_dhcp6_client *client);

bool __wrap_l_dhcp6_client_start(struct l_dhcp6_client *client)
{
	return dhcp6_start_result;
}

bool __wrap_l_dhcp_client_set_event_handler(struct l_dhcp_client *client,
					l_dhcp_client_event_cb_t handler,
					void *user_data,
					l_dhcp_destroy_cb_t destroy);

bool __wrap_l_dhcp_client_set_event_handler(struct l_dhcp_client *client,
					l_dhcp_client_event_cb_t handler,
					void *user_data,
					l_dhcp_destroy_cb_t destroy)
{
	dhcp_handler = handler;
	dhcp_data = user_data;
	return true;
}

const struct l_dhcp_lease *__wrap_l_dhcp_client_get_lease(
						struct l_dhcp_client *client);

const struct l_dhcp_lease *__wrap_l_dhcp_client_get_lease(
						struct l_dhcp_client *client)
{
	return dhcp_lease;
}

bool __wrap_l_dhcp_client_start(struct l_dhcp_client *client);

bool __wrap_l_dhcp_client_start(struct l_dhcp_client *client)
{
	return dhcp_start_result;
}

bool __wrap_l_net_get_mac_address(uint32_t ifindex, uint8_t *out_addr);

bool __wrap_l_net_get_mac_address(uint32_t ifindex, uint8_t *out_addr)
{
	assert(!ifindex);
	memset(out_addr, 0, 6);
	return true;
}

bool __wrap_l_icmp6_client_start(struct l_icmp6_client *client);

bool __wrap_l_icmp6_client_start(struct l_icmp6_client *client)
{
	return true;
}

struct l_timeout *__real_l_timeout_create(unsigned int seconds,
					l_timeout_notify_cb_t callback,
					void *user_data,
					l_timeout_destroy_cb_t destroy);
struct l_timeout *__wrap_l_timeout_create(unsigned int seconds,
					l_timeout_notify_cb_t callback,
					void *user_data,
					l_timeout_destroy_cb_t destroy);

struct l_timeout *__wrap_l_timeout_create(unsigned int seconds,
					l_timeout_notify_cb_t callback,
					void *user_data,
					l_timeout_destroy_cb_t destroy)
{
	assert(seconds == 10);
	assert(user_data == router_data);
	ra_timeout = __real_l_timeout_create(seconds, callback,
							user_data, destroy);
	timeout_handler = callback;
	timeout_data = user_data;
	return ra_timeout;
}

void __real_l_timeout_remove(struct l_timeout *timeout);
void __wrap_l_timeout_remove(struct l_timeout *timeout);

void __wrap_l_timeout_remove(struct l_timeout *timeout)
{
	if (timeout == ra_timeout)
		ra_timeout = NULL;

	__real_l_timeout_remove(timeout);
}

static struct autoconf_prefix_info prefixes[] = {
	{
		.prefix = { 0xfd, 0x00, 0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x01 },
		.preferred_lifetime = 1800,
		.valid_lifetime = 1800,
	},
	{
		.prefix = { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00 },
		.preferred_lifetime = 300,
		.valid_lifetime = 300,
	},
};

static struct route_info thread_route = {
	.address = { 0xfd, 0x00, 0xbb, 0xbb, 0xbb, 0xbb },
	.prefix_len = 64,
	.valid_lifetime = 1800,
};

static const char * const addresses[] = {
	"fd00:aaaa:aaaa:1:200:ff:fe00:0",
	"2001:db8:1:0:200:ff:fe00:0",
};

struct event_info {
	unsigned int events;
	unsigned int ipv4_events;
	unsigned int ipv4_failed;
	unsigned int ipv4_expired;
	unsigned int ipv4_routes_expired;
	unsigned int ipv4_routes_removed;
	bool stop_on_ipv4_failure;
	unsigned int configured;
	unsigned int unconfigured;
	unsigned int failed;
	unsigned int added;
	unsigned int updated;
	unsigned int removed;
	unsigned int expired;
	unsigned int routes_removed;
	unsigned int routes_added;
	unsigned int routes_updated;
	unsigned int routes_expired;
};

static unsigned int count_entries(const struct l_queue_entry *entry)
{
	unsigned int n = 0;

	for (; entry; entry = entry->next)
		n++;

	return n;
}

static void event_handler(struct l_netconfig *nc, uint8_t family,
				enum l_netconfig_event event, void *user_data)
{
	struct event_info *info = user_data;
	const struct l_queue_entry *added, *updated, *removed, *expired;
	const struct l_queue_entry *r_added, *r_updated, *r_removed, *r_expired;

	l_netconfig_get_addresses(nc, &added, &updated, &removed, &expired);
	l_netconfig_get_routes(nc, &r_added, &r_updated, &r_removed,
								&r_expired);

	if (family == AF_INET) {
		info->ipv4_events++;
		info->ipv4_failed += event == L_NETCONFIG_EVENT_FAILED;

		for (; expired; expired = expired->next)
			info->ipv4_expired += l_rtnl_address_get_family(
						expired->data) == AF_INET;

		for (; r_expired; r_expired = r_expired->next)
			info->ipv4_routes_expired += l_rtnl_route_get_family(
						r_expired->data) == AF_INET;

		for (; r_removed; r_removed = r_removed->next)
			info->ipv4_routes_removed += l_rtnl_route_get_family(
						r_removed->data) == AF_INET;

		if (event == L_NETCONFIG_EVENT_FAILED &&
						info->stop_on_ipv4_failure)
			l_netconfig_stop(nc);

		return;
	}

	assert(family == AF_INET6);
	info->events++;
	info->configured += event == L_NETCONFIG_EVENT_CONFIGURE;
	info->unconfigured += event == L_NETCONFIG_EVENT_UNCONFIGURE;
	info->failed += event == L_NETCONFIG_EVENT_FAILED;
	info->added = count_entries(added);
	info->updated = count_entries(updated);
	info->removed = count_entries(removed);
	info->expired = count_entries(expired);
	info->routes_removed += count_entries(r_removed);
	info->routes_added = count_entries(r_added);
	info->routes_updated = count_entries(r_updated);
	info->routes_expired = count_entries(r_expired);
}

static struct l_netconfig *netconfig_new(struct event_info *info)
{
	/* Interface index 0 cannot refer to a real interface. */
	struct l_netconfig *nc = l_netconfig_new(0);

	assert(nc);
	assert(router_data == nc);
	l_netconfig_set_event_handler(nc, event_handler, info, NULL);
	return nc;
}

static void receive_router(struct l_netconfig *nc, struct l_icmp6_router *r)
{
	router_handler(l_netconfig_get_icmp6_client(nc),
			L_ICMP6_CLIENT_EVENT_ROUTER_FOUND, r, router_data);
}

static void init_router(struct l_icmp6_router *r, unsigned int prefix)
{
	memset(r, 0, sizeof(*r));
	assert(inet_pton(AF_INET6, prefix ? "fe80::1" : "fe80::2",
							r->address) == 1);
	r->start_time = l_time_now();
	r->lifetime = prefix ? 1800 : 0;
	r->ac_prefixes = &prefixes[prefix];
	r->n_ac_prefixes = 1;
}

static const struct l_rtnl_address *find_address(struct l_netconfig *nc,
							const char *ip)
{
	const struct l_queue_entry *entry;
	struct in6_addr addr;

	assert(inet_pton(AF_INET6, ip, &addr) == 1);

	for (entry = l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL);
			entry; entry = entry->next)
		if (!memcmp(l_rtnl_address_get_in_addr(entry->data), &addr, 16))
			return entry->data;

	return NULL;
}

static void check_addresses(struct l_netconfig *nc)
{
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, NULL)) == 2);
	assert(find_address(nc, addresses[0]));
	assert(find_address(nc, addresses[1]));
}

static void test_router_order(const void *data)
{
	unsigned int first = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r[2];
	const struct l_queue_entry *routes;
	char gateway[INET6_ADDRSTRLEN];

	init_router(&r[0], 0);
	init_router(&r[1], 1);
	r[1].other = true;
	receive_router(nc, &r[first]);
	assert(find_address(nc, addresses[first]));
	receive_router(nc, &r[!first]);
	check_addresses(nc);
	assert(info.added == 1);
	assert(!info.failed);
	assert(info.configured == !first);
	if (first) {
		dhcp6_handler(l_netconfig_get_dhcp6_client(nc),
			L_DHCP6_CLIENT_EVENT_LEASE_OBTAINED, dhcp6_data);
		assert(info.configured == 1);
	}

	routes = l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL);
	assert(count_entries(routes) == 1);
	assert(l_rtnl_route_get_gateway(routes->data, gateway));
	assert(!strcmp(gateway, "fe80::1"));

	l_netconfig_unconfigure(nc);
	assert(info.removed == 2);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));
	l_netconfig_destroy(nc);
}

static void test_multiple_prefixes(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;

	init_router(&r, 0);
	r.n_ac_prefixes = 2;
	receive_router(nc, &r);
	check_addresses(nc);
	assert(info.configured == 1);
	assert(info.added == 2);
	assert(l_rtnl_address_get_preferred_lifetime(
				find_address(nc, addresses[0])) == 1800);
	assert(l_rtnl_address_get_preferred_lifetime(
				find_address(nc, addresses[1])) == 300);

	l_netconfig_unconfigure(nc);
	assert(info.removed == 2);
	receive_router(nc, &r);
	check_addresses(nc);
	assert(info.configured == 2);
	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_route_only(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;

	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	r.routes = &thread_route;
	r.n_routes = 1;
	receive_router(nc, &r);
	assert(!info.failed);
	assert(!info.configured);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 1);

	init_router(&r, 1);
	receive_router(nc, &r);
	assert(find_address(nc, addresses[1]));
	assert(info.configured == 1);
	assert(!info.failed);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_prefix_update(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info prefix = prefixes[1];
	const struct l_rtnl_address *ula, *global;
	uint64_t ula_p, ula_v, p, v;

	init_router(&r, 0);
	r.n_ac_prefixes = 2;
	receive_router(nc, &r);
	check_addresses(nc);
	ula = find_address(nc, addresses[0]);
	global = find_address(nc, addresses[1]);
	assert(l_rtnl_address_get_expiry(ula, &ula_p, &ula_v));

	r.start_time += 60 * L_USEC_PER_SEC;
	r.ac_prefixes = &prefix;
	r.n_ac_prefixes = 1;
	prefix.preferred_lifetime = 0;
	receive_router(nc, &r);
	check_addresses(nc);
	assert(info.configured == 1);
	assert(!info.added);
	assert(info.updated == 1);
	assert(find_address(nc, addresses[1]) == global);
	assert(l_rtnl_address_get_expiry(global, &p, &v));
	assert(p == r.start_time);
	assert(v == r.start_time + 300 * L_USEC_PER_SEC);
	assert(l_rtnl_address_get_expiry(ula, &p, &v));
	assert(p == ula_p && v == ula_v);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_duplicate_prefix(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info duplicate[] = { prefixes[0], prefixes[0] };

	init_router(&r, 0);
	r.ac_prefixes = duplicate;
	r.n_ac_prefixes = 2;
	receive_router(nc, &r);
	assert(info.added == 1);
	assert(!info.updated);
	receive_router(nc, &r);
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, NULL)) == 1);
	assert(!info.added);
	assert(info.updated == 1);
	assert(info.configured == 1);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static const struct lifetime_test {
	uint32_t initial;
	uint32_t expected;
} lifetime_tests[] = {
	{ 1800, 1740 },
	{ 10000, 7200 },
	{ UINT32_MAX, 7200 },
	{ 30, 100 },
};

static void test_shorter_lifetime(const void *data)
{
	const struct lifetime_test *test = data;
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info prefix = prefixes[0];
	uint64_t p, v;

	init_router(&r, 0);
	r.ac_prefixes = &prefix;
	prefix.valid_lifetime = test->initial;
	prefix.preferred_lifetime = 0;
	receive_router(nc, &r);

	r.start_time += 60 * L_USEC_PER_SEC;
	prefix.valid_lifetime = 100;
	receive_router(nc, &r);
	assert(l_rtnl_address_get_expiry(find_address(nc, addresses[0]),
								&p, &v));
	assert(p == r.start_time);
	assert(v == r.start_time + test->expected * L_USEC_PER_SEC);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_address_limit(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info prefix = prefixes[0];
	struct autoconf_prefix_info batch[64];
	uint64_t p, v;
	unsigned int i, events;

	test_time = l_time_now();
	init_router(&r, 0);
	r.ac_prefixes = &prefix;

	for (i = 1; i <= 64; i++) {
		prefix.prefix[7] = i;
		if (data)
			batch[i - 1] = prefix;
		else
			receive_router(nc, &r);
	}

	if (data) {
		r.ac_prefixes = batch;
		r.n_ac_prefixes = L_ARRAY_SIZE(batch);
		receive_router(nc, &r);
		r.ac_prefixes = &prefix;
		r.n_ac_prefixes = 1;
	}

	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, NULL)) == 16);
	assert(find_address(nc, addresses[0]));

	/* Refresh an existing prefix even when the address limit is reached. */
	prefix.prefix[7] = 1;
	test_time += L_USEC_PER_SEC;
	r.start_time = test_time;
	receive_router(nc, &r);
	assert(!info.added && info.updated == 1);
	assert(l_rtnl_address_get_expiry(find_address(nc, addresses[0]),
								&p, &v));
	assert(v == test_time + 1800 * L_USEC_PER_SEC);

	if (L_PTR_TO_UINT(data) == 2) {
		/* Withdrawal updates the address without freeing a slot. */
		prefix.preferred_lifetime = prefix.valid_lifetime = 0;
		events = info.events;
		receive_router(nc, &r);
		assert(info.events == events + 1);
		assert(!info.added && info.updated == 1);
		assert(l_rtnl_address_get_expiry(find_address(nc, addresses[0]),
								&p, &v));
		assert(p == test_time);
		assert(v == test_time + 1800 * L_USEC_PER_SEC);

		/* Unknown withdrawals do not affect occupied slots. */
		prefix.prefix[7] = 65;
		events = info.events;
		receive_router(nc, &r);
		assert(info.events == events);
		prefix.preferred_lifetime = prefix.valid_lifetime = 1800;
		receive_router(nc, &r);
		assert(info.events == events);
		assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, NULL)) == 16);
	}

	/* Expired prefixes must free capacity before processing a new RA. */
	test_time += 1800 * L_USEC_PER_SEC;
	r.start_time = test_time;
	prefix.prefix[7] = 65;
	receive_router(nc, &r);
	assert(info.expired == 16);
	assert(info.added == 1);
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, NULL)) == 1);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_address_expiry(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info prefix[] = { prefixes[0], prefixes[1] };
	const struct l_queue_entry *expired;
	unsigned int events;

	assert(l_main_init());
	test_time = l_time_now();
	init_router(&r, 0);
	prefix[1].preferred_lifetime = UINT32_MAX;
	prefix[1].valid_lifetime = UINT32_MAX;
	r.ac_prefixes = prefix;
	r.n_ac_prefixes = 2;
	receive_router(nc, &r);
	check_addresses(nc);
	events = info.events;

	test_time += 1800 * L_USEC_PER_SEC - 1;
	check_addresses(nc);
	test_time++;
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired)) == 1);
	assert(count_entries(expired) == 1);
	assert(find_address(nc, addresses[1]));
	assert(!find_address(nc, addresses[0]));
	l_main_iterate(0);
	assert(info.events == events + 1);
	assert(info.expired == 1);
	assert(!info.added && !info.updated && !info.removed);

	/* Expiry is reported once; infinite lifetimes never expire. */
	test_time += UINT32_MAX * L_USEC_PER_SEC;
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired)) == 1);
	assert(!expired);
	l_main_iterate(0);
	assert(info.events == events + 1);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_unreported_expiry(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	const struct l_queue_entry *added, *updated, *expired;

	test_time = l_time_now();
	init_router(&r, 0);
	l_netconfig_set_event_handler(nc, NULL, NULL, NULL);
	receive_router(nc, &r);
	test_time += 1800 * L_USEC_PER_SEC;
	assert(!l_netconfig_get_addresses(nc, &added, &updated,
							NULL, &expired));
	assert(!added && !updated && !expired);

	l_netconfig_set_event_handler(nc, event_handler, &info, NULL);
	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_expired_advertisement(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;

	test_time = l_time_now();
	init_router(&r, 0);
	test_time += 1800 * L_USEC_PER_SEC;
	receive_router(nc, &r);
	assert(!info.added);
	assert(!info.configured);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_lifetime_precision(const void *data)
{
	uint32_t initial = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info prefix = prefixes[0];
	uint64_t p, v, expiry;
	unsigned int i;

	test_time = l_time_now();
	init_router(&r, 0);
	r.ac_prefixes = &prefix;
	prefix.preferred_lifetime = 0;
	prefix.valid_lifetime = initial;
	receive_router(nc, &r);

	expiry = test_time + initial * L_USEC_PER_SEC;
	if (initial > 7200)
		expiry = test_time + 1000 + 7200 * L_USEC_PER_SEC;

	prefix.valid_lifetime = 1;
	for (i = 0; i < 10; i++) {
		test_time += 1000;
		r.start_time = test_time;
		receive_router(nc, &r);
		assert(l_rtnl_address_get_expiry(find_address(nc, addresses[0]),
								&p, &v));
		assert(p == test_time);
		assert(v == expiry);
		assert(!info.added && info.updated == 1);
	}

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
}

static void test_ipv4_during_expiry(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct l_rtnl_address *ipv4;
	const struct l_queue_entry *expired;

	assert(l_main_init());
	test_time = l_time_now();
	ipv4 = l_rtnl_address_new("192.0.2.2", 24);
	assert(l_netconfig_set_static_addr(nc, AF_INET, ipv4));
	l_rtnl_address_free(ipv4);
	assert(l_netconfig_set_acd_enabled(nc, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));

	/* IPv4 configuration is pending in an idle callback. */
	init_router(&r, 0);
	if (mode >= 2) {
		r.n_ac_prefixes = 0;
		r.routes = &thread_route;
		r.n_routes = 1;
	}

	receive_router(nc, &r);
	assert(info.events == 1 && !info.ipv4_events);
	test_time += 1800 * L_USEC_PER_SEC;

	if (mode & 1) {
		if (mode >= 2)
			assert(!l_netconfig_get_routes(nc, NULL, NULL,
								NULL, NULL));
		else
			assert(!l_netconfig_get_addresses(nc, NULL, NULL,
								NULL, NULL));
	}

	l_main_iterate(0);
	l_main_iterate(0);
	assert(info.ipv4_events == 1);
	assert(info.events == 2);
	assert(info.expired == (mode < 2));
	assert(info.routes_expired == (mode >= 2));
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired)) == 1);
	assert(!expired);
	l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired);
	assert(!expired);
	l_main_iterate(0);
	assert(info.events == 2);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_late_dhcp6_reply(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct dns_info dns = { .lifetime = 1800 };
	unsigned int events;

	assert(l_main_init());
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));

	init_router(&r, 0);
	r.other = true;
	receive_router(nc, &r);
	assert(!info.configured);

	init_router(&r, 1);
	assert(inet_pton(AF_INET6, "2001:db8::53", dns.address) == 1);
	r.dns_list = &dns;
	r.n_dns = 1;
	receive_router(nc, &r);
	check_addresses(nc);
	assert(info.configured == 1);
	events = info.events;

	/* The application must be notified of the DHCPv6 DNS configuration. */
	dhcp6_handler(l_netconfig_get_dhcp6_client(nc),
			L_DHCP6_CLIENT_EVENT_LEASE_OBTAINED, dhcp6_data);
	assert(info.events == events + 1);
	assert(info.configured == 1);
	assert(!info.failed);

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_ipv4_expiry(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct l_dhcp_lease lease = {
		.address = inet_addr("192.0.2.2"),
		.subnet_mask = inet_addr("255.255.255.0"),
		.router = inet_addr("192.0.2.1"),
		.server_address = inet_addr("192.0.2.254"),
		.lifetime = 300,
	};
	const struct l_queue_entry *expired, *removed;
	unsigned int events, i;

	assert(l_main_init());
	test_time = l_time_now();
	lease.bound_time = test_time;
	dhcp_lease = &lease;
	dhcp_start_result = true;
	info.stop_on_ipv4_failure = mode == 2;
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_OBTAINED, dhcp_data);
	assert(info.ipv4_events == 1);
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 2);
	init_router(&r, 0);
	r.routes = &thread_route;
	r.n_routes = 1;
	receive_router(nc, &r);
	assert(info.events == 1);

	if (mode == 1) {
		/* Leave an IPv6 expiry notification pending in an idle. */
		test_time += 1800 * L_USEC_PER_SEC;
		l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
		assert(count_entries(expired) == 1);
	}

	dhcp_start_result = mode == 3;
	dhcp_lease = NULL;
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_EXPIRED, dhcp_data);
	assert(info.ipv4_failed == (mode != 3));
	assert(info.ipv4_expired == 1);
	assert(!info.ipv4_routes_expired);
	assert(info.ipv4_routes_removed == 2);

	/* FAILED reports its family's expiry once, preserving the other. */
	l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
	assert(count_entries(expired) == (mode == 1));
	l_netconfig_get_routes(nc, NULL, NULL, &removed, &expired);
	assert(count_entries(expired) == (mode == 1));
	assert(!removed);

	if (mode == 2) {
		l_netconfig_destroy(nc);
		assert(l_main_exit());
		return;
	}

	if (mode == 1) {
		assert(l_rtnl_route_get_family(expired->data) == AF_INET6);
		/* This event consumes IPv6 expiry before the idle runs. */
		init_router(&r, 1);
		r.lifetime = 0;
		receive_router(nc, &r);
		assert(info.events == 2 && info.expired == 1);
		assert(info.routes_expired == 1);
	}

	events = info.events;
	if (mode == 1) {
		l_main_iterate(0);
		l_main_iterate(0);
		assert(info.events == events);
	}

	/* A reported IPv4 expiry must not trigger unrelated IPv6 updates. */
	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	for (i = 0; i < 3; i++) {
		receive_router(nc, &r);
		assert(info.events == events);
	}

	l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
	assert(!expired);
	l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired);
	assert(!expired);
	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_unreported_ipv4(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_dhcp_lease lease = {
		.address = inet_addr("192.0.2.2"),
		.subnet_mask = inet_addr("255.255.255.0"),
		.router = inet_addr("192.0.2.1"),
		.server_address = inet_addr("192.0.2.254"),
		.lifetime = 300,
	};
	const struct l_queue_entry *added, *updated, *removed, *expired;

	assert(l_main_init());
	test_time = l_time_now();
	lease.bound_time = test_time;
	dhcp_lease = &lease;
	dhcp_start_result = true;
	l_netconfig_set_event_handler(nc, NULL, NULL, NULL);
	assert(l_netconfig_start(nc));
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_OBTAINED, dhcp_data);
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, NULL)) == 1);
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 2);

	lease.lifetime = 600;
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_RENEWED, dhcp_data);
	l_netconfig_get_routes(nc, &added, &updated, &removed, &expired);
	assert(count_entries(added) == 2 && !updated && !removed && !expired);
	assert(l_rtnl_route_get_lifetime(added->data) == 600);

	if (mode == 2) {
		lease.address = inet_addr("192.0.2.3");
		dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_IP_CHANGED, dhcp_data);
		assert(count_entries(l_netconfig_get_routes(nc, &added,
					&updated, &removed, &expired)) == 2);
		assert(count_entries(added) == 2 && !updated && !removed &&
								!expired);
	}

	if (mode >= 2)
		l_netconfig_unconfigure(nc);
	else {
		dhcp_start_result = mode == 1;
		dhcp_lease = NULL;
		dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_EXPIRED, dhcp_data);
	}

	assert(!l_netconfig_get_addresses(nc, &added, &updated,
							&removed, &expired));
	assert(!added && !updated && !removed && !expired);
	assert(!l_netconfig_get_routes(nc, &added, &updated,
							&removed, &expired));
	assert(!added && !updated && !removed && !expired);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_route_expiry(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct route_info routes[2] = { thread_route, thread_route };
	const struct l_queue_entry *current, *added, *expired;
	unsigned int lifetime = 60;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	r.lifetime = lifetime;
	routes[0].valid_lifetime = lifetime;
	routes[1].onlink = true;
	routes[1].valid_lifetime = UINT32_MAX;
	r.routes = routes;
	r.n_routes = L_ARRAY_SIZE(routes);
	if (mode == 3)
		l_netconfig_set_event_handler(nc, NULL, NULL, NULL);

	receive_router(nc, &r);
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 3);

	if (mode == 1) {
		/* A refresh changes both finite routes' expiry. */
		test_time += 2 * L_USEC_PER_SEC;
		r.start_time = test_time;
		lifetime = 20;
		r.lifetime = lifetime;
		routes[0].valid_lifetime = lifetime;
		receive_router(nc, &r);
		assert(info.routes_updated == 2);
	}

	test_time += lifetime * L_USEC_PER_SEC - 1;
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 3);
	test_time++;
	if (mode == 2) {
		/* An RA can report expiry without a separate idle event. */
		r.start_time = test_time;
		r.lifetime = 0;
		r.n_routes = 0;
		receive_router(nc, &r);
		assert(info.routes_expired == 2);
	}

	current = l_netconfig_get_routes(nc, &added, NULL, NULL, &expired);
	assert(count_entries(current) == 1);
	assert(count_entries(added) == (mode == 3));
	assert(count_entries(expired) == (mode == 2 || mode == 3 ? 0 : 2));
	if (mode == 4) {
		/* Stop must free queued expiry and cancel its notification. */
		l_netconfig_stop(nc);
		l_main_iterate(0);
		assert(info.events == 1);
	} else {
		l_main_iterate(0);
		assert(info.events == (mode == 3 ? 0 : mode == 1 ? 3 : 2));
		assert(info.routes_expired == (mode == 3 ? 0 : 2));
		test_time += UINT32_MAX * L_USEC_PER_SEC;
		current = l_netconfig_get_routes(nc, NULL, NULL,
								NULL, &expired);
		assert(count_entries(current) == 1 && !expired);
	}

	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_route_pending_update(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct route_info routes[2] = { thread_route, thread_route };
	const struct l_queue_entry *current, *expired;
	uint64_t expiry;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	r.routes = routes;
	r.n_routes = 1;
	routes[0].onlink = true;
	routes[0].valid_lifetime = 60;
	routes[1].onlink = true;
	receive_router(nc, &r);

	/* The second PIO changes a route already queued for an update. */
	test_time += 2 * L_USEC_PER_SEC;
	r.start_time = test_time;
	routes[0].valid_lifetime = 20;
	if (data)
		routes[1].valid_lifetime = 21;

	r.n_routes = L_ARRAY_SIZE(routes);
	receive_router(nc, &r);
	assert(info.events == 2 && info.routes_updated == 1);
	current = l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL);
	assert(count_entries(current) == 1);
	expiry = test_time + routes[1].valid_lifetime * L_USEC_PER_SEC;
	assert(l_rtnl_route_get_expiry(current->data) == expiry);

	/* Retain the route past the first PIO's expiry, until the last. */
	test_time += 20 * L_USEC_PER_SEC;
	current = l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired);
	assert(count_entries(current) == 1 && !expired);
	test_time = expiry - 1;
	current = l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired);
	assert(count_entries(current) == 1 && !expired);
	test_time++;
	assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired));
	assert(count_entries(expired) == 1);
	l_main_iterate(0);
	assert(info.events == 3 && info.routes_expired == 1);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_route_unconfigure_expiry(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct route_info route = thread_route;
	const struct l_queue_entry *expired;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	init_router(&r, 0);
	if (mode < 2) {
		r.n_ac_prefixes = 0;
		r.routes = &route;
		r.n_routes = 1;
		route.valid_lifetime = 60;
	}

	receive_router(nc, &r);
	test_time += (mode < 2 ? 60 : 1800) * L_USEC_PER_SEC;
	if (mode < 2)
		assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired));
	else
		assert(!l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired));

	assert(count_entries(expired) == 1);

	if (mode & 1)
		l_netconfig_set_event_handler(nc, NULL, NULL, NULL);

	l_netconfig_unconfigure(nc);
	l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired);
	assert(!expired);
	l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
	assert(!expired);
	l_main_iterate(0);
	assert(info.events == 1);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void getter_callback_handler(struct l_netconfig *nc, uint8_t family,
				enum l_netconfig_event event, void *user_data)
{
	struct event_info *info = user_data;
	const struct l_queue_entry *current, *added;
	uint64_t expiry;

	event_handler(nc, family, event, info);
	if (info->events != 1)
		return;

	if (info->added) {
		current = l_netconfig_get_addresses(nc, &added,
							NULL, NULL, NULL);
		assert(count_entries(current) == 1);
		assert(count_entries(added) == 1);
		l_rtnl_address_get_expiry(added->data, NULL, &expiry);
		test_time = expiry + 1;
		l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL);
		assert(l_rtnl_address_get_family(added->data) == AF_INET6);
		assert(l_rtnl_address_get_family(current->data) == AF_INET6);
		return;
	}

	current = l_netconfig_get_routes(nc, &added, NULL, NULL, NULL);
	assert(count_entries(current) == 1 && count_entries(added) == 1);
	expiry = l_rtnl_route_get_expiry(added->data);
	test_time += 2 * L_USEC_PER_SEC;
	l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL);

	/* A second getter must not invalidate entries borrowed by this one. */
	assert(l_rtnl_route_get_expiry(added->data) == expiry);
	assert(l_rtnl_route_get_expiry(current->data) == expiry);
}

static void test_getter_callback(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct route_info route = thread_route;
	const struct l_queue_entry *expired;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	l_netconfig_set_event_handler(nc, getter_callback_handler, &info, NULL);
	assert(l_netconfig_start(nc));
	init_router(&r, 0);
	if (!data) {
		r.n_ac_prefixes = 0;
		r.routes = &route;
		r.n_routes = 1;
		route.valid_lifetime = 1;
	}

	receive_router(nc, &r);
	assert(info.events == 1);

	/* Outside the callback, the getter must discover the expiry. */
	if (data)
		assert(!l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired));
	else
		assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired));

	assert(count_entries(expired) == 1);
	l_main_iterate(0);
	assert(info.events == 2);
	assert(info.routes_expired == !data && info.expired == !!data);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_route_withdrawal(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data), i;
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct route_info routes[3] = {
		thread_route, thread_route, thread_route
	};
	const struct l_queue_entry *added, *updated, *removed, *expired;

	assert(l_main_init());
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	r.lifetime = 60;
	r.routes = routes;
	r.n_routes = 1;
	for (i = 0; i < L_ARRAY_SIZE(routes); i++)
		routes[i].onlink = true;

	if (mode == 1)
		l_netconfig_set_event_handler(nc, NULL, NULL, NULL);

	receive_router(nc, &r);
	r.lifetime = 0;
	routes[0].valid_lifetime = 0;
	if (mode == 2) {
		/* Repeated on-link options update and then withdraw a route. */
		routes[0].valid_lifetime = 40;
		routes[1].valid_lifetime = 20;
		routes[2].valid_lifetime = 0;
		r.n_routes = L_ARRAY_SIZE(routes);
	}

	receive_router(nc, &r);
	assert(!l_netconfig_get_routes(nc, &added, &updated,
							&removed, &expired));
	assert(!added && !updated && !removed && !expired);
	assert(info.routes_removed == (mode == 1 ? 0 : 2));
	assert(!info.routes_updated);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_ra_timeout(const void *data)
{
	unsigned int next = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;

	assert(l_main_init());
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	assert(ra_timeout);

	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	r.routes = &thread_route;
	r.n_routes = 1;
	if (next == 3)
		l_netconfig_set_event_handler(nc, NULL, NULL, NULL);

	receive_router(nc, &r);
	assert(ra_timeout);
	assert(!info.failed && !info.configured);
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 1);

	if (next && next != 3) {
		init_router(&r, 1);
		if (next == 2) {
			r.managed = true;
			r.n_ac_prefixes = 0;
		}

		receive_router(nc, &r);
		assert(!ra_timeout);
		assert(!info.failed);
		assert(info.configured == (next == 1));
	} else {
		timeout_handler(ra_timeout, timeout_data);
		assert(!ra_timeout);
		assert(info.failed == (next != 3));
		assert(info.unconfigured == (next != 3));
		assert(info.routes_removed == (next != 3));
		assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL));
	}

	l_netconfig_unconfigure(nc);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_route_lifetime(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct route_info routes[2] = { thread_route, thread_route };
	const struct l_queue_entry *current, *expired;
	uint64_t expiry;
	unsigned int count = mode == 1 ? 2 : 1;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	init_router(&r, 0);
	r.n_ac_prefixes = 0;
	r.routes = routes;
	r.n_routes = 1;
	if (!mode) {
		routes[0].onlink = true;
		routes[1].onlink = true;
		routes[0].valid_lifetime = 60;
		routes[1].valid_lifetime = 59;
		r.n_routes = 2;
	} else if (mode == 1)
		r.lifetime = 1800;

	receive_router(nc, &r);
	expiry = test_time + 59 * L_USEC_PER_SEC;
	if (mode == 1) {
		/* A refresh must take effect even if no more RAs arrive. */
		test_time += 30 * L_USEC_PER_SEC;
		r.start_time = test_time;
		receive_router(nc, &r);
		assert(info.events == 2 && info.routes_updated == 2);
		expiry = test_time + 1800 * L_USEC_PER_SEC;
		receive_router(nc, &r);
		assert(info.events == 2);
		test_time += 1770 * L_USEC_PER_SEC;
	} else if (mode == 2) {
		/* Infinite refresh must cancel the previously finite expiry. */
		routes[0].valid_lifetime = UINT32_MAX;
		receive_router(nc, &r);
		current = l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL);
		assert(current && !l_rtnl_route_get_expiry(current->data));
		test_time += 1800 * L_USEC_PER_SEC;
		assert(l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL));
		r.start_time = test_time;
		routes[0].valid_lifetime = 60;
		receive_router(nc, &r);
		assert(info.events == 3 && info.routes_updated == 1);
		expiry = test_time + 60 * L_USEC_PER_SEC;
	}

	current = l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired);
	assert(count_entries(current) == count && !expired);
	assert(l_rtnl_route_get_expiry(current->data) == expiry);
	test_time = expiry - 1;
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == count);
	test_time++;
	assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, &expired));
	assert(count_entries(expired) == count);
	l_main_iterate(0);
	assert(info.routes_expired == count);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_unreported_ipv6(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct l_dhcp6_lease lease = {
		.have_na = true,
		.ia_na.info.preferred_lifetime = 300,
		.ia_na.info.valid_lifetime = 300,
		.ia_na.info.prefix_len = 64,
	};
	struct l_rtnl_address *address;
	const struct l_queue_entry *added, *updated, *removed, *expired;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	l_netconfig_set_event_handler(nc, NULL, NULL, NULL);
	if (!mode) {
		address = l_rtnl_address_new("2001:db8::5", 64);
		assert(l_netconfig_set_static_addr(nc, AF_INET6, address));
		l_rtnl_address_free(address);
	}

	assert(l_netconfig_start(nc));
	if (!mode)
		l_main_iterate(0);
	else {
		lease.start_time = test_time;
		assert(inet_pton(AF_INET6, "2001:db8::5",
						lease.ia_na.info.addr) == 1);
		dhcp6_lease = &lease;
		init_router(&r, 0);
		r.n_ac_prefixes = 0;
		r.managed = true;
		receive_router(nc, &r);
		dhcp6_handler(l_netconfig_get_dhcp6_client(nc),
				L_DHCP6_CLIENT_EVENT_LEASE_OBTAINED,
				dhcp6_data);
	}

	assert(count_entries(l_netconfig_get_addresses(nc, NULL,
						NULL, NULL, NULL)) == 1);
	if (mode == 2) {
		lease.ia_na.info.addr[15]++;
		dhcp6_handler(l_netconfig_get_dhcp6_client(nc),
				L_DHCP6_CLIENT_EVENT_IP_CHANGED, dhcp6_data);
	}

	if (mode == 1) {
		dhcp6_start_result = false;
		dhcp6_lease = NULL;
		dhcp6_handler(l_netconfig_get_dhcp6_client(nc),
				L_DHCP6_CLIENT_EVENT_LEASE_EXPIRED, dhcp6_data);
	} else
		l_netconfig_unconfigure(nc);

	assert(!l_netconfig_get_addresses(nc, &added, &updated,
							&removed, &expired));
	assert(!added && !updated && !removed && !expired);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void unconfigure_callback_handler(struct l_netconfig *nc, uint8_t family,
				enum l_netconfig_event event, void *user_data)
{
	const struct l_queue_entry *expired, *r_expired, *r_removed;
	unsigned int n_expired, n_r_expired;

	event_handler(nc, family, event, user_data);
	if (family != AF_INET || event != L_NETCONFIG_EVENT_FAILED)
		return;

	l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
	l_netconfig_get_routes(nc, NULL, NULL, &r_removed, &r_expired);
	n_expired = count_entries(expired);
	n_r_expired = count_entries(r_expired);
	assert(n_expired);
	l_netconfig_unconfigure(nc);

	/* Nested events must not free the outer callback's borrowed lists. */
	assert(count_entries(expired) == n_expired);
	assert(count_entries(r_expired) == n_r_expired);
	for (; expired; expired = expired->next)
		assert(l_rtnl_address_get_family(expired->data));

	for (; r_expired; r_expired = r_expired->next)
		assert(l_rtnl_route_get_family(r_expired->data));

	if (r_removed)
		assert(l_rtnl_route_get_family(r_removed->data) == AF_INET);
}

static void test_unconfigure_callback(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;
	struct autoconf_prefix_info prefix = prefixes[0];
	struct route_info routes[2] = { thread_route, thread_route };
	struct l_dhcp_lease lease = {
		.address = inet_addr("192.0.2.2"),
		.subnet_mask = inet_addr("255.255.255.0"),
		.router = inet_addr("192.0.2.1"),
		.server_address = inet_addr("192.0.2.254"),
		.lifetime = 1,
	};
	const struct l_queue_entry *expired, *removed;
	unsigned int events;

	assert(l_main_init());
	test_time = l_time_now();
	lease.bound_time = test_time;
	dhcp_lease = &lease;
	dhcp_start_result = true;
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	l_netconfig_set_event_handler(nc, unconfigure_callback_handler,
								&info, NULL);
	assert(l_netconfig_start(nc));
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_OBTAINED, dhcp_data);
	if (data) {
		init_router(&r, 0);
		prefix.valid_lifetime = prefix.preferred_lifetime = 1;
		r.ac_prefixes = &prefix;
		r.routes = routes;
		r.n_routes = 2;
		routes[0].valid_lifetime = 1;
		routes[1].valid_lifetime = 60;
		routes[1].onlink = true;
		receive_router(nc, &r);
	}

	test_time += 2 * L_USEC_PER_SEC;
	l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL);
	l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL);
	dhcp_start_result = false;
	dhcp_lease = NULL;
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_EXPIRED, dhcp_data);
	assert(info.ipv4_failed == 1);
	assert(info.unconfigured == !!data);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, &removed, &expired));
	assert(!removed && !expired);
	assert(!l_netconfig_get_routes(nc, NULL, NULL, &removed, &expired));
	assert(!removed && !expired);
	events = info.events;
	l_main_iterate(0);
	assert(info.events == events);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void stop_callback_handler(struct l_netconfig *nc, uint8_t family,
				enum l_netconfig_event event, void *user_data)
{
	const struct l_queue_entry *added, *updated;

	l_netconfig_stop(nc);
	assert(!l_netconfig_get_addresses(nc, &added, &updated, NULL, NULL));
	assert(!added && !updated);
	assert(!l_netconfig_get_routes(nc, &added, &updated, NULL, NULL));
	assert(!added && !updated);
}

static void test_stop_callback(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_icmp6_router r;

	assert(l_main_init());
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	l_netconfig_set_event_handler(nc, stop_callback_handler, NULL, NULL);
	assert(l_netconfig_start(nc));
	init_router(&r, 1);
	receive_router(nc, &r);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

struct nested_removal_info {
	const struct l_queue_entry *addresses;
	const struct l_queue_entry *routes;
	unsigned int events;
	unsigned int mode;
};

static void check_removed_entries(const struct l_queue_entry *addresses,
			const struct l_queue_entry *routes, uint8_t family)
{
	assert(count_entries(addresses) == 1);
	assert(count_entries(routes) == (family == AF_INET ? 2 : 1));
	assert(l_rtnl_address_get_family(addresses->data) == family);
	for (; routes; routes = routes->next)
		assert(l_rtnl_route_get_family(routes->data) == family);
}

static void nested_removal_handler(struct l_netconfig *nc, uint8_t family,
				enum l_netconfig_event event, void *user_data)
{
	struct nested_removal_info *info = user_data;
	const struct l_queue_entry *addresses, *routes;

	if (family == AF_INET && event == L_NETCONFIG_EVENT_UPDATE) {
		l_netconfig_unconfigure(nc);
		assert(info->events == 2);
		check_removed_entries(info->addresses, info->routes, AF_INET);

		/* Completed nested notifications must not be replayed. */
		l_netconfig_get_addresses(nc, NULL, NULL, &addresses, NULL);
		l_netconfig_get_routes(nc, NULL, NULL, &routes, NULL);
		assert(!addresses && !routes);
		l_netconfig_unconfigure(nc);
		assert(info->events == 2);
		return;
	}

	if (event != L_NETCONFIG_EVENT_UNCONFIGURE)
		return;

	info->events++;
	l_netconfig_get_addresses(nc, NULL, NULL, &addresses, NULL);
	l_netconfig_get_routes(nc, NULL, NULL, &routes, NULL);
	check_removed_entries(addresses, routes, family);
	if (family == AF_INET) {
		info->addresses = addresses;
		info->routes = routes;
		if (info->mode == 2)
			l_netconfig_unconfigure(nc);
	} else {
		/* Earlier entries survive until the outer callback ends. */
		check_removed_entries(info->addresses, info->routes, AF_INET);
		if (info->mode == 1)
			l_netconfig_stop(nc);
	}

	check_removed_entries(addresses, routes, family);
}

static void test_nested_removals(const void *data)
{
	struct event_info events = {};
	struct nested_removal_info info = { .mode = L_PTR_TO_UINT(data) };
	struct l_netconfig *nc = netconfig_new(&events);
	struct l_icmp6_router r;
	struct l_dhcp_lease lease = {
		.address = inet_addr("192.0.2.2"),
		.subnet_mask = inet_addr("255.255.255.0"),
		.router = inet_addr("192.0.2.1"),
		.server_address = inet_addr("192.0.2.254"),
		.lifetime = 300,
	};

	assert(l_main_init());
	test_time = l_time_now();
	lease.bound_time = test_time;
	dhcp_lease = &lease;
	dhcp_start_result = true;
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	l_netconfig_set_event_handler(nc, nested_removal_handler, &info, NULL);
	assert(l_netconfig_start(nc));
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_OBTAINED, dhcp_data);
	init_router(&r, 1);
	receive_router(nc, &r);
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_RENEWED, dhcp_data);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));
	assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL));
	l_main_iterate(0);
	assert(info.events == 2);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void static_stop_handler(struct l_netconfig *nc, uint8_t family,
				enum l_netconfig_event event, void *user_data)
{
	struct event_info *info = user_data;

	event_handler(nc, family, event, info);
	if (family == AF_INET && event == L_NETCONFIG_EVENT_CONFIGURE)
		l_netconfig_stop(nc);
}

static void test_static_stop(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct l_rtnl_address *addr;

	assert(l_main_init());
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_set_acd_enabled(nc, false));
	addr = l_rtnl_address_new("192.0.2.5", 24);
	assert(l_netconfig_set_static_addr(nc, AF_INET, addr));
	l_rtnl_address_free(addr);
	addr = l_rtnl_address_new("2001:db8::5", 64);
	assert(l_netconfig_set_static_addr(nc, AF_INET6, addr));
	l_rtnl_address_free(addr);
	l_netconfig_set_event_handler(nc, static_stop_handler, &info, NULL);
	assert(l_netconfig_start(nc));
	l_main_iterate(0);
	assert(info.ipv4_events == 1 && !info.events);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));
	assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL));
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void receive_prefixes(struct l_netconfig *nc,
				const struct autoconf_prefix_info *prefixes,
				unsigned int count, bool managed, bool onlink,
				int64_t skew)
{
	struct {
		struct nd_router_advert ra;
		struct nd_opt_prefix_info pio[2];
	} packet = {
		.ra.nd_ra_type = ND_ROUTER_ADVERT,
		.ra.nd_ra_flags_reserved = managed ? ND_RA_FLAG_MANAGED : 0,
	};
	struct l_icmp6_router *r;
	uint8_t source[16];
	unsigned int i;

	assert(count <= L_ARRAY_SIZE(packet.pio));
	assert(inet_pton(AF_INET6, "fe80::1", source) == 1);
	for (i = 0; i < count; i++) {
		struct nd_opt_prefix_info *pio = &packet.pio[i];

		pio->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		pio->nd_opt_pi_len = 4;
		pio->nd_opt_pi_prefix_len = 64;
		pio->nd_opt_pi_flags_reserved = ND_OPT_PI_FLAG_AUTO |
					(onlink ? ND_OPT_PI_FLAG_ONLINK : 0);
		pio->nd_opt_pi_valid_time = htonl(prefixes[i].valid_lifetime);
		pio->nd_opt_pi_preferred_time =
					htonl(prefixes[i].preferred_lifetime);
		memcpy(&pio->nd_opt_pi_prefix, prefixes[i].prefix, 8);
	}

	r = _icmp6_router_parse(&packet.ra,
			sizeof(packet.ra) + count * sizeof(packet.pio[0]),
			source, l_time_now() + skew);
	assert(r);
	receive_router(nc, r);
	_icmp6_router_free(r);
}

static const struct zero_lifetime_test {
	uint32_t initial;
	uint64_t elapsed;
	bool onlink;
	int64_t skew;
} zero_lifetime_tests[] = {
	{ 1, L_USEC_PER_SEC / 2, true, 0 },
	{ 1800, L_USEC_PER_SEC / 2, true, 0 },
	{ 7200, L_USEC_PER_SEC / 2, true, 0 },
	{ 7200, 0, true, 0 },
	{ 7201, L_USEC_PER_SEC / 2, true, 0 },
	{ UINT32_MAX, L_USEC_PER_SEC / 2, true, 0 },
	{ 1800, L_USEC_PER_SEC / 2, false, 0 },
	{ 1, 0, true, L_USEC_PER_SEC },
	{ 1, 0, true, 2 * L_USEC_PER_SEC },
	{ 1800, 0, true, L_USEC_PER_SEC },
	{ 1, L_USEC_PER_SEC / 2, true, L_USEC_PER_SEC },
	{ 7201, 0, true, 7202 * L_USEC_PER_SEC },
	{ UINT32_MAX, 0, true, 2 * L_USEC_PER_SEC },
	{ 1800, 0, true, -(int64_t) L_USEC_PER_SEC },
	{ UINT32_MAX, 0, true, -3600 * (int64_t) L_USEC_PER_SEC },
	{ UINT32_MAX, 0, true, -10800 * (int64_t) L_USEC_PER_SEC },
};

static void test_zero_lifetime(const void *data)
{
	const struct zero_lifetime_test *test = data;
	uint32_t initial = test->initial;
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct autoconf_prefix_info prefix[] = { prefixes[0], prefixes[1] };
	const struct l_rtnl_address *addr;
	const struct l_queue_entry *expired;
	uint64_t p, v, expiry;
	unsigned int i, events;

	assert(l_main_init());
	test_time = 12 * 3600 * L_USEC_PER_SEC;
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	prefix[0].preferred_lifetime = prefix[0].valid_lifetime = initial;
	prefix[1].preferred_lifetime = prefix[1].valid_lifetime = UINT32_MAX;
	receive_prefixes(nc, prefix, 2, false, true, 0);
	check_addresses(nc);
	assert(info.configured == 1 && !ra_timeout);
	addr = find_address(nc, addresses[0]);
	expiry = test_time + initial * L_USEC_PER_SEC;
	test_time += test->elapsed;
	if (initial > 7200)
		expiry = test_time + 7200 * L_USEC_PER_SEC;

	prefix[0].preferred_lifetime = prefix[0].valid_lifetime = 0;
	for (i = 0; i < 5; i++) {
		uint32_t remaining = (expiry - test_time) / L_USEC_PER_SEC;

		events = info.events;
		receive_prefixes(nc, prefix, 1, false,
						test->onlink, test->skew);
		assert(info.events == events + 1);
		assert(find_address(nc, addresses[0]) == addr);
		assert(l_rtnl_address_get_expiry(addr, &p, &v));
		assert(p == test_time && v == expiry);
		assert(!l_rtnl_address_get_preferred_lifetime(addr));
		assert(l_rtnl_address_get_valid_lifetime(addr) ==
						(remaining ? remaining : 1));
		assert(!info.added && info.updated == 1);
		assert(!info.removed && !info.expired);
		assert(info.routes_removed == (test->onlink ? 1 : 0));
		test_time += 1000;
	}

	assert(l_rtnl_address_get_expiry(find_address(nc, addresses[1]),
								&p, &v));
	assert(!p && !v);
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
					NULL, NULL)) == (test->onlink ? 1 : 2));
	test_time = expiry - 1;
	check_addresses(nc);
	test_time++;
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired)) == 1);
	assert(count_entries(expired) == 1);
	l_main_iterate(0);
	assert(info.expired == 1);

	/* A later withdrawal must not recreate the expired address. */
	events = info.events;
	receive_prefixes(nc, prefix, 1, false, test->onlink, test->skew);
	assert(!find_address(nc, addresses[0]));
	assert(find_address(nc, addresses[1]));
	assert(info.events == events);
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static void test_zero_lifetime_first(const void *data)
{
	unsigned int mode = L_PTR_TO_UINT(data);
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct autoconf_prefix_info prefix[] = { prefixes[0], prefixes[1] };
	struct l_dhcp6_lease lease = {
		.have_na = true,
		.ia_na.info.preferred_lifetime = 300,
		.ia_na.info.valid_lifetime = 300,
		.ia_na.info.prefix_len = 64,
	};

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	prefix[0].preferred_lifetime = prefix[0].valid_lifetime = 0;
	if (mode >= 2) {
		if (mode == 3) {
			struct autoconf_prefix_info tmp = prefix[0];

			prefix[0] = prefix[1];
			prefix[1] = tmp;
		}

		receive_prefixes(nc, prefix, 2, false, true, 0);
	} else {
		receive_prefixes(nc, prefix, 1, false, true, 0);
		assert(!info.events && !info.failed && ra_timeout);
		assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));
		if (!mode)
			receive_prefixes(nc, &prefix[1], 1, false, true, 0);
		else {
			/* Withdrawal must not select SLAAC ahead of DHCPv6. */
			receive_prefixes(nc, prefix, 1, true, true, 0);
			assert(!ra_timeout && !info.configured);
			assert(inet_pton(AF_INET6, "2001:db8::5",
						lease.ia_na.info.addr) == 1);
			lease.start_time = test_time;
			dhcp6_lease = &lease;
			dhcp6_handler(l_netconfig_get_dhcp6_client(nc),
					L_DHCP6_CLIENT_EVENT_LEASE_OBTAINED,
					dhcp6_data);
		}
	}

	assert(info.configured == 1 && !info.failed && !ra_timeout);
	assert(count_entries(l_netconfig_get_addresses(nc, NULL,
						NULL, NULL, NULL)) == 1);
	assert(!find_address(nc, addresses[0]));
	assert(find_address(nc, mode == 1 ? "2001:db8::5" : addresses[1]));
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

static const struct zero_duplicate_test {
	uint32_t lifetime;
	bool zero_first;
} zero_duplicate_tests[] = {
	{ 1800, false },
	{ 1800, true },
	{ UINT32_MAX, false },
	{ UINT32_MAX, true },
};

static void test_zero_lifetime_duplicate(const void *data)
{
	const struct zero_duplicate_test *test = data;
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct autoconf_prefix_info prefix[] = { prefixes[0], prefixes[0] };
	const struct l_rtnl_address *addr;
	uint64_t p, v, expiry;
	unsigned int events;

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	assert(l_netconfig_start(nc));
	prefix[test->zero_first].preferred_lifetime = test->lifetime;
	prefix[test->zero_first].valid_lifetime = test->lifetime;
	prefix[!test->zero_first].preferred_lifetime = 0;
	prefix[!test->zero_first].valid_lifetime = 0;
	receive_prefixes(nc, prefix, 2, false, true, 0);
	assert(info.events == 1 && info.configured == 1);
	assert(info.added == 1 && !info.updated && !info.removed);
	assert(count_entries(l_netconfig_get_addresses(nc, NULL,
						NULL, NULL, NULL)) == 1);
	addr = find_address(nc, addresses[0]);
	assert(addr && l_rtnl_address_get_expiry(addr, &p, &v));

	if (test->zero_first) {
		expiry = test->lifetime == UINT32_MAX ? 0 :
				test_time + test->lifetime * L_USEC_PER_SEC;
		assert(p == expiry && v == expiry);
	} else {
		expiry = test_time + (test->lifetime == UINT32_MAX ?
						7200 : 1800) * L_USEC_PER_SEC;
		assert(p == test_time && v == expiry);
	}

	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL, NULL,
					NULL)) == (test->zero_first ? 1 : 0));

	if (!test->zero_first) {
		/* Restore preference without changing valid expiry. */
		test_time += L_USEC_PER_SEC;
		prefix[0].preferred_lifetime = prefix[0].valid_lifetime = 100;
		events = info.events;
		receive_prefixes(nc, prefix, 1, false, true, 0);
		assert(info.events == events + 1);
		assert(!info.added && info.updated == 1);
		assert(find_address(nc, addresses[0]) == addr);
		assert(l_rtnl_address_get_expiry(addr, &p, &v));
		assert(p == test_time + 100 * L_USEC_PER_SEC && v == expiry);
	}

	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

struct zero_lifetime_expired_info {
	unsigned int mode;
	unsigned int calls;
};

static void zero_lifetime_expired_handler(struct l_netconfig *nc,
				uint8_t family, enum l_netconfig_event event,
				void *user_data)
{
	struct zero_lifetime_expired_info *info = user_data;
	struct autoconf_prefix_info prefix = prefixes[0];
	const struct l_queue_entry *entry;
	const struct l_rtnl_address *addr;
	uint64_t p, v, expiry;

	if (event != L_NETCONFIG_EVENT_CONFIGURE)
		return;

	info->calls++;
	entry = l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL);
	assert(entry && !entry->next);
	addr = entry->data;
	assert(l_rtnl_address_get_expiry(addr, &p, &expiry));
	test_time = expiry + (info->mode == 1 ? 0 : 1);
	prefix.preferred_lifetime = prefix.valid_lifetime = 0;
	receive_prefixes(nc, &prefix, 1, false, false,
			info->mode == 2 ? -(int64_t) L_USEC_PER_SEC / 2 : 0);
	assert(entry->data == addr);
	assert(l_rtnl_address_get_expiry(addr, &p, &v));
	assert(p == expiry && v == expiry);
	assert(l_rtnl_address_get_preferred_lifetime(addr) == 1);
	assert(l_rtnl_address_get_valid_lifetime(addr) == 1);
}

static void test_zero_lifetime_expired(const void *data)
{
	struct event_info info = {};
	struct l_netconfig *nc = netconfig_new(&info);
	struct autoconf_prefix_info prefix = prefixes[0];
	struct zero_lifetime_expired_info expired_info = {
		.mode = L_PTR_TO_UINT(data),
	};

	assert(l_main_init());
	test_time = l_time_now();
	assert(l_netconfig_set_family_enabled(nc, AF_INET, false));
	assert(l_netconfig_set_family_enabled(nc, AF_INET6, true));
	l_netconfig_set_event_handler(nc, zero_lifetime_expired_handler,
							&expired_info, NULL);
	assert(l_netconfig_start(nc));
	prefix.preferred_lifetime = prefix.valid_lifetime = 1;
	receive_prefixes(nc, &prefix, 1, false, true, 0);
	assert(expired_info.calls == 1);
	assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));
	l_netconfig_destroy(nc);
	assert(l_main_exit());
}

int main(int argc, char *argv[])
{
	l_test_init(&argc, &argv);

	l_test_add("SLAAC: ULA router first", test_router_order,
							L_UINT_TO_PTR(0));
	l_test_add("SLAAC: global router first", test_router_order,
							L_UINT_TO_PTR(1));
	l_test_add("SLAAC: multiple prefixes", test_multiple_prefixes, NULL);
	l_test_add("SLAAC: route-only RA first", test_route_only, NULL);
	l_test_add("SLAAC: independent lifetimes", test_prefix_update, NULL);
	l_test_add("SLAAC: duplicate prefix", test_duplicate_prefix, NULL);
	l_test_add("SLAAC: shorten short lifetime", test_shorter_lifetime,
							&lifetime_tests[0]);
	l_test_add("SLAAC: shorten long lifetime", test_shorter_lifetime,
							&lifetime_tests[1]);
	l_test_add("SLAAC: shorten infinite lifetime", test_shorter_lifetime,
							&lifetime_tests[2]);
	l_test_add("SLAAC: renew expired prefix", test_shorter_lifetime,
							&lifetime_tests[3]);
	l_test_add("SLAAC: address limit", test_address_limit, NULL);
	l_test_add("SLAAC: address limit in one RA", test_address_limit,
							L_UINT_TO_PTR(1));
	l_test_add("SLAAC: address expiry", test_address_expiry, NULL);
	l_test_add("SLAAC: unreported address expiry", test_unreported_expiry,
									NULL);
	l_test_add("SLAAC: expired advertisement", test_expired_advertisement,
									NULL);
	l_test_add("SLAAC: short lifetime precision", test_lifetime_precision,
							L_UINT_TO_PTR(1800));
	l_test_add("SLAAC: two-hour lifetime precision",
						test_lifetime_precision,
							L_UINT_TO_PTR(7200));
	l_test_add("SLAAC: long lifetime precision", test_lifetime_precision,
							L_UINT_TO_PTR(7201));
	l_test_add("SLAAC: infinite lifetime precision",
					test_lifetime_precision,
					L_UINT_TO_PTR(UINT32_MAX));
	l_test_add("SLAAC: DHCPv6 reply after second RA", test_late_dhcp6_reply,
									NULL);
	l_test_add("SLAAC: expiry during IPv4 event", test_ipv4_during_expiry,
									NULL);
	l_test_add("SLAAC: expiry before IPv4 event", test_ipv4_during_expiry,
							L_UINT_TO_PTR(1));
	l_test_add("Routes: expiry during IPv4 event", test_ipv4_during_expiry,
							L_UINT_TO_PTR(2));
	l_test_add("Routes: expiry before IPv4 event", test_ipv4_during_expiry,
							L_UINT_TO_PTR(3));
	l_test_add("SLAAC: IPv4 expiry followed by RA", test_ipv4_expiry, NULL);
	l_test_add("SLAAC: IPv4 expiry with pending idle", test_ipv4_expiry,
							L_UINT_TO_PTR(1));
	l_test_add("SLAAC: stop during IPv4 failure", test_ipv4_expiry,
							L_UINT_TO_PTR(2));
	l_test_add("SLAAC: route-only RA timeout", test_ra_timeout,
							L_UINT_TO_PTR(0));
	l_test_add("SLAAC: prefix cancels RA timeout", test_ra_timeout,
							L_UINT_TO_PTR(1));
	l_test_add("SLAAC: DHCPv6 cancels RA timeout", test_ra_timeout,
							L_UINT_TO_PTR(2));
	l_test_add("Routes: unreported RA timeout", test_ra_timeout,
							L_UINT_TO_PTR(3));
	l_test_add("Routes: expiry from first RA", test_route_expiry, NULL);
	l_test_add("Routes: expiry after refresh", test_route_expiry,
							L_UINT_TO_PTR(1));
	l_test_add("Routes: expiry reported by RA", test_route_expiry,
							L_UINT_TO_PTR(2));
	l_test_add("Routes: unreported expiry", test_route_expiry,
							L_UINT_TO_PTR(3));
	l_test_add("Routes: stop with pending expiry", test_route_expiry,
							L_UINT_TO_PTR(4));
	l_test_add("Routes: withdrawal", test_route_withdrawal, NULL);
	l_test_add("Routes: unreported withdrawal", test_route_withdrawal,
							L_UINT_TO_PTR(1));
	l_test_add("Routes: update followed by withdrawal",
				test_route_withdrawal, L_UINT_TO_PTR(2));
	l_test_add("Routes: pending update expiry", test_route_pending_update,
									NULL);
	l_test_add("IPv4: unreported lease expiry", test_unreported_ipv4, NULL);
	l_test_add("IPv4: unreported lease expiry with restart",
					test_unreported_ipv4, L_UINT_TO_PTR(1));
	l_test_add("IPv4: unreported IP change", test_unreported_ipv4,
							L_UINT_TO_PTR(2));
	l_test_add("IPv4: unreported unconfigure", test_unreported_ipv4,
							L_UINT_TO_PTR(3));
	l_test_add("Routes: getters during callback", test_getter_callback,
									NULL);
	l_test_add("Routes: unconfigure with pending expiry",
					test_route_unconfigure_expiry, NULL);
	l_test_add("Routes: unconfigure expiry without handler",
			test_route_unconfigure_expiry, L_UINT_TO_PTR(1));
	l_test_add("SLAAC: unconfigure with pending expiry",
			test_route_unconfigure_expiry, L_UINT_TO_PTR(2));
	l_test_add("SLAAC: unconfigure expiry without handler",
			test_route_unconfigure_expiry, L_UINT_TO_PTR(3));
	l_test_add("SLAAC: getters during callback", test_getter_callback,
							L_UINT_TO_PTR(1));
	l_test_add("Routes: one-second PIO change", test_route_lifetime, NULL);
	l_test_add("Routes: first refresh", test_route_lifetime,
							L_UINT_TO_PTR(1));
	l_test_add("Routes: finite/infinite refresh", test_route_lifetime,
							L_UINT_TO_PTR(2));
	l_test_add("Routes: one-second pending update",
				test_route_pending_update, L_UINT_TO_PTR(1));
	l_test_add("IPv4: expiry with successful restart", test_ipv4_expiry,
							L_UINT_TO_PTR(3));
	l_test_add("IPv6: unreported static unconfigure", test_unreported_ipv6,
									NULL);
	l_test_add("IPv6: unreported lease expiry", test_unreported_ipv6,
							L_UINT_TO_PTR(1));
	l_test_add("IPv6: unreported IP change", test_unreported_ipv6,
							L_UINT_TO_PTR(2));
	l_test_add("Netconfig: unconfigure during failure",
					test_unconfigure_callback, NULL);
	l_test_add("Netconfig: nested IPv6 unconfigure",
				test_unconfigure_callback, L_UINT_TO_PTR(1));
	l_test_add("Netconfig: getters after callback stop", test_stop_callback,
									NULL);
	l_test_add("Netconfig: nested removal notifications",
						test_nested_removals, NULL);
	l_test_add("Netconfig: stop with borrowed removals",
					test_nested_removals, L_UINT_TO_PTR(1));
	l_test_add("Netconfig: recursive unconfigure", test_nested_removals,
							L_UINT_TO_PTR(2));
	l_test_add("Netconfig: stop during static configure", test_static_stop,
									NULL);
	l_test_add("SLAAC: zero lifetime with subsecond remaining",
				test_zero_lifetime, &zero_lifetime_tests[0]);
	l_test_add("SLAAC: zero lifetime with short remaining",
				test_zero_lifetime, &zero_lifetime_tests[1]);
	l_test_add("SLAAC: zero lifetime near two hours",
				test_zero_lifetime, &zero_lifetime_tests[2]);
	l_test_add("SLAAC: zero lifetime at two hours",
				test_zero_lifetime, &zero_lifetime_tests[3]);
	l_test_add("SLAAC: zero lifetime over two hours",
				test_zero_lifetime, &zero_lifetime_tests[4]);
	l_test_add("SLAAC: zero lifetime after infinite lifetime",
				test_zero_lifetime, &zero_lifetime_tests[5]);
	l_test_add("SLAAC: withdrawal without L flag",
				test_zero_lifetime, &zero_lifetime_tests[6]);
	l_test_add("SLAAC: withdrawal timestamp at expiry",
				test_zero_lifetime, &zero_lifetime_tests[7]);
	l_test_add("SLAAC: withdrawal timestamp past expiry",
				test_zero_lifetime, &zero_lifetime_tests[8]);
	l_test_add("SLAAC: future withdrawal before expiry",
				test_zero_lifetime, &zero_lifetime_tests[9]);
	l_test_add("SLAAC: future withdrawal with subsecond remaining",
				test_zero_lifetime, &zero_lifetime_tests[10]);
	l_test_add("SLAAC: future withdrawal with long remaining",
				test_zero_lifetime, &zero_lifetime_tests[11]);
	l_test_add("SLAAC: future withdrawal with infinite remaining",
				test_zero_lifetime, &zero_lifetime_tests[12]);
	l_test_add("SLAAC: stale withdrawal with short remaining",
				test_zero_lifetime, &zero_lifetime_tests[13]);
	l_test_add("SLAAC: withdrawal timestamp one hour old",
				test_zero_lifetime, &zero_lifetime_tests[14]);
	l_test_add("SLAAC: withdrawal timestamp three hours old",
				test_zero_lifetime, &zero_lifetime_tests[15]);
	l_test_add("SLAAC: withdrawal of borrowed expired address",
					test_zero_lifetime_expired, NULL);
	l_test_add("SLAAC: withdrawal at borrowed address expiry",
				test_zero_lifetime_expired, L_UINT_TO_PTR(1));
	l_test_add("SLAAC: stale withdrawal of borrowed expired address",
				test_zero_lifetime_expired, L_UINT_TO_PTR(2));
	l_test_add("SLAAC: withdrawal at address limit", test_address_limit,
							L_UINT_TO_PTR(2));
	l_test_add("SLAAC: withdrawal before usable prefix",
						test_zero_lifetime_first, NULL);
	l_test_add("SLAAC: withdrawal before managed RA",
				test_zero_lifetime_first, L_UINT_TO_PTR(1));
	l_test_add("SLAAC: withdrawn and usable prefixes",
				test_zero_lifetime_first, L_UINT_TO_PTR(2));
	l_test_add("SLAAC: usable and withdrawn prefixes",
				test_zero_lifetime_first, L_UINT_TO_PTR(3));
	l_test_add("SLAAC: duplicate live then withdrawn prefix",
			test_zero_lifetime_duplicate, &zero_duplicate_tests[0]);
	l_test_add("SLAAC: duplicate withdrawn then live prefix",
			test_zero_lifetime_duplicate, &zero_duplicate_tests[1]);
	l_test_add("SLAAC: duplicate infinite then withdrawn prefix",
			test_zero_lifetime_duplicate, &zero_duplicate_tests[2]);
	l_test_add("SLAAC: duplicate withdrawn then infinite prefix",
			test_zero_lifetime_duplicate, &zero_duplicate_tests[3]);

	return l_test_run();
}
