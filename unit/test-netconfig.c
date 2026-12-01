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
	bool stop_on_ipv4_failure;
	unsigned int configured;
	unsigned int unconfigured;
	unsigned int failed;
	unsigned int added;
	unsigned int updated;
	unsigned int removed;
	unsigned int expired;
	unsigned int routes_removed;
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

	l_netconfig_get_addresses(nc, &added, &updated, &removed, &expired);

	if (family == AF_INET) {
		info->ipv4_events++;
		info->ipv4_failed += event == L_NETCONFIG_EVENT_FAILED;

		for (; expired; expired = expired->next)
			info->ipv4_expired += l_rtnl_address_get_family(
						expired->data) == AF_INET;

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
	l_netconfig_get_routes(nc, NULL, NULL, &removed, NULL);
	info->routes_removed += count_entries(removed);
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
	unsigned int i;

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
	receive_router(nc, &r);
	assert(info.events == 1 && !info.ipv4_events);
	test_time += 1800 * L_USEC_PER_SEC;

	if (data)
		assert(!l_netconfig_get_addresses(nc, NULL, NULL, NULL, NULL));

	l_main_iterate(0);
	l_main_iterate(0);
	assert(info.ipv4_events == 1);
	assert(info.events == 2);
	assert(info.expired == 1);
	assert(count_entries(l_netconfig_get_addresses(nc, NULL, NULL,
							NULL, &expired)) == 1);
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
		.lifetime = 300,
	};
	const struct l_queue_entry *routes, *expired;
	struct l_rtnl_route *subnet_route;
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
	routes = l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL);
	assert(count_entries(routes) == 1);
	subnet_route = routes->data;
	init_router(&r, 0);
	receive_router(nc, &r);
	assert(info.events == 1);

	if (mode == 1) {
		/* Leave an IPv6 expiry notification pending in an idle. */
		test_time += 1800 * L_USEC_PER_SEC;
		l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
		assert(count_entries(expired) == 1);
	}

	dhcp_start_result = false;
	dhcp_lease = NULL;
	dhcp_handler(l_netconfig_get_dhcp_client(nc),
				L_DHCP_CLIENT_EVENT_LEASE_EXPIRED, dhcp_data);
	assert(info.ipv4_failed == 1);
	assert(info.ipv4_expired == 1);
	/* The existing route-expiry path loses ownership of this route. */
	l_rtnl_route_free(subnet_route);

	/* FAILED reports its family's expiry once, preserving the other. */
	l_netconfig_get_addresses(nc, NULL, NULL, NULL, &expired);
	assert(count_entries(expired) == (mode == 1));

	if (mode == 2) {
		l_netconfig_destroy(nc);
		assert(l_main_exit());
		return;
	}

	if (mode == 1) {
		assert(l_rtnl_address_get_family(expired->data) == AF_INET6);
		/* This event consumes IPv6 expiry before the idle runs. */
		init_router(&r, 1);
		r.lifetime = 0;
		receive_router(nc, &r);
		assert(info.events == 2 && info.expired == 1);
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
	l_netconfig_unconfigure(nc);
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
	receive_router(nc, &r);
	assert(ra_timeout);
	assert(!info.failed && !info.configured);
	assert(count_entries(l_netconfig_get_routes(nc, NULL, NULL,
							NULL, NULL)) == 1);

	if (next) {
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
		assert(info.failed == 1);
		assert(info.unconfigured == 1);
		assert(info.routes_removed == 1);
		assert(!l_netconfig_get_routes(nc, NULL, NULL, NULL, NULL));
	}

	l_netconfig_unconfigure(nc);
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

	return l_test_run();
}
