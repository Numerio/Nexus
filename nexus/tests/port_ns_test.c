// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 *
 * Userspace check of the port namespace table rules.
 * Build: cc -I.. -o port_ns_test port_ns_test.c ../port_ns.c
 */

#include <stdio.h>
#include <stdlib.h>

#include "port_ns.h"

static struct pns_table table;
static int failures;

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s\n", __LINE__, #c); \
	failures++; } } while (0)

int
main(void)
{
	u32 uid_ns, uid_ns2, sess, other;

	pns_table_init(&table);
	CHECK(pns_uid_ns(&table, 1000, &uid_ns) == PNS_OK);
	CHECK(pns_uid_ns(&table, 1000, &uid_ns2) == PNS_OK && uid_ns2 == uid_ns);
	CHECK(pns_create_session(&table, 0, 0, &sess) == PNS_ERR_INVALID);
	CHECK(pns_create_session(&table, 0, 0x1234, &sess) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 0x5678, &other) == PNS_OK);
	CHECK(sess != other);

	CHECK(!pns_is_keyed(&table, 0));
	CHECK(!pns_is_keyed(&table, uid_ns));
	CHECK(pns_is_keyed(&table, sess));
	CHECK(!pns_is_keyed(&table, 9999));

	CHECK(pns_join(&table, sess, 0x1234, 1000) == PNS_OK);
	CHECK(pns_join(&table, sess, 0x1, 1000) == PNS_ERR_DENIED);
	CHECK(pns_join(&table, uid_ns, 0, 1000) == PNS_OK);
	CHECK(pns_join(&table, uid_ns, 0, 1001) == PNS_ERR_DENIED);
	CHECK(pns_join(&table, 9999, 0, 0) == PNS_ERR_NOT_FOUND);

	CHECK(pns_gate(sess, sess) == PNS_GATE_VISIBLE);
	CHECK(pns_gate(sess, other) == PNS_GATE_HIDDEN);
	CHECK(pns_port_access(&table, sess, 1, sess, 0) == PNS_ERR_DENIED);
	CHECK(pns_port_access(&table, sess, 1, sess, 1) == PNS_OK);
	CHECK(pns_port_access(&table, uid_ns, 1, uid_ns, 0) == PNS_OK);

	printf(failures ? "port_ns: %d failures\n" : "port_ns: ok\n", failures);
	return failures != 0;
}
