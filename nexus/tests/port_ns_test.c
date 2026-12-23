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

static void
nested(void)
{
	u32 a, b, c, sib, ids[PNS_MAX_DEPTH + 2], i, n;
	int st;

	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 1, 0, &a) == PNS_OK);
	CHECK(pns_create_session(&table, 1000, 2, a, &b) == PNS_OK);
	CHECK(pns_create_session(&table, 1000, 3, b, &c) == PNS_OK);
	CHECK(pns_create_session(&table, 1000, 4, a, &sib) == PNS_OK);
	CHECK(pns_parent(&table, c) == b && pns_depth(&table, c) == 3);
	CHECK(pns_create_session(&table, 1, 5, 9999, &n) == PNS_ERR_NOT_FOUND);

	/* join: own ns or direct child only */
	CHECK(pns_join(&table, b, 2, 1000, a) == PNS_OK);
	CHECK(pns_join(&table, b, 2, 1000, b) == PNS_OK);
	CHECK(pns_join(&table, c, 3, 1000, a) == PNS_ERR_DENIED);
	CHECK(pns_join(&table, a, 1, 1000, b) == PNS_ERR_DENIED);
	CHECK(pns_join(&table, sib, 4, 1000, b) == PNS_ERR_DENIED);

	/* gate: own ns by default, ancestors only when flagged */
	CHECK(pns_gate_edge(&table, a, 0, a) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, a, 0, b) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, a, 1, b) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, a, 1, c) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, a, 2, c) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, 0, 1, a) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, 0, 1, b) == PNS_GATE_HIDDEN);
	/* siblings and descendants never */
	CHECK(pns_gate_edge(&table, sib, 8, b) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, c, 8, a) == PNS_GATE_HIDDEN);
	/* elevation across an edge */
	CHECK(pns_port_access(&table, a, 1, 1, b, 0) == PNS_ERR_DENIED);
	CHECK(pns_port_access(&table, a, 1, 1, b, 1) == PNS_OK);
	CHECK(pns_port_access(&table, a, 0, 1, b, 0) == PNS_OK);

	/* depth cap */
	pns_table_init(&table);
	n = 0;
	st = PNS_OK;
	for (i = 0; i < PNS_MAX_DEPTH + 1 && st == PNS_OK; i++) {
		st = pns_create_session(&table, 0, i + 1, n, &ids[i]);
		n = ids[i];
	}
	CHECK(st == PNS_ERR_DEPTH && i == PNS_MAX_DEPTH + 1);

	/* quotas: distinct from FULL, uid 0 exempt from the uid quota */
	pns_table_init(&table);
	for (i = 0; i < PNS_QUOTA_UID; i++)
		CHECK(pns_create_session(&table, 7, i + 1, 0, &n) == PNS_OK);
	CHECK(pns_create_session(&table, 7, 99, 0, &n) == PNS_ERR_QUOTA);
	CHECK(pns_create_session(&table, 0, 99, 0, &n) == PNS_OK);
	CHECK(pns_create_session(&table, 8, 100, 0, &n) == PNS_OK);

	/* many uids under one parent hit the parent quota */
	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 1, 0, &a) == PNS_OK);
	for (i = 0; i < PNS_QUOTA_PARENT; i++)
		CHECK(pns_create_session(&table, 100 + i, i + 2, a, &n)
			== PNS_OK);
	CHECK(pns_create_session(&table, 5000, 9, a, &n) == PNS_ERR_QUOTA);
}


int
main(void)
{
	u32 uid_ns, uid_ns2, sess, other;

	pns_table_init(&table);
	CHECK(pns_uid_ns(&table, 1000, &uid_ns) == PNS_OK);
	CHECK(pns_uid_ns(&table, 1000, &uid_ns2) == PNS_OK && uid_ns2 == uid_ns);
	CHECK(pns_create_session(&table, 0, 0, 0, &sess) == PNS_ERR_INVALID);
	CHECK(pns_create_session(&table, 0, 0x1234, 0, &sess) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 0x5678, 0, &other) == PNS_OK);
	CHECK(sess != other);

	CHECK(!pns_is_keyed(&table, 0));
	CHECK(!pns_is_keyed(&table, uid_ns));
	CHECK(pns_is_keyed(&table, sess));
	CHECK(!pns_is_keyed(&table, 9999));

	CHECK(pns_join(&table, sess, 0x1234, 1000, 0) == PNS_OK);
	CHECK(pns_join(&table, sess, 0x1, 1000, 0) == PNS_ERR_DENIED);
	CHECK(pns_join(&table, uid_ns, 0, 1000, 0) == PNS_OK);
	CHECK(pns_join(&table, uid_ns, 0, 1001, 0) == PNS_ERR_DENIED);
	CHECK(pns_join(&table, 9999, 0, 0, 0) == PNS_ERR_NOT_FOUND);

	CHECK(pns_gate(sess, sess) == PNS_GATE_VISIBLE);
	CHECK(pns_gate(sess, other) == PNS_GATE_HIDDEN);
	CHECK(pns_port_access(&table, sess, 1, 0, sess, 0) == PNS_ERR_DENIED);
	CHECK(pns_port_access(&table, sess, 1, 0, sess, 1) == PNS_OK);
	CHECK(pns_port_access(&table, uid_ns, 1, 0, uid_ns, 0) == PNS_OK);

	nested();

	printf(failures ? "port_ns: %d failures\n" : "port_ns: ok\n", failures);
	return failures != 0;
}
