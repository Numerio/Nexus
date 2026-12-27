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
	CHECK(pns_create_session(&table, 0, 1, 0, 0, &a) == PNS_OK);
	CHECK(pns_create_session(&table, 1000, 2, a, a, &b) == PNS_OK);
	CHECK(pns_create_session(&table, 1000, 3, b, b, &c) == PNS_OK);
	CHECK(pns_create_session(&table, 1000, 4, a, a, &sib) == PNS_OK);
	CHECK(pns_parent(&table, c) == b && pns_depth(&table, c) == 3);
	CHECK(pns_create_session(&table, 1, 5, 9999, 9999, &n)
		== PNS_ERR_NOT_FOUND);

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
	/* siblings never; a descendant only through the creator rule */
	CHECK(pns_gate_edge(&table, sib, 8, b) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, c, 8, a) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, c, 8, sib) == PNS_GATE_HIDDEN);
	/* elevation across an edge */
	CHECK(pns_port_access(&table, a, 1, 1, b, 0) == PNS_OK);
	CHECK(pns_port_access(&table, a, 1, 1, b, 1) == PNS_OK);
	CHECK(pns_port_access(&table, a, 0, 1, b, 0) == PNS_OK);

	/* depth cap */
	pns_table_init(&table);
	n = 0;
	st = PNS_OK;
	for (i = 0; i < PNS_MAX_DEPTH + 1 && st == PNS_OK; i++) {
		st = pns_create_session(&table, 0, i + 1, n, n, &ids[i]);
		n = ids[i];
	}
	CHECK(st == PNS_ERR_DEPTH && i == PNS_MAX_DEPTH + 1);

	/* quotas: distinct from FULL, uid 0 exempt from the uid quota */
	pns_table_init(&table);
	for (i = 0; i < PNS_QUOTA_UID; i++)
		CHECK(pns_create_session(&table, 7, i + 1, 0, 0, &n) == PNS_OK);
	CHECK(pns_create_session(&table, 7, 99, 0, 0, &n) == PNS_ERR_QUOTA);
	CHECK(pns_create_session(&table, 0, 99, 0, 0, &n) == PNS_OK);
	CHECK(pns_create_session(&table, 8, 100, 0, 0, &n) == PNS_OK);

	/* many uids under one parent hit the parent quota */
	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 1, 0, 0, &a) == PNS_OK);
	for (i = 0; i < PNS_QUOTA_PARENT; i++)
		CHECK(pns_create_session(&table, 100 + i, i + 2, a, a, &n)
			== PNS_OK);
	CHECK(pns_create_session(&table, 5000, 9, a, a, &n) == PNS_ERR_QUOTA);
}


static void
lifecycle(void)
{
	u32 p, a, b, c, i, old, again;

	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 1, 0, 0, &p) == PNS_OK);
	pns_team_attach(&table, p);

	/* 300 create/join/leave cycles under one parent never hit a quota */
	for (i = 0; i < 300; i++) {
		CHECK(pns_create_session(&table, 1000, i + 10, p, p, &a)
			== PNS_OK);
		pns_team_move(&table, p, a);
		pns_team_move(&table, a, p);
		CHECK(pns_parent(&table, a) == 0);
		CHECK(!pns_is_keyed(&table, a));
	}
	/* the parent stayed: it still has a team */
	CHECK(pns_is_keyed(&table, p));

	/* a freed slot reused gets a new id; the old id stays dead */
	CHECK(pns_create_session(&table, 1000, 77, p, p, &old) == PNS_OK);
	pns_team_attach(&table, old);
	pns_team_detach(&table, old);
	CHECK(!pns_is_keyed(&table, old));
	CHECK(pns_create_session(&table, 1000, 78, p, p, &again) == PNS_OK);
	CHECK(again != old && (again & PNS_SLOT_MASK) == (old & PNS_SLOT_MASK));
	CHECK(pns_gate_edge(&table, old, 8, again) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, old, 8, p) == PNS_GATE_HIDDEN);
	CHECK(pns_join(&table, old, 77, 1000, p) == PNS_ERR_NOT_FOUND);

	/* a namespace with a live child is kept, then freed with it */
	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 1, 0, 0, &a) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 2, a, a, &b) == PNS_OK);
	pns_team_attach(&table, a);
	pns_team_attach(&table, b);
	pns_team_detach(&table, a);
	CHECK(pns_is_keyed(&table, a));
	pns_team_detach(&table, b);
	CHECK(!pns_is_keyed(&table, a) && !pns_is_keyed(&table, b));

	/* uid namespaces and the root are permanent */
	CHECK(pns_uid_ns(&table, 1000, &c) == PNS_OK);
	pns_team_attach(&table, c);
	pns_team_detach(&table, c);
	pns_team_detach(&table, 0);
	CHECK(pns_join(&table, c, 0, 1000, 0) == PNS_OK);
}


static void
creator(void)
{
	u32 s, c, g, sib, ss;

	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 1, 0, 0, &s) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 2, 0, 0, &sib) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 3, s, s, &c) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 4, c, c, &g) == PNS_OK);

	/* ns 0 created s and sib: sees the whole subtree, not itself above */
	CHECK(pns_gate_edge(&table, s, 0, 0) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, g, 0, 0) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, sib, 0, 0) == PNS_GATE_VISIBLE);
	/* s sees child and grandchild, not its sibling */
	CHECK(pns_gate_edge(&table, c, 0, s) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, g, 0, s) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, sib, 0, s) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, s, 0, sib) == PNS_GATE_HIDDEN);
	/* child cannot see the parent's unflagged objects, nor up/sideways */
	CHECK(pns_gate_edge(&table, s, 0, c) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, 0, 0, c) == PNS_GATE_HIDDEN);
	CHECK(pns_gate_edge(&table, c, 0, g) == PNS_GATE_HIDDEN);
	/* elevation still applies across the edge */
	CHECK(pns_port_access(&table, c, 1, 0, s, 0) == PNS_ERR_DENIED);
	CHECK(pns_port_access(&table, c, 1, 0, s, 1) == PNS_OK);
	CHECK(pns_port_access(&table, c, 0, 0, s, 0) == PNS_OK);

	/* a namespace created by someone else does not extend the view:
	 * ss was created from sib but parented under s */
	CHECK(pns_create_session(&table, 0, 5, s, sib, &ss) == PNS_OK);
	CHECK(pns_gate_edge(&table, ss, 0, sib) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, ss, 0, s) == PNS_GATE_HIDDEN);
}


static void
creator_hold(void)
{
	u32 s, again;

	pns_table_init(&table);
	CHECK(pns_create_session(&table, 0, 7, 0, 0, &s) == PNS_OK);
	pns_set_creator_team(&table, s, 42);
	pns_team_attach(&table, s);
	pns_team_detach(&table, s);
	CHECK(pns_is_keyed(&table, s));
	CHECK(pns_join(&table, s, 7, 0, 0) == PNS_OK);
	pns_creator_exit(&table, 42);
	CHECK(!pns_is_keyed(&table, s));
	CHECK(pns_create_session(&table, 0, 8, 0, 0, &again) == PNS_OK);
	CHECK(again != s);
}


static void
user_rule(void)
{
	u32 me, other, sess, cell;

	pns_table_init(&table);
	CHECK(pns_uid_ns(&table, 1000, &me) == PNS_OK);
	CHECK(pns_uid_ns(&table, 1001, &other) == PNS_OK);
	/* root makes the session; the user's first join names its user */
	CHECK(pns_create_session(&table, 0, 9, 0, 0, &sess) == PNS_OK);
	CHECK(pns_gate_edge(&table, sess, 0, me) == PNS_GATE_HIDDEN);
	CHECK(pns_join(&table, sess, 9, 0, 0) == PNS_OK);
	CHECK(pns_gate_edge(&table, sess, 0, me) == PNS_GATE_HIDDEN);
	CHECK(pns_join(&table, sess, 9, 1000, 0) == PNS_OK);
	CHECK(pns_gate_edge(&table, sess, 0, me) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, sess, 0, other) == PNS_GATE_HIDDEN);
	/* a later uid does not take it over */
	CHECK(pns_join(&table, sess, 9, 1001, 0) == PNS_OK);
	CHECK(pns_gate_edge(&table, sess, 0, other) == PNS_GATE_HIDDEN);
	/* a cell the user makes inside the session */
	CHECK(pns_create_session(&table, 1000, 10, sess, sess, &cell)
		== PNS_OK);
	CHECK(pns_gate_edge(&table, cell, 0, me) == PNS_GATE_VISIBLE);
	CHECK(pns_gate_edge(&table, cell, 0, other) == PNS_GATE_HIDDEN);
	/* the session itself still cannot see the uid namespace */
	CHECK(pns_gate_edge(&table, me, 0, sess) == PNS_GATE_HIDDEN);
}


int
main(void)
{
	u32 uid_ns, uid_ns2, sess, other;

	pns_table_init(&table);
	CHECK(pns_uid_ns(&table, 1000, &uid_ns) == PNS_OK);
	CHECK(pns_uid_ns(&table, 1000, &uid_ns2) == PNS_OK && uid_ns2 == uid_ns);
	CHECK(pns_create_session(&table, 0, 0, 0, 0, &sess) == PNS_ERR_INVALID);
	CHECK(pns_create_session(&table, 0, 0x1234, 0, 0, &sess) == PNS_OK);
	CHECK(pns_create_session(&table, 0, 0x5678, 0, 0, &other) == PNS_OK);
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
	CHECK(pns_port_access(&table, sess, 1, 1, sess, 0) == PNS_OK);

	nested();
	lifecycle();
	creator();
	creator_hold();
	user_rule();

	printf(failures ? "port_ns: %d failures\n" : "port_ns: ok\n", failures);
	return failures != 0;
}
