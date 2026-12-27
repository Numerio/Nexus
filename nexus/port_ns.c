// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 *
 * Port namespace table core; see port_ns.h for the rules. No kernel
 * headers and no locks, the kernel caller serializes access. Slot index + 1
 * plus a generation is the namespace id, so 0 stays "none" and freed
 * slots recycle under a new id.
 */

#include "port_ns.h"


void
pns_table_init(struct pns_table* table)
{
	u32 i;

	for (i = 0; i < PNS_MAX_NAMESPACES; i++) {
		table->slots[i].id = 0;
		table->slots[i].gen = 0;
	}
}


static struct pns_namespace*
pns_lookup(struct pns_table* table, u32 id)
{
	u32 slot = id & PNS_SLOT_MASK;

	if (slot == 0 || slot > PNS_MAX_NAMESPACES)
		return NULL;
	if (table->slots[slot - 1].id != id)
		return NULL;
	return &table->slots[slot - 1];
}


static int
pns_alloc_slot(struct pns_table* table, u32 uid, u64 key, u32 parent,
	u32 creator_ns, int check_quota, u32* out_id)
{
	struct pns_namespace* p = NULL;
	u32 i, depth = 1, free_slots = 0, first_free = 0, by_uid = 0;
	u32 by_parent = 0;

	if (parent != 0) {
		p = pns_lookup(table, parent);
		if (p == NULL)
			return PNS_ERR_NOT_FOUND;
		depth = p->depth + 1;
	}
	if (depth > PNS_MAX_DEPTH)
		return PNS_ERR_DEPTH;

	for (i = 0; i < PNS_MAX_NAMESPACES; i++) {
		struct pns_namespace* s = &table->slots[i];

		if (s->id == 0) {
			if (free_slots++ == 0)
				first_free = i;
			continue;
		}
		if (s->owner_uid == uid)
			by_uid++;
		if (s->parent == parent)
			by_parent++;
	}
	if (free_slots == 0)
		return PNS_ERR_FULL;
	if (check_quota) {
		/* The last slots belong to uid 0; running into them is a
		 * quota hit, not table exhaustion. */
		if (uid != 0 && (free_slots <= PNS_RESERVED_SLOTS
				|| by_uid >= PNS_QUOTA_UID))
			return PNS_ERR_QUOTA;
		if (by_parent >= PNS_QUOTA_PARENT)
			return PNS_ERR_QUOTA;
	}

	i = first_free;
	table->slots[i].id = (table->slots[i].gen << PNS_SLOT_BITS) | (i + 1);
	table->slots[i].creator_ns = creator_ns;
	table->slots[i].creator_team = 0;
	table->slots[i].user_uid = uid != 0 ? uid : PNS_NO_USER;
	table->slots[i].teams = 0;
	table->slots[i].children = 0;
	table->slots[i].owner_uid = uid;
	table->slots[i].key = key;
	table->slots[i].parent = parent;
	table->slots[i].depth = depth;
	if (p != NULL)
		p->children++;
	*out_id = table->slots[i].id;
	return PNS_OK;
}


int
pns_uid_ns(struct pns_table* table, u32 uid, u32* out_id)
{
	u32 i;

	for (i = 0; i < PNS_MAX_NAMESPACES; i++) {
		if (table->slots[i].id != 0 && table->slots[i].key == 0
				&& table->slots[i].owner_uid == uid) {
			*out_id = table->slots[i].id;
			return PNS_OK;
		}
	}
	return pns_alloc_slot(table, uid, 0, 0, 0, 0, out_id);
}


int
pns_create_session(struct pns_table* table, u32 uid, u64 key, u32 parent,
	u32 creator_ns, u32* out_id)
{
	if (key == 0)
		return PNS_ERR_INVALID;
	return pns_alloc_slot(table, uid, key, parent, creator_ns, 1, out_id);
}


void
pns_team_attach(struct pns_table* table, u32 id)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	if (ns != NULL)
		ns->teams++;
}


/* Free an unheld keyed namespace, then any parent this empties. */
static void
pns_try_free(struct pns_table* table, struct pns_namespace* ns)
{
	while (ns != NULL && ns->key != 0 && ns->teams == 0
			&& ns->children == 0 && ns->creator_team == 0) {
		u32 parent = ns->parent;

		ns->id = 0;
		ns->key = 0;
		ns->gen++;
		ns = pns_lookup(table, parent);
		if (ns != NULL && ns->children > 0)
			ns->children--;
	}
}


void
pns_team_detach(struct pns_table* table, u32 id)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	if (ns == NULL)
		return;
	if (ns->teams > 0)
		ns->teams--;
	pns_try_free(table, ns);
}


void
pns_set_creator_team(struct pns_table* table, u32 id, u32 team)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	if (ns != NULL)
		ns->creator_team = team;
}


void
pns_creator_exit(struct pns_table* table, u32 team)
{
	u32 i;

	if (team == 0)
		return;
	for (i = 0; i < PNS_MAX_NAMESPACES; i++) {
		struct pns_namespace* ns = &table->slots[i];

		if (ns->id != 0 && ns->creator_team == team) {
			ns->creator_team = 0;
			pns_try_free(table, ns);
		}
	}
}


void
pns_team_move(struct pns_table* table, u32 from, u32 to)
{
	if (from == to)
		return;
	pns_team_attach(table, to);
	pns_team_detach(table, from);
}


int
pns_join(struct pns_table* table, u32 id, u64 key, u32 uid, u32 caller_ns)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	if (ns == NULL)
		return PNS_ERR_NOT_FOUND;
	if (id != caller_ns && ns->parent != caller_ns)
		return PNS_ERR_DENIED;

	if (ns->key == 0) {
		/* Keyless uid namespace: own uid only, and no token
		 * guessing. A non-zero key never joins it. */
		if (key != 0 || uid != ns->owner_uid)
			return PNS_ERR_DENIED;
	} else {
		if (key != ns->key)
			return PNS_ERR_DENIED;
		if (ns->user_uid == PNS_NO_USER && uid != 0)
			ns->user_uid = uid;
	}
	return PNS_OK;
}


u32
pns_parent(struct pns_table* table, u32 id)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	return ns != NULL ? ns->parent : 0;
}


u32
pns_depth(struct pns_table* table, u32 id)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	return ns != NULL ? ns->depth : 0;
}


int
pns_is_keyed(struct pns_table* table, u32 id)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	return ns != NULL && ns->key != 0;
}


int
pns_gate(u32 port_ns, u32 team_ns)
{
	if (port_ns == team_ns)
		return PNS_GATE_VISIBLE;
	return PNS_GATE_HIDDEN;
}


int
pns_gate_edge(struct pns_table* table, u32 port_ns, u32 svc_depth, u32 team_ns)
{
	struct pns_namespace* ns;
	struct pns_namespace* team;
	u32 cur = team_ns, d;

	if (port_ns == team_ns)
		return PNS_GATE_VISIBLE;
	for (d = 1; d <= svc_depth && d <= PNS_MAX_DEPTH && cur != 0; d++) {
		cur = pns_parent(table, cur);
		if (cur == port_ns)
			return PNS_GATE_VISIBLE;
	}

	/* Creator and user rules: the creating namespace, and the uid
	 * namespace of the user it belongs to, see down through keyed
	 * namespaces, up to but excluding their own. */
	team = pns_lookup(table, team_ns);
	cur = port_ns;
	for (d = 0; d < PNS_MAX_DEPTH && cur != team_ns; d++) {
		ns = pns_lookup(table, cur);
		if (ns == NULL || ns->key == 0)
			break;
		if (ns->creator_ns == team_ns)
			return PNS_GATE_VISIBLE;
		if (team != NULL && team->key == 0
				&& ns->user_uid == team->owner_uid)
			return PNS_GATE_VISIBLE;
		cur = ns->parent;
	}
	return PNS_GATE_HIDDEN;
}


int
pns_port_access(struct pns_table* table, u32 port_ns, int port_elevated,
	u32 svc_depth, u32 team_ns, int team_elevated)
{
	struct pns_namespace* ns;
	int gate = pns_gate_edge(table, port_ns, svc_depth, team_ns);

	if (gate != PNS_GATE_VISIBLE)
		return gate;
	/* A port its owner flagged visible serves plain callers. */
	if (!port_elevated || svc_depth > 0)
		return PNS_OK;
	if (port_ns == team_ns) {
		/* Only keyed session namespaces carry the elevation rule; a
		 * keyless uid namespace holds the exposed system services. */
		ns = pns_lookup(table, port_ns);
		if (ns == NULL || ns->key == 0)
			return PNS_OK;
	}
	if (!team_elevated)
		return PNS_ERR_DENIED;
	return PNS_OK;
}
