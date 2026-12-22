// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 *
 * Port namespace table core; see port_ns.h for the rules. No kernel
 * headers and no locks, the kernel caller serializes access. Slot index + 1
 * is the namespace id, so 0 stays "none" and freed slots recycle.
 */

#include "port_ns.h"


void
pns_table_init(struct pns_table* table)
{
	u32 i;

	for (i = 0; i < PNS_MAX_NAMESPACES; i++)
		table->slots[i].id = 0;
}


static int
pns_alloc_slot(struct pns_table* table, u32 uid, u64 key, u32* out_id)
{
	u32 i;

	for (i = 0; i < PNS_MAX_NAMESPACES; i++) {
		if (table->slots[i].id == 0) {
			table->slots[i].id = i + 1;
			table->slots[i].owner_uid = uid;
			table->slots[i].key = key;
			*out_id = i + 1;
			return PNS_OK;
		}
	}
	return PNS_ERR_FULL;
}


static struct pns_namespace*
pns_lookup(struct pns_table* table, u32 id)
{
	if (id == 0 || id > PNS_MAX_NAMESPACES)
		return NULL;
	if (table->slots[id - 1].id != id)
		return NULL;
	return &table->slots[id - 1];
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
	return pns_alloc_slot(table, uid, 0, out_id);
}


int
pns_create_session(struct pns_table* table, u32 uid, u64 key, u32* out_id)
{
	if (key == 0)
		return PNS_ERR_INVALID;
	return pns_alloc_slot(table, uid, key, out_id);
}


int
pns_join(struct pns_table* table, u32 id, u64 key, u32 uid)
{
	struct pns_namespace* ns = pns_lookup(table, id);

	if (ns == NULL)
		return PNS_ERR_NOT_FOUND;

	if (ns->key == 0) {
		/* Keyless uid namespace: own uid only, and no token
		 * guessing. A non-zero key never joins it. */
		if (key != 0 || uid != ns->owner_uid)
			return PNS_ERR_DENIED;
	} else {
		if (key != ns->key)
			return PNS_ERR_DENIED;
	}
	return PNS_OK;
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
pns_port_access(struct pns_table* table, u32 port_ns, int port_elevated,
	u32 team_ns, int team_elevated)
{
	struct pns_namespace* ns;
	int gate = pns_gate(port_ns, team_ns);

	if (gate != PNS_GATE_VISIBLE)
		return gate;
	if (!port_elevated)
		return PNS_OK;
	/* Only keyed session namespaces carry the elevation rule; a
	 * keyless uid namespace holds the exposed system services. */
	ns = pns_lookup(table, port_ns);
	if (ns == NULL || ns->key == 0)
		return PNS_OK;
	if (!team_elevated)
		return PNS_ERR_DENIED;
	return PNS_OK;
}
