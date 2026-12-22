// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 *
 * Port namespace table core: the per-namespace port id space, the keyless
 * per-uid namespace every team lands in, keyed session namespaces minted by
 * a privileged broker (janus), and the gate deciding whether a port id is
 * visible to a team. Dual-compilable (kernel or userspace types) so the
 * rules can be exercised outside the module.
 *
 * A record with key == 0 is a uid namespace: any team whose uid matches
 * owner_uid may hold it. A record with key != 0 is a session namespace and
 * the unforgeable key is the only credential. The gate is equality: a port
 * id resolves only inside the team's own namespace, for root too. fd
 * handles bypass the gate, the fd is the capability. Id ops on an elevated
 * port are denied to non-elevated teams of the same keyed namespace
 * (pns_port_access). Keyless uid namespaces are not elevation-gated, that is
 * where the exposed services (registrar) live.
 */

#ifndef _NEXUS_PORT_NS_H
#define _NEXUS_PORT_NS_H

#ifdef __KERNEL__

#include <linux/types.h>

#else

#include <stddef.h>
#include <stdint.h>

typedef uint32_t u32;
typedef uint64_t u64;

#endif

#define PNS_MAX_NAMESPACES	4096

struct pns_namespace {
	u32	id;		/* 0 = free slot; else slot index + 1 */
	u32	owner_uid;	/* creator uid */
	u64	key;		/* 0 = uid namespace; else session token */
};

struct pns_table {
	struct pns_namespace slots[PNS_MAX_NAMESPACES];
};

enum {
	PNS_OK			= 0,
	PNS_ERR_NOT_FOUND	= -1,	/* no namespace with that id */
	PNS_ERR_INVALID		= -2,	/* bad key shape (e.g. session key 0) */
	PNS_ERR_DENIED		= -3,	/* key or uid mismatch on join */
	PNS_ERR_FULL		= -4,	/* table exhausted */
};

enum {
	PNS_GATE_VISIBLE	= 0,
	PNS_GATE_HIDDEN		= -1,	/* caller maps to B_BAD_PORT_ID */
};

void pns_table_init(struct pns_table* table);
int pns_uid_ns(struct pns_table* table, u32 uid, u32* out_id);
int pns_create_session(struct pns_table* table, u32 uid, u64 key,
			u32* out_id);
int pns_join(struct pns_table* table, u32 id, u64 key, u32 uid);
/* Whether the namespace exists and is a keyed session namespace. */
int pns_is_keyed(struct pns_table* table, u32 id);
int pns_gate(u32 port_ns, u32 team_ns);
/* Id-op access on top of the namespace gate: PNS_OK, PNS_GATE_HIDDEN
 * (dead id), or PNS_ERR_DENIED (elevated port in a keyed session
 * namespace, plain caller). Ports in keyless uid namespaces are the
 * system's deliberately exposed surface and are not elevation-gated. */
int pns_port_access(struct pns_table* table, u32 port_ns,
			int port_elevated, u32 team_ns, int team_elevated);

#endif /* _NEXUS_PORT_NS_H */
