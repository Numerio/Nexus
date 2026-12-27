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
 *
 * Namespaces form a tree (parent 0 = the root, which holds ports of teams
 * with no namespace). A team sees its own ports, ports of its own
 * namespace, and ports of an ancestor namespace flagged service-visible for
 * at least the number of edges between them; a flagged port serves plain
 * callers even when elevated. Sibling and descendant namespaces are hidden,
 * except that two namespaces see down through keyed namespaces, up to but
 * excluding their own: the one a keyed namespace was created from
 * (creator_ns), and the uid namespace of the user it belongs to (its
 * creator's uid, or for one root made, the first other uid to join). A
 * namespace is joined only from its own namespace or its direct parent. A
 * keyed namespace is freed when its creator team is gone, its last team
 * leaves and it has no child namespaces.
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
/* Namespace id: generation << PNS_SLOT_BITS | slot index + 1, so an id
 * kept by an object never matches a later namespace in the same slot. */
#define PNS_SLOT_BITS		13
#define PNS_SLOT_MASK		((1u << PNS_SLOT_BITS) - 1)
#define PNS_MAX_DEPTH		8
#define PNS_NO_USER		0xffffffffu
/* Per creating uid (uid 0 exempt, it is the broker) and per parent. */
#define PNS_QUOTA_UID		64
#define PNS_QUOTA_PARENT	256
/* Slots only uid 0 may take, so a cell cannot starve the broker. */
#define PNS_RESERVED_SLOTS	64

struct pns_namespace {
	u32	id;		/* 0 = free slot; else slot index + 1 */
	u32	owner_uid;	/* creator uid */
	u64	key;		/* 0 = uid namespace; else session token */
	u32	parent;		/* 0 = root */
	u32	depth;		/* 1 = child of the root */
	u32	creator_ns;	/* namespace of the creating team */
	u32	creator_team;	/* creating team id, 0 once it is gone */
	u32	user_uid;	/* user it belongs to, PNS_NO_USER if none yet */
	u32	teams;		/* teams currently placed here */
	u32	children;	/* live child namespaces */
	u32	gen;		/* bumped each time the slot is freed */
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
	PNS_ERR_QUOTA		= -5,	/* per-uid or per-parent quota hit */
	PNS_ERR_DEPTH		= -6,	/* nesting deeper than PNS_MAX_DEPTH */
};

enum {
	PNS_GATE_VISIBLE	= 0,
	PNS_GATE_HIDDEN		= -1,	/* caller maps to B_BAD_PORT_ID */
};

void pns_table_init(struct pns_table* table);
int pns_uid_ns(struct pns_table* table, u32 uid, u32* out_id);
int pns_create_session(struct pns_table* table, u32 uid, u64 key,
			u32 parent, u32 creator_ns, u32* out_id);
/* Team placement counts. A keyed namespace with no teams and no child
 * namespaces is freed when its last team leaves; keyless uid namespaces
 * and the root are permanent. Ids that are 0 or unknown are ignored. */
void pns_team_attach(struct pns_table* table, u32 id);
void pns_team_detach(struct pns_table* table, u32 id);
void pns_team_move(struct pns_table* table, u32 from, u32 to);
/* The creating team holds its keyed namespace until it exits. */
void pns_set_creator_team(struct pns_table* table, u32 id, u32 team);
void pns_creator_exit(struct pns_table* table, u32 team);
/* caller_ns is the joining team's current namespace: only that one or a
 * direct child may be joined. */
int pns_join(struct pns_table* table, u32 id, u64 key, u32 uid,
			u32 caller_ns);
/* Parent and depth of a namespace; 0 for the root or an unknown id. */
u32 pns_parent(struct pns_table* table, u32 id);
u32 pns_depth(struct pns_table* table, u32 id);
/* Whether the namespace exists and is a keyed session namespace. */
int pns_is_keyed(struct pns_table* table, u32 id);
int pns_gate(u32 port_ns, u32 team_ns);
/* Gate with the ancestor rule: visible in the same namespace, or when
 * team_ns is a descendant of port_ns at most svc_depth edges down. */
int pns_gate_edge(struct pns_table* table, u32 port_ns, u32 svc_depth,
			u32 team_ns);
/* Id-op access on top of the gate: PNS_OK, PNS_GATE_HIDDEN (dead id), or
 * PNS_ERR_DENIED (elevated port, plain caller). A port flagged visible
 * (svc_depth > 0) is open to plain callers. In the team's own
 * namespace the elevation rule applies to keyed session namespaces only
 * (keyless uid namespaces are the system's deliberately exposed surface);
 * across an ancestor edge it always applies. */
int pns_port_access(struct pns_table* table, u32 port_ns,
			int port_elevated, u32 svc_depth, u32 team_ns,
			int team_elevated);

#endif /* _NEXUS_PORT_NS_H */
