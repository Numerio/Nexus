// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2022-2026 Dario Casalinuovo
 */

#include "nexus.h"

#include <linux/anon_inodes.h>
#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/idr.h>
#include <linux/ktime.h>
#include <linux/proc_fs.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/poll.h>
#include <linux/rbtree.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "errors.h"
#include "nexus_private.h"
#include "port_ns.h"
#include "vref.h"

/* Port id table. A leaf spinlock: team-of lookups run from node_monitor
 * under mark->lock (atomic). Entries are inserted with a preloaded
 * GFP_NOWAIT allocation. */
static DEFINE_IDR(nexus_port_idr);
static DEFINE_SPINLOCK(nexus_port_idr_lock);

/* id = (gen << SLOT_BITS) | slot; gen has 31 - SLOT_BITS bits, so bit 31
 * is never set and the id stays a positive int32. */
#define NEXUS_PORT_SLOT_BITS	16
#define NEXUS_PORT_MAX_SLOTS	(1 << NEXUS_PORT_SLOT_BITS)
#define NEXUS_PORT_GEN_BITS	(31 - NEXUS_PORT_SLOT_BITS)
#define NEXUS_PORT_GEN_MASK	((1u << NEXUS_PORT_GEN_BITS) - 1)

static DEFINE_IDA(nexus_port_slot_ida);
/* A slot's generation is only touched by the holder of the slot. Sized
 * at init (256 KiB), freed on exit. */
static uint32_t *nexus_port_slot_gen;

static struct proc_dir_entry *nexus_proc_root;
static struct proc_dir_entry *nexus_proc_ports;

/* Reserve a slot and compute the id. Id 0 means "no port", so slot 0
 * starts at generation 1. */
static int nexus_port_id_reserve(void)
{
	int slot;

	slot = ida_alloc_max(&nexus_port_slot_ida, NEXUS_PORT_MAX_SLOTS - 1,
		GFP_KERNEL);
	if (slot < 0)
		return slot;

	if (slot == 0 && nexus_port_slot_gen[0] == 0)
		nexus_port_slot_gen[0] = 1;

	return (int)((nexus_port_slot_gen[slot] << NEXUS_PORT_SLOT_BITS)
		| (uint32_t)slot);
}

static void nexus_port_id_free(int id)
{
	int slot = id & (NEXUS_PORT_MAX_SLOTS - 1);

	nexus_port_slot_gen[slot] = (nexus_port_slot_gen[slot] + 1)
		& NEXUS_PORT_GEN_MASK;
	/* Slot 0 must not wrap to id 0. */
	if (slot == 0 && nexus_port_slot_gen[0] == 0)
		nexus_port_slot_gen[0] = 1;
	ida_free(&nexus_port_slot_ida, slot);
}

/* Per-uid port counts. Entries are refcounted by the ports charged to
 * them and freed with the last one. The creator's uid is charged and
 * stored in the port; a later owner change does not move the charge.
 * uid 0 is exempt. Uncharge may run in atomic context. */
struct nexus_uid_ports {
	u32		uid;
	u32		count;
};

static DEFINE_XARRAY(nexus_uid_ports_xa);

static int nexus_port_charge(struct nexus_port *port, u32 uid)
{
	struct nexus_uid_ports *e, *fresh = NULL;
	unsigned long flags;
	int ret = 0;

	if (uid == 0)
		return 0;

	for (;;) {
		xa_lock_irqsave(&nexus_uid_ports_xa, flags);
		e = xa_load(&nexus_uid_ports_xa, uid);
		if (e == NULL && fresh != NULL) {
			void *old = __xa_store(&nexus_uid_ports_xa, uid,
				fresh, GFP_ATOMIC);

			if (xa_is_err(old)) {
				ret = xa_err(old);
			} else {
				e = fresh;
				e->uid = uid;
				fresh = NULL;
			}
		}
		if (e != NULL && ret == 0) {
			if (e->count >= NEXUS_MAX_PORTS_PER_USER) {
				ret = -ENFILE;
			} else {
				e->count++;
				port->charged_uid = uid;
				port->charged = true;
			}
		}
		xa_unlock_irqrestore(&nexus_uid_ports_xa, flags);

		if (e != NULL || ret != 0)
			break;
		fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
		if (fresh == NULL)
			return -ENOMEM;
	}
	kfree(fresh);
	return ret;
}

/* Safe to call once per charge: the flag is cleared on the way out. */
static void nexus_port_uncharge(struct nexus_port *port)
{
	struct nexus_uid_ports *e, *dead = NULL;
	unsigned long flags;

	if (!port->charged)
		return;
	port->charged = false;

	xa_lock_irqsave(&nexus_uid_ports_xa, flags);
	e = xa_load(&nexus_uid_ports_xa, port->charged_uid);
	if (e != NULL && --e->count == 0) {
		__xa_erase(&nexus_uid_ports_xa, port->charged_uid);
		dead = e;
	}
	xa_unlock_irqrestore(&nexus_uid_ports_xa, flags);
	kfree(dead);
}

static void nexus_port_uncharge_exit(void)
{
	struct nexus_uid_ports *e;
	unsigned long idx;

	xa_for_each(&nexus_uid_ports_xa, idx, e)
		kfree(e);
	xa_destroy(&nexus_uid_ports_xa);
}

static int nexus_port_publish(struct nexus_port *port)
{
	unsigned long flags;
	int ret;

	idr_preload(GFP_KERNEL);
	spin_lock_irqsave(&nexus_port_idr_lock, flags);
	ret = idr_alloc(&nexus_port_idr, port, port->id, port->id + 1,
		GFP_NOWAIT);
	spin_unlock_irqrestore(&nexus_port_idr_lock, flags);
	idr_preload_end();

	return ret == port->id ? 0 : -ENOSPC;
}

/* Port id namespaces. Default: one global id space, except that a team in
 * a keyed session namespace resolves ids only inside it. With ns_enforce=1
 * every team, uid namespaces included, resolves ids only inside its own
 * namespace. fd handles (port_to_fd, FD-cap transport) bypass the gate. */
static bool nexus_ns_enforce;
module_param(nexus_ns_enforce, bool, 0644);
MODULE_PARM_DESC(nexus_ns_enforce,
	"scope port id lookup to the caller's namespace");

/* Leaf lock over the namespace table; taken under the id table lock. */
static struct pns_table nexus_pns_table;
static DEFINE_SPINLOCK(nexus_pns_lock);
static bool nexus_pns_ready;

static void nexus_pns_init_locked(void)
{
	if (!nexus_pns_ready) {
		pns_table_init(&nexus_pns_table);
		nexus_pns_ready = true;
	}
}

bool nexus_port_ns_enforced(void)
{
	return nexus_ns_enforce;
}

/* Stamp a new team's cred and place it from the fork-time stash
 * (team->fork_*): in the parent's keyed namespace, else under ns_enforce
 * in namespace 0 for uid 0 or in its own uid's namespace (a uid change
 * leaves the parent's), else in
 * the parent's. Elevation is the uid 0 rule clamped to the parent's flag
 * when there was a parent team. Called under nexus_main_lock. */
void nexus_port_ns_attach_team(struct nexus_team *team,
	const struct cred *cred)
{
	unsigned long flags;
	u32 uid = from_kuid(&init_user_ns, cred->uid);
	u32 ns_id = 0;

	team->uid = uid;
	team->gid = from_kgid(&init_user_ns, cred->gid);
	team->elevated = (uid == 0)
		&& (!team->fork_has_parent || team->fork_elevated);

	spin_lock_irqsave(&nexus_pns_lock, flags);
	nexus_pns_init_locked();
	if (team->fork_ns != 0
		&& pns_is_keyed(&nexus_pns_table, team->fork_ns))
		ns_id = team->fork_ns;
	else if (nexus_ns_enforce && uid == 0)
		ns_id = 0;
	else if (nexus_ns_enforce)
		pns_uid_ns(&nexus_pns_table, uid, &ns_id);
	else
		ns_id = team->fork_ns;
	pns_team_attach(&nexus_pns_table, ns_id);
	WRITE_ONCE(team->ns_id, ns_id);
	spin_unlock_irqrestore(&nexus_pns_lock, flags);
}

/* Follow a cred change across exec: a team that outlives a setuid keeps
 * its namespace but takes the new ids, and never keeps elevation off uid 0.
 * Called under nexus_main_lock. */
void nexus_port_ns_restamp_team(struct nexus_team *team,
	const struct cred *cred)
{
	u32 uid = from_kuid(&init_user_ns, cred->uid);

	if (uid == team->uid)
		return;
	team->uid = uid;
	team->gid = from_kgid(&init_user_ns, cred->gid);
	if (uid != 0)
		team->elevated = false;
}

/* Drop the team from its namespace count and release the namespaces it
 * created; a keyed namespace nobody holds is freed. */
void nexus_port_ns_detach_team(struct nexus_team *team)
{
	unsigned long flags;

	spin_lock_irqsave(&nexus_pns_lock, flags);
	nexus_pns_init_locked();
	pns_team_detach(&nexus_pns_table, READ_ONCE(team->ns_id));
	if (team->ns_created)
		pns_creator_exit(&nexus_pns_table, team->id);
	spin_unlock_irqrestore(&nexus_pns_lock, flags);
}

long nexus_ns_create(struct nexus_team *team, unsigned long arg)
{
	struct nexus_ns_create data;
	unsigned long flags;
	int status;

	if (copy_from_user(&data, (struct __user nexus_ns_create*)arg,
			sizeof(data)))
		return -EFAULT;

	data.id = 0;
	data.key = 0;
	data.flags = 0;
	data.parent = READ_ONCE(team->ns_id);

	data.key = get_random_u64();

	spin_lock_irqsave(&nexus_pns_lock, flags);
	nexus_pns_init_locked();
	status = pns_create_session(&nexus_pns_table,
		from_kuid(&init_user_ns, current_uid()), data.key, data.parent,
		data.parent, &data.id);
	if (status == PNS_OK) {
		pns_set_creator_team(&nexus_pns_table, data.id, team->id);
		team->ns_created = true;
	}
	spin_unlock_irqrestore(&nexus_pns_lock, flags);

	switch (status) {
	case PNS_OK:
		data.ret = B_OK;
		break;
	case PNS_ERR_FULL:
		data.ret = B_NO_MORE_PORTS;
		break;
	case PNS_ERR_QUOTA:
		data.ret = B_NS_QUOTA;
		break;
	case PNS_ERR_DEPTH:
		data.ret = B_NS_TOO_DEEP;
		break;
	default:
		data.ret = B_BAD_VALUE;
		break;
	}
	if (status != PNS_OK)
		data.key = 0;

	if (copy_to_user((struct __user nexus_ns_create*)arg, &data,
			sizeof(data)))
		return -EFAULT;
	return 0;
}

long nexus_ns_join(struct nexus_team *team, unsigned long arg)
{
	struct nexus_ns_join data;
	unsigned long flags;
	bool moved;
	int status;

	if (copy_from_user(&data, (struct __user nexus_ns_join*)arg,
			sizeof(data)))
		return -EFAULT;

	spin_lock_irqsave(&nexus_pns_lock, flags);
	nexus_pns_init_locked();
	status = pns_join(&nexus_pns_table, data.id, data.key,
		from_kuid(&init_user_ns, current_uid()),
		READ_ONCE(team->ns_id));
	moved = status == PNS_OK && READ_ONCE(team->ns_id) != data.id;
	if (moved) {
		pns_team_move(&nexus_pns_table, READ_ONCE(team->ns_id),
			data.id);
		WRITE_ONCE(team->ns_id, data.id);
		/* A team that joins is a plain member, root or not. */
		team->elevated = false;
	}
	spin_unlock_irqrestore(&nexus_pns_lock, flags);

	/* The team's ports move with it, so its peers there can reach them. */
	if (moved) {
		struct rb_node *node;

		mutex_lock(&team->lock);
		for (node = rb_first(&team->ports); node != NULL;
				node = rb_next(node)) {
			struct nexus_port *p = rb_entry(node, struct nexus_port,
				node);

			WRITE_ONCE(p->ns_id, data.id);
			p->elevated = false;
		}
		mutex_unlock(&team->lock);
	}

	switch (status) {
	case PNS_OK:
		data.ret = B_OK;
		break;
	case PNS_ERR_NOT_FOUND:
		data.ret = B_BAD_VALUE;
		break;
	default:
		data.ret = B_NOT_ALLOWED;
		break;
	}

	if (copy_to_user((struct __user nexus_ns_join*)arg, &data,
			sizeof(data)))
		return -EFAULT;
	return 0;
}

long nexus_ns_team_info(struct nexus_team *caller, unsigned long arg)
{
	struct nexus_ns_team_info data;
	struct nexus_team *target;

	if (copy_from_user(&data, (struct __user nexus_ns_team_info*)arg,
			sizeof(data)))
		return -EFAULT;

	data.uid = 0;
	data.gid = 0;
	data.ns_id = 0;
	data.elevated = 0;

	/* Team id 0 is the caller. */
	target = nexus_find_team(data.id == 0 ? caller->id : data.id);
	if (target == NULL) {
		data.ret = B_BAD_VALUE;
	} else {
		data.uid = target->uid;
		data.gid = target->gid;
		data.ns_id = READ_ONCE(target->ns_id);
		data.elevated = target->elevated ? 1 : 0;
		data.ret = B_OK;
		nexus_team_put(target);
	}

	if (copy_to_user((struct __user nexus_ns_team_info*)arg, &data,
			sizeof(data)))
		return -EFAULT;
	return 0;
}

long nexus_ns_team_info2(struct nexus_team *caller, unsigned long arg)
{
	struct nexus_ns_team_info2 data;
	struct nexus_team *target;
	unsigned long flags;

	if (copy_from_user(&data, (struct __user nexus_ns_team_info2*)arg,
			sizeof(data)))
		return -EFAULT;

	data.uid = 0;
	data.gid = 0;
	data.ns_id = 0;
	data.elevated = 0;
	data.parent_ns = 0;
	data.depth = 0;
	data.serial = 0;

	target = nexus_find_team(data.id == 0 ? caller->id : data.id);
	if (target == NULL) {
		data.ret = B_BAD_VALUE;
	} else {
		data.uid = target->uid;
		data.gid = target->gid;
		data.ns_id = READ_ONCE(target->ns_id);
		data.elevated = target->elevated ? 1 : 0;
		spin_lock_irqsave(&nexus_pns_lock, flags);
		nexus_pns_init_locked();
		data.parent_ns = pns_parent(&nexus_pns_table, data.ns_id);
		data.depth = pns_depth(&nexus_pns_table, data.ns_id);
		data.serial = target->serial;
		spin_unlock_irqrestore(&nexus_pns_lock, flags);
		data.ret = B_OK;
		nexus_team_put(target);
	}

	if (copy_to_user((struct __user nexus_ns_team_info2*)arg, &data,
			sizeof(data)))
		return -EFAULT;
	return 0;
}

/* Whether the team's id verbs may see the port. For an enforced team or
 * one in a keyed namespace, a port outside the caller's namespace, or an
 * elevated session port the caller may not reach, is indistinguishable
 * from a dead id. */
static bool nexus_ns_visible(u32 team_ns, bool team_elevated, u32 obj_ns,
	bool obj_elevated, u32 svc_depth)
{
	unsigned long flags;
	int access;

	if (!nexus_ns_enforce) {
		if (team_ns == 0)
			return true;
		spin_lock_irqsave(&nexus_pns_lock, flags);
		access = pns_is_keyed(&nexus_pns_table, team_ns);
		spin_unlock_irqrestore(&nexus_pns_lock, flags);
		if (!access)
			return true;
	}
	/* Same-namespace objects need no table walk unless elevated. */
	if (obj_ns == team_ns && !obj_elevated)
		return true;

	spin_lock_irqsave(&nexus_pns_lock, flags);
	nexus_pns_init_locked();
	access = pns_port_access(&nexus_pns_table, obj_ns, obj_elevated,
		svc_depth, team_ns, team_elevated);
	spin_unlock_irqrestore(&nexus_pns_lock, flags);
	return access == PNS_OK;
}

static bool nexus_team_has_contact(struct nexus_team *team, u64 serial)
{
	unsigned long flags;
	bool found = false;
	int i;

	if (serial == 0)
		return false;
	spin_lock_irqsave(&team->contact_lock, flags);
	for (i = 0; i < NEXUS_TEAM_CONTACTS && !found; i++)
		found = team->contacts[i] == serial;
	spin_unlock_irqrestore(&team->contact_lock, flags);
	return found;
}

/* A team that writes to a port lets the port's owner reach its own ports,
 * so a reply crosses the namespace edge the request came over. */
static void nexus_port_note_contact(struct nexus_port *port,
	struct nexus_team *writer)
{
	struct nexus_team *owner;
	unsigned long flags;
	int i;

	if (READ_ONCE(port->ns_id) == READ_ONCE(writer->ns_id))
		return;
	owner = nexus_find_team(READ_ONCE(port->team_id));
	if (owner == NULL)
		return;
	spin_lock_irqsave(&owner->contact_lock, flags);
	for (i = 0; i < NEXUS_TEAM_CONTACTS; i++) {
		if (owner->contacts[i] == writer->serial)
			break;
	}
	if (i == NEXUS_TEAM_CONTACTS) {
		owner->contacts[owner->contact_next] = writer->serial;
		owner->contact_next = (owner->contact_next + 1)
			% NEXUS_TEAM_CONTACTS;
	}
	spin_unlock_irqrestore(&owner->contact_lock, flags);
	nexus_team_put(owner);
}

static bool nexus_port_visible(struct nexus_port *port,
	struct nexus_team *team)
{
	u64 owner = READ_ONCE(port->team_serial);

	return owner == team->serial
		|| nexus_ns_visible(READ_ONCE(team->ns_id), team->elevated,
			port->ns_id, port->elevated, port->svc_depth)
		|| nexus_team_has_contact(team, owner);
}

/* For the area module: namespace of the team owning tgid (0 when it has
 * none), and the same gate applied to a plain object of obj_ns. */
u32 nexus_team_ns_of_tgid(pid_t tgid)
{
	struct nexus_team *team = nexus_find_team(tgid);
	u32 ns = 0;

	if (team != NULL) {
		ns = READ_ONCE(team->ns_id);
		nexus_team_put(team);
	}
	return ns;
}
EXPORT_SYMBOL(nexus_team_ns_of_tgid);

bool nexus_ns_object_visible(u32 team_ns, u32 obj_ns, u32 svc_depth)
{
	return nexus_ns_visible(team_ns, false, obj_ns, false, svc_depth);
}
EXPORT_SYMBOL(nexus_ns_object_visible);

/* Resolve an id to a live port and take a reference. A port whose last
 * reference is being dropped is still in the table for a moment and must
 * not be revived. Pair with nexus_port_put(). */
struct nexus_port *nexus_port_lookup(port_id id)
{
	struct nexus_port *port;

	rcu_read_lock();
	port = idr_find(&nexus_port_idr, id);
	if (port != NULL && !kref_get_unless_zero(&port->ref_count))
		port = NULL;
	rcu_read_unlock();
	return port;
}

/* Lookup for the id verbs of a team: same as nexus_port_lookup(), but a
 * port the team may not see resolves to nothing. */
static struct nexus_port *nexus_port_lookup_in(struct nexus_team *team,
	port_id id)
{
	struct nexus_port *port = nexus_port_lookup(id);

	if (port != NULL && !nexus_port_visible(port, team)) {
		nexus_port_put(port);
		port = NULL;
	}
	return port;
}

long nexus_port_set_visible(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_set_visible data;
	struct nexus_port *port;
	unsigned long flags;

	if (copy_from_user(&data, (struct __user nexus_port_set_visible*)arg,
			sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL) {
		data.ret = B_BAD_PORT_ID;
	} else if (port->creator != team->id && port->team_id != team->id) {
		data.ret = B_NOT_ALLOWED;
	} else if (data.depth > PNS_MAX_DEPTH) {
		data.ret = B_BAD_VALUE;
	} else {
		spin_lock_irqsave(&nexus_port_idr_lock, flags);
		port->svc_depth = data.depth;
		spin_unlock_irqrestore(&nexus_port_idr_lock, flags);
		data.ret = B_OK;
	}
	nexus_port_put(port);

	if (copy_to_user((struct __user nexus_port_set_visible*)arg, &data,
			sizeof(data)))
		return -EFAULT;
	return 0;
}

void nexus_port_put(struct nexus_port *port)
{
	if (port != NULL)
		kref_put(&port->ref_count, nexus_port_destroy);
}

/* Timeouts. The deadline is fixed once, on the boottime clock like the
 * semaphore and thread paths, and each sleep gets the time left. */
struct nexus_port_deadline {
	bool	timed;
	u64		ns;
};

static void nexus_port_deadline_init(struct nexus_port_deadline *dl,
	uint32_t flags, int64_t timeout)
{
	u64 us = (u64)timeout;

	dl->timed = false;
	dl->ns = 0;

	if (flags & B_ABSOLUTE_TIMEOUT) {
		if (us <= U64_MAX / 1000ULL) {
			dl->timed = true;
			dl->ns = us * 1000ULL;
		}
	} else if (flags & B_RELATIVE_TIMEOUT) {
		if (timeout != B_INFINITE_TIMEOUT && us <= U64_MAX / 1000ULL) {
			u64 now = ktime_get_boottime_ns();

			dl->timed = true;
			dl->ns = now + us * 1000ULL;
			if (dl->ns < now)
				dl->timed = false;
		}
	}
}

/* Time left in ns; 0 when the deadline passed. Untimed never reaches
 * here. */
static u64 nexus_port_deadline_left(const struct nexus_port_deadline *dl)
{
	u64 now = ktime_get_boottime_ns();

	return now >= dl->ns ? 0 : dl->ns - now;
}

/* Port membership. Both helpers need the owning team lock(s) and
 * port->lock. */
static void nexus_port_link_locked(struct nexus_port *port,
	struct nexus_team *team)
{
	struct rb_node **p = &team->ports.rb_node;
	struct rb_node *parent = NULL;
	struct nexus_port *next;

	while (*p) {
		parent = *p;
		next = rb_entry(parent, struct nexus_port, node);
		if (port->id > next->id)
			p = &(*p)->rb_right;
		else
			p = &(*p)->rb_left;
	}
	rb_link_node(&port->node, parent, p);
	rb_insert_color(&port->node, &team->ports);
	port->team = team;
	team->nports++;
	WRITE_ONCE(port->team_serial, team->serial);
	WRITE_ONCE(port->team_id, team->id);
}

/* True if the port was linked: the caller then owns the team's reference
 * and must drop it. */
static bool nexus_port_unlink_locked(struct nexus_port *port)
{
	bool was_linked = port->team != NULL && !RB_EMPTY_NODE(&port->node);

	if (was_linked) {
		rb_erase(&port->node, &port->team->ports);
		port->team->nports--;
		RB_CLEAR_NODE(&port->node);
	}
	port->team = NULL;
	WRITE_ONCE(port->team_id, -1);
	WRITE_ONCE(port->team_serial, 0);
	return was_linked;
}

/* The port's current team with a reference, or NULL when unlinked. The
 * team stays valid while port->team points at it, so the reference can be
 * taken under port->lock. */
static struct nexus_team *nexus_port_get_owner(struct nexus_port *port)
{
	struct nexus_team *team;

	mutex_lock(&port->lock);
	team = port->team;
	if (team != NULL)
		kref_get(&team->ref_count);
	mutex_unlock(&port->lock);
	return team;
}

/* Take the owning team's lock and port->lock together. Returns the team
 * (referenced, lock held) or NULL when the port is unlinked, in which case
 * only port->lock is held. */
static struct nexus_team *nexus_port_lock_owner(struct nexus_port *port)
{
	struct nexus_team *team;

	for (;;) {
		team = nexus_port_get_owner(port);
		if (team == NULL) {
			mutex_lock(&port->lock);
			if (port->team == NULL)
				return NULL;
			mutex_unlock(&port->lock);
			continue;
		}

		mutex_lock(&team->lock);
		mutex_lock(&port->lock);
		if (port->team == team)
			return team;
		mutex_unlock(&port->lock);
		mutex_unlock(&team->lock);
		nexus_team_put(team);
	}
}

/* Leave the owner's tree. True if this call dropped the port out of a
 * tree, which hands the caller the tree's reference. */
static bool nexus_port_unlink_owner(struct nexus_port *port)
{
	struct nexus_team *team;
	bool was_linked;

	team = nexus_port_lock_owner(port);
	was_linked = nexus_port_unlink_locked(port);
	mutex_unlock(&port->lock);
	if (team != NULL) {
		mutex_unlock(&team->lock);
		nexus_team_put(team);
	}
	return was_linked;
}

long nexus_port_find(struct nexus_team *team, unsigned long arg)
{
	char name[B_OS_NAME_LENGTH];
	struct nexus_port_find_req in_data;
	struct nexus_port *p;
	unsigned long flags;
	int id;

	if (copy_from_user(&in_data, (struct __user nexus_port_find_req*)arg,
			sizeof(in_data))) {
		return -EFAULT;
	}

	if (strncpy_from_user(name, in_data.name, B_OS_NAME_LENGTH) < 0)
		return -EFAULT;
	name[B_OS_NAME_LENGTH - 1] = '\0';

	in_data.id = B_ERROR;
	in_data.ret = B_NAME_NOT_FOUND;

	spin_lock_irqsave(&nexus_port_idr_lock, flags);
	idr_for_each_entry(&nexus_port_idr, p, id) {
		if (!nexus_port_visible(p, team))
			continue;
		if (strcmp(p->name, name) == 0) {
			in_data.id = p->id;
			in_data.ret = B_OK;
			break;
		}
	}
	spin_unlock_irqrestore(&nexus_port_idr_lock, flags);

	if (copy_to_user((struct __user nexus_port_find_req*)arg, &in_data,
			sizeof(in_data))) {
		return -EFAULT;
	}

	return 0;
}

long nexus_port_create(struct nexus_team* team, unsigned long arg)
{
	struct nexus_port *port = NULL;
	struct nexus_port_create in_data;
	int id;

	if (copy_from_user(&in_data, (struct __user nexus_port_create*)arg,
			sizeof(in_data))) {
		return -EFAULT;
	}

	if (in_data.capacity < 0 || in_data.capacity > PORT_MAX_QUEUE
			|| in_data.name == NULL) {
		in_data.ret = B_BAD_VALUE;
		goto out_copy;
	}

	port = kzalloc(sizeof(struct nexus_port), GFP_KERNEL_ACCOUNT);
	if (!port) {
		in_data.ret = B_NO_MEMORY;
		goto out_copy;
	}

	kref_init(&port->ref_count);
	mutex_init(&port->lock);
	init_waitqueue_head(&port->buffer_read);
	init_waitqueue_head(&port->buffer_write);
	RB_CLEAR_NODE(&port->node);
	INIT_LIST_HEAD(&port->queue);

	port->write_count = in_data.capacity;
	port->is_open = true;
	port->capacity = in_data.capacity;
	port->read_count = 0;
	port->team_id = -1;
	port->creator = team->id;
	port->ns_id = READ_ONCE(team->ns_id);
	port->elevated = team->elevated;

	if (strncpy_from_user(port->name, in_data.name, B_OS_NAME_LENGTH) < 0) {
		kfree(port);
		return -EFAULT;
	}
	port->name[B_OS_NAME_LENGTH - 1] = '\0';

	/* The id comes first so the team tree stays sorted by port id. The
	 * port joins the tree before it is published, so a delete or an
	 * owner change that finds it by id always finds it linked. */
	id = nexus_port_id_reserve();
	if (id < 0) {
		kfree(port);
		in_data.ret = B_NO_MORE_PORTS;
		goto out_copy;
	}
	port->id = id;

	if (nexus_port_charge(port, team->uid) < 0) {
		nexus_port_id_free(id);
		kfree(port);
		in_data.ret = B_NO_MORE_PORTS;
		goto out_copy;
	}

	mutex_lock(&team->lock);
	if (team->nports >= NEXUS_MAX_PORTS_PER_TEAM) {
		mutex_unlock(&team->lock);
		nexus_port_uncharge(port);
		nexus_port_id_free(id);
		kfree(port);
		in_data.ret = B_NO_MORE_PORTS;
		goto out_copy;
	}
	mutex_lock(&port->lock);
	nexus_port_link_locked(port, team);
	mutex_unlock(&port->lock);
	mutex_unlock(&team->lock);

	if (nexus_port_publish(port) < 0) {
		nexus_port_unlink_owner(port);
		nexus_port_uncharge(port);
		nexus_port_id_free(id);
		kfree(port);
		in_data.ret = B_NO_MORE_PORTS;
		goto out_copy;
	}

	in_data.id = id;
	in_data.ret = B_OK;

out_copy:
	if (copy_to_user((struct __user nexus_port_create*)arg, &in_data,
			sizeof(in_data))) {
		return -EFAULT;
	}

	return 0;
}

long nexus_port_close(struct nexus_port* port)
{
	mutex_lock(&port->lock);
	port->is_open = false;
	mutex_unlock(&port->lock);
	wake_up_interruptible_all(&port->buffer_write);
	wake_up_interruptible_all(&port->buffer_read);

	return B_OK;
}

static void nexus_buffer_free(struct nexus_buffer *buf)
{
	int i;

	if (buf == NULL)
		return;
	for (i = 0; i < buf->cap_count; i++)
		nexus_vref_kref_release(buf->caps[i].vref);
	kvfree(buf->caps);
	if (buf->files != NULL) {
		for (i = 0; i < buf->file_count; i++) {
			if (buf->files[i] != NULL)
				fput(buf->files[i]);
		}
		kfree(buf->files);
	}
	kvfree(buf->buffer);
	kfree(buf);
}

/* Free every queued message. A queued port fd would otherwise keep its own
 * port alive through the queue. */
static void nexus_port_drain(struct nexus_port *port)
{
	struct nexus_buffer *buf, *tmp;
	LIST_HEAD(dead);

	mutex_lock(&port->lock);
	list_splice_init(&port->queue, &dead);
	port->write_count += port->read_count;
	port->read_count = 0;
	port->queued_bytes = 0;
	port->queued_caps = 0;
	mutex_unlock(&port->lock);
	wake_up_interruptible_all(&port->buffer_write);

	list_for_each_entry_safe(buf, tmp, &dead, node) {
		list_del(&buf->node);
		nexus_buffer_free(buf);
	}
}

/* Last reference gone: nobody can reach the port except through the id
 * table, and a lookup cannot revive it. */
void nexus_port_destroy(struct kref* ref)
{
	struct nexus_port* port = container_of(ref, struct nexus_port, ref_count);
	struct nexus_buffer *buf, *tmp;

	/* PORT_DELETE clears the id once it has unpublished the port. */
	if (port->id != 0) {
		unsigned long flags;

		spin_lock_irqsave(&nexus_port_idr_lock, flags);
		idr_remove(&nexus_port_idr, port->id);
		spin_unlock_irqrestore(&nexus_port_idr_lock, flags);
		nexus_port_uncharge(port);
		nexus_port_id_free(port->id);
	}

	/* The tree holds a reference, so a linked port cannot get here. */
	WARN_ON_ONCE(!RB_EMPTY_NODE(&port->node));

	list_for_each_entry_safe(buf, tmp, &port->queue, node) {
		list_del(&buf->node);
		nexus_buffer_free(buf);
	}

	kfree_rcu(port, rcu);
}

/* Team teardown: take every port out of the tree and drop the tree's
 * reference. The team is already unpublished and marked dead. */
void nexus_port_team_teardown(struct nexus_team *team)
{
	struct nexus_port *port;
	struct rb_node *node;

	for (;;) {
		mutex_lock(&team->lock);
		node = rb_first(&team->ports);
		if (node == NULL) {
			mutex_unlock(&team->lock);
			break;
		}
		port = rb_entry(node, struct nexus_port, node);
		mutex_lock(&port->lock);
		nexus_port_unlink_locked(port);
		mutex_unlock(&port->lock);
		mutex_unlock(&team->lock);

		nexus_port_close(port);
		nexus_port_drain(port);
		nexus_port_put(port);
	}
}

long nexus_get_next_port_for_team(unsigned long arg)
{
	struct nexus_get_next_port req;
	struct nexus_team *team;
	struct rb_node *node;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	req.ret = B_BAD_TEAM_ID;
	team = nexus_find_team(req.team);
	if (team == NULL)
		goto out_copy;

	req.ret = B_BAD_PORT_ID;
	mutex_lock(&team->lock);
	for (node = rb_first(&team->ports); node != NULL; node = rb_next(node)) {
		struct nexus_port *p = rb_entry(node, struct nexus_port, node);
		if (p->id <= req.cookie)
			continue;

		mutex_lock(&p->lock);
		req.info.port       = p->id;
		req.info.team       = team->id;
		req.info.capacity   = p->capacity;
		req.info.queue_count = p->read_count;
		req.info.total_count = p->total_count;
		mutex_unlock(&p->lock);
		strscpy(req.info.name, p->name, B_OS_NAME_LENGTH);
		req.info.name[B_OS_NAME_LENGTH - 1] = '\0';
		req.ret = B_OK;
		break;
	}
	mutex_unlock(&team->lock);
	nexus_team_put(team);

out_copy:
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

/* Move a port to another team. When caller is not negative the port must
 * belong to that team (B_NOT_ALLOWED otherwise). Both team locks are taken
 * in ascending id order, then the port lock, and the owner is revalidated
 * under them. */
static long nexus_port_move(struct nexus_port *port, pid_t caller,
	pid_t target_team)
{
	struct nexus_team *src, *dest = NULL;
	long ret;

	for (;;) {
		src = nexus_port_get_owner(port);
		if (src == NULL) {
			ret = caller >= 0 ? B_NOT_ALLOWED : B_ERROR;
			break;
		}
		if (caller >= 0 && src->id != caller
				&& !(target_team == caller && port->creator == caller)) {
			nexus_team_put(src);
			ret = B_NOT_ALLOWED;
			break;
		}

		if (dest == NULL) {
			dest = nexus_find_team(target_team);
			if (dest == NULL) {
				nexus_team_put(src);
				ret = B_ERROR;
				break;
			}
		}

		if (src == dest) {
			nexus_team_put(src);
			ret = B_OK;
			break;
		}

		nexus_lock_two_teams(src, dest);
		mutex_lock(&port->lock);
		if (port->team != src) {
			/* Moved or torn down meanwhile: look again. */
			mutex_unlock(&port->lock);
			nexus_unlock_two_teams(src, dest);
			nexus_team_put(src);
			continue;
		}

		if (dest->dead) {
			ret = B_ERROR;
		} else {
			nexus_port_unlink_locked(port);
			nexus_port_link_locked(port, dest);
			ret = B_OK;
		}
		mutex_unlock(&port->lock);
		nexus_unlock_two_teams(src, dest);
		nexus_team_put(src);
		break;
	}

	nexus_team_put(dest);
	return ret;
}

long nexus_set_port_owner(struct nexus_port* port, pid_t target_team)
{
	return nexus_port_move(port, -1, target_team);
}

/* Wait for a queued message. Called and returns with port->lock held. 0
 * when read_count > 0, else a B_* error (the lock is still held). */
static long nexus_port_wait_readable(struct nexus_port *port, uint32_t flags,
	int64_t timeout)
{
	struct nexus_port_deadline dl;
	u64 left;
	int ret;

	nexus_port_deadline_init(&dl, flags, timeout);

	while (port->read_count == 0) {
		if (port->deleted)
			return B_BAD_PORT_ID;

		if (!(flags & B_ABSOLUTE_TIMEOUT)
				&& (flags & B_RELATIVE_TIMEOUT) && timeout <= 0)
			return B_WOULD_BLOCK;

		left = 0;
		if (dl.timed) {
			left = nexus_port_deadline_left(&dl);
			if (left == 0)
				return B_TIMED_OUT;
		}

		mutex_unlock(&port->lock);
		if (dl.timed)
			ret = wait_event_interruptible_hrtimeout(port->buffer_read,
				READ_ONCE(port->read_count) > 0
					|| !READ_ONCE(port->is_open),
				ns_to_ktime(left));
		else
			ret = wait_event_interruptible_exclusive(port->buffer_read,
				READ_ONCE(port->read_count) > 0
					|| !READ_ONCE(port->is_open));
		mutex_lock(&port->lock);

		/* Revalidate: the port may have been deleted or closed. */
		if (port->deleted)
			return B_BAD_PORT_ID;
		if (port->read_count > 0)
			break;
		if (!port->is_open)
			return B_BAD_PORT_ID;
		if (ret == -ERESTARTSYS || ret == -ERESTARTNOHAND
				|| ret == -ERESTARTNOINTR)
			return B_INTERRUPTED;
		if (ret == -ETIME)
			return B_TIMED_OUT;
	}

	return 0;
}

/* A slot is free and the message fits the port's byte and cap budgets. */
static bool nexus_port_has_room(struct nexus_port *port, size_t bytes,
	size_t caps)
{
	return READ_ONCE(port->write_count) > 0
		&& READ_ONCE(port->queued_bytes) + bytes <= PORT_MAX_QUEUED_BYTES
		&& READ_ONCE(port->queued_caps) + caps <= PORT_MAX_QUEUED_CAPS;
}

/* Reserve a queue slot for a writer, waiting for room. Called and
 * returns with port->lock held. 0 means the reservation is held; on error
 * it has been given back. */
static long nexus_port_wait_writable(struct nexus_port *port, uint32_t flags,
	int64_t timeout, size_t bytes, size_t caps)
{
	struct nexus_port_deadline dl;
	long err;
	u64 left;
	int ret;

	if (!port->is_open || port->deleted)
		return B_BAD_PORT_ID;

	// A slot is taken only when free, so every freed slot can wake a
	// blocked writer however many are waiting.
	if (nexus_port_has_room(port, bytes, caps)) {
		port->write_count--;
		port->queued_bytes += bytes;
		port->queued_caps += caps;
		return 0;
	}

	nexus_port_deadline_init(&dl, flags, timeout);

	while (!nexus_port_has_room(port, bytes, caps)) {
		/* Never slept, so no wakeup to pass on. */
		if (!(flags & B_ABSOLUTE_TIMEOUT)
				&& (flags & B_RELATIVE_TIMEOUT) && timeout <= 0)
			return B_WOULD_BLOCK;

		left = 0;
		if (dl.timed) {
			left = nexus_port_deadline_left(&dl);
			if (left == 0) {
				err = B_TIMED_OUT;
				goto fail;
			}
		}

		mutex_unlock(&port->lock);
		if (dl.timed)
			ret = wait_event_interruptible_hrtimeout(port->buffer_write,
				nexus_port_has_room(port, bytes, caps)
					|| !READ_ONCE(port->is_open),
				ns_to_ktime(left));
		else
			ret = wait_event_interruptible_exclusive(port->buffer_write,
				nexus_port_has_room(port, bytes, caps)
					|| !READ_ONCE(port->is_open));
		mutex_lock(&port->lock);

		if (ret == -ERESTARTSYS || ret == -ERESTARTNOHAND
				|| ret == -ERESTARTNOINTR) {
			err = B_INTERRUPTED;
			goto fail;
		}
		if (!port->is_open || port->deleted) {
			err = B_BAD_PORT_ID;
			goto fail;
		}
		if (nexus_port_has_room(port, bytes, caps))
			break;
		if (ret == -ETIME) {
			err = B_TIMED_OUT;
			goto fail;
		}
	}

	port->write_count--;
	port->queued_bytes += bytes;
	port->queued_caps += caps;
	return 0;

fail:
	/* A wakeup we did not consume goes to the other writers: what fits
	 * depends on the message, so all of them recheck. */
	if (port->write_count > 0)
		wake_up_interruptible_all(&port->buffer_write);
	return err;
}

static long _nexus_port_read(struct nexus_port* port, int32_t* code,
	void* buffer, size_t* size, int32_t __user* fds, size_t* fd_count,
	uint32_t flags, int64_t timeout, bool want_fds)
{
	struct nexus_buffer* buf = NULL;
	long err;

	if ((buffer == NULL && *size > 0)
			|| *size > PORT_MAX_MESSAGE_SIZE || timeout < 0) {
		return B_BAD_VALUE;
	}

	flags &= B_RELATIVE_TIMEOUT | B_ABSOLUTE_TIMEOUT;

	mutex_lock(&port->lock);
	if (port->deleted || (!port->is_open && port->read_count == 0)) {
		mutex_unlock(&port->lock);
		return B_BAD_PORT_ID;
	}

	err = nexus_port_wait_readable(port, flags, timeout);
	if (err != 0) {
		mutex_unlock(&port->lock);
		return err;
	}

	buf = list_first_entry_or_null(&port->queue, struct nexus_buffer, node);
	if (buf == NULL) {
		mutex_unlock(&port->lock);
		return B_BAD_VALUE;
	}

	/* Too small a fd array: leave the message queued. */
	if (want_fds && buf->file_count > 0
			&& (size_t)buf->file_count > *fd_count) {
		*fd_count = buf->file_count;
		mutex_unlock(&port->lock);
		return B_BUFFER_OVERFLOW;
	}

	if (buf->cap_count > 0)
		pr_warn_ratelimited("nexus_port: LEGACY_READ_DROPS_CAPS "
			"port=%d(%s) reader=%d(%s) caps=%d size=%zu\n",
			port->id, port->name, current->tgid, current->comm,
			buf->cap_count, buf->size);

	list_del(&buf->node);
	port->read_count--;
	port->write_count++;
	port->queued_bytes -= buf->size;
	port->queued_caps -= buf->cap_count;
	port->total_count++;
	mutex_unlock(&port->lock);

	wake_up_interruptible_all(&port->buffer_write);

	{
		size_t copySize = min(*size, buf->size);

		if (buf->buffer != NULL) {
			if (copy_to_user(buffer, buf->buffer, copySize)) {
				nexus_buffer_free(buf);
				return B_BAD_VALUE;
			}
			*size = copySize;
		}

		if (code != NULL) {
			if (copy_to_user(code, &buf->code, sizeof(*code))) {
				nexus_buffer_free(buf);
				return B_BAD_VALUE;
			}
		}
	}

	if (want_fds) {
		int newfds[NEXUS_PORT_MAX_FDS];
		int i, n = buf->file_count;

		/* Reserve first; nothing is installed unless all succeed. The
		 * message is consumed either way and its files are put. */
		for (i = 0; i < n; i++) {
			newfds[i] = get_unused_fd_flags(O_CLOEXEC);
			if (newfds[i] < 0) {
				while (i-- > 0)
					put_unused_fd(newfds[i]);
				nexus_buffer_free(buf);
				return B_NO_MEMORY;
			}
		}
		if (n > 0 && copy_to_user(fds, newfds, n * sizeof(int))) {
			for (i = 0; i < n; i++)
				put_unused_fd(newfds[i]);
			nexus_buffer_free(buf);
			return B_BAD_VALUE;
		}
		for (i = 0; i < n; i++) {
			fd_install(newfds[i], buf->files[i]);
			buf->files[i] = NULL;
		}
		*fd_count = n;
	}

	nexus_buffer_free(buf);
	return B_OK;
}

long nexus_port_read(struct nexus_port* port, int32_t* code, void* buffer,
	size_t* size, uint32_t flags, int64_t timeout)
{
	return _nexus_port_read(port, code, buffer, size, NULL, NULL, flags,
		timeout, false);
}

static u64 nexus_current_team_serial(void)
{
	struct nexus_team* team = nexus_find_team(task_tgid_nr(current));
	u64 serial = 0;

	if (team != NULL) {
		serial = team->serial;
		nexus_team_put(team);
	}
	return serial;
}

static long _nexus_port_write(struct nexus_port* port, int32_t* msg_code,
	const void* buffer, size_t size, const int32_t __user* fds,
	size_t fd_count, uint32_t flags, int64_t timeout, bool from_user)
{
	struct nexus_buffer* buf;
	long err;

	if ((buffer == NULL && size != 0) || size > PORT_MAX_MESSAGE_SIZE
			|| timeout < 0) {
		return B_BAD_VALUE;
	}
	if (fd_count > NEXUS_PORT_MAX_FDS || (fd_count > 0 && fds == NULL))
		return B_BAD_VALUE;

	flags &= B_RELATIVE_TIMEOUT | B_ABSOLUTE_TIMEOUT;

	buf = kzalloc(sizeof(struct nexus_buffer), GFP_KERNEL_ACCOUNT);
	if (buf == NULL)
		return B_NO_MEMORY;

	if (from_user) {
		buf->sender = from_kuid_munged(current_user_ns(), current_uid());
		buf->sender_group = from_kgid_munged(current_user_ns(), current_gid());
		buf->sender_team = task_tgid_nr(current);
		buf->sender_serial = nexus_current_team_serial();
	}

	if (buffer != NULL) {
		buf->buffer = kvmalloc(size, GFP_KERNEL_ACCOUNT);
		if (buf->buffer == NULL) {
			kfree(buf);
			return B_NO_MEMORY;
		}
		if (from_user) {
			if (copy_from_user(buf->buffer, buffer, size)) {
				err = B_BAD_VALUE;
				goto fail;
			}
		} else {
			memcpy(buf->buffer, buffer, size);
		}
		buf->size = size;
	} else
		buf->buffer = NULL;

	if (from_user) {
		if (copy_from_user(&buf->code, msg_code, sizeof(*msg_code))) {
			err = B_BAD_VALUE;
			goto fail;
		}
	} else {
		buf->code = *msg_code;
	}

	if (fd_count > 0) {
		int32_t kfds[NEXUS_PORT_MAX_FDS];
		size_t i;

		buf->files = kcalloc(fd_count, sizeof(*buf->files),
			GFP_KERNEL_ACCOUNT);
		if (buf->files == NULL) {
			err = B_NO_MEMORY;
			goto fail;
		}
		buf->file_count = fd_count;
		if (copy_from_user(kfds, fds, fd_count * sizeof(int32_t))) {
			err = B_BAD_VALUE;
			goto fail;
		}
		for (i = 0; i < fd_count; i++) {
			buf->files[i] = fget(kfds[i]);
			if (buf->files[i] == NULL) {
				err = B_BAD_VALUE;
				goto fail;
			}
		}
	}

	mutex_lock(&port->lock);
	err = nexus_port_wait_writable(port, flags, timeout, size, 0);
	if (err == 0) {
		list_add_tail(&buf->node, &port->queue);
		port->read_count++;
	}
	mutex_unlock(&port->lock);

	if (err != 0)
		goto fail;

	wake_up_interruptible_sync(&port->buffer_read);
	return B_OK;

fail:
	nexus_buffer_free(buf);
	return err;
}

long nexus_port_write(struct nexus_port* port, int32_t* msg_code,
	const void* buffer, size_t size, uint32_t flags, int64_t timeout)
{
	return _nexus_port_write(port, msg_code, buffer, size, NULL, 0, flags,
		timeout, true);
}

static long nexus_port_write_kernel(struct nexus_port* port, int32_t* msg_code,
	const void* buffer, size_t size)
{
	return _nexus_port_write(port, msg_code, buffer, size, NULL, 0,
		B_RELATIVE_TIMEOUT, 0, false);
}

status_t nexus_write_port(uint32_t id, int32_t code, const void *buffer,
	size_t buffer_size)
{
	struct nexus_port *port;
	long ret;

	port = nexus_port_lookup(id);
	if (port == NULL)
		return B_BAD_PORT_ID;

	ret = nexus_port_write_kernel(port, &code, buffer, buffer_size);
	nexus_port_put(port);
	return ret;
}

EXPORT_SYMBOL(nexus_write_port);

/* Safe under node_monitor's mark->lock: the id table spinlock and an
 * atomic read of the mirrored team id, nothing that sleeps. */
pid_t nexus_port_team_of(uint32_t id)
{
	struct nexus_port *port;
	pid_t team = -1;

	rcu_read_lock();
	port = idr_find(&nexus_port_idr, id);
	if (port != NULL)
		team = READ_ONCE(port->team_id);
	rcu_read_unlock();
	return team;
}
EXPORT_SYMBOL(nexus_port_team_of);

/* Same lookup; kept for the team-exit callback that calls it under a
 * spinlock. */
pid_t nexus_port_team_of_locked(uint32_t id)
{
	return nexus_port_team_of(id);
}
EXPORT_SYMBOL(nexus_port_team_of_locked);

static long _nexus_port_write_with_caps(struct nexus_port* port,
	int32_t* msg_code, const void* buffer, size_t size,
	const struct nexus_port_cap_in* caps, size_t cap_count,
	uint32_t flags, int64_t timeout, bool from_user)
{
	struct nexus_buffer* buf = NULL;
	struct nexus_port_cap_kref* caps_arr = NULL;
	struct nexus_port_cap_in* caps_tmp = NULL;
	long ret = 0;
	size_t i = 0;

	if ((buffer == NULL && size != 0) || size > PORT_MAX_MESSAGE_SIZE
			|| timeout < 0) {
		return B_BAD_VALUE;
	}
	if (cap_count > 0 && caps == NULL)
		return B_BAD_VALUE;

	if (cap_count > PORT_MAX_MESSAGE_CAPS)
		return B_BAD_VALUE;

	flags &= B_RELATIVE_TIMEOUT | B_ABSOLUTE_TIMEOUT;

	buf = kzalloc(sizeof(struct nexus_buffer), GFP_KERNEL_ACCOUNT);
	if (buf == NULL)
		return B_NO_MEMORY;

	if (from_user) {
		buf->sender = from_kuid_munged(current_user_ns(), current_uid());
		buf->sender_group = from_kgid_munged(current_user_ns(),
			current_gid());
		buf->sender_team = task_tgid_nr(current);
		buf->sender_serial = nexus_current_team_serial();
	}

	if (buffer != NULL && size > 0) {
		buf->buffer = kvzalloc(size, GFP_KERNEL_ACCOUNT);
		if (buf->buffer == NULL) {
			ret = B_NO_MEMORY;
			goto err_buf;
		}
		if (from_user) {
			if (copy_from_user(buf->buffer, buffer, size)) {
				ret = B_BAD_VALUE;
				goto err_buf;
			}
		} else {
			memcpy(buf->buffer, buffer, size);
		}
		buf->size = size;
	}

	if (from_user) {
		if (copy_from_user(&buf->code, msg_code, sizeof(*msg_code))) {
			ret = B_BAD_VALUE;
			goto err_buf;
		}
	} else {
		buf->code = *msg_code;
	}

	if (cap_count > 0) {
		caps_arr = kvcalloc(cap_count, sizeof(*caps_arr),
			GFP_KERNEL_ACCOUNT);
		if (caps_arr == NULL) {
			ret = B_NO_MEMORY;
			goto err_caps;
		}
		if (from_user) {
			caps_tmp = kvmalloc_array(cap_count, sizeof(*caps_tmp),
				GFP_KERNEL_ACCOUNT);
			if (caps_tmp == NULL) {
				ret = B_NO_MEMORY;
				goto err_caps;
			}
			if (copy_from_user(caps_tmp, caps,
					cap_count * sizeof(*caps_tmp))) {
				ret = B_BAD_VALUE;
				goto err_caps;
			}
		} else {
			/* Kernel caller passes an in-kernel array directly. */
			caps_tmp = (struct nexus_port_cap_in*)caps;
		}
		for (i = 0; i < cap_count; i++) {
			if (caps_tmp[i].kind != NEXUS_PORT_CAP_VREF) {
				ret = B_BAD_VALUE;
				goto err_caps_acquired;
			}
			caps_arr[i].vref = nexus_vref_kref_acquire(caps_tmp[i].vref_id);
			if (caps_arr[i].vref == NULL) {
				ret = B_BAD_VALUE;
				goto err_caps_acquired;
			}
			if (from_user
					&& !nexus_vref_caller_owns(caps_arr[i].vref)) {
				/* err_caps_acquired drops indexes < i. */
				nexus_vref_kref_release(caps_arr[i].vref);
				caps_arr[i].vref = NULL;
				ret = B_NOT_ALLOWED;
				goto err_caps_acquired;
			}
			caps_arr[i].buffer_offset = caps_tmp[i].buffer_offset;
		}
		if (from_user)
			kvfree(caps_tmp);
		buf->caps = caps_arr;
		buf->cap_count = cap_count;
	}

	mutex_lock(&port->lock);
	ret = nexus_port_wait_writable(port, flags, timeout, size,
		cap_count);
	if (ret == 0) {
		list_add_tail(&buf->node, &port->queue);
		port->read_count++;
	}
	mutex_unlock(&port->lock);

	if (ret != 0) {
		nexus_buffer_free(buf);
		return ret;
	}

	wake_up_interruptible_sync(&port->buffer_read);
	return B_OK;

err_caps_acquired:
	while (i-- > 0)
		nexus_vref_kref_release(caps_arr[i].vref);
err_caps:
	if (from_user)
		kvfree(caps_tmp);
	kvfree(caps_arr);
err_buf:
	kvfree(buf->buffer);
	kfree(buf);
	return ret;
}


static long nexus_port_write_with_caps(struct nexus_port* port,
	int32_t* msg_code, const void __user* buffer, size_t size,
	const struct nexus_port_cap_in __user* user_caps, size_t cap_count,
	uint32_t flags, int64_t timeout)
{
	return _nexus_port_write_with_caps(port, msg_code,
		(const void*)buffer, size,
		(const struct nexus_port_cap_in*)user_caps, cap_count,
		flags, timeout, true);
}


status_t nexus_write_port_with_caps(uint32_t id, int32_t code,
	const void* buffer, size_t size,
	const struct nexus_port_cap_in* caps, size_t cap_count)
{
	struct nexus_port *port;
	int32_t code_val = code;
	long ret;

	port = nexus_port_lookup(id);
	if (port == NULL)
		return B_BAD_PORT_ID;

	ret = _nexus_port_write_with_caps(port, &code_val, buffer, size,
		caps, cap_count, B_RELATIVE_TIMEOUT, 0, false);
	nexus_port_put(port);
	return ret;
}
EXPORT_SYMBOL(nexus_write_port_with_caps);

/* entry->func runs, under the wait queue lock, whenever a message leaves
 * port id or the port closes. The port stays referenced until
 * nexus_port_unwatch_room(). NULL when the port is gone. */
struct nexus_port *nexus_port_watch_room(uint32_t id,
	struct wait_queue_entry *entry)
{
	struct nexus_port *port = nexus_port_lookup(id);

	if (port != NULL)
		add_wait_queue(&port->buffer_write, entry);
	return port;
}
EXPORT_SYMBOL(nexus_port_watch_room);

void nexus_port_unwatch_room(struct nexus_port *port,
	struct wait_queue_entry *entry)
{
	remove_wait_queue(&port->buffer_write, entry);
	nexus_port_put(port);
}
EXPORT_SYMBOL(nexus_port_unwatch_room);


/* The message stays queued until every copy to the caller succeeded, so
 * port->lock is held across the minting and the copies; only vref locks
 * nest inside it. */
static long nexus_port_read_with_caps(struct nexus_port* port, int32_t* code,
	void __user* buffer, size_t* size_inout,
	struct nexus_port_cap_out __user* user_caps, size_t* caps_count_inout,
	uint32_t flags, int64_t timeout,
	uint32_t* out_sender_uid, uint32_t* out_sender_gid,
	int32_t* out_sender_team, uint64_t* out_sender_serial)
{
	struct nexus_buffer* buf = NULL;
	struct nexus_port_cap_out* caps_out = NULL;
	long ret;
	int i;

	if ((buffer == NULL && *size_inout > 0)
			|| *size_inout > PORT_MAX_MESSAGE_SIZE || timeout < 0) {
		return B_BAD_VALUE;
	}
	if (*caps_count_inout > PORT_MAX_MESSAGE_CAPS
			|| (*caps_count_inout > 0 && user_caps == NULL))
		return B_BAD_VALUE;

	flags &= B_RELATIVE_TIMEOUT | B_ABSOLUTE_TIMEOUT;

	mutex_lock(&port->lock);
	if (port->deleted || (!port->is_open && port->read_count == 0)) {
		mutex_unlock(&port->lock);
		return B_BAD_PORT_ID;
	}

	ret = nexus_port_wait_readable(port, flags, timeout);
	if (ret != 0)
		goto out_unlock;

	buf = list_first_entry_or_null(&port->queue, struct nexus_buffer, node);
	if (buf == NULL) {
		ret = B_BAD_VALUE;
		goto out_unlock;
	}

	if (*size_inout < buf->size
			|| *caps_count_inout < (size_t)buf->cap_count) {
		*size_inout = buf->size;
		*caps_count_inout = buf->cap_count;
		ret = B_BUFFER_OVERFLOW;
		goto out_unlock;
	}

	if (buf->cap_count > 0) {
		caps_out = kvcalloc(buf->cap_count, sizeof(*caps_out),
			GFP_KERNEL_ACCOUNT);
		if (caps_out == NULL) {
			ret = B_NO_MEMORY;
			goto out_unlock;
		}
	}

	for (i = 0; i < buf->cap_count; i++) {
		uint64_t key = 0;
		/* A cap that can't be minted is gone; the message still is not. */
		if (nexus_vref_mint_slot_for(buf->caps[i].vref, current->tgid,
				&key) != B_OK) {
			caps_out[i].kind = 0;
			caps_out[i].vref_id = buf->caps[i].vref->id;
			caps_out[i].buffer_offset = buf->caps[i].buffer_offset;
			caps_out[i].key = 0;
			continue;
		}
		caps_out[i].kind = NEXUS_PORT_CAP_VREF;
		caps_out[i].vref_id = buf->caps[i].vref->id;
		caps_out[i].buffer_offset = buf->caps[i].buffer_offset;
		caps_out[i].key = key;
	}

	if (buf->buffer != NULL && buf->size > 0
			&& copy_to_user(buffer, buf->buffer, buf->size)) {
		ret = B_BAD_VALUE;
		goto out_drop;
	}
	if (buf->cap_count > 0 && copy_to_user(user_caps, caps_out,
			buf->cap_count * sizeof(*caps_out))) {
		ret = B_BAD_VALUE;
		goto out_drop;
	}
	if (code != NULL && copy_to_user(code, &buf->code, sizeof(*code))) {
		ret = B_BAD_VALUE;
		goto out_drop;
	}

	*size_inout = buf->size;
	*caps_count_inout = buf->cap_count;

	if (out_sender_uid != NULL)
		*out_sender_uid = buf->sender;
	if (out_sender_gid != NULL)
		*out_sender_gid = buf->sender_group;
	if (out_sender_team != NULL)
		*out_sender_team = buf->sender_team;
	if (out_sender_serial != NULL)
		*out_sender_serial = buf->sender_serial;

	list_del(&buf->node);
	port->read_count--;
	port->write_count++;
	port->queued_bytes -= buf->size;
	port->queued_caps -= buf->cap_count;
	port->total_count++;
	mutex_unlock(&port->lock);

	wake_up_interruptible_all(&port->buffer_write);
	nexus_buffer_free(buf);
	kvfree(caps_out);
	return B_OK;

out_drop:
	/* The message stays queued; a retry mints its own slots. */
	for (i = 0; i < buf->cap_count; i++) {
		if (caps_out[i].kind == NEXUS_PORT_CAP_VREF)
			nexus_vref_drop_granted_slot(caps_out[i].vref_id,
				caps_out[i].key);
	}
	kvfree(caps_out);
out_unlock:
	mutex_unlock(&port->lock);
	return ret;
}


long nexus_port_info(struct nexus_port* port, struct nexus_port_info* info)
{
	struct nexus_port_info message_info;

	memset(&message_info, 0, sizeof(message_info));

	if (info == NULL)
		return B_BAD_VALUE;

	mutex_lock(&port->lock);
	if (port->deleted || (!port->is_open && port->read_count == 0)
			|| port->team == NULL) {
		mutex_unlock(&port->lock);
		return B_BAD_PORT_ID;
	}

	message_info.port = port->id;
	message_info.team = port->team->id;
	message_info.capacity = port->capacity;
	message_info.queue_count = port->read_count;
	message_info.total_count = port->total_count;
	mutex_unlock(&port->lock);

	if (copy_to_user(info, &message_info, sizeof(*info)))
		return B_BAD_VALUE;

	return B_OK;
}


long nexus_port_message_info(struct nexus_port* port,
	struct nexus_port_message_info* info, size_t size, uint32_t flags,
		int64_t timeout)
{
	struct nexus_buffer* buf = NULL;
	struct nexus_port_message_info message_info;
	long err;

	memset(&message_info, 0, sizeof(message_info));

	if (info == NULL || timeout < 0)
		return B_BAD_VALUE;

	flags &= B_RELATIVE_TIMEOUT | B_ABSOLUTE_TIMEOUT;

	mutex_lock(&port->lock);
	if (port->deleted || (!port->is_open && port->read_count == 0)) {
		mutex_unlock(&port->lock);
		return B_BAD_PORT_ID;
	}

	err = nexus_port_wait_readable(port, flags, timeout);
	if (err != 0) {
		mutex_unlock(&port->lock);
		return err;
	}

	buf = list_first_entry_or_null(&port->queue, struct nexus_buffer, node);
	if (buf == NULL) {
		mutex_unlock(&port->lock);
		return B_BAD_VALUE;
	}

	message_info.size = buf->size;
	message_info.sender = buf->sender;
	message_info.sender_group = buf->sender_group;
	message_info.sender_team = buf->sender_team;
	message_info.sender_serial = buf->sender_serial;
	mutex_unlock(&port->lock);

	if (copy_to_user(info, &message_info, sizeof(*info)))
		return B_BAD_VALUE;

	return B_OK;
}

long nexus_port_io_close(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_id data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_id*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL) {
		data.ret = B_BAD_PORT_ID;
	} else {
		data.ret = nexus_port_close(port);
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_id*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_io_delete(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_id data;
	struct nexus_port *port;
	unsigned long flags;

	if (copy_from_user(&data, (struct __user nexus_port_id*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL) {
		data.ret = B_BAD_PORT_ID;
	} else {
		int dead_id = 0;

		/* Unpublish first so lookups fail even while other threads
		 * still hold a reference. Only the caller that clears the id
		 * deletes; a racing delete sees a bad id. */
		spin_lock_irqsave(&nexus_port_idr_lock, flags);
		if (port->id != 0) {
			idr_remove(&nexus_port_idr, port->id);
			dead_id = port->id;
			port->id = 0;
		}
		spin_unlock_irqrestore(&nexus_port_idr_lock, flags);

		if (dead_id == 0) {
			data.ret = B_BAD_PORT_ID;
		} else {
			nexus_port_uncharge(port);
			nexus_port_id_free(dead_id);

			mutex_lock(&port->lock);
			port->deleted = true;
			mutex_unlock(&port->lock);
			nexus_port_close(port);
			nexus_port_drain(port);

			/* Leave the team tree, then drop the tree's reference
			 * if this call is the one that took the port out. Team
			 * teardown does the same under the team lock, so the
			 * reference is dropped exactly once. */
			if (nexus_port_unlink_owner(port))
				nexus_port_put(port);
			data.ret = B_OK;
		}
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_id*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_io_read(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_read data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_read*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = nexus_port_read(port, data.code, data.buffer,
			&data.size, data.flags, data.timeout);
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_read*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_io_write(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_write data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_write*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = nexus_port_write(port, data.code, data.buffer,
			data.size, data.flags, data.timeout);
		if (data.ret == B_OK)
			nexus_port_note_contact(port, team);
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_write*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

static long nexus_port_io_write_fds(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_write_fds data;
	struct nexus_port *port;

	if (copy_from_user(&data, (void __user *)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = _nexus_port_write(port, data.code, data.buffer,
			data.size, data.fds, data.fd_count, data.flags, data.timeout,
			true);
		if (data.ret == B_OK)
			nexus_port_note_contact(port, team);
		nexus_port_put(port);
	}

	if (copy_to_user((void __user *)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

static long nexus_port_io_read_fds(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_read_fds data;
	struct nexus_port *port;

	if (copy_from_user(&data, (void __user *)arg, sizeof(data)))
		return -EFAULT;

	if (data.fd_count > NEXUS_PORT_MAX_FDS
			|| (data.fd_count > 0 && data.fds == NULL)) {
		data.ret = B_BAD_VALUE;
	} else if ((port = nexus_port_lookup_in(team, data.id)) == NULL) {
		data.ret = B_BAD_PORT_ID;
	} else {
		data.ret = _nexus_port_read(port, data.code, data.buffer,
			&data.size, data.fds, &data.fd_count, data.flags,
			data.timeout, true);
		nexus_port_put(port);
	}

	if (copy_to_user((void __user *)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_io_info(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_get_info data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_get_info*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = nexus_port_info(port, data.info);
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_get_info*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_io_message_info(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_get_message_info data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_get_message_info*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = nexus_port_message_info(port, data.info, data.size,
			data.flags, data.timeout);
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_get_message_info*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_io_write_caps(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_write_caps data;
	struct nexus_port *port;

	if (copy_from_user(&data, (void __user *)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = nexus_port_write_with_caps(port, data.code,
			data.buffer, data.size, data.caps, data.caps_count,
			data.flags, data.timeout);
		if (data.ret == B_OK)
			nexus_port_note_contact(port, team);
		nexus_port_put(port);
	}

	if (copy_to_user((void __user *)arg, &data, sizeof(data)))
		return -EFAULT;
	return 0;
}

long nexus_port_io_read_caps(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_read_caps data;
	struct nexus_port *port;

	if (copy_from_user(&data, (void __user *)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	data.sender_uid = (uint32_t)-1;
	data.sender_gid = (uint32_t)-1;
	data.sender_team = -1;
	data.sender_serial = 0;
	if (port == NULL)
		data.ret = B_BAD_PORT_ID;
	else {
		data.ret = nexus_port_read_with_caps(port, data.code,
			data.buffer, &data.size, data.caps, &data.caps_count,
			data.flags, data.timeout,
			&data.sender_uid, &data.sender_gid, &data.sender_team,
			&data.sender_serial);
		nexus_port_put(port);
	}

	if (copy_to_user((void __user *)arg, &data, sizeof(data)))
		return -EFAULT;
	return 0;
}

long nexus_port_io_set_owner(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_set_owner data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_set_owner*)arg, sizeof(data)))
		return -EFAULT;

	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL) {
		data.ret = B_BAD_PORT_ID;
	} else {
		data.ret = nexus_port_move(port, current->tgid, data.team);
		nexus_port_put(port);
	}

	if (copy_to_user((struct __user nexus_port_set_owner*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

/* Pollable view of a port: readable while a message is queued. Holds a
 * port reference for the life of the file. */
static __poll_t nexus_port_fd_poll(struct file *file, poll_table *wait)
{
	struct nexus_port *port = file->private_data;
	__poll_t mask = 0;

	poll_wait(file, &port->buffer_read, wait);

	if (READ_ONCE(port->read_count) > 0)
		mask |= EPOLLIN | EPOLLRDNORM;
	if (READ_ONCE(port->deleted) || !READ_ONCE(port->is_open))
		mask |= EPOLLHUP;

	return mask;
}

static int nexus_port_fd_release(struct inode *inode, struct file *file)
{
	nexus_port_put(file->private_data);
	return 0;
}

static const struct file_operations nexus_port_fd_fops = {
	.owner		= THIS_MODULE,
	.poll		= nexus_port_fd_poll,
	.release	= nexus_port_fd_release,
};

long nexus_port_io_to_fd(struct nexus_team *team, unsigned long arg)
{
	struct nexus_port_to_fd data;
	struct nexus_port *port;

	if (copy_from_user(&data, (struct __user nexus_port_to_fd*)arg, sizeof(data)))
		return -EFAULT;

	data.fd = -1;
	port = nexus_port_lookup_in(team, data.id);
	if (port == NULL) {
		data.ret = B_BAD_PORT_ID;
	} else if (READ_ONCE(port->team_id) != current->tgid) {
		data.ret = B_NOT_ALLOWED;
		nexus_port_put(port);
	} else {
		/* The file takes over the lookup reference; the fd is
		 * installed only once the result reached user space. */
		struct file *file;
		int fd = get_unused_fd_flags(O_CLOEXEC);

		if (fd < 0) {
			data.ret = B_ERROR;
			nexus_port_put(port);
		} else {
			file = anon_inode_getfile("[nexus-port]",
				&nexus_port_fd_fops, port, O_RDONLY);
			if (IS_ERR(file)) {
				put_unused_fd(fd);
				data.ret = B_ERROR;
				nexus_port_put(port);
			} else {
				data.fd = fd;
				data.ret = B_OK;
				if (copy_to_user((struct __user nexus_port_to_fd*)arg,
						&data, sizeof(data))) {
					/* release drops the port reference */
					fput(file);
					put_unused_fd(fd);
					return -EFAULT;
				}
				fd_install(fd, file);
				return 0;
			}
		}
	}

	if (copy_to_user((struct __user nexus_port_to_fd*)arg, &data, sizeof(data)))
		return -EFAULT;

	return 0;
}

long nexus_port_dispatch(struct nexus_team *team, unsigned int cmd,
	unsigned long arg)
{
	switch (cmd) {
	case NEXUS_PORT_CREATE:
		return nexus_port_create(team, arg);
	case NEXUS_PORT_CLOSE:
		return nexus_port_io_close(team, arg);
	case NEXUS_PORT_DELETE:
		return nexus_port_io_delete(team, arg);
	case NEXUS_PORT_READ:
		return nexus_port_io_read(team, arg);
	case NEXUS_PORT_WRITE:
		return nexus_port_io_write(team, arg);
	case NEXUS_PORT_WRITE_FDS:
		return nexus_port_io_write_fds(team, arg);
	case NEXUS_PORT_READ_FDS:
		return nexus_port_io_read_fds(team, arg);
	case NEXUS_PORT_INFO:
		return nexus_port_io_info(team, arg);
	case NEXUS_PORT_MESSAGE_INFO:
		return nexus_port_io_message_info(team, arg);
	case NEXUS_SET_PORT_OWNER:
		return nexus_port_io_set_owner(team, arg);
	case NEXUS_PORT_WRITE_CAPS:
		return nexus_port_io_write_caps(team, arg);
	case NEXUS_PORT_READ_CAPS:
		return nexus_port_io_read_caps(team, arg);
	case NEXUS_PORT_TO_FD:
		return nexus_port_io_to_fd(team, arg);
	case NEXUS_PORT_FIND:
		return nexus_port_find(team, arg);
	case NEXUS_GET_NEXT_PORT_FOR_TEAM:
		return nexus_get_next_port_for_team(arg);
	case NEXUS_NS_CREATE:
		return nexus_ns_create(team, arg);
	case NEXUS_NS_JOIN:
		return nexus_ns_join(team, arg);
	case NEXUS_NS_TEAM_INFO:
		return nexus_ns_team_info(team, arg);
	case NEXUS_NS_TEAM_INFO2:
		return nexus_ns_team_info2(team, arg);
	case NEXUS_PORT_SET_VISIBLE:
		return nexus_port_set_visible(team, arg);
	default:
		return -ENOTTY;
	}
}

/* /proc/nexus/ports: one row per published port, from a snapshot taken
 * under the id table lock. Counters are read without port->lock (a mutex
 * cannot be taken there), so a row is a point-in-time approximation. */
struct nexus_ports_snapshot {
	port_id	id;
	pid_t	team;
	int32_t	capacity;
	int32_t	queue_count;
	int32_t	total_count;
	char	name[B_OS_NAME_LENGTH];
};

static int nexus_ports_snapshot_take(struct nexus_ports_snapshot **out)
{
	struct nexus_ports_snapshot *snaps = NULL;
	struct nexus_port *p;
	unsigned long flags;
	int id, n, cap = 16;

	for (;;) {
		kfree(snaps);
		snaps = kcalloc((size_t)cap, sizeof(*snaps), GFP_KERNEL);
		if (snaps == NULL)
			return -ENOMEM;

		n = 0;
		spin_lock_irqsave(&nexus_port_idr_lock, flags);
		idr_for_each_entry(&nexus_port_idr, p, id) {
			if (n < cap) {
				snaps[n].id = p->id;
				snaps[n].team = READ_ONCE(p->team_id);
				snaps[n].capacity = p->capacity;
				snaps[n].queue_count = READ_ONCE(p->read_count);
				snaps[n].total_count = READ_ONCE(p->total_count);
				strscpy(snaps[n].name, p->name, B_OS_NAME_LENGTH);
			}
			n++;
		}
		spin_unlock_irqrestore(&nexus_port_idr_lock, flags);

		if (n <= cap)
			break;
		cap = n + 16;
	}

	*out = snaps;
	return n;
}

static int nexus_ports_show(struct seq_file *m, void *v)
{
	struct nexus_ports_snapshot *snaps;
	int i, n;

	n = nexus_ports_snapshot_take(&snaps);
	if (n < 0)
		return n;

	for (i = 0; i < n; i++)
		seq_printf(m, "%d\t%d\t%s\t%u\t%d\t%d\n",
			snaps[i].id, snaps[i].team, snaps[i].name,
			snaps[i].capacity, snaps[i].queue_count,
			snaps[i].total_count);

	kfree(snaps);
	return 0;
}

static int nexus_vrefs_open(struct inode *inode, struct file *file)
{
	return single_open(file, nexus_vrefs_show, NULL);
}

static const struct proc_ops nexus_vrefs_proc_ops = {
	.proc_open = nexus_vrefs_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int nexus_ports_open(struct inode *inode, struct file *file)
{
	return single_open(file, nexus_ports_show, NULL);
}

static const struct proc_ops nexus_ports_proc_ops = {
	.proc_open = nexus_ports_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

int nexus_port_proc_init(void)
{
	nexus_port_slot_gen = kvcalloc(NEXUS_PORT_MAX_SLOTS,
		sizeof(*nexus_port_slot_gen), GFP_KERNEL);
	if (nexus_port_slot_gen == NULL)
		return -ENOMEM;

	nexus_proc_root = proc_mkdir("nexus", NULL);
	if (nexus_proc_root == NULL) {
		kvfree(nexus_port_slot_gen);
		nexus_port_slot_gen = NULL;
		return -ENOMEM;
	}

	nexus_proc_ports = proc_create("ports", 0444, nexus_proc_root,
		&nexus_ports_proc_ops);
	if (nexus_proc_ports == NULL) {
		proc_remove(nexus_proc_root);
		nexus_proc_root = NULL;
		kvfree(nexus_port_slot_gen);
		nexus_port_slot_gen = NULL;
		return -ENOMEM;
	}
	proc_create("vrefs", 0400, nexus_proc_root, &nexus_vrefs_proc_ops);
	return 0;
}

void nexus_port_proc_exit(void)
{
	nexus_port_uncharge_exit();
	kvfree(nexus_port_slot_gen);
	nexus_port_slot_gen = NULL;
	if (nexus_proc_ports != NULL) {
		proc_remove(nexus_proc_ports);
		nexus_proc_ports = NULL;
	}
	if (nexus_proc_root != NULL) {
		proc_remove(nexus_proc_root);
		nexus_proc_root = NULL;
	}
}
