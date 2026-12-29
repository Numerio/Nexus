// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026 Dario Casalinuovo
 */

#include <linux/version.h>
#include <linux/fsnotify.h>
#include <linux/miscdevice.h>
#include <linux/list.h>
#include <linux/percpu.h>
#include <linux/spinlock.h>
#include <linux/file.h>
#include <linux/hashtable.h>
#include <linux/xattr.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/dcache.h>

extern struct hlist_head nexus_teams;
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/workqueue.h>
#include <linux/sched/mm.h>
#include <linux/mnt_idmapping.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>

#include "kmsg.h"
#include "node_monitor.h"
#include "nexus.h"
#include "nexus_private.h"
#include "errors.h"
#include "vref.h"
#include "query.h"
#include "nexus_vfs_compat.h"
#include "nexus_xattr.h"
#include "attribute.h"
#include "index.h"
#include "index_store.h"
#include "volume.h"
#include "fs_caps.h"

/* Compat shapes for the FSNOTIFY_EVENT_XATTR payload (kernel patch 0001).
 * Without the patch the new branches are dead code. */
#ifndef FSNOTIFY_EVENT_XATTR
#define FSNOTIFY_EVENT_XATTR (-1)
enum fsnotify_xattr_op {
	FSNOTIFY_XATTR_SET = 1,
	FSNOTIFY_XATTR_REMOVE = 2,
};
struct fsnotify_xattr_event {
	struct inode	*inode;
	const char	*name;
	u32		op;
};
#endif
#ifndef FSNOTIFY_MARK_FLAG_WANT_XATTR
#define FSNOTIFY_MARK_FLAG_WANT_XATTR 0x00000100
#endif

/* Per-CPU depth around attribute.c's ioctl writes, so the FS_ATTRIB
 * callback skips self-writes. */
static DEFINE_PER_CPU(int, nexus_nm_ioctl_notify_depth);

void nexus_nm_begin_ioctl_notify(void)
{
	*this_cpu_ptr(&nexus_nm_ioctl_notify_depth) += 1;
}

void nexus_nm_end_ioctl_notify(void)
{
	*this_cpu_ptr(&nexus_nm_ioctl_notify_depth) -= 1;
}

#ifndef NEXUS_NM_DEBUG
#define NEXUS_NM_DEBUG 0
#endif

#ifndef NEXUS_NM_DEBUG_EVENTS
#define NEXUS_NM_DEBUG_EVENTS 0
#endif

#ifndef NEXUS_NM_DEBUG_MESSAGES
#define NEXUS_NM_DEBUG_MESSAGES 0
#endif

#ifndef NEXUS_NM_DEBUG_LOCKS
#define NEXUS_NM_DEBUG_LOCKS 0
#endif

// Ratelimited so a bursty hot path (Deskbar menu open, bulk renames, etc.)
// can't saturate the serial console and starve every other process waiting
// on console_sem.
#define nm_err(fmt, ...)   pr_err_ratelimited("nexus_nm: ERROR: " fmt, ##__VA_ARGS__)
#define nm_warn(fmt, ...)  pr_warn_ratelimited("nexus_nm: WARN: " fmt, ##__VA_ARGS__)
#define nm_info(fmt, ...)  pr_info("nexus_nm: " fmt, ##__VA_ARGS__)

#if NEXUS_NM_DEBUG
#define nm_dbg(fmt, ...)   pr_info("nexus_nm: DBG: " fmt, ##__VA_ARGS__)
#else
#define nm_dbg(fmt, ...)   do {} while (0)
#endif

#if NEXUS_NM_DEBUG_EVENTS
#define nm_dbg_event(fmt, ...) pr_info("nexus_nm: EVT: " fmt, ##__VA_ARGS__)
#else
#define nm_dbg_event(fmt, ...) do {} while (0)
#endif

#if NEXUS_NM_DEBUG_MESSAGES
#define nm_dbg_msg(fmt, ...) pr_info("nexus_nm: MSG: " fmt, ##__VA_ARGS__)
#else
#define nm_dbg_msg(fmt, ...) do {} while (0)
#endif

#if NEXUS_NM_DEBUG_LOCKS
#define nm_dbg_lock(fmt, ...) pr_info("nexus_nm: LCK: " fmt, ##__VA_ARGS__)
#else
#define nm_dbg_lock(fmt, ...) do {} while (0)
#endif

#if NEXUS_NM_DEBUG_EVENTS
static const char *fsn_mask_str(uint32_t mask)
{
	static char buf[256];
	buf[0] = '\0';
	if (mask & FS_CREATE) strcat(buf, "CREATE ");
	if (mask & FS_DELETE) strcat(buf, "DELETE ");
	if (mask & FS_MODIFY) strcat(buf, "MODIFY ");
	if (mask & FS_ATTRIB) strcat(buf, "ATTRIB ");
	if (mask & FS_MOVED_FROM) strcat(buf, "MOVED_FROM ");
	if (mask & FS_MOVED_TO) strcat(buf, "MOVED_TO ");
	if (mask & FS_MOVE_SELF) strcat(buf, "MOVE_SELF ");
	if (mask & FS_CLOSE_WRITE) strcat(buf, "CLOSE_WRITE ");
	if (mask & FS_OPEN) strcat(buf, "OPEN ");
	if (mask & FS_ACCESS) strcat(buf, "ACCESS ");
	if (buf[0] == '\0') snprintf(buf, sizeof(buf), "0x%x", mask);
	return buf;
}
#endif

/* Maximum time we wait for FS_MOVED_TO to arrive after FS_MOVED_FROM.
 * When dest is watched, TO arrives within microseconds (same syscall);
 * this timeout only fires when dest is unwatched, in which case we
 * flush a from-only B_ENTRY_MOVED so the source listener still sees
 * the entry leaving. */
#define MOVE_TIMEOUT_MS 50

#define MARK_HASH_BITS 12


typedef int32_t port_id;


/* Walks a finalized KMessage buffer and applies op to every embedded
 * vref id (B_NODE_REF_TYPE / B_REF_TYPE fields). Used to bump/drop the
 * kernel ref on each id so the vref outlives a mark teardown that
 * happens between queue_notification and the dispatch worker's send. */
typedef bool (*nm_vref_id_op)(int32_t id, void *data);

static int
nm_walk_vref_ids_in_kmsg(const char *buffer, size_t size, nm_vref_id_op op,
	void *data)
{
	size_t off;
	int count = 0;

	if (buffer == NULL || size < KMSG_HEADER_SIZE)
		return 0;

	off = KMSG_HEADER_SIZE;
	while (off + 18 <= size) {
		const char *fp = buffer + off;
		uint32_t type = *(const uint32_t *)(fp + 0);
		int32_t field_size = *(const int32_t *)(fp + 12);
		int16_t header_size = *(const int16_t *)(fp + 16);

		if (field_size <= 0 || (size_t)field_size > size - off)
			break;
		if (header_size <= 0
				|| (size_t)header_size > (size_t)field_size)
			break;

		if ((type == B_NODE_REF_TYPE || type == B_REF_TYPE)
				&& (size_t)header_size + 16 <= (size_t)field_size) {
			const char *vp = fp + header_size;
			int64_t id = *(const int64_t *)(vp + 4 + 8);

			if (id >= 0 && id <= S32_MAX) {
				if (op((int32_t)id, data))
					count++;
			}
		}
		off += (size_t)((field_size + 3) & ~3);
	}
	return count;
}

static bool nm_vref_acquire_op(int32_t id, void *data)
{
	return nexus_vref_acquire_kernel_ref(id);
}

static bool nm_vref_drop_op(int32_t id, void *data)
{
	nexus_vref_drop_kernel_ref(id);
	return true;
}

#define NM_MAX_CAPS 8

struct nm_caps {
	struct nexus_port_cap_in caps[NM_MAX_CAPS];
	size_t count;
};

static bool nm_vref_cap_op(int32_t id, void *data)
{
	struct nm_caps *c = data;

	if (c->count >= NM_MAX_CAPS)
		return false;
	c->caps[c->count].kind = NEXUS_PORT_CAP_VREF;
	c->caps[c->count].vref_id = id;
	c->caps[c->count].buffer_offset = 0;
	c->caps[c->count]._pad = 0;
	c->count++;
	return true;
}

/* The receiver gets its slots through the port, keyed, or not at all. */
static status_t nm_send_with_caps(port_id port, int32_t code,
	const char *buffer, size_t size)
{
	struct nm_caps c = { .count = 0 };

	nm_walk_vref_ids_in_kmsg(buffer, size, nm_vref_cap_op, &c);
	return nexus_write_port_with_caps(port, code, buffer, size, c.caps,
		c.count);
}

struct nexus_listener {
	struct list_head list;
	port_id port;
	uint32_t token;
	uint32_t flags;

	/* Watcher's credentials and mount idmap, captured at
	 * START_WATCHING. Delivery is checked against these, never the
	 * worker's creds. */
	const struct cred *cred;
	struct mnt_idmap  *idmap;

	/* Tag-along listener on parent dir for child move events. */
	bool             is_tagalong;
	/* Identity only, never dereferenced: the child's inode. */
	const struct inode *tagalong_iptr;

	/* Suppress degraded FS_MOVE_SELF when parent tagalong handles it. */
	bool             tagalong_armed;
};

/* What the dispatch worker must verify before writing a queued
 * notification, evaluated with the listener's cred. */
enum nm_check_kind {
	NM_CHK_NONE = 0,
	/* MAY_READ|MAY_EXEC on check_dir: entry created/removed/moved in
	 * that directory. */
	NM_CHK_DIR_READ,
	/* Move naming both dirs: listener must read check_dir and check_node. */
	NM_CHK_DIR_READ_PAIR,
	/* Its fallback: readable check_dir, unreadable (or NULL) check_node. */
	NM_CHK_DIR_READ_ALONE,
	/* MAY_EXEC along the path to check_node: stat/attr changed. */
	NM_CHK_REACHABLE,
};

static void nm_listener_free(struct nexus_listener *listener)
{
	if (listener->cred != NULL)
		put_cred(listener->cred);
	kfree(listener);
}

/* MAY_READ|MAY_EXEC on a directory with the overridden cred. */
static bool nm_cred_can_read_dir(struct mnt_idmap *idmap, struct dentry *dir)
{
	if (dir == NULL || d_inode(dir) == NULL)
		return false;
	if (capable(CAP_DAC_READ_SEARCH))
		return true;
	return inode_permission(idmap, d_inode(dir), MAY_READ | MAY_EXEC) == 0;
}

/* MAY_EXEC on every directory from the volume root to dentry. */
static bool nm_cred_reachable(struct mnt_idmap *idmap, struct dentry *dentry)
{
	struct dentry *root;
	struct dentry *d;

	if (dentry == NULL)
		return false;
	if (capable(CAP_DAC_READ_SEARCH))
		return true;

	root = dentry->d_sb ? dentry->d_sb->s_root : NULL;
	if (root == NULL || dentry == root)
		return true;

	d = dget_parent(dentry);
	while (d != NULL) {
		struct dentry *next;

		if (d_inode(d) != NULL && d != d->d_parent) {
			if (inode_permission(idmap, d_inode(d), MAY_EXEC)) {
				dput(d);
				return false;
			}
		}
		if (d == root) {
			dput(d);
			return true;
		}
		next = dget_parent(d);
		dput(d);
		d = next;
	}
	return false;
}

/* Parent dentry for a delivery check: the event's own dentry parent
 * when available, else an alias of the parent inode. Caller dputs. */
static struct dentry *nm_parent_dentry_for_check(struct inode *dir,
	struct dentry *ev_dentry)
{
	if (ev_dentry != NULL && ev_dentry->d_parent != NULL
	    && d_inode(ev_dentry->d_parent) == dir)
		return dget(ev_dentry->d_parent);
	if (dir != NULL)
		return d_find_any_alias(dir);
	return NULL;
}

/* Child vrefs are shared by every mark on the same directory: one entry
 * per (device, directory inode, name), held while any such mark lives. */
struct nm_child_dir {
	struct hlist_node hash;
	/* Identity only, never dereferenced: subvolume roots share (dev, ino).
	 * The mark's connector pins the inode while nmarks > 0. */
	const struct inode *iptr;
	unsigned int     nmarks;	/* marks joined to this directory */
	struct list_head entries;
};

struct nm_child_vref {
	struct list_head list;
	struct hlist_node hash;
	struct nm_child_dir *dir;
	/* Keyed by name, not (dev,ino): overlayfs copy-up changes the backing
	 * i_ino (squashfs-lower → tmpfs-upper) but not the name. */
	char             name[NAME_MAX + 1];
	int32_t          vref_id;
};

/* Guards both tables, every dir's entries and nmarks, and the marks' cdir
 * and cdir_dead. Never held across a vref drop (those sleep). */
#define NM_CHILD_HASH_BITS 12
static DEFINE_HASHTABLE(nm_child_names, NM_CHILD_HASH_BITS);
static DEFINE_HASHTABLE(nm_child_dirs, 8);
static DEFINE_SPINLOCK(nm_child_names_lock);

static u32 nm_child_key(const void *dir, const char *name)
{
	return full_name_hash(dir, name, strlen(name));
}

/* Caller holds nm_child_names_lock. */
static struct nm_child_dir *nm_cdir_find(const struct inode *iptr)
{
	struct nm_child_dir *d;

	hash_for_each_possible(nm_child_dirs, d, hash, hash_ptr(iptr, 32)) {
		if (d->iptr == iptr)
			return d;
	}
	return NULL;
}

/* Caller holds nm_child_names_lock. */
static struct nm_child_vref *nm_child_find(const struct nm_child_dir *dir,
	const char *name)
{
	struct nm_child_vref *e;

	hash_for_each_possible(nm_child_names, e, hash,
			nm_child_key(dir, name)) {
		if (e->dir == dir && strcmp(e->name, name) == 0)
			return e;
	}
	return NULL;
}

struct nm_stat_snap {
	bool             valid;
	umode_t          mode;
	kuid_t           uid;
	kgid_t           gid;
	loff_t           size;
	unsigned int     nlink;
	struct timespec64 atime, mtime, ctime;
};

struct nexus_mark {
	struct fsnotify_mark fs_mark;
	dev_t device;		/* raw s_dev */
	/* The volume dev userland sees (st_dev), fixed at creation; differs
	 * from s_dev per btrfs subvolume. */
	dev_t vol_dev;
	ino_t inode;
	const struct super_block *sb;	/* identity only */
	/* Identity only, never dereferenced; the fsnotify connector pins the
	 * inode. (device, inode) alone repeats across btrfs subvolumes. */
	const struct inode *iptr;
	bool is_dir;

	struct list_head listeners;     // protected by lock
	spinlock_t lock;

	struct hlist_node hash_node;    // protected by marks_hash_lock

	int32_t          vref_id;       // -1 if unminted
	/* A tag-along already reported this file's unlink; FS_DELETE_SELF
	 * stays for removals the parent never sees, like a rename over it. */
	bool             unlink_reported;
	/* Inode whose cross-directory move FS_RENAME already reported; the
	 * following FS_MOVED_TO for it is consumed without emitting. Under lock. */
	ino_t            rename_ino;
	/* Full path of the watched node, captured at start_watching. Fallback
	 * source for child paths (node_path + "/" + name) when an fsnotify
	 * event carries no dentry. NULL if unavailable. */
	char            *node_path;
	/* Captured (mntget) at start_watching. Paired with event dentries to
	 * pin child vrefs across moves. Pins the mount (accepted trade). */
	struct vfsmount *mnt;

	/* Shared child-vref directory; both under nm_child_names_lock. */
	struct nm_child_dir *cdir;
	bool             cdir_dead;

	/* Write-dirty bit. Set by FS_MODIFY, cleared on FS_CLOSE_WRITE emit, so
	 * a writable open that wrote nothing (attr access) sends no
	 * B_STAT_CHANGED. Guarded by mark->lock. */
	bool             write_dirty;

	/* Last-seen stat of the watched inode, diffed on FS_ATTRIB to build
	 * the legacy B_STAT_CHANGED field mask. Guarded by mark->lock. */
	struct nm_stat_snap snap;
};

static void nm_stat_read(struct inode *inode, struct nm_stat_snap *m)
{
	m->mode = inode->i_mode;
	m->uid = inode->i_uid;
	m->gid = inode->i_gid;
	m->size = i_size_read(inode);
	m->nlink = inode->i_nlink;
	m->atime = inode_get_atime(inode);
	m->mtime = inode_get_mtime(inode);
	m->ctime = inode_get_ctime(inode);
}

struct pending_move {
	struct list_head list;
	uint32_t cookie;
	int32_t old_dir_vref_id;   // mark->vref_id from MOVED_FROM; never dropped (mark owns it)
	int32_t child_vref_id;     // child's vref, minted at MOVED_FROM; mark owns it
	struct nexus_mark *old_mark; // refcount-held; used to dispatch to source listeners
	struct dentry *old_parent;   // dget'd source dir for the delivery check
	dev_t old_device;
	/* Child identity captured at MOVED_FROM so tag-along listeners on
	 * the source mark can be filtered on timed-out moves. */
	const struct inode *child_iptr;
	unsigned long expires;
	char old_name[NAME_MAX + 1];
};

static void nm_pending_move_free(struct pending_move *pm)
{
	if (pm->old_mark) {
		fsnotify_put_mark(&pm->old_mark->fs_mark);
		pm->old_mark = NULL;
	}
	if (pm->old_parent) {
		dput(pm->old_parent);
		pm->old_parent = NULL;
	}
	kfree(pm);
}

static struct fsnotify_group *nexus_fsn_group;
static LIST_HEAD(pending_moves);
static DEFINE_SPINLOCK(move_lock);
static void pending_move_flush_work_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(pending_move_flush_work,
	pending_move_flush_work_fn);

static DEFINE_HASHTABLE(marks_hash, MARK_HASH_BITS);
static DEFINE_SPINLOCK(marks_hash_lock);
// Serializes find-then-attach in find_or_create_mark. Distinct from
// fsnotify's group->mark_mutex (which add_inode_mark takes internally,
// so we can't wrap it ourselves).
static DEFINE_MUTEX(find_or_create_mutex);

#if NEXUS_NM_DEBUG
static atomic_t stat_watches = ATOMIC_INIT(0);
static atomic_t stat_events = ATOMIC_INIT(0);
static atomic_t stat_messages = ATOMIC_INIT(0);
#endif
// Counts xattr-change events dropped because we were in atomic context
// (interrupt / spinlock). Visible regardless of NEXUS_NM_DEBUG so we can
// see whether the in_atomic() guard is silently losing notifications.
static atomic_t stat_attr_dropped_atomic = ATOMIC_INIT(0);

static inline struct nexus_mark *get_nexus_mark(struct fsnotify_mark *fs_mark)
{
	return container_of(fs_mark, struct nexus_mark, fs_mark);
}

/* Marks are keyed by inode pointer: (dev, ino) repeats across btrfs
 * subvolumes. */
static inline uint32_t hash_iptr(const struct inode *inode)
{
	return hash_ptr(inode, MARK_HASH_BITS);
}

struct nm_port_budget;

struct deferred_notification {
	struct list_head list;
	port_id port;
	uint32_t token;
	struct nm_port_budget *budget;
	/* Listener-cred delivery check, run on the worker. cred holds a
	 * ref; dir/node hold dentry refs when the kind needs them. */
	const struct cred *cred;
	struct mnt_idmap  *idmap;
	enum nm_check_kind check_kind;
	struct dentry     *check_dir;
	struct dentry     *check_node;
	char buffer[KMSG_BUFFER_SIZE];
	size_t size;
};

static void nm_notif_release(struct deferred_notification *notif)
{
	if (notif->cred != NULL)
		put_cred(notif->cred);
	if (notif->check_dir != NULL)
		dput(notif->check_dir);
	if (notif->check_node != NULL)
		dput(notif->check_node);
	kfree(notif);
}

// Sharded dispatch queues. fsnotify callbacks enqueue on the shard of the
// target port and return immediately; one work item per shard drains and
// writes to ports from kthread context, so we never block the FS-syscall
// thread on nexus_main_lock or a full receiver port. A port always maps to
// the same shard, which keeps its messages in order.
#define NM_SHARD_BITS	2
#define NM_SHARDS		(1 << NM_SHARD_BITS)

struct nm_shard {
	struct list_head	queue;
	struct list_head	lost;
	spinlock_t			lock;
	DECLARE_HASHTABLE(receivers, 6);
	struct work_struct	work;
	atomic_t			held;
};
static struct nm_shard nm_shards[NM_SHARDS];

static inline struct nm_shard *nm_shard_of(port_id port)
{
	return &nm_shards[hash_32((u32)port, NM_SHARD_BITS)];
}

/* Notifications not yet written to their port, queued or held, counted per
 * port from queue time. A port past NM_PORT_PENDING_MAX loses its new ones
 * and its handlers get B_WATCH_OVERFLOWED. NM_PENDING_MAX bounds all ports
 * together; held messages have their own, lower bound (NM_HELD_MAX), so
 * ports that are never read cannot use it up. Under nm_budget_lock. */
struct nm_port_budget {
	struct hlist_node	hash;
	port_id				port;
	unsigned int		pending;
};
#define NM_PORT_PENDING_MAX	16384
#define NM_PENDING_MAX		65536
static DEFINE_HASHTABLE(nm_budgets, 6);
static unsigned int nm_pending;
static DEFINE_SPINLOCK(nm_budget_lock);

/* Caller holds nm_budget_lock. */
static struct nm_port_budget *nm_budget_charge(port_id port)
{
	struct nm_port_budget *b;

	hash_for_each_possible(nm_budgets, b, hash, port) {
		if (b->port == port)
			goto found;
	}
	b = kmalloc(sizeof(*b), GFP_ATOMIC);
	if (b == NULL)
		return NULL;
	b->port = port;
	b->pending = 0;
	hash_add(nm_budgets, &b->hash, port);
found:
	if (b->pending >= NM_PORT_PENDING_MAX || nm_pending >= NM_PENDING_MAX)
		return NULL;
	b->pending++;
	nm_pending++;
	return b;
}

static void nm_budget_release(struct nm_port_budget *b)
{
	unsigned long flags;

	if (b == NULL)
		return;
	spin_lock_irqsave(&nm_budget_lock, flags);
	nm_pending--;
	if (--b->pending == 0) {
		hash_del(&b->hash);
		kfree(b);
	}
	spin_unlock_irqrestore(&nm_budget_lock, flags);
}

/* Handlers whose notification the budget dropped, for the shard worker. */
struct nm_lost {
	struct list_head list;
	port_id port;
	uint32_t token;
};
static struct workqueue_struct *nm_dispatch_wq;
static void nm_dispatch_work(struct work_struct *w);

/* Deferred live-query events are processed by shard 0's work item. */
struct nm_query_item {
	struct list_head		list;
	struct nexus_query_event	ev;
};
static LIST_HEAD(nm_query_queue);
static DEFINE_SPINLOCK(nm_query_lock);
static unsigned int nm_query_depth;
#define NM_QUERY_MAX_DEPTH 2048
static void send_queued_notifications(void);
static void nm_kick_shard(struct nm_shard *s);

/* Records that @token on @port lost a notification, for the shard worker. */
static void nm_record_lost(port_id port, uint32_t token)
{
	struct nm_shard *s = nm_shard_of(port);
	struct nm_lost *lost;
	unsigned long flags;
	bool recorded = false;

	spin_lock_irqsave(&s->lock, flags);
	list_for_each_entry(lost, &s->lost, list) {
		if (lost->port == port && lost->token == token) {
			recorded = true;
			break;
		}
	}
	if (!recorded) {
		lost = kmalloc(sizeof(*lost), GFP_ATOMIC);
		if (lost != NULL) {
			lost->port = port;
			lost->token = token;
			list_add_tail(&lost->list, &s->lost);
			recorded = true;
		}
	}
	spin_unlock_irqrestore(&s->lock, flags);

	if (!recorded)
		nm_warn("port %d: notification lost\n", port);
	else
		nm_kick_shard(s);
}

/* The budget is charged before anything is taken, so a dropped
 * notification releases nothing here. */
static void queue_notification_checked(struct kmsg_builder *msg,
	port_id port, uint32_t token, const struct cred *cred,
	struct mnt_idmap *idmap, enum nm_check_kind kind,
	struct dentry *dir, struct dentry *node)
{
	struct deferred_notification *notif;
	struct nm_port_budget *budget;
	struct nm_shard *s = nm_shard_of(port);
	unsigned long flags;

	spin_lock_irqsave(&nm_budget_lock, flags);
	budget = nm_budget_charge(port);
	spin_unlock_irqrestore(&nm_budget_lock, flags);
	if (budget == NULL) {
		nm_record_lost(port, token);
		return;
	}

	notif = kmalloc(sizeof(*notif), GFP_ATOMIC);
	if (!notif) {
		nm_budget_release(budget);
		nm_record_lost(port, token);
		return;
	}

	notif->port = port;
	notif->token = token;
	notif->budget = budget;
	notif->size = msg->size;
	notif->cred = NULL;
	notif->idmap = idmap;
	notif->check_kind = NM_CHK_NONE;
	notif->check_dir = NULL;
	notif->check_node = NULL;

	if (cred != NULL) {
		notif->cred = get_cred(cred);
		notif->check_kind = kind;
		if (dir != NULL)
			notif->check_dir = dget(dir);
		if (node != NULL)
			notif->check_node = dget(node);
	}

	kmsg_finalize(msg, port, token);
	memcpy(notif->buffer, msg->buffer, msg->size);

	nm_walk_vref_ids_in_kmsg(notif->buffer, notif->size,
		nm_vref_acquire_op, NULL);

	spin_lock_irqsave(&s->lock, flags);
	list_add_tail(&notif->list, &s->queue);
	spin_unlock_irqrestore(&s->lock, flags);
	nm_kick_shard(s);
}

/* A notification with no listener cred is never delivered: every
 * queued event comes from a listener captured at START_WATCHING. */
static bool nm_dispatch_check(struct deferred_notification *notif)
{
	const struct cred *old;
	bool ok;

	if (notif->cred == NULL)
		return false;
	if (notif->check_kind == NM_CHK_NONE)
		return true;

	if (notif->check_kind == NM_CHK_DIR_READ) {
		if (notif->check_dir == NULL)
			return false;
	} else if (notif->check_kind == NM_CHK_REACHABLE) {
		if (notif->check_node == NULL)
			return false;
	} else if (notif->check_dir == NULL) {
		return false;
	}

	old = override_creds(notif->cred);
	switch (notif->check_kind) {
	case NM_CHK_DIR_READ_PAIR:
		ok = nm_cred_can_read_dir(notif->idmap, notif->check_dir)
			&& nm_cred_can_read_dir(notif->idmap, notif->check_node);
		break;
	case NM_CHK_DIR_READ_ALONE:
		ok = nm_cred_can_read_dir(notif->idmap, notif->check_dir)
			&& !nm_cred_can_read_dir(notif->idmap, notif->check_node);
		break;
	case NM_CHK_DIR_READ:
		ok = nm_cred_can_read_dir(notif->idmap, notif->check_dir);
		break;
	default:
		ok = nm_cred_reachable(notif->idmap, notif->check_node);
		break;
	}
	revert_creds(old);

	return ok;
}

/* Enqueue one live-query event. Atomic-safe, never sleeps. */
/* The "device" message field is the volume's st_dev as userland stats it
 * (node_ref.device, fs_stat_dev), per btrfs subvolume. */
static inline dev_t nm_wire_dev(dev_t vol_dev)
{
	return new_encode_dev(vol_dev);
}

static void nm_queue_query_event(u32 opcode, dev_t device,
	struct dentry *dentry, struct inode *inode, const char *name,
	bool leaving)
{
	struct nm_query_item *item;
	unsigned long flags;
	bool over_cap;

	if (!nexus_query_have_live() || !inode)
		return;

	item = kmalloc(sizeof(*item), GFP_ATOMIC);
	if (!item) {
		nm_warn("failed to allocate query event\n");
		return;
	}

	item->ev.opcode = opcode;
	item->ev.leaving = leaving;
	item->ev.device = device;
	item->ev.dentry = dentry ? dget(dentry) : NULL;
	item->ev.inode = inode;
	ihold(inode);
	strscpy(item->ev.name, name ? name : "", sizeof(item->ev.name));

	spin_lock_irqsave(&nm_query_lock, flags);
	over_cap = nm_query_depth >= NM_QUERY_MAX_DEPTH;
	if (!over_cap) {
		list_add_tail(&item->list, &nm_query_queue);
		nm_query_depth++;
	}
	spin_unlock_irqrestore(&nm_query_lock, flags);

	if (over_cap) {
		dput(item->ev.dentry);
		iput(item->ev.inode);
		kfree(item);
		nm_warn(
			"query event queue full (>%u); dropping event\n",
			NM_QUERY_MAX_DEPTH);
		return;
	}

	nm_kick_shard(&nm_shards[0]);
}

/* A port that was full when written to. Its messages wait here, in order,
 * and go out when a read makes room; the port's wait queue wakes the shard.
 * Once the port's budget drops one, the rest are dropped too and every
 * handler that lost one is sent a single B_WATCH_OVERFLOWED. Only the
 * port's shard worker, which never runs twice at once, and module exit after
 * it touch a receiver. */
struct nm_receiver {
	struct hlist_node		hash;
	port_id					port;
	struct nexus_port		*watched;
	struct wait_queue_entry	room;
	struct list_head		waiting;
	unsigned int			count;
	uint32_t				*lost;
	unsigned int			lost_count;
	unsigned int			lost_capacity;
};

/* Past this many held in a shard (NM_HELD_MAX shared out evenly), the
 * largest holder in that shard is overflowed. */
#define NM_HELD_MAX		16384
#define NM_SHARD_HELD_MAX	(NM_HELD_MAX / NM_SHARDS)

/* Drops the vref refs the message holds, returns its budget and frees it. */
static void nm_notif_done(struct deferred_notification *notif)
{
	nm_walk_vref_ids_in_kmsg(notif->buffer, notif->size,
		nm_vref_drop_op, NULL);
	nm_budget_release(notif->budget);
	nm_notif_release(notif);
}

static int nm_room_wake(struct wait_queue_entry *entry, unsigned int mode,
	int sync, void *key)
{
	struct nm_receiver *r = container_of(entry, struct nm_receiver, room);

	nm_kick_shard(nm_shard_of(r->port));
	return 0;
}

static struct nm_receiver *nm_receiver_find(port_id port)
{
	struct nm_receiver *r;

	hash_for_each_possible(nm_shard_of(port)->receivers, r, hash, port) {
		if (r->port == port)
			return r;
	}
	return NULL;
}

static struct nm_receiver *nm_receiver_create(port_id port)
{
	struct nm_receiver *r = kzalloc(sizeof(*r),
		GFP_KERNEL | __GFP_NOFAIL);

	r->port = port;
	INIT_LIST_HEAD(&r->waiting);
	init_waitqueue_func_entry(&r->room, nm_room_wake);
	r->watched = nexus_port_watch_room(port, &r->room);
	if (r->watched == NULL) {
		kfree(r);
		return NULL;
	}
	hash_add(nm_shard_of(port)->receivers, &r->hash, port);
	return r;
}

static void nm_receiver_drop_waiting(struct nm_receiver *r)
{
	struct deferred_notification *notif, *tnotif;

	list_for_each_entry_safe(notif, tnotif, &r->waiting, list) {
		list_del(&notif->list);
		nm_notif_done(notif);
	}
	atomic_sub(r->count, &nm_shard_of(r->port)->held);
	r->count = 0;
}

static void nm_receiver_free(struct nm_receiver *r)
{
	hash_del(&r->hash);
	nexus_port_unwatch_room(r->watched, &r->room);
	nm_receiver_drop_waiting(r);
	kfree(r->lost);
	kfree(r);
}

static void nm_receiver_lose(struct nm_receiver *r, uint32_t token)
{
	uint32_t *grown;
	unsigned int i;

	for (i = 0; i < r->lost_count; i++) {
		if (r->lost[i] == token)
			return;
	}
	if (r->lost_count == r->lost_capacity) {
		/* One entry per handler on the port: small, and a handler left
		 * untold would keep a stale view. */
		grown = krealloc_array(r->lost, r->lost_capacity + 8,
			sizeof(*grown), GFP_KERNEL | __GFP_NOFAIL);
		r->lost = grown;
		r->lost_capacity += 8;
	}
	r->lost[r->lost_count++] = token;
}

/* Over the limit the queue is worthless: the handlers rescan anyway. */
static void nm_receiver_overflow(struct nm_receiver *r)
{
	struct deferred_notification *notif;

	list_for_each_entry(notif, &r->waiting, list)
		nm_receiver_lose(r, notif->token);
	nm_receiver_drop_waiting(r);
}

static void nm_receiver_hold(struct nm_receiver *r,
	struct deferred_notification *notif)
{
	if (r->lost_count > 0) {
		nm_receiver_overflow(r);
		nm_receiver_lose(r, notif->token);
		nm_notif_done(notif);
		return;
	}

	/* The delivery check is done; waiting must not pin the dentries. */
	if (notif->check_dir != NULL)
		dput(notif->check_dir);
	if (notif->check_node != NULL)
		dput(notif->check_node);
	notif->check_dir = NULL;
	notif->check_node = NULL;
	notif->check_kind = NM_CHK_NONE;

	list_add_tail(&notif->list, &r->waiting);
	r->count++;

	if (atomic_inc_return(&nm_shard_of(r->port)->held)
			> NM_SHARD_HELD_MAX) {
		struct nm_receiver *largest = r, *other;
		int bucket;

		hash_for_each(nm_shard_of(r->port)->receivers, bucket, other,
			hash) {
			if (other->count > largest->count)
				largest = other;
		}
		nm_receiver_overflow(largest);
	}
}

static status_t nm_send_overflowed(port_id port, uint32_t token)
{
	struct kmsg_builder msg;
	char buf[KMSG_BUFFER_SIZE];

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_WATCH_OVERFLOWED);
	kmsg_finalize(&msg, port, token);
	return nexus_write_port_with_caps(port, B_NODE_MONITOR, msg.buffer,
		msg.size, NULL, 0);
}

/* Sends what the receiver holds until its port is full again. Frees it once
 * it is empty or its port is gone. */
static void nm_receiver_drain(struct nm_receiver *r)
{
	struct deferred_notification *notif;
	status_t status;

	while ((notif = list_first_entry_or_null(&r->waiting,
			struct deferred_notification, list)) != NULL) {
		status = nm_send_with_caps(r->port, B_NODE_MONITOR,
			notif->buffer, notif->size);
		if (status == B_WOULD_BLOCK)
			return;
		if (status == B_BAD_PORT_ID)
			goto gone;
		list_del(&notif->list);
		r->count--;
		atomic_dec(&nm_shard_of(r->port)->held);
		if (status != B_OK)
			nm_receiver_lose(r, notif->token);
		nm_notif_done(notif);
	}

	while (r->lost_count > 0) {
		status = nm_send_overflowed(r->port,
			r->lost[r->lost_count - 1]);
		if (status == B_WOULD_BLOCK)
			return;
		if (status == B_BAD_PORT_ID)
			goto gone;
		r->lost_count--;
	}

gone:
	nm_receiver_free(r);
}

static void nm_deliver(struct deferred_notification *notif)
{
	struct nm_receiver *r = nm_receiver_find(notif->port);

	if (r == NULL) {
		status_t status = nm_send_with_caps(notif->port,
			B_NODE_MONITOR, notif->buffer, notif->size);

		if (status == B_OK || status == B_BAD_PORT_ID) {
#if NEXUS_NM_DEBUG
			atomic_inc(&stat_messages);
#endif
			nm_notif_done(notif);
			return;
		}
		r = nm_receiver_create(notif->port);
		if (r == NULL) {
			/* The port went away since the write. */
			nm_notif_done(notif);
			return;
		}
		if (status != B_WOULD_BLOCK) {
			nm_receiver_lose(r, notif->token);
			nm_notif_done(notif);
			nm_receiver_drain(r);
			return;
		}
		nm_receiver_hold(r, notif);
		/* A read may have made room before the watch was in place. */
		nm_receiver_drain(r);
		return;
	}
	nm_receiver_hold(r, notif);
}

/* Tells @token on @port it lost a message: everything held for the port is
 * dropped too, and the overflow goes out after. */
static void nm_port_lost(port_id port, uint32_t token)
{
	struct nm_receiver *r = nm_receiver_find(port);

	if (r == NULL)
		r = nm_receiver_create(port);
	if (r == NULL)
		return;
	nm_receiver_overflow(r);
	nm_receiver_lose(r, token);
}

static void nm_dispatch_lost(struct nm_shard *s)
{
	struct nm_lost *lost, *tmp;
	unsigned long flags;
	LIST_HEAD(todo);

	spin_lock_irqsave(&s->lock, flags);
	list_splice_init(&s->lost, &todo);
	spin_unlock_irqrestore(&s->lock, flags);

	list_for_each_entry_safe(lost, tmp, &todo, list) {
		nm_port_lost(lost->port, lost->token);
		list_del(&lost->list);
		kfree(lost);
	}
}

static void nm_dispatch_work(struct work_struct *w)
{
	struct nm_shard *s = container_of(w, struct nm_shard, work);
	struct deferred_notification *notif;
	struct nm_query_item *qitem;
	struct nm_receiver *r;
	struct hlist_node *tmp;
	unsigned long flags;
	int bucket;

	for (;;) {
		spin_lock_irqsave(&s->lock, flags);
		notif = list_first_entry_or_null(&s->queue,
			struct deferred_notification, list);
		if (notif)
			list_del(&notif->list);
		spin_unlock_irqrestore(&s->lock, flags);
		if (!notif)
			break;

		if (!nm_dispatch_check(notif)) {
			nm_notif_done(notif);
			continue;
		}

		nm_deliver(notif);
	}

	nm_dispatch_lost(s);
	hash_for_each_safe(s->receivers, bucket, tmp, r, hash)
		nm_receiver_drain(r);

	if (s != &nm_shards[0])
		return;

	for (;;) {
		spin_lock_irqsave(&nm_query_lock, flags);
		qitem = list_first_entry_or_null(&nm_query_queue,
			struct nm_query_item, list);
		if (qitem) {
			list_del(&qitem->list);
			nm_query_depth--;
		}
		spin_unlock_irqrestore(&nm_query_lock, flags);
		if (!qitem)
			break;

		nexus_query_process_event(&qitem->ev);
		dput(qitem->ev.dentry);
		kfree(qitem);
	}
}

static void nm_kick_shard(struct nm_shard *s)
{
	struct workqueue_struct *wq = READ_ONCE(nm_dispatch_wq);

	if (wq)
		queue_work(wq, &s->work);
}

static void send_queued_notifications(void)
{
	int i;

	for (i = 0; i < NM_SHARDS; i++)
		nm_kick_shard(&nm_shards[i]);
}

static void nm_tagalong_rehome_queue(struct nexus_mark *mark,
	struct inode *inode, struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	port_id port, uint32_t token, const struct cred *cred,
	struct mnt_idmap *idmap);

struct listener_snapshot {
	port_id port;
	uint32_t token;
	uint32_t flags;
	const struct cred *cred;
	struct mnt_idmap  *idmap;
	bool    is_tagalong;
	const struct inode *tagalong_iptr;
	bool    tagalong_armed;
};

static inline void
listener_snap_copy(struct listener_snapshot *s,
	const struct nexus_listener *l)
{
	s->port = l->port;
	s->token = l->token;
	s->flags = l->flags;
	s->cred = l->cred ? get_cred(l->cred) : NULL;
	s->idmap = l->idmap;
	s->is_tagalong = l->is_tagalong;
	s->tagalong_iptr = l->tagalong_iptr;
	s->tagalong_armed = l->tagalong_armed;
}

static void listener_snaps_free(struct listener_snapshot *snap, int count)
{
	int i;

	for (i = 0; snap != NULL && i < count; i++)
		if (snap[i].cred != NULL)
			put_cred(snap[i].cred);
	kfree(snap);
}

/* Attribute events join the dispatch queue like every other event, so the
 * worker applies the listener-cred reachability check before the port
 * write. node NULL leaves the check at NM_CHK_NONE (still needs a cred). */
static void notify_attr_changed(struct nexus_listener *listener,
	const struct cred *cred, struct mnt_idmap *idmap,
	struct dentry *node, dev_t device, int32_t node_vref_id,
	int32_t dir_vref_id, const char *attr, int cause)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;
	int64_t sentinel = (int64_t)nexus_volume_sentinel_dev();

	nm_dbg_msg("notify_attr_changed: dev=%u node_vref=%d dir_vref=%d "
		"attr='%s' cause=%d\n",
		(unsigned)device, node_vref_id, dir_vref_id,
		attr ? attr : "(null)", cause);

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_ATTR_CHANGED);
	kmsg_add_uint64(&msg, "device", (uint64_t)device);
	kmsg_add_noderef(&msg, "virtual:node", sentinel, (int64_t)node_vref_id);

	if (dir_vref_id >= 0)
		kmsg_add_entryref(&msg, "virtual:directory", sentinel,
			(int64_t)dir_vref_id, "");
	if (attr && attr[0])
		kmsg_add_string(&msg, "attr", attr);
	kmsg_add_int32(&msg, "cause", cause);
	queue_notification_checked(&msg, listener->port, listener->token,
		cred, idmap, node ? NM_CHK_REACHABLE : NM_CHK_NONE, NULL,
		node);
}

static struct pending_move *find_pending_move(uint32_t cookie)
{
	struct pending_move *pm;

	list_for_each_entry(pm, &pending_moves, list) {
		if (pm->cookie == cookie) {
			nm_dbg("find_pending_move: found cookie=%u\n", cookie);
			return pm;
		}
	}
	nm_dbg("find_pending_move: cookie=%u not found\n", cookie);
	return NULL;
}

/* Dispatch from-only B_ENTRY_MOVED when FS_MOVED_TO never arrived.
 * Caller must not hold move_lock: queue_notification may sleep. */
static void dispatch_pending_move_from_only(struct pending_move *pm)
{
	struct nexus_mark *mark = pm->old_mark;
	struct listener_snapshot *snap = NULL;
	int count = 0, i;
	struct nexus_listener *l;
	unsigned long flags;
	int64_t sentinel = (int64_t)nexus_volume_sentinel_dev();

	if (!mark)
		return;

	spin_lock_irqsave(&mark->lock, flags);
	list_for_each_entry(l, &mark->listeners, list)
		count++;
	if (count > 0) {
		snap = kmalloc_array(count, sizeof(*snap), GFP_ATOMIC);
		if (snap) {
			i = 0;
			list_for_each_entry(l, &mark->listeners, list) {
				listener_snap_copy(&snap[i], l);
				i++;
			}
			count = i;
		} else {
			count = 0;
		}
	}
	spin_unlock_irqrestore(&mark->lock, flags);

	for (i = 0; snap && i < count; i++) {
		uint32_t lflags = snap[i].flags;
		char buf[KMSG_BUFFER_SIZE];
		struct kmsg_builder msg;

		/* Tag-along listeners on this source mark only apply when the
		 * timed-out move was for their child; pending_move carries the
		 * child's (dev, ino). */
		if (snap[i].is_tagalong) {
			if (!pm->child_iptr
			    || snap[i].tagalong_iptr != pm->child_iptr)
				continue;
		}
		if (!(lflags & (B_WATCH_NAME | B_WATCH_DIRECTORY
				| B_WATCH_CHILDREN)))
			continue;

		if (pm->child_vref_id < 0 || pm->old_dir_vref_id < 0) {
			nm_record_lost(snap[i].port, snap[i].token);
			continue;
		}

		kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
		kmsg_add_int32(&msg, "opcode", B_ENTRY_MOVED);
		kmsg_add_uint64(&msg, "device", (uint64_t)pm->old_device);
		kmsg_add_int64(&msg, "node device", (int64_t)pm->old_device);
		if (pm->old_dir_vref_id >= 0)
			kmsg_add_entryref(&msg, "virtual:from directory",
				sentinel, (int64_t)pm->old_dir_vref_id,
				pm->old_name);
		if (pm->child_vref_id >= 0)
			kmsg_add_noderef(&msg, "virtual:node", sentinel,
				(int64_t)pm->child_vref_id);
		if (pm->old_name[0]) {
			kmsg_add_string(&msg, "name", pm->old_name);
			kmsg_add_string(&msg, "from name", pm->old_name);
		}
		queue_notification_checked(&msg, snap[i].port, snap[i].token,
			snap[i].cred, snap[i].idmap, NM_CHK_DIR_READ,
			pm->old_parent, NULL);
	}
	listener_snaps_free(snap, count);
}

/* Caller must hold move_lock. Expired entries move to @expired, to be
 * dispatched by flush_expired_moves() once move_lock is dropped. */
static void cleanup_expired_moves(struct list_head *expired)
{
	struct pending_move *pm, *tmp;
	unsigned long now = jiffies;

	list_for_each_entry_safe(pm, tmp, &pending_moves, list) {
		if (time_after(now, pm->expires)) {
			nm_dbg("cleanup_expired_moves: expiring cookie=%u\n", pm->cookie);
			list_move(&pm->list, expired);
		}
	}
}

static void nm_mark_evict_child_vref(struct nexus_mark *mark,
	const char *name);

static void flush_expired_moves(struct list_head *expired)
{
	struct pending_move *pm, *tmp;

	list_for_each_entry_safe(pm, tmp, expired, list) {
		dispatch_pending_move_from_only(pm);
		if (pm->old_mark && pm->old_name[0])
			nm_mark_evict_child_vref(pm->old_mark, pm->old_name);
		list_del(&pm->list);
		nm_pending_move_free(pm);
	}
}

static void pending_move_flush_work_fn(struct work_struct *work)
{
	unsigned long flags;
	bool more;
	LIST_HEAD(expired);

	spin_lock_irqsave(&move_lock, flags);
	cleanup_expired_moves(&expired);
	more = !list_empty(&pending_moves);
	spin_unlock_irqrestore(&move_lock, flags);
	flush_expired_moves(&expired);

	/* If there are still un-expired pending_moves, re-arm so they get
	 * flushed once their deadline passes.  Each one carries its own
	 * expires jiffy, so a single re-arm at MOVE_TIMEOUT_MS is enough. */
	if (more)
		schedule_delayed_work(&pending_move_flush_work,
			msecs_to_jiffies(MOVE_TIMEOUT_MS));

	send_queued_notifications();
}

/* Caller holds nm_child_names_lock. Joins @mark to its directory's shared
 * cache, adopting @newdir if none exists (then *newdir is cleared). Returns
 * NULL if the mark is gone, or if there is no cache and no @newdir. */
static struct nm_child_dir *nm_cdir_join(struct nexus_mark *mark,
	struct nm_child_dir **newdir)
{
	struct nm_child_dir *dir = mark->cdir;

	if (dir || mark->cdir_dead)
		return dir;
	dir = nm_cdir_find(mark->iptr);
	if (!dir) {
		if (!newdir || !*newdir)
			return NULL;
		dir = *newdir;
		*newdir = NULL;
		dir->iptr = mark->iptr;
		INIT_LIST_HEAD(&dir->entries);
		hash_add(nm_child_dirs, &dir->hash, hash_ptr(dir->iptr, 32));
	}
	dir->nmarks++;
	mark->cdir = dir;
	return dir;
}

/* Drops this mark's share of the directory cache; the last mark frees the
 * entries. Idempotent. */
static void nm_mark_release_child_vrefs(struct nexus_mark *mark)
{
	struct nm_child_vref *cv, *cv_tmp;
	struct nm_child_dir *dir, *free_dir = NULL;
	LIST_HEAD(to_release);
	unsigned long flags;

	spin_lock_irqsave(&nm_child_names_lock, flags);
	mark->cdir_dead = true;
	dir = mark->cdir;
	mark->cdir = NULL;
	if (dir && --dir->nmarks == 0) {
		hash_del(&dir->hash);
		list_for_each_entry_safe(cv, cv_tmp, &dir->entries, list) {
			hash_del(&cv->hash);
			list_move(&cv->list, &to_release);
		}
		free_dir = dir;
	}
	spin_unlock_irqrestore(&nm_child_names_lock, flags);

	list_for_each_entry_safe(cv, cv_tmp, &to_release, list) {
		list_del(&cv->list);
		nexus_vref_drop_kernel_ref(cv->vref_id);
		kfree(cv);
	}
	kfree(free_dir);
}

/* Drop vref refs before fsnotify_destroy_mark defers nexus_mark_free.
 * Idempotent, nexus_mark_free's later drop is a no-op. */
static void nexus_mark_drop_vrefs_eagerly(struct nexus_mark *mark)
{
	unsigned long flags;
	int32_t vref_id;

	nm_mark_release_child_vrefs(mark);

	spin_lock_irqsave(&mark->lock, flags);
	vref_id = mark->vref_id;
	mark->vref_id = -1;
	spin_unlock_irqrestore(&mark->lock, flags);
	if (vref_id >= 0)
		nexus_vref_drop_kernel_ref(vref_id);
}


static void nexus_mark_free(struct fsnotify_mark *fs_mark)
{
	struct nexus_mark *mark = get_nexus_mark(fs_mark);
	struct nexus_listener *listener, *tmp;

	nm_dbg("mark_free ino=%lu vref=%d path=%s\n",
		(unsigned long)mark->inode, mark->vref_id,
		mark->node_path ? mark->node_path : "(none)");

	unsigned long flags;
	nm_dbg_lock("nexus_mark_free: acquiring marks_hash_lock\n");
	spin_lock_irqsave(&marks_hash_lock, flags);
	hlist_del_init(&mark->hash_node);
	spin_unlock_irqrestore(&marks_hash_lock, flags);

	unsigned long lflags;
	spin_lock_irqsave(&mark->lock, lflags);
	list_for_each_entry_safe(listener, tmp, &mark->listeners, list) {
		nm_dbg("nexus_mark_free: freeing listener port=%d token=%u\n",
			listener->port, listener->token);
		list_del(&listener->list);
		nm_listener_free(listener);
#if NEXUS_NM_DEBUG
		atomic_dec(&stat_watches);
#endif
	}
	spin_unlock_irqrestore(&mark->lock, lflags);

	nm_mark_release_child_vrefs(mark);

	kfree(mark->node_path);
	mark->node_path = NULL;

	if (mark->mnt)
		mntput(mark->mnt);
	mark->mnt = NULL;

	if (mark->vref_id >= 0)
		nexus_vref_drop_kernel_ref(mark->vref_id);
	mark->vref_id = -1;

	kfree(mark);
}

static void nexus_freeing_mark(struct fsnotify_mark *mark,
	struct fsnotify_group *group)
{
	nm_dbg("nexus_freeing_mark called\n");
}

/* Child vrefs are path-backed identifiers minted for the node monitor's own
 * bookkeeping; the real access check happens in the VFS when a subscriber
 * later opens the vref, so a permissive backing mode is correct here. */
#define NM_CHILD_VREF_MODE (FMODE_READ | FMODE_WRITE)

static int32_t nm_mark_lookup_child_vref(struct nexus_mark *mark,
	const char *name)
{
	struct nm_child_dir *dir;
	struct nm_child_vref *e;
	int32_t id = -1;
	unsigned long flags;

	if (!name || !name[0])
		return -1;

	spin_lock_irqsave(&nm_child_names_lock, flags);
	dir = nm_cdir_join(mark, NULL);
	e = dir ? nm_child_find(dir, name) : NULL;
	if (e)
		id = e->vref_id;
	spin_unlock_irqrestore(&nm_child_names_lock, flags);
	return id;
}

/* Pin the child's live path (dentry + vfsmount). The dentry is d_move'd in
 * place on rename, so the vref resolves across moves. Sleepable, takes
 * fd_map_lock. */
/* The cached alias of @inode that is entry @name of directory @dir_ino, or
 * NULL. Another hard link's alias must not stand in for it. */
static struct dentry *nm_alias_in_dir(struct inode *inode,
	const struct inode *dir,
	const char *name)
{
	struct dentry *d, *found = NULL;

	spin_lock(&inode->i_lock);
	for_each_alias(d, inode) {
		spin_lock(&d->d_lock);
		if (!d_unhashed(d) && d->d_parent != d
		    && d_inode(d->d_parent)
		    && d_inode(d->d_parent) == dir
		    && (!name || !strcmp((const char *)d->d_name.name, name))) {
			found = dget_dlock(d);
			spin_unlock(&d->d_lock);
			break;
		}
		spin_unlock(&d->d_lock);
	}
	spin_unlock(&inode->i_lock);
	return found;
}

static int32_t nm_child_vref_mint(struct nexus_mark *mark,
	struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	struct inode *inode, const char *name)
{
	struct vfsmount *mnt;
	struct dentry *alias = NULL;
	int32_t id = -1;
	unsigned int nofs;

	if (!name || !name[0])
		return -1;

	if (!ev_dentry && inode && inode->i_sb == mark->sb) {
		alias = nm_alias_in_dir(inode, mark->iptr, name);
		ev_dentry = alias;
	}

	/* GFP_NOFS across the create: we may be on the fsnotify callback with
	 * the originating syscall's inode lock held, so reclaim must not
	 * recurse back into the filesystem (writeback -> fsnotify -> us). */
	nofs = memalloc_nofs_save();

	/* Never kern_path() here: the event's own syscall may hold this dir's
	 * i_rwsem. {ev_mnt,ev_dentry} is self-consistent; mark->mnt is not. */
	mnt = ev_mnt ? ev_mnt : mark->mnt;
	if (ev_dentry && d_inode(ev_dentry) && mnt
			&& (ev_mnt != NULL
				|| ev_dentry->d_sb == mark->sb)) {
		struct path p = { .mnt = mnt, .dentry = ev_dentry };
		id = nexus_vref_create_from_path(&p, NM_CHILD_VREF_MODE);
	}

	memalloc_nofs_restore(nofs);
	dput(alias);
	return id;
}

/* Unlinks the cached entry for @name and hands its reference to the caller. */
static int32_t nm_mark_take_child_vref(struct nexus_mark *mark,
	const char *name);

/* Does vref @id pin @inode? Unknown identity counts as a mismatch. */
static bool nm_vref_pins_inode(int32_t id, struct inode *inode)
{
	return nexus_vref_pinned_iptr(id) == inode;
}

/* Forget the cached vref for @name and release its reference. Messages
 * built from it hold their own references by now. */
static void nm_mark_evict_child_vref(struct nexus_mark *mark, const char *name)
{
	int32_t id = nm_mark_take_child_vref(mark, name);

	if (id >= 0)
		nexus_vref_drop_kernel_ref(id);
}

/* Cached vref for @name; with @inode known, one pinning another inode is
 * stale (the pinned dentry followed a rename) and is evicted. */
static int32_t nm_mark_lookup_child_vref_checked(struct nexus_mark *mark,
	const char *name, struct inode *inode)
{
	int32_t id = nm_mark_lookup_child_vref(mark, name);

	if (id >= 0 && inode && !nm_vref_pins_inode(id, inode)) {
		nm_mark_evict_child_vref(mark, name);
		return -1;
	}
	return id;
}

/* Look up (or mint and cache) the child vref for an event on a child of a
 * watched directory. Rare-ish (create/delete/rename/first stat of a child).
 * The cache is keyed by child name, so a vref minted once (while the child is
 * resident) is reused at later move/delete events, when its pinned dentry has
 * been d_move'd to track the file. */
static int32_t nm_mark_get_or_mint_child_vref(struct nexus_mark *mark,
	struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	struct inode *inode, const char *name)
{
	struct nm_child_vref *e, *existing;
	struct nm_child_dir *dir, *newdir = NULL;
	unsigned long cflags;
	int32_t id;

	if (!name || !name[0])
		return -1;

	id = nm_mark_lookup_child_vref_checked(mark, name, inode);
	if (id >= 0)
		return id;

	id = nm_child_vref_mint(mark, ev_dentry, ev_mnt, inode, name);
	if (id < 0)
		return -1;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		nexus_vref_drop_kernel_ref(id);
		return -1;
	}
	strscpy(e->name, name, sizeof(e->name));
	e->vref_id = id;

	if (!READ_ONCE(mark->cdir))
		newdir = kzalloc(sizeof(*newdir), GFP_KERNEL);

	spin_lock_irqsave(&nm_child_names_lock, cflags);
	dir = nm_cdir_join(mark, &newdir);
	existing = dir ? nm_child_find(dir, e->name) : NULL;
	if (!dir || existing) {
		int32_t existing_id = existing ? existing->vref_id : -1;

		spin_unlock_irqrestore(&nm_child_names_lock, cflags);
		nexus_vref_drop_kernel_ref(id);
		kfree(e);
		kfree(newdir);
		return existing_id;
	}
	e->dir = dir;
	hash_add(nm_child_names, &e->hash, nm_child_key(dir, e->name));
	list_add(&e->list, &dir->entries);
	spin_unlock_irqrestore(&nm_child_names_lock, cflags);
	kfree(newdir);
	return id;
}

/* Node vref for a stat-class event (MODIFY/ATTRIB/CLOSE_WRITE). For an event
 * on the watched node itself, reuse mark->vref_id; for a child, mint/cache a
 * path-backed vref. */
static int32_t nm_node_vref_for_event(struct nexus_mark *mark,
	struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	struct inode *inode, const char *name)
{
	/* No name: fsnotify targeted the watched node itself; trust mark identity. */
	if (!name || !name[0])
		return mark->vref_id;
	return nm_mark_get_or_mint_child_vref(mark, ev_dentry, ev_mnt,
		inode, name);
}


/* Dir-side equivalent: an event on a directory mark reuses mark->vref_id.
 * Userspace compares incoming notifications with the watch fd's vref id by
 * node_ref equality, so a fresh id would make it drop every CREATE, DELETE
 * and MOVED. */
static inline int32_t nm_dir_vref_for_event(struct nexus_mark *mark,
	struct inode *dir)
{
	/* fsnotify already selected this mark; dir is the watched directory.
	 * (dev,ino) may differ from mark-install under overlayfs. */
	if (!dir)
		return -1;
	return mark->vref_id;
}

/* Unlinks the cached child vref and hands its kernel reference to the caller,
 * who drops it once done building messages. Kept separate from the drop
 * because every listener on a mark needs that same id in its own message. */
static int32_t nm_mark_take_child_vref(struct nexus_mark *mark,
	const char *name)
{
	struct nm_child_dir *dir;
	struct nm_child_vref *e = NULL;
	int32_t id = -1;
	unsigned long flags;

	if (!name || !name[0])
		return -1;

	spin_lock_irqsave(&nm_child_names_lock, flags);
	dir = nm_cdir_join(mark, NULL);
	if (dir)
		e = nm_child_find(dir, name);
	if (e) {
		hash_del(&e->hash);
		list_del(&e->list);
		id = e->vref_id;
	}
	spin_unlock_irqrestore(&nm_child_names_lock, flags);
	kfree(e);

	return id;
}

/* Cached child vref, only if it pins a different inode than the one moved
 * onto it (the replaced node). Returns its reference and identity, or -1. */
static int32_t nm_mark_take_child_vref_if_other(struct nexus_mark *mark,
	const char *name, struct inode *inode, const struct inode **viptr)
{
	int32_t id, taken;

	id = nm_mark_lookup_child_vref(mark, name);
	if (id < 0 || !inode)
		return -1;
	*viptr = nexus_vref_pinned_iptr(id);
	if (!*viptr || *viptr == inode)
		return -1;
	taken = nm_mark_take_child_vref(mark, name);
	if (taken != id) {
		if (taken >= 0)
			nexus_vref_drop_kernel_ref(taken);
		return -1;
	}
	return taken;
}

/* Inode replaced by the rename. */
static struct inode *nm_rename_target(const void *data, int data_type)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
	return fsnotify_data_rename_target(data, data_type);
#else
	return NULL;
#endif
}

/* Unlinked child: nothing to mint; use its own mark's vref if watched. */
static int32_t nm_inode_mark_vref(const struct inode *ip)
{
	struct nexus_mark *m;
	int32_t id = -1;
	unsigned long flags;

	spin_lock_irqsave(&marks_hash_lock, flags);
	hlist_for_each_entry(m, &marks_hash[hash_iptr(ip)], hash_node) {
		if (m->iptr == ip) {
			id = m->vref_id;
			break;
		}
	}
	spin_unlock_irqrestore(&marks_hash_lock, flags);

	if (id >= 0 && !nexus_vref_acquire_kernel_ref(id))
		id = -1;
	return id;
}

static void nm_mark_unlink_reported(const struct inode *ip)
{
	struct nexus_mark *m;
	unsigned long flags;

	spin_lock_irqsave(&marks_hash_lock, flags);
	hlist_for_each_entry(m, &marks_hash[hash_iptr(ip)], hash_node) {
		if (m->iptr == ip)
			WRITE_ONCE(m->unlink_reported, true);
	}
	spin_unlock_irqrestore(&marks_hash_lock, flags);
}

/* Cached child vref, or one minted from the live event path if the entry
 * predates the watch. The caller owns one reference. */
static int32_t nm_mark_take_or_mint_child_vref(struct nexus_mark *mark,
	struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	struct inode *inode, const char *name)
{
	int32_t id = nm_mark_take_child_vref(mark, name);

	if (id >= 0 && inode && !nm_vref_pins_inode(id, inode)) {
		nexus_vref_drop_kernel_ref(id);
		id = -1;
	}
	if (id < 0)
		id = nm_child_vref_mint(mark, ev_dentry, ev_mnt, inode, name);
	if (id < 0 && inode)
		id = nm_inode_mark_vref(inode);
	return id;
}

struct nm_new_name {
	char name[NAME_MAX + 1];
};

static bool nm_dir_has_mark(const struct inode *ip)
{
	struct nexus_mark *m;
	bool found = false;
	unsigned long flags;

	spin_lock_irqsave(&marks_hash_lock, flags);
	hlist_for_each_entry(m, &marks_hash[hash_iptr(ip)], hash_node) {
		if (m->iptr == ip) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&marks_hash_lock, flags);
	return found;
}

/* MOVED_FROM runs after the rename. If the destination has no mark no
 * MOVED_TO will come: return its vref and new name to complete the move
 * now, or -1 when it is watched or unknown. On success *dest_dir gets a
 * dget'd reference to the destination parent; caller dputs. */
static int32_t nm_move_unwatched_dest(struct nexus_mark *mark,
	struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	struct inode *inode, struct nm_new_name *nn,
	struct dentry **dest_dir)
{
	struct dentry *alias = NULL, *child = ev_dentry, *pd;
	struct vfsmount *mnt = ev_mnt ? ev_mnt : mark->mnt;
	int32_t id = -1;
	unsigned int nofs;

	*dest_dir = NULL;
	if (!child && inode && inode->i_sb == mark->sb) {
		alias = d_find_alias(inode);
		child = alias;
	}
	if (!child || !mnt)
		goto out;

	pd = dget_parent(child);
	if (d_inode(pd) && d_inode(pd) != mark->iptr
	    && pd->d_sb == mark->sb
	    && !nm_dir_has_mark(d_inode(pd))) {
		struct path p = { .mnt = mnt, .dentry = pd };

		nofs = memalloc_nofs_save();
		id = nexus_vref_create_from_path(&p, NM_CHILD_VREF_MODE);
		memalloc_nofs_restore(nofs);
		if (id >= 0) {
			spin_lock(&child->d_lock);
			strscpy(nn->name, child->d_name.name, sizeof(nn->name));
			spin_unlock(&child->d_lock);
			*dest_dir = dget(pd);
		}
	}
	dput(pd);
out:
	dput(alias);
	return id;
}

/* A move into a watched directory: B_ENTRY_MOVED for watchers of both
 * sides, B_ENTRY_CREATED for those that only see the destination. */
static noinline void nm_queue_moved_to(dev_t device, int32_t from_dir,
	const char *from_name, int32_t to_dir, const char *name, int32_t child,
	port_id port, uint32_t token, const struct cred *cred,
	struct mnt_idmap *idmap, struct dentry *parent,
	struct dentry *old_parent)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;
	int64_t sentinel = (int64_t)nexus_volume_sentinel_dev();

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_ENTRY_MOVED);
	kmsg_add_uint64(&msg, "device", (uint64_t)device);
	kmsg_add_int64(&msg, "node device", (int64_t)device);
	if (from_dir >= 0)
		kmsg_add_entryref(&msg, "virtual:from directory", sentinel,
			(int64_t)from_dir, from_name[0] ? from_name : "");
	kmsg_add_entryref(&msg, "virtual:to directory", sentinel,
		(int64_t)to_dir, name);
	kmsg_add_noderef(&msg, "virtual:node", sentinel, (int64_t)child);
	if (name && name[0])
		kmsg_add_string(&msg, "name", name);
	if (from_name[0])
		kmsg_add_string(&msg, "from name", from_name);
	queue_notification_checked(&msg, port, token, cred, idmap,
		NM_CHK_DIR_READ_PAIR, parent, old_parent);

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_ENTRY_CREATED);
	kmsg_add_uint64(&msg, "device", (uint64_t)device);
	kmsg_add_entryref(&msg, "virtual:directory", sentinel,
		(int64_t)to_dir, name);
	kmsg_add_noderef(&msg, "virtual:node", sentinel, (int64_t)child);
	if (name && name[0])
		kmsg_add_string(&msg, "name", name);
	queue_notification_checked(&msg, port, token, cred, idmap,
		NM_CHK_DIR_READ_ALONE, parent, old_parent);
}

static noinline void nm_queue_move_out(dev_t device, int32_t from_dir,
	const char *from_name, int32_t to_dir, const char *to_name,
	int32_t child, port_id port, uint32_t token,
	const struct cred *cred, struct mnt_idmap *idmap,
	struct dentry *check_dir, struct dentry *other_dir, bool far_side)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;
	int64_t sentinel = (int64_t)nexus_volume_sentinel_dev();

	if (child < 0 || from_dir < 0) {
		nm_record_lost(port, token);
		return;
	}

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_ENTRY_MOVED);
	kmsg_add_uint64(&msg, "device", (uint64_t)device);
	kmsg_add_int64(&msg, "node device", (int64_t)device);
	if (from_dir >= 0)
		kmsg_add_entryref(&msg, "virtual:from directory", sentinel,
			(int64_t)from_dir, from_name);
	kmsg_add_entryref(&msg, "virtual:to directory", sentinel,
		(int64_t)to_dir, to_name);
	if (child >= 0)
		kmsg_add_noderef(&msg, "virtual:node", sentinel,
			(int64_t)child);
	kmsg_add_string(&msg, "name", to_name);
	kmsg_add_string(&msg, "from name", from_name);
	/* Others get a plain removal. */
	queue_notification_checked(&msg, port, token, cred, idmap,
		far_side ? NM_CHK_DIR_READ_PAIR : NM_CHK_DIR_READ,
		check_dir, far_side ? other_dir : NULL);
	if (!far_side)
		return;

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_ENTRY_REMOVED);
	kmsg_add_uint64(&msg, "device", (uint64_t)device);
	if (from_dir >= 0)
		kmsg_add_entryref(&msg, "virtual:directory", sentinel,
			(int64_t)from_dir, from_name);
	if (child >= 0)
		kmsg_add_noderef(&msg, "virtual:node", sentinel,
			(int64_t)child);
	if (from_name && from_name[0])
		kmsg_add_string(&msg, "name", from_name);
	queue_notification_checked(&msg, port, token, cred, idmap,
		NM_CHK_DIR_READ_ALONE, check_dir, other_dir);
}

/* A move from an unwatched dir reaches the destination as FS_MOVED_TO,
 * which cannot name the old dir. FS_RENAME carries it, so build the full
 * B_ENTRY_MOVED here and suppress the MOVED_TO (mark->rename_ino). */
static void nm_handle_rename(struct fsnotify_group *group,
	struct dentry *moved, struct inode *old_dir, const char *old_name,
	struct fsnotify_iter_info *iter_info)
{
	int type;

	if (!moved || !old_dir || !old_name || !old_name[0])
		return;

	for (type = 0; type < FSNOTIFY_ITER_TYPE_COUNT; type++) {
		struct fsnotify_mark *fs_mark = iter_info->marks[type];
		struct nexus_mark *mark;
		struct dentry *newp, *alias;
		struct inode *minode;
		struct listener_snapshot *snap;
		struct nexus_listener *l;
		char new_name[NAME_MAX + 1];
		int32_t from_vref = -1, child_vref;
		int count = 0, i;
		unsigned long flags;
		unsigned int nofs;
		bool is_new_parent;

		if (!fs_mark || fs_mark->group != group)
			continue;
		mark = get_nexus_mark(fs_mark);

		newp = dget_parent(moved);
		minode = d_inode(moved);
		is_new_parent = d_inode(newp)
			&& d_inode(newp) == mark->iptr
			&& newp->d_sb == mark->sb;
		dput(newp);

		nm_dbg("FS_RENAME mark_ino=%lu iter_type=%d dir_ino=%lu "
			"old_name='%s' new_parent=%d\n",
			(unsigned long)mark->inode, type,
			(unsigned long)old_dir->i_ino, old_name,
			is_new_parent);

		if (!is_new_parent || !minode || !mark->mnt
		    || mark->vref_id < 0
		    || old_dir == mark->iptr
		    || old_dir->i_sb != mark->sb
		    || nm_dir_has_mark(old_dir))
			continue;

		spin_lock(&moved->d_lock);
		strscpy(new_name, moved->d_name.name, sizeof(new_name));
		spin_unlock(&moved->d_lock);

		/* Vref from the old dir's live path; sleeps, no locks held. */
		alias = d_find_alias(old_dir);
		if (!alias)
			continue;
		if (alias->d_sb == mark->mnt->mnt_sb) {
			struct path p = { .mnt = mark->mnt, .dentry = alias };

			nofs = memalloc_nofs_save();
			from_vref = nexus_vref_create_from_path(&p,
				NM_CHILD_VREF_MODE);
			memalloc_nofs_restore(nofs);
		}
		dput(alias);
		if (from_vref < 0)
			continue;

		child_vref = nm_mark_get_or_mint_child_vref(mark, moved, NULL,
			minode, new_name);

		spin_lock_irqsave(&mark->lock, flags);
		list_for_each_entry(l, &mark->listeners, list)
			count++;
		snap = count ? kmalloc_array(count, sizeof(*snap),
			GFP_ATOMIC) : NULL;
		if (snap) {
			i = 0;
			list_for_each_entry(l, &mark->listeners, list)
				listener_snap_copy(&snap[i++], l);
			mark->rename_ino = minode->i_ino;
		}
		spin_unlock_irqrestore(&mark->lock, flags);

		if (snap) {
			struct dentry *rename_parent = dget_parent(moved);

			for (i = 0; i < count; i++) {
				if (snap[i].is_tagalong
				    && snap[i].tagalong_iptr != minode)
					continue;
				if (!(snap[i].flags & (B_WATCH_NAME
						| B_WATCH_DIRECTORY
						| B_WATCH_CHILDREN)))
					continue;
				/* No source dentry held here. */
				nm_queue_move_out(nm_wire_dev(mark->vol_dev), from_vref,
					old_name, mark->vref_id, new_name,
					child_vref, snap[i].port,
					snap[i].token, snap[i].cred,
					snap[i].idmap, rename_parent,
					NULL, false);
			}
			dput(rename_parent);
			listener_snaps_free(snap, count);
		}
		nexus_vref_drop_kernel_ref(from_vref);
	}
}

/* Does @m hold a plain listener for (port, token) with all @need flags?
 * Dedup for B_WATCH_CHILDREN fan-out: one message per listener. */
static bool nm_mark_has_listener(struct nexus_mark *m, port_id port,
	uint32_t token, uint32_t need)
{
	struct nexus_listener *l;
	unsigned long flags;
	bool found = false;

	if (!m)
		return false;
	spin_lock_irqsave(&m->lock, flags);
	list_for_each_entry(l, &m->listeners, list) {
		if (!l->is_tagalong && l->port == port && l->token == token
		    && (l->flags & need) == need) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&m->lock, flags);
	return found;
}

static void nm_queue_child_stat(const struct listener_snapshot *s,
	dev_t device, int32_t vref, uint32_t fields, struct dentry *parent)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;

	kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
	kmsg_add_int32(&msg, "opcode", B_STAT_CHANGED);
	kmsg_add_uint64(&msg, "device", (uint64_t)device);
	kmsg_add_noderef(&msg, "virtual:node",
		(int64_t)nexus_volume_sentinel_dev(), (int64_t)vref);
	kmsg_add_int32(&msg, "fields", (int32_t)fields);
	queue_notification_checked(&msg, s->port, s->token, s->cred,
		s->idmap, NM_CHK_DIR_READ, parent, NULL);
}

/* Live queries watch the whole volume through one sb mark per superblock,
 * in its own group so nexus_handle_event never sees a foreign mark. */
#define NM_SB_MASK (FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO \
	| FS_ATTRIB | FS_CLOSE_WRITE | FS_EVENT_ON_CHILD)

struct nm_sb_watch {
	struct list_head	list;
	struct super_block	*sb;
	int			refs;
	bool			listed;
	struct rcu_head		rcu;
	struct fsnotify_mark	fs_mark;
};

static struct fsnotify_group *nm_sb_group;
static LIST_HEAD(nm_sb_watches);
/* nm_sb_lock serializes get/put/exit and is held across fsnotify_add_mark.
 * nm_sb_list_lock guards the list and ->listed, and is the only lock
 * freeing_mark takes, so it is never held across a fsnotify call. */
static DEFINE_MUTEX(nm_sb_lock);
static DEFINE_SPINLOCK(nm_sb_list_lock);

/* True once the sb mark is attached; read under RCU. */
static bool nm_sb_watched(struct super_block *sb)
{
	struct nm_sb_watch *w;
	bool found = false;

	rcu_read_lock();
	list_for_each_entry_rcu(w, &nm_sb_watches, list) {
		if (w->sb == sb) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static u32 nm_query_opcode(u32 mask, const char *xattr_name)
{
	if (mask & FS_CREATE)
		return B_ENTRY_CREATED;
	if (mask & FS_DELETE)
		return B_ENTRY_REMOVED;
	if (mask & (FS_MOVED_FROM | FS_MOVED_TO | FS_MOVE_SELF))
		return B_ENTRY_MOVED;
	if (mask & FS_ATTRIB) {
		/* An xattr-context FS_ATTRIB becomes a precise B_ATTR_CHANGED. */
		if (xattr_name && xattr_name[0])
			return B_ATTR_CHANGED;
		return B_STAT_CHANGED;
	}
	/* One event per writer close, not per write(). */
	if (mask & FS_CLOSE_WRITE)
		return B_STAT_CHANGED;
	return 0;
}

/* Atomic context: reference and enqueue only. */
static int nm_sb_handle_event(struct fsnotify_group *group, u32 mask,
	const void *data, int data_type, struct inode *dir,
	const struct qstr *file_name, u32 cookie,
	struct fsnotify_iter_info *iter_info)
{
	struct inode *inode = NULL;
	struct dentry *ev_dentry = NULL;
	const char *xattr_name = NULL;
	const char *name = "";
	u32 qop;

	if (data_type == FSNOTIFY_EVENT_XATTR) {
		const struct fsnotify_xattr_event *xi = data;

		if (xi && xi->inode) {
			inode = xi->inode;
			xattr_name = xi->name;
		}
	} else if (data) {
		inode = fsnotify_data_inode(data, data_type);
		ev_dentry = fsnotify_data_dentry(data, data_type);
	}
	if (!inode || !mask)
		return 0;

	if (file_name)
		name = file_name->name;

	if (xattr_name && (mask & FS_ATTRIB))
		nexus_volume_policy_xattr_event(inode->i_sb, xattr_name);
	/* Nested-subvolume roots are cached; any change of the directory
	 * tree on btrfs may move one. */
	if ((mask & (FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO)) &&
	    S_ISDIR(inode->i_mode) && nexus_inode_is_btrfs(inode) &&
	    (inode->i_ino == 256 || (mask & (FS_MOVED_FROM | FS_MOVED_TO))))
		nexus_query_nested_bump();

	/* The store's own churn is not a foreign change. */
	if (mask & (FS_DELETE | FS_MOVED_TO)) {
		if (!nexus_index_dentry_in_store(ev_dentry)) {
			if (mask & FS_MOVED_TO)
				nexus_index_event(inode, NEXUS_IDX_EV_MOVE,
						  dir ? dir->i_ino : 0,
						  NULL, NULL);
			else if (!inode->i_nlink)
				nexus_index_event(inode,
						  NEXUS_IDX_EV_DELETE, 0,
						  dir, NULL);
		}
	} else if (mask & FS_MOVED_FROM) {
		/* The matching MOVED_TO carries the new parent. */
	} else if ((mask & FS_ATTRIB) && xattr_name && xattr_name[0]) {
		if (!*this_cpu_ptr(&nexus_nm_ioctl_notify_depth))
			nexus_index_event(inode, NEXUS_IDX_EV_XATTR, 0,
					  NULL, xattr_name);
	} else if ((mask & FS_ATTRIB) && !inode->i_nlink) {
		/* The target of a rename over it. */
		nexus_index_event(inode, NEXUS_IDX_EV_DELETE, 0, NULL, NULL);
	}

	if (!nexus_query_have_live())
		return 0;

	qop = nm_query_opcode(mask, xattr_name);
	if (qop)
		nm_queue_query_event(qop, inode->i_sb->s_dev, ev_dentry, inode,
			(xattr_name && xattr_name[0])
				? nexus_xattr_userspace_name(xattr_name)
				: (name && name[0] ? name : NULL),
			mask & (FS_DELETE | FS_MOVED_FROM));
	return 0;
}

/* Runs on every mark teardown, including umount. */
static void nm_sb_freeing_mark(struct fsnotify_mark *mark,
	struct fsnotify_group *group)
{
	struct nm_sb_watch *w = container_of(mark, struct nm_sb_watch,
		fs_mark);

	spin_lock(&nm_sb_list_lock);
	if (w->listed) {
		w->listed = false;
		list_del_rcu(&w->list);
	}
	spin_unlock(&nm_sb_list_lock);
	fsnotify_put_mark(mark);
}

static void nm_sb_free_rcu(struct rcu_head *head)
{
	kfree(container_of(head, struct nm_sb_watch, rcu));
}

static void nm_sb_free_mark(struct fsnotify_mark *mark)
{
	struct nm_sb_watch *w = container_of(mark, struct nm_sb_watch,
		fs_mark);

	call_rcu(&w->rcu, nm_sb_free_rcu);
}

static const struct fsnotify_ops nm_sb_ops = {
	.handle_event = nm_sb_handle_event,
	.freeing_mark = nm_sb_freeing_mark,
	.free_mark = nm_sb_free_mark,
};

/* Take a watch reference on sb; true when held (pair with _put). */
bool nexus_nm_sb_watch_get(struct super_block *sb)
{
	struct nm_sb_watch *w;
	bool ok = false;

	if (!nm_sb_group || !sb)
		return false;
	/* Events find the superblock's state, so it must exist first. */
	if (!nexus_sb_get(sb))
		return false;

	mutex_lock(&nm_sb_lock);
	spin_lock(&nm_sb_list_lock);
	list_for_each_entry(w, &nm_sb_watches, list) {
		if (w->sb == sb) {
			w->refs++;
			spin_unlock(&nm_sb_list_lock);
			ok = true;
			goto out;
		}
	}
	spin_unlock(&nm_sb_list_lock);

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		goto out;
	fsnotify_init_mark(&w->fs_mark, nm_sb_group);
	w->fs_mark.mask = NM_SB_MASK;
	w->sb = sb;
	w->refs = 1;
	w->listed = true;
	spin_lock(&nm_sb_list_lock);
	list_add_tail_rcu(&w->list, &nm_sb_watches);
	spin_unlock(&nm_sb_list_lock);
	/* Listed first: the mark is live as soon as add succeeds. */
	if (fsnotify_add_mark(&w->fs_mark, sb, FSNOTIFY_OBJ_TYPE_SB, 0)) {
		spin_lock(&nm_sb_list_lock);
		if (w->listed) {
			w->listed = false;
			list_del_rcu(&w->list);
		}
		spin_unlock(&nm_sb_list_lock);
		fsnotify_put_mark(&w->fs_mark);
		goto out;
	}
	ok = true;
out:
	mutex_unlock(&nm_sb_lock);
	return ok;
}

void nexus_nm_sb_watch_put(struct super_block *sb)
{
	struct nm_sb_watch *w, *found = NULL;

	mutex_lock(&nm_sb_lock);
	spin_lock(&nm_sb_list_lock);
	list_for_each_entry(w, &nm_sb_watches, list) {
		if (w->sb != sb)
			continue;
		if (--w->refs == 0) {
			found = w;
			w->listed = false;
			list_del_rcu(&w->list);
			refcount_inc(&w->fs_mark.refcnt);
		}
		break;
	}
	spin_unlock(&nm_sb_list_lock);
	mutex_unlock(&nm_sb_lock);

	if (found) {
		fsnotify_destroy_mark(&found->fs_mark, nm_sb_group);
		fsnotify_put_mark(&found->fs_mark);
	}
}

/* Marks pinning mnt, counted under the group lock. */
unsigned int nexus_nm_mount_pins(struct vfsmount *mnt)
{
	struct fsnotify_mark *fs_mark;
	unsigned int n = 0;

	mutex_lock(&nexus_fsn_group->mark_mutex);
	list_for_each_entry(fs_mark, &nexus_fsn_group->marks_list, g_list)
		if (get_nexus_mark(fs_mark)->mnt == mnt)
			n++;
	mutex_unlock(&nexus_fsn_group->mark_mutex);
	return n;
}

/* Unmount: end the watches on mnt, as the unmount would, and wait until
 * their mount pins are gone. */
void nexus_nm_release_mount(struct vfsmount *mnt)
{
	struct fsnotify_mark *fs_mark, **marks;
	unsigned int n, i = 0;

	n = nexus_nm_mount_pins(mnt);
	if (!n)
		return;
	marks = kmalloc_array(n, sizeof(*marks), GFP_KERNEL);
	if (!marks)
		return;
	mutex_lock(&nexus_fsn_group->mark_mutex);
	list_for_each_entry(fs_mark, &nexus_fsn_group->marks_list, g_list) {
		if (i == n || get_nexus_mark(fs_mark)->mnt != mnt)
			continue;
		refcount_inc(&fs_mark->refcnt);
		marks[i++] = fs_mark;
	}
	mutex_unlock(&nexus_fsn_group->mark_mutex);
	while (i--) {
		fsnotify_destroy_mark(marks[i], nexus_fsn_group);
		fsnotify_put_mark(marks[i]);
	}
	kfree(marks);
	fsnotify_wait_marks_destroyed();
}

/* Index rebuild walks pin the mount, stop them before the busy check. */
static void nexus_nm_stop_rebuilds(struct nexus_vref_revoke __user *uarg)
{
	struct nexus_vref_revoke k;
	struct path target;

	if (!capable(CAP_SYS_ADMIN) || copy_from_user(&k, uarg, sizeof(k)))
		return;
	if (user_path_at(AT_FDCWD, u64_to_user_ptr(k.path), 0, &target))
		return;
	if (target.dentry == target.mnt->mnt_root)
		idx_store_rebuild_cancel(target.mnt->mnt_sb);
	path_put(&target);
}

/* The revoke failed, so the volume stays mounted with its dirty marker
 * and no walk left: queue the rebuild again through the dirty path. */
static void nexus_nm_restart_rebuilds(struct nexus_vref_revoke __user *uarg)
{
	struct nexus_vref_revoke k;
	struct path target;

	if (!capable(CAP_SYS_ADMIN) || copy_from_user(&k, uarg, sizeof(k)))
		return;
	if (user_path_at(AT_FDCWD, u64_to_user_ptr(k.path), 0, &target))
		return;
	if (target.dentry == target.mnt->mnt_root)
		nexus_index_mark_dirty(target.dentry->d_inode);
	path_put(&target);
}

static void nm_sb_watch_exit(void)
{
	struct nm_sb_watch *w;

	if (!nm_sb_group)
		return;
	for (;;) {
		mutex_lock(&nm_sb_lock);
		spin_lock(&nm_sb_list_lock);
		w = list_first_entry_or_null(&nm_sb_watches,
			struct nm_sb_watch, list);
		if (w) {
			w->listed = false;
			list_del_rcu(&w->list);
			refcount_inc(&w->fs_mark.refcnt);
		}
		spin_unlock(&nm_sb_list_lock);
		mutex_unlock(&nm_sb_lock);
		if (!w)
			break;
		fsnotify_destroy_mark(&w->fs_mark, nm_sb_group);
		fsnotify_put_mark(&w->fs_mark);
	}
	fsnotify_wait_marks_destroyed();
	fsnotify_put_group(nm_sb_group);
	nm_sb_group = NULL;
	rcu_barrier();
}

/* Every superblock that gets per-volume state carries a mask-0 mark in its
 * own group, so freeing_mark runs at its teardown whether or not it is
 * watched. It holds no dentry. */
struct nm_life_mark {
	struct list_head	list;
	struct super_block	*sb;
	bool			listed;
	struct fsnotify_mark	fs_mark;
};

static struct fsnotify_group *nm_life_group;
static LIST_HEAD(nm_life_marks);
static DEFINE_MUTEX(nm_life_lock);
static DEFINE_SPINLOCK(nm_life_list_lock);

static int nm_life_handle_event(struct fsnotify_group *group, u32 mask,
	const void *data, int data_type, struct inode *dir,
	const struct qstr *file_name, u32 cookie,
	struct fsnotify_iter_info *iter_info)
{
	return 0;
}

static void nm_life_freeing_mark(struct fsnotify_mark *mark,
	struct fsnotify_group *group)
{
	struct nm_life_mark *w = container_of(mark, struct nm_life_mark,
		fs_mark);

	spin_lock(&nm_life_list_lock);
	if (w->listed) {
		w->listed = false;
		list_del(&w->list);
	}
	spin_unlock(&nm_life_list_lock);
	nexus_sb_gone(w->sb);
	fsnotify_put_mark(mark);
}

static void nm_life_free_mark(struct fsnotify_mark *mark)
{
	kfree(container_of(mark, struct nm_life_mark, fs_mark));
}

static const struct fsnotify_ops nm_life_ops = {
	.handle_event = nm_life_handle_event,
	.freeing_mark = nm_life_freeing_mark,
	.free_mark = nm_life_free_mark,
};

/* Make sure sb's teardown reaches its nexus_sb. 0 when it will. */
int nexus_nm_sb_life_ensure(struct super_block *sb)
{
	struct nm_life_mark *w;
	int ret = 0;

	if (!nm_life_group || !sb)
		return -ENODEV;

	mutex_lock(&nm_life_lock);
	spin_lock(&nm_life_list_lock);
	list_for_each_entry(w, &nm_life_marks, list) {
		if (w->sb == sb) {
			spin_unlock(&nm_life_list_lock);
			goto out;
		}
	}
	spin_unlock(&nm_life_list_lock);

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w) {
		ret = -ENOMEM;
		goto out;
	}
	fsnotify_init_mark(&w->fs_mark, nm_life_group);
	w->fs_mark.mask = 0;
	w->sb = sb;
	w->listed = true;
	spin_lock(&nm_life_list_lock);
	list_add_tail(&w->list, &nm_life_marks);
	spin_unlock(&nm_life_list_lock);
	/* Listed first: the mark is live as soon as add succeeds. */
	ret = fsnotify_add_mark(&w->fs_mark, sb, FSNOTIFY_OBJ_TYPE_SB, 0);
	if (ret) {
		spin_lock(&nm_life_list_lock);
		if (w->listed) {
			w->listed = false;
			list_del(&w->list);
		}
		spin_unlock(&nm_life_list_lock);
		fsnotify_put_mark(&w->fs_mark);
	}
out:
	mutex_unlock(&nm_life_lock);
	return ret;
}

static void nm_life_exit(void)
{
	struct nm_life_mark *w;

	if (!nm_life_group)
		return;
	for (;;) {
		spin_lock(&nm_life_list_lock);
		w = list_first_entry_or_null(&nm_life_marks,
			struct nm_life_mark, list);
		if (w) {
			w->listed = false;
			list_del(&w->list);
			refcount_inc(&w->fs_mark.refcnt);
		}
		spin_unlock(&nm_life_list_lock);
		if (!w)
			break;
		fsnotify_destroy_mark(&w->fs_mark, nm_life_group);
		fsnotify_put_mark(&w->fs_mark);
	}
	fsnotify_wait_marks_destroyed();
	fsnotify_put_group(nm_life_group);
	nm_life_group = NULL;
}

static int nexus_handle_event(struct fsnotify_group *group, uint32_t mask,
	const void *data, int data_type, struct inode *dir,
	const struct qstr *file_name, uint32_t cookie,
	struct fsnotify_iter_info *iter_info)
{
	struct fsnotify_mark *fs_mark;
	struct nexus_mark *mark;
	struct inode *inode = NULL;
	/* Live event dentry/mnt used to pin child vrefs (see nm_child_vref_mint).
	 * ev_dentry is valid for the duration of this callback even on
	 * MOVED_FROM/DELETE; ev_mnt is only available from a PATH event. */
	struct dentry *ev_dentry = NULL;
	struct vfsmount *ev_mnt = NULL;
	const char *name;
	/* NULL on kernels without kernel patch 0001. */
	const char *xattr_name = NULL;
	u32 xattr_op = 0;
	dev_t device;
	ino_t ino;

	unsigned long flags;
	int type;
	int64_t sentinel;

	struct listener_snapshot *snap = NULL;
	int snap_count = 0, i;

#if NEXUS_NM_DEBUG
	atomic_inc(&stat_events);
#endif

	if (data_type == FSNOTIFY_EVENT_XATTR) {
		const struct fsnotify_xattr_event *xi = data;

		if (xi && xi->inode) {
			inode = xi->inode;
			xattr_name = xi->name;
			xattr_op = xi->op;
		}
	} else if (data) {
		const struct path *path = fsnotify_data_path(data, data_type);

		inode = fsnotify_data_inode(data, data_type);
		ev_dentry = fsnotify_data_dentry(data, data_type);
		if (path)
			ev_mnt = path->mnt;
	}

	if (!inode) {
		nm_dbg_event("nexus_handle_event: no inode, mask=0x%x\n", mask);
		return 0;
	}

	if (file_name)
		name = file_name->name;
	else
		name = "";

	device = inode->i_sb->s_dev;
	ino = inode->i_ino;


	nm_dbg_event("nexus_handle_event: mask=%s dev=%u ino=%lu dir_ino=%lu "
		"name='%s' cookie=%u\n",
		fsn_mask_str(mask), (unsigned)device, (unsigned long)ino,
		(unsigned long)(dir ? dir->i_ino : ino), name, cookie);


	sentinel = (int64_t)nexus_volume_sentinel_dev();

	if (!mask)
		return 0;

	/* Live queries run on the dispatch worker, this callback is atomic. */
	if (!nm_sb_watched(inode->i_sb)) {
		u32 qop = nm_query_opcode(mask, xattr_name);

		if (qop)
			nm_queue_query_event(qop, device, ev_dentry, inode,
				(xattr_name && xattr_name[0])
					? nexus_xattr_userspace_name(xattr_name)
					: (name && name[0] ? name : NULL),
				mask & (FS_DELETE | FS_MOVED_FROM));
	}

	if (mask & FS_RENAME) {
		if (ev_dentry)
			nm_handle_rename(group, ev_dentry, dir, name, iter_info);
		return 0;
	}

	bool parent_in_iter = false;
	bool old_mark_in_iter = false;

	struct dentry *parent_dentry = nm_parent_dentry_for_check(dir,
		ev_dentry);
	struct dentry *node_dentry = ev_dentry ? dget(ev_dentry)
		: (inode ? d_find_any_alias(inode) : NULL);
	struct dentry *move_old_parent = NULL;
	struct nexus_mark *move_old_mark = NULL;
	int32_t move_from_dir_vref_id = -1;
	int32_t move_to_dir_vref_id = -1;
	int32_t move_child_vref_id = -1;
	char move_old_name[NAME_MAX + 1] = "";
	/* {port, token} pairs already given the move by a destination mark;
	 * the source fan-out skips them. */
	struct { port_id port; uint32_t token; } moved_served[32];
	int moved_served_n = 0;
	if (mask & FS_MOVED_TO) {
		struct pending_move *pm;
		unsigned long mflags;
		spin_lock_irqsave(&move_lock, mflags);
		pm = find_pending_move(cookie);
		if (pm) {
			move_from_dir_vref_id = pm->old_dir_vref_id;
			pm->old_dir_vref_id = -1;
			strscpy(move_old_name, pm->old_name, sizeof(move_old_name));
			move_old_mark = pm->old_mark;
			pm->old_mark = NULL;
			move_old_parent = pm->old_parent;
			pm->old_parent = NULL;
			list_del(&pm->list);
			nm_pending_move_free(pm);
		}
		spin_unlock_irqrestore(&move_lock, mflags);
	}

	/* The child's own mark, for B_WATCH_CHILDREN dedup and for the stat
	 * diff it computes; it is iterated before the parent mark. */
	struct nexus_mark *own_mark = NULL;
	bool own_have = false, own_send = false, own_cw = false;
	uint32_t own_fields = 0;

	for (type = 0; type < FSNOTIFY_ITER_TYPE_COUNT; type++) {
		fs_mark = iter_info->marks[type];
		if (fs_mark && fs_mark->group == group) {
			mark = get_nexus_mark(fs_mark);
			if (mark->iptr == inode)
				own_mark = mark;
		}
	}

	for (type = 0; type < FSNOTIFY_ITER_TYPE_COUNT; type++) {
		int32_t node_vref_id = -1;
		int32_t dir_vref_id  = -1;
		bool dir_vref_tried = false;
		/* The removed child's vref, taken once per mark and shared by
		 * its listeners; see the FS_DELETE branch below. */
		int32_t del_child_vref_id = -1;
		bool del_child_taken = false;
		/* Vref of an unwatched move destination, one per mark. */
		int32_t mv_dest_vref_id = -1;
		bool mv_dest_tried = false;
		struct nm_new_name *mv_new = NULL;
		/* dget'd by nm_move_unwatched_dest, dput below. */
		struct dentry *mv_dest_parent = NULL;

		fs_mark = iter_info->marks[type];
		if (!fs_mark)
			continue;
		if (fs_mark->group != group)
			continue;

		mark = get_nexus_mark(fs_mark);
		node_vref_id = mark->vref_id;
		/* Child events carry the watched mark's volume. */
		device = nm_wire_dev(mark->vol_dev);

		bool mark_is_dir = dir && mark->iptr == dir;

		/* Stat-class event on a child, seen through its directory. */
		bool child_ev = mark_is_dir && name[0]
			&& mark->iptr != inode
			&& (mask & (FS_MODIFY | FS_ATTRIB | FS_CLOSE_WRITE));
		int32_t child_vref = -1;
		bool child_vref_tried = false;

		if (mark_is_dir)
			parent_in_iter = true;
		if (move_old_mark && fs_mark == &move_old_mark->fs_mark)
			old_mark_in_iter = true;

		nm_dbg_lock("nexus_handle_event: acquiring mark->lock\n");

		snap_count = 0;
		snap = NULL;
		spin_lock_irqsave(&mark->lock, flags);
		struct nexus_listener *l;
		list_for_each_entry(l, &mark->listeners, list)
			snap_count++;

		if (snap_count == 0) {
			spin_unlock_irqrestore(&mark->lock, flags);
			continue;
		}

		snap = kmalloc_array(snap_count, sizeof(*snap), GFP_ATOMIC);
		if (!snap) {
			spin_unlock_irqrestore(&mark->lock, flags);
			nm_err("failed to allocate listener snapshot\n");
			continue;
		}

		i = 0;
		l = NULL;
		list_for_each_entry(l, &mark->listeners, list) {
			listener_snap_copy(&snap[i], l);
			i++;
		}
		/* Write-dirty tracking: FS_MODIFY sets it, FS_CLOSE_WRITE emits
		 * STAT_CHANGED only if set, then clears it. Linux fires
		 * FS_CLOSE_WRITE on every writable close, so a bare attr access
		 * would otherwise cause a self-talk STAT notification. */
		bool close_write_emit = false;
		bool rename_served = false;
		if ((mask & FS_MOVED_TO) && mark->rename_ino == ino) {
			mark->rename_ino = 0;
			rename_served = true;
		}
		if ((mask & FS_MODIFY) && !child_ev)
			mark->write_dirty = true;
		if ((mask & FS_CLOSE_WRITE) && !child_ev && mark->write_dirty) {
			mark->write_dirty = false;
			close_write_emit = true;
		}

		spin_unlock_irqrestore(&mark->lock, flags);
		snap_count = i;

		/* FS_ATTRIB on the watched inode: diff its stat against the
		 * mark snapshot. The inode lock is taken before mark->lock,
		 * never under it; without it the fixed mask stays. */
		bool stat_send = inode->i_nlink != 0;
		uint32_t stat_fields = B_STAT_MODE | B_STAT_UID | B_STAT_GID |
			B_STAT_CHANGE_TIME;
		if ((mask & FS_ATTRIB) && mark->iptr == inode) {
			struct nm_stat_snap cur;
			bool have = false, unlock = false;

			if (inode_is_locked(inode))
				have = true;
			else if (inode_trylock_shared(inode))
				have = unlock = true;
			if (have) {
				nm_stat_read(inode, &cur);
				if (unlock)
					inode_unlock_shared(inode);

				spin_lock_irqsave(&mark->lock, flags);
				if (mark->snap.valid) {
					uint32_t f = 0;

					if (cur.mode != mark->snap.mode)
						f |= B_STAT_MODE;
					if (!uid_eq(cur.uid, mark->snap.uid))
						f |= B_STAT_UID;
					if (!gid_eq(cur.gid, mark->snap.gid))
						f |= B_STAT_GID;
					if (cur.size != mark->snap.size)
						f |= B_STAT_SIZE;
					if (!timespec64_equal(&cur.atime,
							&mark->snap.atime))
						f |= B_STAT_ACCESS_TIME;
					if (!timespec64_equal(&cur.mtime,
							&mark->snap.mtime))
						f |= B_STAT_MODIFICATION_TIME;
					/* Only a link-count change is no stat change;
					 * other FS_ATTRIB is reported even if the
					 * stat looks identical (coarse timestamps). */
					if (f || cur.nlink == mark->snap.nlink)
						f |= B_STAT_CHANGE_TIME;
					stat_fields = f;
					stat_send = f != 0;
				}
				mark->snap = cur;
				mark->snap.valid = true;
				spin_unlock_irqrestore(&mark->lock, flags);
			}
		}
		if (mark == own_mark) {
			own_have = (mask & FS_ATTRIB) != 0;
			own_send = stat_send;
			own_fields = stat_fields;
			own_cw = close_write_emit;
		}

		/* A rename over a watched file reports the replaced node
		 * removed; its own FS_DELETE_SELF never comes while the watch
		 * pins it. */
		if ((mask & FS_MOVED_TO) && mark_is_dir && name && name[0]) {
			const struct inode *viptr = NULL;
			int32_t victim = nm_mark_take_child_vref_if_other(mark,
				name, inode, &viptr);
			struct inode *target = nm_rename_target(data, data_type);

			/* Unknown to the mark, pin its unhashed dentry. */
			if (victim < 0 && target && target != inode) {
				struct dentry *alias = d_find_any_alias(target);

				if (alias) {
					victim = nm_child_vref_mint(mark, alias,
						NULL, target, name);
					dput(alias);
				}
				if (victim >= 0)
					viptr = target;
			}

			if (victim >= 0) {
				if (!dir_vref_tried && dir) {
					dir_vref_id = nm_dir_vref_for_event(mark, dir);
					dir_vref_tried = true;
				}
				for (i = 0; i < snap_count; i++) {
					char buf[KMSG_BUFFER_SIZE];
					struct kmsg_builder msg;

					if (snap[i].is_tagalong) {
						if (snap[i].tagalong_iptr != viptr)
							continue;
					} else if (!(snap[i].flags & (B_WATCH_DIRECTORY
							| B_WATCH_CHILDREN)))
						continue;

					kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
					kmsg_add_int32(&msg, "opcode", B_ENTRY_REMOVED);
					kmsg_add_uint64(&msg, "device", (uint64_t)device);
					if (dir_vref_id >= 0)
						kmsg_add_entryref(&msg, "virtual:directory",
							sentinel, (int64_t)dir_vref_id, name);
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)victim);
					kmsg_add_string(&msg, "name", name);
					queue_notification_checked(&msg, snap[i].port,
						snap[i].token, snap[i].cred, snap[i].idmap,
						NM_CHK_DIR_READ, parent_dentry, NULL);
					if (snap[i].is_tagalong)
						nm_mark_unlink_reported(viptr);
				}
				nexus_vref_drop_kernel_ref(victim);
			}
		}

		for (i = 0; i < snap_count; i++) {
			port_id port = snap[i].port;
			uint32_t token = snap[i].token;
			uint32_t lflags = snap[i].flags;

			/* Tagalong listeners live on a parent dir mark to
			 * route MOVED_FROM/TO/DELETE for a specific child to
			 * the child-watcher's port. Skip events for any other
			 * child in the same dir. */
			if (snap[i].is_tagalong) {
				if (!inode
				    || snap[i].tagalong_iptr != inode)
					continue;
			}

			nm_dbg_event("  processing listener port=%d flags=0x%x\n",
				port, lflags);

			if ((mask & FS_CREATE) && (lflags & (B_WATCH_DIRECTORY | B_WATCH_CHILDREN))) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t child_vref_id;

				if (!dir_vref_tried && dir) {
					dir_vref_id = nm_dir_vref_for_event(mark, dir);
					dir_vref_tried = true;
					if (dir_vref_id < 0)
						nm_dbg("handle_event CREATE: "
							"parent vref unavailable, "
							"virtual:directory omitted\n");
				}

				child_vref_id = nm_mark_get_or_mint_child_vref(mark,
					ev_dentry, ev_mnt, inode, name);
				/* A client drops a message without its ids. */
				if (child_vref_id < 0
					|| (dir && dir_vref_id < 0)) {
					nm_record_lost(port, token);
					continue;
				}

				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_ENTRY_CREATED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);

				if (dir_vref_id >= 0)
					kmsg_add_entryref(&msg, "virtual:directory",
						sentinel, (int64_t)dir_vref_id, name);

				if (child_vref_id >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)child_vref_id);
				if (name && name[0])
					kmsg_add_string(&msg, "name", name);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_DIR_READ, parent_dentry, NULL);
			}

			/* FS_DELETE_SELF only comes at eviction, so tell a
			 * tag-along watcher of the file now. */
			if ((mask & FS_DELETE) && (snap[i].is_tagalong
			    || (lflags & (B_WATCH_DIRECTORY | B_WATCH_CHILDREN)))) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t child_vref_id;

				if (!dir_vref_tried && dir) {
					dir_vref_id = nm_dir_vref_for_event(mark, dir);
					dir_vref_tried = true;
					if (dir_vref_id < 0)
						nm_dbg("handle_event DELETE: "
							"parent vref unavailable, "
							"virtual:directory omitted\n");
				}

				/* Taken per listener, every message needs the id:
				 * BPathMonitor drops a removal lacking "virtual:node". */
				if (!del_child_taken) {
					del_child_vref_id =
						nm_mark_take_or_mint_child_vref(mark,
							ev_dentry, ev_mnt, inode, name);
					del_child_taken = true;
				}
				child_vref_id = del_child_vref_id;
				if (child_vref_id < 0
					|| (dir && dir_vref_id < 0)) {
					nm_record_lost(port, token);
					if (snap[i].is_tagalong)
						nm_mark_unlink_reported(
							snap[i].tagalong_iptr);
					continue;
				}

				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_ENTRY_REMOVED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);
				if (dir_vref_id >= 0)
					kmsg_add_entryref(&msg, "virtual:directory",
						sentinel, (int64_t)dir_vref_id, name);
				if (child_vref_id >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)child_vref_id);
				if (name && name[0])
					kmsg_add_string(&msg, "name", name);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_DIR_READ, parent_dentry, NULL);
				if (snap[i].is_tagalong)
					nm_mark_unlink_reported(
						snap[i].tagalong_iptr);
			}

			/* Only the directory's mark has the right from/to dirs. */
			if ((mask & FS_MOVED_FROM) && mark_is_dir
				&& (lflags & (B_WATCH_NAME | B_WATCH_DIRECTORY | B_WATCH_CHILDREN))) {
				struct pending_move *pm;
				unsigned long mflags;
				int32_t old_dir_vref = -1;
				int32_t move_child_vref;
				bool armed = false;
				LIST_HEAD(expired);
				/* nm_dir_vref_for_event returns mark->vref_id, not a
				 * new ref, so it is not dropped here. */
				if (dir)
					old_dir_vref = nm_dir_vref_for_event(mark, dir);

				/* Mint the child vref *before* taking move_lock:
				 * minting allocates and may sleep, and the mark
				 * owns the resulting ref (pending_move only
				 * references it by id). */
				move_child_vref = nm_mark_get_or_mint_child_vref(
					mark, ev_dentry, ev_mnt, inode, name);

				if (!mv_dest_tried) {
					mv_dest_tried = true;
					mv_new = kmalloc(sizeof(*mv_new),
						GFP_KERNEL);
					if (mv_new) {
						mv_dest_vref_id =
							nm_move_unwatched_dest(
								mark, ev_dentry,
								ev_mnt, inode,
								mv_new,
								&mv_dest_parent);
						if (mv_dest_vref_id < 0) {
							kfree(mv_new);
							mv_new = NULL;
						}
					}
				}
				if (mv_dest_vref_id >= 0) {
					nm_queue_move_out(device, old_dir_vref,
						name, mv_dest_vref_id,
						mv_new->name, move_child_vref,
						port, token, snap[i].cred,
						snap[i].idmap, parent_dentry,
						mv_dest_parent, true);
					continue;
				}

				spin_lock_irqsave(&move_lock, mflags);
				cleanup_expired_moves(&expired);

				if (cookie && !find_pending_move(cookie)) {
					pm = kmalloc(sizeof(*pm), GFP_ATOMIC);
					if (pm) {
						pm->cookie = cookie;
						pm->old_dir_vref_id = old_dir_vref;
						pm->child_vref_id = move_child_vref;
						pm->old_mark = mark;
						pm->old_parent = parent_dentry
							? dget(parent_dentry)
							: NULL;
						pm->old_device = device;
						pm->child_iptr = inode;
						refcount_inc(&mark->fs_mark.refcnt);
						pm->expires = jiffies +
							msecs_to_jiffies(MOVE_TIMEOUT_MS);
						strscpy(pm->old_name, name,
							sizeof(pm->old_name));
						list_add(&pm->list, &pending_moves);
						armed = true;
					}
				}
				spin_unlock_irqrestore(&move_lock, mflags);
				flush_expired_moves(&expired);

				if (armed)
					schedule_delayed_work(
						&pending_move_flush_work,
						msecs_to_jiffies(MOVE_TIMEOUT_MS)
							+ 1);
			}

			if ((mask & FS_MOVED_TO) && mark_is_dir && !rename_served
				&& (lflags & (B_WATCH_NAME | B_WATCH_DIRECTORY | B_WATCH_CHILDREN))) {
				int32_t to_dir_vref_id  = -1;
				int32_t from_dir_vref_id = move_from_dir_vref_id;
				int32_t child_vref_id;
				const char *old_name = move_old_name;

				if (!dir_vref_tried && dir) {
					dir_vref_id = nm_dir_vref_for_event(mark, dir);
					dir_vref_tried = true;
				}
				to_dir_vref_id = dir_vref_id;

				child_vref_id = nm_mark_get_or_mint_child_vref(mark,
					ev_dentry, ev_mnt, inode, name);
				if (move_to_dir_vref_id < 0)
					move_to_dir_vref_id = to_dir_vref_id;
				if (move_child_vref_id < 0)
					move_child_vref_id = child_vref_id;
				if (moved_served_n < ARRAY_SIZE(moved_served)) {
					moved_served[moved_served_n].port = port;
					moved_served[moved_served_n].token = token;
					moved_served_n++;
				}

				if (child_vref_id < 0 || to_dir_vref_id < 0)
					nm_record_lost(port, token);
				else
					nm_queue_moved_to(device,
						from_dir_vref_id, old_name,
						to_dir_vref_id, name,
						child_vref_id, port, token,
						snap[i].cred, snap[i].idmap,
						parent_dentry, move_old_parent);
			}

			/* Legacy drivers emit B_STAT_CHANGED on write only
			 * periodically and with B_STAT_INTERIM_UPDATE, the final
			 * size/mtime comes on close. FS_MODIFY fires per write, so it
			 * is gated on B_WATCH_INTERIM_STAT, or listeners that did not
			 * opt in (Tracker) get a flood and a feedback loop when the
			 * writer also listens on the node. FS_CLOSE_WRITE below is the
			 * "writer done" delivery. */
			/* B_WATCH_CHILDREN: a child's stat change, same fields
			 * and interim rules as its own watch; skipped when this
			 * (port, token) also watches the child itself. */
			if (child_ev && !snap[i].is_tagalong
			    && (lflags & B_WATCH_CHILDREN)
			    && (lflags & B_WATCH_STAT)) {
				uint32_t cf = 0, need = B_WATCH_STAT;

				if (mask & FS_MODIFY) {
					if (lflags & B_WATCH_INTERIM_STAT) {
						cf = B_STAT_SIZE
							| B_STAT_MODIFICATION_TIME
							| B_STAT_INTERIM_UPDATE;
						need |= B_WATCH_INTERIM_STAT;
					}
				} else if (mask & FS_ATTRIB) {
					if (own_have ? own_send
					    : inode->i_nlink != 0)
						cf = own_have ? own_fields
							: stat_fields;
				} else if (mask & FS_CLOSE_WRITE) {
					if (!own_mark || own_cw)
						cf = B_STAT_SIZE
							| B_STAT_MODIFICATION_TIME;
				}
				if (cf && !nm_mark_has_listener(own_mark, port,
						token, need)) {
					if (!child_vref_tried) {
						child_vref = nm_node_vref_for_event(
							mark, ev_dentry, ev_mnt,
							inode, name);
						child_vref_tried = true;
					}
					if (child_vref >= 0)
						nm_queue_child_stat(&snap[i],
							device, child_vref, cf,
							parent_dentry);
				}
			}

			if (!child_ev && (mask & FS_MODIFY) && (lflags & B_WATCH_STAT)
			    && (lflags & B_WATCH_INTERIM_STAT)) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t target_vref =
					nm_node_vref_for_event(mark, ev_dentry,
						ev_mnt, inode, name);
				uint32_t fields =
					B_STAT_SIZE | B_STAT_MODIFICATION_TIME
					| B_STAT_INTERIM_UPDATE;
				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_STAT_CHANGED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);
				if (target_vref >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)target_vref);
				kmsg_add_int32(&msg, "fields", (int32_t)fields);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_REACHABLE, NULL, node_dentry);
			}

			/* FS_ATTRIB covers chmod/chown/utime and setxattr. All change
			 * ctime, so B_STAT_CHANGED is right for each, at worst slightly
			 * redundant next to B_ATTR_CHANGED. It does not loop because
			 * handlers re-stat without raising an event. */
			/* Unlink's nlink drop is not a stat change. */
			if (!child_ev && (mask & FS_ATTRIB) && (lflags & B_WATCH_STAT)
			    && stat_send) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t target_vref =
					nm_node_vref_for_event(mark, ev_dentry,
						ev_mnt, inode, name);
				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_STAT_CHANGED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);
				if (target_vref >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)target_vref);
				kmsg_add_int32(&msg, "fields",
					(int32_t)stat_fields);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_REACHABLE, NULL, node_dentry);
			}

			/* Foreign FS_ATTRIB writers only: the payload names the attribute.
			 * SET is B_ATTR_CAUSE_CHANGED (existence is unknowable), REMOVE is
			 * REMOVED. */
			if ((mask & FS_ATTRIB) && (lflags & B_WATCH_ATTR)
			    && xattr_name && xattr_name[0]
			    && !*this_cpu_ptr(&nexus_nm_ioctl_notify_depth)) {
				char abuf[KMSG_BUFFER_SIZE];
				struct kmsg_builder amsg;

				kmsg_init(&amsg, abuf, sizeof(abuf),
					B_NODE_MONITOR);
				kmsg_add_int32(&amsg, "opcode", B_ATTR_CHANGED);
				kmsg_add_uint64(&amsg, "device",
					(uint64_t)device);
				kmsg_add_noderef(&amsg, "virtual:node",
					sentinel, (int64_t)node_vref_id);
				if (dir_vref_id >= 0)
					kmsg_add_entryref(&amsg,
						"virtual:directory", sentinel,
						(int64_t)dir_vref_id, "");
				kmsg_add_string(&amsg, "attr",
					nexus_xattr_userspace_name(xattr_name));
				kmsg_add_int32(&amsg, "cause",
					(xattr_op == FSNOTIFY_XATTR_REMOVE)
						? B_ATTR_CAUSE_REMOVED
						: B_ATTR_CAUSE_CHANGED);
				queue_notification_checked(&amsg, port, token,
					snap[i].cred, snap[i].idmap,
					NM_CHK_REACHABLE, NULL, node_dentry);
			}

			// FS_CLOSE_WRITE -> B_STAT_CHANGED. Linux fires it once when a
			// writer closes, matching the final size+mtime update. FS_MODIFY
			// covers per-write churn.
			if (!child_ev && (mask & FS_CLOSE_WRITE) && close_write_emit
			    && (lflags & B_WATCH_STAT)) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t target_vref =
					nm_node_vref_for_event(mark, ev_dentry,
						ev_mnt, inode, name);
				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_STAT_CHANGED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);
				if (target_vref >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)target_vref);
				kmsg_add_int32(&msg, "fields",
					B_STAT_SIZE | B_STAT_MODIFICATION_TIME);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_REACHABLE, NULL, node_dentry);
			}

			// FS_MOVE_SELF -> B_ENTRY_MOVED for the watched node itself.
			// fsnotify gives no from-name here, so emit it degraded with
			// the post-move location and no from-info. Receivers
			// re-resolve from there.
			if ((mask & FS_MOVE_SELF) && (lflags & B_WATCH_NAME)
			    && !snap[i].tagalong_armed) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t to_dir_vref_id = -1;
				int32_t target_vref =
					nm_node_vref_for_event(mark, ev_dentry,
						ev_mnt, inode, name);

				if (!dir_vref_tried && dir) {
					dir_vref_id = nm_dir_vref_for_event(mark, dir);
					dir_vref_tried = true;
				}
				to_dir_vref_id = dir_vref_id;

				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_ENTRY_MOVED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);
				kmsg_add_int64(&msg, "node device", (int64_t)device);
				if (to_dir_vref_id >= 0)
					kmsg_add_entryref(&msg, "virtual:to directory",
						sentinel, (int64_t)to_dir_vref_id, name);
				if (target_vref >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)target_vref);
				if (name && name[0])
					kmsg_add_string(&msg, "name", name);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_REACHABLE, NULL, node_dentry);
			}

			if ((mask & FS_MOVE_SELF) && (lflags & B_WATCH_NAME)
			    && snap[i].tagalong_armed)
				nm_tagalong_rehome_queue(mark, inode, ev_dentry,
					ev_mnt, snap[i].port, snap[i].token, snap[i].cred,
					snap[i].idmap);

			// FS_DELETE_SELF -> B_ENTRY_REMOVED for the watched node
			// itself, for B_WATCH_NAME receivers on a file.
			if ((mask & FS_DELETE_SELF) && (lflags & B_WATCH_NAME)
			    && (S_ISDIR(inode->i_mode)
				|| !READ_ONCE(mark->unlink_reported))) {
				char buf[KMSG_BUFFER_SIZE];
				struct kmsg_builder msg;
				int32_t target_vref =
					nm_node_vref_for_event(mark, ev_dentry,
						ev_mnt, inode, name);

				if (!dir_vref_tried && dir) {
					dir_vref_id = nm_dir_vref_for_event(mark, dir);
					dir_vref_tried = true;
				}

				kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
				kmsg_add_int32(&msg, "opcode", B_ENTRY_REMOVED);
				kmsg_add_uint64(&msg, "device", (uint64_t)device);
				if (dir_vref_id >= 0)
					kmsg_add_entryref(&msg, "virtual:directory",
						sentinel, (int64_t)dir_vref_id,
						name ? name : "");
				if (target_vref >= 0)
					kmsg_add_noderef(&msg, "virtual:node",
						sentinel, (int64_t)target_vref);
				if (name && name[0])
					kmsg_add_string(&msg, "name", name);
				queue_notification_checked(&msg, port, token,
				snap[i].cred, snap[i].idmap, NM_CHK_REACHABLE, NULL, node_dentry);
			}
		}

		/* Every message carrying it took its own reference in
		 * queue_notification() by now, so the cache's can go. */
		if (del_child_taken && del_child_vref_id >= 0)
			nexus_vref_drop_kernel_ref(del_child_vref_id);
		if (mv_dest_vref_id >= 0)
			nexus_vref_drop_kernel_ref(mv_dest_vref_id);
		/* The file left this name; its entry follows the file. */
		if ((mask & FS_MOVED_FROM) && mark_is_dir && mv_new)
			nm_mark_evict_child_vref(mark, name);
		if (mv_dest_parent)
			dput(mv_dest_parent);
		kfree(mv_new);

		listener_snaps_free(snap, snap_count);
		snap = NULL;
	}

	if (dir && !parent_in_iter) {
		struct nexus_mark *parent_mark;
		uint32_t phash = hash_iptr(dir);
		struct nexus_mark *pm_iter;
		unsigned long hlflags;

		parent_mark = NULL;
		spin_lock_irqsave(&marks_hash_lock, hlflags);
		hlist_for_each_entry(pm_iter, &marks_hash[phash], hash_node) {
			if (pm_iter->iptr == dir) {
				if (!refcount_inc_not_zero(&pm_iter->fs_mark.refcnt))
					continue;
				parent_mark = pm_iter;
				break;
			}
		}
		spin_unlock_irqrestore(&marks_hash_lock, hlflags);

		if (parent_mark) {
			struct listener_snapshot *psnap = NULL;
			int psnap_count = 0, pi;
			struct nexus_listener *l;
			/* Same one-take-per-mark rule as the main loop above. */
			int32_t pdel_child_vref_id = -1;
			bool pdel_child_taken = false;

			spin_lock_irqsave(&parent_mark->lock, hlflags);
			list_for_each_entry(l,
				&parent_mark->listeners, list)
				psnap_count++;

			if (psnap_count > 0) {
				psnap = kmalloc_array(psnap_count,
					sizeof(*psnap), GFP_ATOMIC);
				if (psnap) {
					struct nexus_listener *l;
					pi = 0;
					list_for_each_entry(l,
						&parent_mark->listeners,
						list) {
						listener_snap_copy(&psnap[pi], l);
						pi++;
					}
					psnap_count = pi;
				}
			}
			spin_unlock_irqrestore(&parent_mark->lock, hlflags);

			for (pi = 0; psnap && pi < psnap_count; pi++) {
				uint32_t pflags = psnap[pi].flags;

				if (psnap[pi].is_tagalong) {
					if (!inode
					    || psnap[pi].tagalong_iptr != inode)
						continue;
				} else if (!(pflags & B_WATCH_CHILDREN)) {
					continue;
				}

				if (mask & FS_CREATE) {
					char buf2[KMSG_BUFFER_SIZE];
					struct kmsg_builder msg2;
					int32_t pdvref = -1;
					int32_t cvref;

					pdvref = nm_dir_vref_for_event(parent_mark, dir);
					cvref = nm_mark_get_or_mint_child_vref(
						parent_mark, ev_dentry, ev_mnt,
						inode, name);
					kmsg_init(&msg2, buf2,
						sizeof(buf2), B_NODE_MONITOR);
					kmsg_add_int32(&msg2, "opcode",
						B_ENTRY_CREATED);
					kmsg_add_uint64(&msg2, "device",
						(uint64_t)device);
					if (pdvref >= 0)
						kmsg_add_entryref(&msg2,
							"virtual:directory",
							sentinel,
							(int64_t)pdvref,
							name);
					if (cvref >= 0)
						kmsg_add_noderef(&msg2,
							"virtual:node",
							sentinel,
							(int64_t)cvref);
					if (name && name[0])
						kmsg_add_string(&msg2, "name",
							name);
					queue_notification_checked(
						&msg2, psnap[pi].port,
						psnap[pi].token,
						psnap[pi].cred, psnap[pi].idmap,
						NM_CHK_DIR_READ, parent_dentry, NULL);
				}

				if (mask & FS_DELETE) {
					char buf2[KMSG_BUFFER_SIZE];
					struct kmsg_builder msg2;
					int32_t pdvref = -1;
					int32_t cvref;

					pdvref = nm_dir_vref_for_event(parent_mark, dir);

					if (!pdel_child_taken) {
						pdel_child_vref_id =
							nm_mark_take_or_mint_child_vref(
								parent_mark, ev_dentry,
								ev_mnt, inode, name);
						pdel_child_taken = true;
					}
					cvref = pdel_child_vref_id;
					kmsg_init(&msg2, buf2,
						sizeof(buf2), B_NODE_MONITOR);
					kmsg_add_int32(&msg2, "opcode",
						B_ENTRY_REMOVED);
					kmsg_add_uint64(&msg2, "device",
						(uint64_t)device);
					if (pdvref >= 0)
						kmsg_add_entryref(&msg2,
							"virtual:directory",
							sentinel,
							(int64_t)pdvref,
							name);
					if (cvref >= 0)
						kmsg_add_noderef(&msg2,
							"virtual:node",
							sentinel,
							(int64_t)cvref);
					if (name && name[0])
						kmsg_add_string(&msg2, "name",
							name);
					queue_notification_checked(
						&msg2, psnap[pi].port,
						psnap[pi].token,
						psnap[pi].cred, psnap[pi].idmap,
						NM_CHK_DIR_READ, parent_dentry, NULL);
				}

				// Parent-walk MOVED_FROM -> B_ENTRY_REMOVED.
				// Receivers handle remove+create across a rename;
				// cookie-pair upgrade to B_ENTRY_MOVED is omitted.
				if (mask & FS_MOVED_FROM) {
					char buf2[KMSG_BUFFER_SIZE];
					struct kmsg_builder msg2;
					int32_t pdvref = -1;
					int32_t cvref;

					pdvref = nm_dir_vref_for_event(parent_mark, dir);
					cvref = nm_mark_lookup_child_vref_checked(parent_mark,
						name, inode);

					kmsg_init(&msg2, buf2, sizeof(buf2), B_NODE_MONITOR);
					kmsg_add_int32(&msg2, "opcode", B_ENTRY_REMOVED);
					kmsg_add_uint64(&msg2, "device", (uint64_t)device);
					if (pdvref >= 0)
						kmsg_add_entryref(&msg2, "virtual:directory", sentinel, (int64_t)pdvref, name);
					if (cvref >= 0)
						kmsg_add_noderef(&msg2, "virtual:node", sentinel, (int64_t)cvref);
					if (name && name[0])
						kmsg_add_string(&msg2, "name", name);
					queue_notification_checked(&msg2, psnap[pi].port,
						psnap[pi].token, psnap[pi].cred,
						psnap[pi].idmap, NM_CHK_DIR_READ,
						parent_dentry, NULL);
					nm_mark_evict_child_vref(parent_mark, name);
				}

				// Parent-walk MOVED_TO -> B_ENTRY_CREATED.
				if (mask & FS_MOVED_TO) {
					char buf2[KMSG_BUFFER_SIZE];
					struct kmsg_builder msg2;
					int32_t pdvref = -1;
					int32_t cvref;

					pdvref = nm_dir_vref_for_event(parent_mark, dir);
					cvref = nm_mark_get_or_mint_child_vref(parent_mark,
						ev_dentry, ev_mnt, inode, name);

					kmsg_init(&msg2, buf2, sizeof(buf2), B_NODE_MONITOR);
					kmsg_add_int32(&msg2, "opcode", B_ENTRY_CREATED);
					kmsg_add_uint64(&msg2, "device", (uint64_t)device);
					if (pdvref >= 0)
						kmsg_add_entryref(&msg2, "virtual:directory", sentinel, (int64_t)pdvref, name);
					if (cvref >= 0)
						kmsg_add_noderef(&msg2, "virtual:node", sentinel, (int64_t)cvref);
					if (name && name[0])
						kmsg_add_string(&msg2, "name", name);
					queue_notification_checked(&msg2, psnap[pi].port,
						psnap[pi].token, psnap[pi].cred,
						psnap[pi].idmap, NM_CHK_DIR_READ,
						parent_dentry, NULL);
				}

			/* Parent-walk covers create/delete/move only. Child stat
			 * changes come from the directory mark's own dispatch
			 * (child_ev); only direct children, never grandchildren. */
		}

			if (pdel_child_taken && pdel_child_vref_id >= 0)
				nexus_vref_drop_kernel_ref(pdel_child_vref_id);

			listener_snaps_free(psnap, psnap_count);
		}
		if (parent_mark)
			fsnotify_put_mark(&parent_mark->fs_mark);
	}

	/* When MOVED_TO is delivered on a watched dest mark, also fan the
	 * same full from+to B_ENTRY_MOVED out to the SOURCE mark's listeners.
	 * The source mark isn't in iter_info on this call (fsnotify_move
	 * splits the event), so we use the refcount we took in MOVED_FROM. */
	if (move_old_mark && old_mark_in_iter) {
		/* Its listeners already got the move in the loop above. */
		if (move_old_name[0])
			nm_mark_evict_child_vref(move_old_mark, move_old_name);
		fsnotify_put_mark(&move_old_mark->fs_mark);
		move_old_mark = NULL;
	}
	if (move_old_mark) {
		struct listener_snapshot *ssnap = NULL;
		int scount = 0, si, k;
		struct nexus_listener *l;
		unsigned long sflags;

		spin_lock_irqsave(&move_old_mark->lock, sflags);
		list_for_each_entry(l, &move_old_mark->listeners, list)
			scount++;
		if (scount > 0) {
			ssnap = kmalloc_array(scount, sizeof(*ssnap), GFP_ATOMIC);
			if (ssnap) {
				si = 0;
				list_for_each_entry(l,
					&move_old_mark->listeners, list) {
					listener_snap_copy(&ssnap[si], l);
					si++;
				}
				scount = si;
			} else {
				scount = 0;
			}
		}
		spin_unlock_irqrestore(&move_old_mark->lock, sflags);

		for (si = 0; ssnap && si < scount; si++) {
			uint32_t lflags2 = ssnap[si].flags;
			char buf[KMSG_BUFFER_SIZE];
			struct kmsg_builder msg;

			if (ssnap[si].is_tagalong) {
				if (!inode
				    || ssnap[si].tagalong_iptr != inode)
					continue;
			} else if (!(lflags2 & (B_WATCH_NAME | B_WATCH_DIRECTORY
						| B_WATCH_CHILDREN))) {
				continue;
			}

			for (k = 0; k < moved_served_n; k++)
				if (moved_served[k].port == ssnap[si].port
				    && moved_served[k].token == ssnap[si].token)
					break;
			if (k < moved_served_n)
				continue;

			kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
			kmsg_add_int32(&msg, "opcode", B_ENTRY_MOVED);
			kmsg_add_uint64(&msg, "device", (uint64_t)device);
			kmsg_add_int64(&msg, "node device", (int64_t)device);
			if (move_from_dir_vref_id >= 0)
				kmsg_add_entryref(&msg, "virtual:from directory",
					sentinel,
					(int64_t)move_from_dir_vref_id,
					move_old_name[0] ? move_old_name : "");
			if (move_to_dir_vref_id >= 0)
				kmsg_add_entryref(&msg, "virtual:to directory",
					sentinel,
					(int64_t)move_to_dir_vref_id,
					name ? name : "");
			if (move_child_vref_id >= 0)
				kmsg_add_noderef(&msg, "virtual:node",
					sentinel,
					(int64_t)move_child_vref_id);
			if (name && name[0])
				kmsg_add_string(&msg, "name", name);
			if (move_old_name[0])
				kmsg_add_string(&msg, "from name", move_old_name);
			queue_notification_checked(&msg, ssnap[si].port,
				ssnap[si].token, ssnap[si].cred, ssnap[si].idmap,
				NM_CHK_DIR_READ, move_old_parent, NULL);
		}
		listener_snaps_free(ssnap, scount);
		if (move_old_name[0])
			nm_mark_evict_child_vref(move_old_mark, move_old_name);
		fsnotify_put_mark(&move_old_mark->fs_mark);
		move_old_mark = NULL;
	}
	if (move_old_parent)
		dput(move_old_parent);
	if (parent_dentry)
		dput(parent_dentry);
	if (node_dentry)
		dput(node_dentry);

	send_queued_notifications();
	return 0;
}

static const struct fsnotify_ops nexus_fsn_ops = {
	.handle_event = nexus_handle_event,
	.freeing_mark = nexus_freeing_mark,
	.free_mark = nexus_mark_free,
};

static struct nexus_mark *find_or_create_mark(struct inode *inode,
	uint32_t initial_mask)
{
	struct nexus_mark *mark;
	int ret;

	nm_dbg("find_or_create_mark: inode=%lu\n", (unsigned long)inode->i_ino);

	mutex_lock(&find_or_create_mutex);

	/* Use our own marks_hash instead of fsnotify's find_mark, whose args
	 * shift across kernel versions and which silently misses on 6.12,
	 * leaking a fresh mark per call. */
	struct nexus_mark *existing;
	uint32_t h = hash_iptr(inode);
	unsigned long hflags;

	spin_lock_irqsave(&marks_hash_lock, hflags);
	hlist_for_each_entry(existing, &marks_hash[h], hash_node) {
		if (existing->iptr == inode) {
			/* nexus_mark_free calls hlist_del_init late, so a mark
			 * can be in the hash with refcnt == 0. Skip corpses. */
			if (!refcount_inc_not_zero(&existing->fs_mark.refcnt))
				continue;
			spin_unlock_irqrestore(&marks_hash_lock, hflags);
			existing->fs_mark.mask |= initial_mask;
			nm_dbg("find_or_create_mark: found existing mark "
				"(hash) ino=%lu\n",
				(unsigned long)inode->i_ino);
			mutex_unlock(&find_or_create_mutex);
			return existing;
		}
	}
	spin_unlock_irqrestore(&marks_hash_lock, hflags);

	mark = kzalloc(sizeof(*mark), GFP_KERNEL);
	if (!mark) {
		nm_err("find_or_create_mark: failed to allocate mark\n");
		mutex_unlock(&find_or_create_mutex);
		return ERR_PTR(-ENOMEM);
	}

	fsnotify_init_mark(&mark->fs_mark, nexus_fsn_group);
	/* Opt in to the FSNOTIFY_EVENT_XATTR payload (inert without it). */
	mark->fs_mark.flags |= FSNOTIFY_MARK_FLAG_WANT_XATTR;
	INIT_LIST_HEAD(&mark->listeners);
	spin_lock_init(&mark->lock);

	mark->device = inode->i_sb->s_dev;
	mark->vol_dev = nexus_inode_vol_dev(inode);
	mark->sb = inode->i_sb;
	mark->inode = inode->i_ino;
	mark->iptr = inode;
	mark->is_dir = S_ISDIR(inode->i_mode);
	mark->vref_id = -1;
	mark->node_path = NULL;
	mark->mnt = NULL;

	nm_dbg("creating mark dev=%u ino=%lu is_dir=%d mask=0x%x\n",
		(unsigned)mark->device, (unsigned long)mark->inode, mark->is_dir,
		initial_mask);

	// Seed the connector mask with every fsnotify bit a listener might widen
	// to. fsnotify_recalc_mask isn't exported, so a later mask update would
	// not reach the connector's routing cache. Per-listener flag filtering
	// still runs in the dispatch loop.
	if (mark->is_dir)
		mark->fs_mark.mask = initial_mask
			| FS_CREATE | FS_DELETE
			| FS_MOVED_FROM | FS_MOVED_TO | FS_RENAME
			| FS_MOVE_SELF | FS_DELETE_SELF
			| FS_MODIFY | FS_ATTRIB | FS_CLOSE_WRITE
			| FS_EVENT_ON_CHILD;
	else
		mark->fs_mark.mask = initial_mask
			| FS_MODIFY | FS_ATTRIB | FS_CLOSE_WRITE
			| FS_MOVE_SELF | FS_DELETE_SELF;

	ret = fsnotify_add_inode_mark(&mark->fs_mark, inode, 0);
	if (ret == -EEXIST) {
		// Another path attached a mark for our group between our find_mark
		// and add. Find the winner via the hash and return it.
		kfree(mark);
		struct nexus_mark *winner;
		spin_lock_irqsave(&marks_hash_lock, hflags);
		hlist_for_each_entry(winner, &marks_hash[h], hash_node) {
			if (winner->iptr == inode) {
				if (!refcount_inc_not_zero(&winner->fs_mark.refcnt))
					continue;
				spin_unlock_irqrestore(&marks_hash_lock, hflags);
				winner->fs_mark.mask |= initial_mask;
				mutex_unlock(&find_or_create_mutex);
				return winner;
			}
		}
		spin_unlock_irqrestore(&marks_hash_lock, hflags);
		mutex_unlock(&find_or_create_mutex);
		return ERR_PTR(-EEXIST);
	}
	if (ret) {
		nm_err("find_or_create_mark: fsnotify_add_inode_mark failed: %d\n", ret);
		kfree(mark);
		mutex_unlock(&find_or_create_mutex);
		return ERR_PTR(ret);
	}

	unsigned long flags;
	uint32_t hash = hash_iptr(mark->iptr);
	spin_lock_irqsave(&marks_hash_lock, flags);
	hlist_add_head(&mark->hash_node, &marks_hash[hash]);
	spin_unlock_irqrestore(&marks_hash_lock, flags);

	mutex_unlock(&find_or_create_mutex);
	return mark;
}

static uint32_t flags_to_fsnotify_mask(uint32_t flags)
{
	uint32_t mask = 0;

	if (flags & B_WATCH_NAME)
		mask |= FS_MOVED_FROM | FS_MOVED_TO | FS_MOVE_SELF
			| FS_DELETE_SELF;
	if (flags & B_WATCH_STAT)
		mask |= FS_MODIFY | FS_ATTRIB | FS_CLOSE_WRITE;
	if (flags & B_WATCH_ATTR)
		mask |= FS_ATTRIB;
	if (flags & (B_WATCH_DIRECTORY | B_WATCH_CHILDREN))
		mask |= FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO;
	if (flags & B_WATCH_CHILDREN)
		mask |= FS_EVENT_ON_CHILD;

	nm_dbg("flags_to_fsnotify_mask: B_WATCH=0x%x -> fsnotify=0x%x\n",
		flags, mask);
	return mask;
}


// Whitelist of B_WATCH_* bits accepted from userspace.
#define NEXUS_NM_VALID_WATCH_FLAGS \
	(B_WATCH_NAME | B_WATCH_STAT | B_WATCH_ATTR | B_WATCH_DIRECTORY \
	 | B_WATCH_CHILDREN | B_WATCH_MOUNT | B_WATCH_INTERIM_STAT)

/* Install (or find) a tag-along listener for node `inode` (dentry
 * `fdent`) on its parent directory's mark. Returns 0 installed, 1 already
 * covered, <0 when none could be installed (degraded emit stays). */
static int nm_tagalong_install(struct vfsmount *mnt, struct dentry *fdent,
	struct inode *inode, port_id port, uint32_t token,
	const struct cred *cred, struct mnt_idmap *idmap)
{
	struct dentry *pdent = dget_parent(fdent);
	struct inode *pinode = pdent ? d_inode(pdent) : NULL;
	struct nexus_mark *pmark;
	struct nexus_listener *existing = NULL, *l, *tagalong = NULL;
	unsigned long flags;
	int ret = -ENOENT;

	if (!pinode || pinode == inode) {
		dput(pdent);
		return ret;
	}

	pmark = find_or_create_mark(pinode,
		FS_MOVED_FROM | FS_MOVED_TO | FS_DELETE | FS_CREATE);
	if (IS_ERR(pmark)) {
		dput(pdent);
		return PTR_ERR(pmark);
	}

	/* A tag-along-only mark has no identity: no vref and mount means no
	 * dir or node in events. */
	if (!pmark->mnt) {
		struct vfsmount *pmnt = mntget(mnt);

		spin_lock_irqsave(&pmark->lock, flags);
		if (!pmark->mnt) {
			pmark->mnt = pmnt;
			pmnt = NULL;
		}
		spin_unlock_irqrestore(&pmark->lock, flags);
		if (pmnt)
			mntput(pmnt);
	}
	if (pmark->vref_id < 0) {
		struct path pp = { .mnt = mnt, .dentry = pdent };
		int32_t pv = nexus_vref_create_from_path(&pp,
			NM_CHILD_VREF_MODE);

		spin_lock_irqsave(&pmark->lock, flags);
		if (pmark->vref_id < 0 && pv >= 0) {
			pmark->vref_id = pv;
			pv = -1;
		}
		spin_unlock_irqrestore(&pmark->lock, flags);
		if (pv >= 0)
			nexus_vref_drop_kernel_ref(pv);
	}

	spin_lock_irqsave(&pmark->lock, flags);
	list_for_each_entry(l, &pmark->listeners, list) {
		if (l->port != port || l->token != token)
			continue;
		/* An explicit parent watch covers us; so does a tagalong
		 * already installed for this child (duplicate watch). */
		if (!l->is_tagalong
		    || l->tagalong_iptr == inode) {
			existing = l;
			break;
		}
	}
	spin_unlock_irqrestore(&pmark->lock, flags);

	if (existing) {
		ret = 1;
	} else {
		tagalong = kzalloc(sizeof(*tagalong), GFP_KERNEL);
		if (tagalong) {
			tagalong->port = port;
			tagalong->token = token;
			tagalong->flags = B_WATCH_NAME;
			tagalong->cred = get_cred(cred);
			tagalong->idmap = idmap;
			tagalong->is_tagalong = true;
			tagalong->tagalong_iptr = inode;
			spin_lock_irqsave(&pmark->lock, flags);
			list_add(&tagalong->list, &pmark->listeners);
			spin_unlock_irqrestore(&pmark->lock, flags);

			/* Seed the child cache so a rename over this node
			 * finds its vref. */
			{
				char cname[NAME_MAX + 1];

				spin_lock(&fdent->d_lock);
				strscpy(cname, fdent->d_name.name,
					sizeof(cname));
				spin_unlock(&fdent->d_lock);
				nm_mark_get_or_mint_child_vref(pmark, fdent,
					mnt, inode, cname);
			}
			ret = 0;
		} else {
			ret = -ENOMEM;
		}
	}

	/* Balance find_or_create_mark's inc. */
	fsnotify_put_mark(&pmark->fs_mark);
	dput(pdent);
	return ret;
}

/* Remove the tag-along for child / port / token from whichever
 * parent mark holds it, except from `keep`. Caller holds mark_mutex. An
 * emptied mark is returned referenced in *destroy for the caller to
 * destroy after dropping the mutex. */
static bool nm_tagalong_remove_locked(const struct inode *child,
	port_id port, uint32_t token, const struct inode *keep,
	struct fsnotify_mark **destroy)
{
	struct fsnotify_mark *pfm;
	unsigned long flags;

	list_for_each_entry(pfm, &nexus_fsn_group->marks_list, g_list) {
		struct nexus_mark *pmark = get_nexus_mark(pfm);
		struct nexus_listener *pl, *ptmp;
		bool removed_here = false;

		if (keep && pmark->iptr == keep)
			continue;
		spin_lock_irqsave(&pmark->lock, flags);
		list_for_each_entry_safe(pl, ptmp, &pmark->listeners, list) {
			if (pl->is_tagalong && pl->port == port
			    && pl->token == token
			    && pl->tagalong_iptr == child) {
				list_del(&pl->list);
				nm_listener_free(pl);
				removed_here = true;
				break;
			}
		}
		if (removed_here && list_empty(&pmark->listeners)) {
			*destroy = pfm;
			refcount_inc(&pfm->refcnt);
		}
		spin_unlock_irqrestore(&pmark->lock, flags);
		if (removed_here)
			return true;
	}
	return false;
}

/* After a node moved to a new parent, follow it: install the tag-along on
 * the new parent's mark and drop the one on the old parent, so the next
 * move is complete too. Runs after the complete move event went out. */
static void nm_tagalong_rehome(struct nexus_mark *mark, struct inode *inode,
	struct dentry *ev_dentry, struct vfsmount *ev_mnt, port_id port,
	uint32_t token, const struct cred *cred, struct mnt_idmap *idmap)
{
	struct vfsmount *mnt = ev_mnt ? ev_mnt : mark->mnt;
	struct dentry *dent = ev_dentry ? dget(ev_dentry)
		: d_find_alias(inode);
	struct fsnotify_mark *destroy = NULL;
	struct dentry *pdent;
	int r;

	if (!dent || !mnt) {
		dput(dent);
		return;
	}
	pdent = dget_parent(dent);
	r = nm_tagalong_install(mnt, dent, inode, port, token, cred, idmap);
	if (r < 0) {
		dput(pdent);
		dput(dent);
		return;
	}
	mutex_lock(&nexus_fsn_group->mark_mutex);
	nm_tagalong_remove_locked(inode, port, token, d_inode(pdent),
		&destroy);
	mutex_unlock(&nexus_fsn_group->mark_mutex);
	if (destroy) {
		fsnotify_destroy_mark(destroy, nexus_fsn_group);
		fsnotify_put_mark(destroy);
	}
	dput(pdent);
	dput(dent);
}

/* Marks are never added or destroyed inside the event handler, which runs
 * under the rename's locks: the re-home runs on the dispatch worker. */
struct nm_rehome_work {
	struct work_struct	 work;
	struct dentry		*dent;
	struct vfsmount		*mnt;
	port_id			 port;
	uint32_t		 token;
	const struct cred	*cred;
	struct mnt_idmap	*idmap;
};

static void nm_rehome_work_fn(struct work_struct *work)
{
	struct nm_rehome_work *rw =
		container_of(work, struct nm_rehome_work, work);
	struct inode *inode = d_inode(rw->dent);

	if (inode)
		nm_tagalong_rehome(NULL, inode, rw->dent, rw->mnt, rw->port,
			rw->token, rw->cred, rw->idmap);
	mnt_idmap_put(rw->idmap);
	put_cred(rw->cred);
	mntput(rw->mnt);
	dput(rw->dent);
	kfree(rw);
}

static void nm_tagalong_rehome_queue(struct nexus_mark *mark,
	struct inode *inode, struct dentry *ev_dentry, struct vfsmount *ev_mnt,
	port_id port, uint32_t token, const struct cred *cred,
	struct mnt_idmap *idmap)
{
	struct vfsmount *mnt = ev_mnt ? ev_mnt : mark->mnt;
	struct nm_rehome_work *rw;
	struct dentry *dent;

	if (!mnt || !cred || !idmap || !nm_dispatch_wq)
		return;
	dent = ev_dentry ? dget(ev_dentry) : d_find_alias(inode);
	if (!dent)
		return;
	rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
	if (!rw) {
		dput(dent);
		return;
	}
	INIT_WORK(&rw->work, nm_rehome_work_fn);
	rw->dent = dent;
	rw->mnt = mntget(mnt);
	rw->port = port;
	rw->token = token;
	rw->cred = get_cred(cred);
	rw->idmap = mnt_idmap_get(idmap);
	queue_work(nm_dispatch_wq, &rw->work);
}

static int nexus_start_watching(struct nexus_watch_fd __user *exchange)
{
	struct nexus_watch_fd req;
	struct nexus_mark *mark;
	struct nexus_listener *listener;
	struct file *file;
	struct inode *inode;
	const char *fs_name;
	unsigned long flags;
	might_sleep();

	if (copy_from_user(&req, exchange, sizeof(req)))
		return -EFAULT;

	nm_dbg("nexus_start_watching: fd=%d flags=0x%x port=%d token=%u vref=%d\n",
		req.fd, req.flags, req.port, req.token, req.vref_id);

	// Reject unknown flag bits.
	if (req.flags & ~NEXUS_NM_VALID_WATCH_FLAGS) {
		nm_err("nexus_start_watching: unknown flag bits 0x%x rejected\n",
			req.flags & ~NEXUS_NM_VALID_WATCH_FLAGS);
		return -EINVAL;
	}

	if (req.port < 0)
		return -EINVAL;

	/* Events and their vref caps go to the port's owner: it must be the
	 * caller's own team, never a victim's. */
	if (nexus_port_team_of((uint32_t)req.port) != current->tgid) {
		nm_err("nexus_start_watching: port %d not owned by %d(%s)\n",
			req.port, current->tgid, current->comm);
		return -EPERM;
	}

	if (req.fd < 0) {
		if (req.flags == B_WATCH_MOUNT) {
			nm_dbg("nexus_start_watching: B_WATCH_MOUNT handled in userspace\n");
			return 0;
		}
		nm_err("nexus_start_watching: invalid fd=%d with flags=0x%x\n",
			req.fd, req.flags);
		return -EINVAL;
	}

	/* Raw: a watch needs no access, and a vref reopened from a stream
	 * file comes back O_PATH, which fget() refuses. */
	file = fget_raw(req.fd);
	if (!file) {
		nm_err("nexus_start_watching: bad fd=%d from %d(%s)\n", req.fd,
			current->tgid, current->comm);
		return -EBADF;
	}

	if (d_unlinked(file->f_path.dentry)) {
		fput(file);
		return -ENOENT;
	}

	inode = file_inode(file);
	if (!inode) {
		nm_err("nexus_start_watching: no inode for fd=%d\n", req.fd);
		fput(file);
		return -EINVAL;
	}

	/* Node monitoring is a per-filesystem capability, not the inverse of
	 * "pseudo": devtmpfs has no persistent store but delivers fsnotify
	 * fine, and /dev/input hotplug depends on it. */
	fs_name = (inode->i_sb && inode->i_sb->s_type)
		? inode->i_sb->s_type->name : NULL;
	if (fs_name && fs_caps_kernel_is_pseudo(fs_name)
		&& !fs_caps_kernel_supports_nodemon(fs_name)) {
		nm_dbg("nexus_start_watching: '%s' has no node-monitor support\n",
			fs_name);
		fput(file);
		return -EOPNOTSUPP;
	}

	mark = find_or_create_mark(inode, flags_to_fsnotify_mask(req.flags));
	if (IS_ERR(mark)) {
		fput(file);
		return PTR_ERR(mark);
	}

	if ((req.flags & B_WATCH_CHILDREN) && !mark->is_dir) {
		nm_err("nexus_start_watching: B_WATCH_CHILDREN on non-directory\n");
		fput(file);
		fsnotify_put_mark(&mark->fs_mark);
		return -ENOTDIR;
	}

	listener = kzalloc(sizeof(*listener), GFP_KERNEL);
	if (!listener) {
		nm_err("nexus_start_watching: failed to allocate listener\n");
		fput(file);
		fsnotify_put_mark(&mark->fs_mark);
		return -ENOMEM;
	}

	listener->port = req.port;
	listener->token = req.token;
	listener->flags = req.flags;
	listener->cred = get_current_cred();
	listener->idmap = mnt_idmap(file->f_path.mnt);

	// Acquire the userspace-supplied vref id rather than re-mint via
	// nexus_vref_create_from_file (exportfs_encode_fh + GFP_KERNEL alloc),
	// but only when it pins the watched inode.
	if (mark->vref_id < 0 && req.vref_id >= 0) {
		if (nm_vref_pins_inode(req.vref_id, inode)
				&& nexus_vref_acquire_kernel_ref(req.vref_id)) {
			mark->vref_id = req.vref_id;
			nm_dbg("nexus_start_watching: acquired userspace vref_id=%d "
				"for ino=%lu\n",
				req.vref_id, (unsigned long)inode->i_ino);
		} else {
			nm_warn("nexus_start_watching: vref_id=%d not adopted for ino=%lu\n",
				req.vref_id, (unsigned long)inode->i_ino);
		}
	}

	if (mark->vref_id < 0) {
		// Fallback for callers that bypassed VRefCache.
		int32_t vref = nexus_vref_create_from_file(file);
		if (vref < 0) {
			nm_warn("nexus_start_watching: vref creation failed for fd=%d\n",
				req.fd);
		} else {
			mark->vref_id = vref;
			nm_dbg("nexus_start_watching: created vref_id=%d for ino=%lu\n",
				vref, (unsigned long)inode->i_ino);
		}
	}

	/* Capture the watched node's path (fallback for child paths) and mount
	 * (paired with event dentries to pin child vrefs). The counted mount
	 * pin keeps them stable across moves, released at mark free. */
	if (!mark->node_path || !mark->mnt) {
		char *pbuf = kmalloc(PATH_MAX, GFP_KERNEL);
		char *np = NULL;
		struct vfsmount *nmnt = mntget(file->f_path.mnt);

		if (pbuf) {
			char *p = d_path(&file->f_path, pbuf, PATH_MAX);
			if (!IS_ERR(p))
				np = kstrdup(p, GFP_KERNEL);
			kfree(pbuf);
		}

		spin_lock_irqsave(&mark->lock, flags);
		if (!mark->node_path && np) {
			mark->node_path = np;
			np = NULL;
		}
		if (!mark->mnt && nmnt) {
			mark->mnt = nmnt;
			nmnt = NULL;
		}
		spin_unlock_irqrestore(&mark->lock, flags);
		kfree(np);         /* frees only if we lost the set race */
		if (nmnt)
			mntput(nmnt);  /* drops only if we lost the set race */

		nm_dbg("nexus_start_watching: node_path=%s for ino=%lu\n",
			mark->node_path ? mark->node_path : "(none)",
			(unsigned long)inode->i_ino);
	}

	inode_lock_shared(inode);
	spin_lock_irqsave(&mark->lock, flags);
	if (!mark->snap.valid) {
		nm_stat_read(inode, &mark->snap);
		mark->snap.valid = true;
	}
	spin_unlock_irqrestore(&mark->lock, flags);
	inode_unlock_shared(inode);

	spin_lock_irqsave(&mark->lock, flags);
	list_add(&listener->list, &mark->listeners);
	spin_unlock_irqrestore(&mark->lock, flags);

	// Widening an existing mark's mask does not reach the connector cache
	// without fsnotify_recalc_mask, which isn't exported. The first
	// subscriber seeds the full mask in find_or_create_mark, so secondary
	// watches still see every bit.
	mark->fs_mark.mask |= flags_to_fsnotify_mask(req.flags);

	/* Tag-along parent listener: for a node (file or directory) watched
	 * with B_WATCH_NAME, also install a listener on the parent dir's mark
	 * to get FS_MOVED_FROM/TO/FS_DELETE with cookie, name and dir. The
	 * node's own FS_MOVE_SELF has none of them, so a complete
	 * B_ENTRY_MOVED is impossible without it.
	 *
	 * Skipped if the same {port, token} already has a non-tagalong watch
	 * on the parent dir (Tracker watching Desktop and a file there), which
	 * already delivers B_ENTRY_MOVED. */
	if (req.flags & B_WATCH_NAME) {
		if (nm_tagalong_install(file->f_path.mnt, file->f_path.dentry,
			inode, req.port, req.token, listener->cred,
			listener->idmap) >= 0) {
			/* Suppress the degraded FS_MOVE_SELF emit, the
			 * tagalong delivers a complete B_ENTRY_MOVED. */
			spin_lock_irqsave(&mark->lock, flags);
			listener->tagalong_armed = true;
			spin_unlock_irqrestore(&mark->lock, flags);
		}
	}

#if NEXUS_NM_DEBUG
	atomic_inc(&stat_watches);
	nm_dbg("nexus_start_watching: success, total watches=%d\n",
		atomic_read(&stat_watches));
#endif

	fput(file);
	fsnotify_put_mark(&mark->fs_mark);
	return 0;
}

static int nexus_stop_watching(struct nexus_unwatch_fd __user *exchange)
{
	struct nexus_unwatch_fd req;
	struct fsnotify_mark *fs_mark;
	struct nexus_mark *mark;
	struct nexus_listener *listener, *tmp;
	unsigned long flags;
	int found = 0;

	might_sleep();

	if (copy_from_user(&req, exchange, sizeof(req)))
		return -EFAULT;

	nm_dbg("nexus_stop_watching: dev=%llu node=%llu port=%d token=%u\n",
		req.device, req.node, req.port, req.token);

	if (req.port < 0)
		return -EINVAL;

	if (req.device == (uint64_t)-1 && req.node == (uint64_t)-1) {
		nm_dbg("nexus_stop_watching: mount watching, handled in userspace\n");
		return 0;
	}

	struct fsnotify_mark *to_destroy = NULL;
	struct fsnotify_mark *tagalong_parent_to_destroy = NULL;
	const struct inode *unwatch_iptr = NULL;
	const struct inode *by_fd = NULL;

	if (req.device == NEXUS_UNWATCH_BY_FD) {
		struct file *f = fget_raw((unsigned int)req.node);

		if (!f)
			return -EBADF;
		/* Identity only; the mark, if any, pins the inode. */
		by_fd = file_inode(f);
		fput(f);
	}

	nm_dbg_lock("nexus_stop_watching: acquiring mark_mutex\n");
	mutex_lock(&nexus_fsn_group->mark_mutex);

	list_for_each_entry(fs_mark, &nexus_fsn_group->marks_list, g_list) {
		mark = get_nexus_mark(fs_mark);
		if (by_fd ? mark->iptr != by_fd
		    : (mark->vol_dev != (dev_t)req.device
		       || mark->inode != (ino_t)req.node))
			continue;

		unwatch_iptr = mark->iptr;
		nm_dbg_lock("nexus_stop_watching: acquiring mark->lock\n");
		spin_lock_irqsave(&mark->lock, flags);

		list_for_each_entry_safe(listener, tmp, &mark->listeners, list) {
			if (listener->port == req.port && listener->token == req.token
			    && !listener->is_tagalong) {
				nm_dbg("nexus_stop_watching: removing listener port=%d token=%u\n",
					listener->port, listener->token);
				list_del(&listener->list);
				nm_listener_free(listener);
				found = 1;
#if NEXUS_NM_DEBUG
				atomic_dec(&stat_watches);
#endif
				break;
			}
		}

		if (list_empty(&mark->listeners)) {
			to_destroy = fs_mark;
			// fsnotify_get_mark isn't exported on 6.12; bump refcnt
			// directly so the mark survives past mark_mutex unlock.
			refcount_inc(&to_destroy->refcnt);
		}
		spin_unlock_irqrestore(&mark->lock, flags);
		break;
	}

	/* If this watch had a tag-along on a parent dir's mark, remove it.
	 * The parent is unknown, so scan marks for a tagalong with matching
	 * child key, port and token. A watch installs at most one. */
	if (found)
		nm_tagalong_remove_locked(unwatch_iptr, req.port, req.token,
			NULL, &tagalong_parent_to_destroy);

	mutex_unlock(&nexus_fsn_group->mark_mutex);

	if (to_destroy) {
		nm_dbg("nexus_stop_watching: no more listeners, destroying mark\n");
		fsnotify_destroy_mark(to_destroy, nexus_fsn_group);
		fsnotify_put_mark(to_destroy);
	}
	if (tagalong_parent_to_destroy) {
		nm_dbg("nexus_stop_watching: destroying empty parent tagalong mark\n");
		fsnotify_destroy_mark(tagalong_parent_to_destroy,
			nexus_fsn_group);
		fsnotify_put_mark(tagalong_parent_to_destroy);
	}

	nm_dbg("nexus_stop_watching: %s\n", found ? "found and removed" : "not found");
	return found ? 0 : -ENOENT;
}

static int nexus_stop_notifying(struct nexus_stop_notifying __user *exchange)
{
	struct nexus_stop_notifying req;
	struct fsnotify_mark *fs_mark, *tmp_mark;
	struct nexus_mark *mark;
	struct nexus_listener *listener, *tmp;
	unsigned long flags;
	int removed = 0;

	struct nexus_mark **marks_to_remove = NULL;
	int marks_count = 0;
	int marks_capacity = 16;
	int i;

	might_sleep();

	if (copy_from_user(&req, exchange, sizeof(req)))
		return -EFAULT;

	nm_dbg("nexus_stop_notifying: port=%d token=%u\n", req.port, req.token);

	if (req.port < 0)
		return -EINVAL;

	marks_to_remove = kmalloc_array(marks_capacity, sizeof(*marks_to_remove),
		GFP_KERNEL);
	if (!marks_to_remove) {
		nm_err("failed to allocate marks_to_remove array\n");
		return -ENOMEM;
	}

	nm_dbg_lock("nexus_stop_notifying: acquiring mark_mutex\n");
	mutex_lock(&nexus_fsn_group->mark_mutex);

	list_for_each_entry_safe(fs_mark, tmp_mark,
		&nexus_fsn_group->marks_list, g_list) {

		mark = get_nexus_mark(fs_mark);

		nm_dbg_lock("nexus_stop_notifying: acquiring mark->lock\n");
		spin_lock_irqsave(&mark->lock, flags);

		list_for_each_entry_safe(listener, tmp, &mark->listeners, list) {
			if (listener->port == req.port && listener->token == req.token) {
				nm_dbg("nexus_stop_notifying: removing listener from mark dev=%u ino=%lu\n",
					(unsigned)mark->device, (unsigned long)mark->inode);
				list_del(&listener->list);
				nm_listener_free(listener);
				removed++;
#if NEXUS_NM_DEBUG
				atomic_dec(&stat_watches);
#endif
			}
		}

		if (list_empty(&mark->listeners)) {
			if (marks_count >= marks_capacity) {
				int new_cap = marks_capacity * 2;
				struct nexus_mark **new_arr;
				new_arr = krealloc(marks_to_remove,
					new_cap * sizeof(*marks_to_remove), GFP_KERNEL);
				if (new_arr) {
					marks_to_remove = new_arr;
					marks_capacity = new_cap;
				}
			}

			if (marks_count < marks_capacity) {
				// fsnotify_get_mark isn't exported on 6.12; bump
				// refcnt directly so the mark survives past
				// mark_mutex unlock, matching stop_watching's pattern.
				refcount_inc(&fs_mark->refcnt);
				marks_to_remove[marks_count++] = mark;
			}
		}

		spin_unlock_irqrestore(&mark->lock, flags);
	}

	mutex_unlock(&nexus_fsn_group->mark_mutex);

	// marks_list iteration doesn't bump refs, and destroy_mark doesn't
	// expect a caller-held ref. Just destroy; no put.
	for (i = 0; i < marks_count; i++) {
		struct nexus_mark *m = marks_to_remove[i];
		nm_dbg("nexus_stop_notifying: destroying mark dev=%u ino=%lu\n",
			(unsigned)m->device, (unsigned long)m->inode);
		fsnotify_destroy_mark(&m->fs_mark, nexus_fsn_group);
		fsnotify_put_mark(&m->fs_mark);
	}

	kfree(marks_to_remove);

	nm_dbg("nexus_stop_notifying: removed %d listeners\n", removed);
	return 0;
}

static int nexus_nm_open(struct inode *inode, struct file *file)
{
	nm_dbg("nexus_nm_open\n");
	return 0;
}

static int nexus_nm_release(struct inode *inode, struct file *file)
{
	nm_dbg("nexus_nm_release\n");
	return 0;
}

static long nexus_nm_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	nm_dbg("nexus_nm_ioctl: cmd=0x%x\n", cmd);

	switch (cmd) {
	case NEXUS_START_WATCHING:
		return nexus_start_watching((void __user *)arg);
	case NEXUS_STOP_WATCHING:
		return nexus_stop_watching((void __user *)arg);
	case NEXUS_STOP_NOTIFYING:
		return nexus_stop_notifying((void __user *)arg);
	case NEXUS_VREF_CREATE:
	case NEXUS_VREF_ACQUIRE:
	case NEXUS_VREF_RELEASE:
	case NEXUS_VREF_OPEN:
		return nexus_vref_ioctl(cmd, arg);
	case NEXUS_VREF_REVOKE_MOUNT: {
		struct nexus_vref_revoke __user *uarg =
			(struct nexus_vref_revoke __user *)arg;
		long ret;

		nexus_nm_stop_rebuilds(uarg);
		ret = nexus_vref_revoke_mount(uarg, nexus_nm_mount_pins,
					       nexus_nm_release_mount);
		if (ret < 0)
			nexus_nm_restart_rebuilds(uarg);
		return ret;
	}
	case NEXUS_QUERY_VOLUME_FLAGS:
		return nexus_volume_ioctl_query_flags(arg);
	case NEXUS_VOLUME_SET_POLICY:
		return nexus_volume_ioctl_set_policy(arg);
	case NEXUS_VOLUME_GET_POLICY:
		return nexus_volume_ioctl_get_policy(arg);
	case NEXUS_ATTR_DIR_OPEN:
		return nexus_attr_ioctl_dir_open(arg);
	case NEXUS_ATTR_READ:
		return nexus_attr_ioctl_read(arg);
	case NEXUS_ATTR_WRITE:
		return nexus_attr_ioctl_write(arg);
	case NEXUS_ATTR_STAT:
		return nexus_attr_ioctl_stat(arg);
	case NEXUS_ATTR_REMOVE:
		return nexus_attr_ioctl_remove(arg);
	case NEXUS_ATTR_RENAME:
		return nexus_attr_ioctl_rename(arg);
	case NEXUS_INDEX_DIR_OPEN:
		return nexus_index_ioctl_dir_open(arg);
	case NEXUS_INDEX_CREATE:
		return nexus_index_ioctl_create(arg);
	case NEXUS_INDEX_REMOVE:
		return nexus_index_ioctl_remove(arg);
	case NEXUS_INDEX_STAT:
		return nexus_index_ioctl_stat(arg);
	case NEXUS_INDEX_STAT2:
		return nexus_index_ioctl_stat2(arg);
	case NEXUS_INDEX_REBUILD:
		return nexus_index_ioctl_rebuild(arg);
	case NEXUS_QUERY_OPEN:
		return nexus_query_ioctl_open(arg);
	default:
		nm_warn("nexus_nm_ioctl: unknown cmd=0x%x\n", cmd);
		return -ENOTTY;
	}
}

static const struct file_operations nexus_nm_fops = {
	.owner = THIS_MODULE,
	.open = nexus_nm_open,
	.release = nexus_nm_release,
	.unlocked_ioctl = nexus_nm_ioctl,
	.compat_ioctl = nexus_nm_ioctl
};

static struct miscdevice nexus_nm_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = NEXUS_NODE_MONITOR_DEVICE,
	.fops = &nexus_nm_fops,
};

uint64_t nexus_node_monitor_dev(void)
{
	return nexus_nm_miscdev.this_device
		? (uint64_t)nexus_nm_miscdev.this_device->devt : 0;
}

/* xattr change notification. Called synchronously from attribute.c after a
 * successful user.beos.* write, remove or rename. Foreign setxattr is not
 * observed. The fsnotify
 * FS_ATTRIB path emits only B_STAT_CHANGED, so each attr op produces
 * exactly one B_ATTR_CHANGED. */

struct deferred_xattr {
	struct work_struct work;
	struct inode *inode;
	char name[XATTR_NAME_MAX];
	int cause;
};

static void deferred_xattr_work_fn(struct work_struct *w)
{
	struct deferred_xattr *dx = container_of(w, struct deferred_xattr, work);

	nexus_nm_notify_xattr(dx->inode, dx->name, dx->cause);
	iput(dx->inode);
	kfree(dx);
}

/* B_WATCH_CHILDREN listeners on the parent dir also get the attr change.
 * Hardlinks: the dentry the change came through is unknown here, so the
 * first alias's parent is used. */
static void nm_xattr_notify_parent(struct inode *inode, const char *attr,
	int cause, struct nexus_mark *own)
{
	struct dentry *alias, *parent;
	struct inode *pi;
	struct nexus_mark *pm = NULL, *found;
	struct listener_snapshot *snap = NULL;
	struct nexus_listener *l;
	char name[NAME_MAX + 1];
	unsigned long flags;
	int count = 0, i = 0, n;
	int32_t cvref;
	int64_t sentinel = (int64_t)nexus_volume_sentinel_dev();
	const uint32_t need = B_WATCH_CHILDREN | B_WATCH_ATTR;

	alias = d_find_any_alias(inode);
	if (!alias)
		return;
	parent = dget_parent(alias);
	pi = d_inode(parent);
	if (parent == alias || !pi) {
		dput(parent);
		dput(alias);
		return;
	}
	spin_lock(&alias->d_lock);
	strscpy(name, alias->d_name.name, sizeof(name));
	spin_unlock(&alias->d_lock);

	spin_lock_irqsave(&marks_hash_lock, flags);
	hlist_for_each_entry(found, &marks_hash[hash_iptr(pi)], hash_node) {
		if (found->iptr == pi
		    && refcount_inc_not_zero(&found->fs_mark.refcnt)) {
			pm = found;
			break;
		}
	}
	spin_unlock_irqrestore(&marks_hash_lock, flags);
	if (!pm)
		goto out;

	spin_lock_irqsave(&pm->lock, flags);
	list_for_each_entry(l, &pm->listeners, list)
		if (!l->is_tagalong && (l->flags & need) == need)
			count++;
	if (count > 0)
		snap = kmalloc_array(count, sizeof(*snap), GFP_ATOMIC);
	if (snap) {
		list_for_each_entry(l, &pm->listeners, list)
			if (!l->is_tagalong && (l->flags & need) == need)
				listener_snap_copy(&snap[i++], l);
	}
	n = snap ? i : 0;
	spin_unlock_irqrestore(&pm->lock, flags);

	if (n > 0) {
		cvref = nm_mark_get_or_mint_child_vref(pm, alias, NULL, inode,
			name);
		for (i = 0; cvref >= 0 && i < n; i++) {
			char buf[KMSG_BUFFER_SIZE];
			struct kmsg_builder msg;

			if (nm_mark_has_listener(own, snap[i].port,
					snap[i].token, B_WATCH_ATTR))
				continue;
			kmsg_init(&msg, buf, sizeof(buf), B_NODE_MONITOR);
			kmsg_add_int32(&msg, "opcode", B_ATTR_CHANGED);
			kmsg_add_uint64(&msg, "device",
				(uint64_t)nm_wire_dev(pm->vol_dev));
			kmsg_add_noderef(&msg, "virtual:node", sentinel,
				(int64_t)cvref);
			if (attr && attr[0])
				kmsg_add_string(&msg, "attr", attr);
			kmsg_add_int32(&msg, "cause", cause);
			queue_notification_checked(&msg, snap[i].port,
				snap[i].token, snap[i].cred, snap[i].idmap,
				NM_CHK_DIR_READ, parent, NULL);
		}
		send_queued_notifications();
	}
	listener_snaps_free(snap, n);
	fsnotify_put_mark(&pm->fs_mark);
out:
	dput(parent);
	dput(alias);
}

void nexus_nm_notify_xattr(struct inode *inode, const char *name, int cause)
{
	struct fsnotify_mark *fs_mark;
	struct nexus_mark *mark;
	struct nexus_listener *listener;
	unsigned long flags;

	if (!inode)
		return;

	// Only user.beos.* xattrs are visible
	if (!name || !nexus_xattr_is_prefixed(name))
		return;
	/* Atomic context cannot take the mutexes below; defer to the
	 * dispatch workqueue instead of dropping the event. */
	if (in_atomic() || irqs_disabled()) {
		struct deferred_xattr *dx = kzalloc(sizeof(*dx), GFP_ATOMIC);

		if (dx == NULL) {
			atomic_inc(&stat_attr_dropped_atomic);
			return;
		}
		if (!igrab(inode)) {
			kfree(dx);
			atomic_inc(&stat_attr_dropped_atomic);
			return;
		}
		dx->inode = inode;
		strscpy(dx->name, name, sizeof(dx->name));
		dx->cause = cause;
		INIT_WORK(&dx->work, deferred_xattr_work_fn);
		if (!nm_dispatch_wq || !queue_work(nm_dispatch_wq, &dx->work)) {
			iput(inode);
			kfree(dx);
			atomic_inc(&stat_attr_dropped_atomic);
		}
		return;
	}

	const char *stripped_name = nexus_xattr_strip(name);

	nm_dbg("nexus_nm_notify_xattr: ino=%lu name='%s' cause=%d\n",
		(unsigned long)inode->i_ino, name ? name : "(null)", cause);

	struct nexus_mark *found;
	uint32_t h = hash_iptr(inode);
	unsigned long hflags;

	mark = NULL;
	spin_lock_irqsave(&marks_hash_lock, hflags);
	hlist_for_each_entry(found, &marks_hash[h], hash_node) {
		if (found->iptr == inode) {
			if (!refcount_inc_not_zero(&found->fs_mark.refcnt))
				continue;
			mark = found;
			break;
		}
	}
	spin_unlock_irqrestore(&marks_hash_lock, hflags);
	if (!mark) {
		nm_xattr_notify_parent(inode, stripped_name, cause, NULL);
		return;
	}
	fs_mark = &mark->fs_mark;

	struct listener_snapshot *snap = NULL;
	int snap_count = 0, i = 0;
	int32_t node_vref_id;
	dev_t device;

	nm_dbg_lock("nexus_nm_notify_xattr: acquiring mark->lock\n");
	spin_lock_irqsave(&mark->lock, flags);
	node_vref_id = mark->vref_id;
	device = nm_wire_dev(mark->vol_dev);
	list_for_each_entry(listener, &mark->listeners, list)
		if (listener->flags & B_WATCH_ATTR)
			snap_count++;
	if (snap_count > 0) {
		snap = kmalloc_array(snap_count, sizeof(*snap), GFP_ATOMIC);
		if (snap) {
			list_for_each_entry(listener, &mark->listeners, list) {
				if (listener->flags & B_WATCH_ATTR) {
					listener_snap_copy(&snap[i], listener);
					i++;
				}
			}
			snap_count = i;
		} else {
			snap_count = 0;
		}
	}
	spin_unlock_irqrestore(&mark->lock, flags);

	/* One alias for the whole batch; queue_notification_checked takes
	 * its own ref for the queued message. */
	struct dentry *node = d_find_alias(inode);

	for (i = 0; i < snap_count; i++) {
		struct nexus_listener tmp_listener = {
			.port  = snap[i].port,
			.token = snap[i].token,
			.flags = snap[i].flags,
		};
		notify_attr_changed(&tmp_listener, snap[i].cred, snap[i].idmap,
			node, device, node_vref_id, -1, stripped_name, cause);
	}
	dput(node);
	listener_snaps_free(snap, snap_count);
	if (snap_count > 0)
		send_queued_notifications();

	nm_xattr_notify_parent(inode, stripped_name, cause, mark);
	fsnotify_put_mark(fs_mark);
}

/* Team-exit cleanup: drop every listener the dying process owned and destroy
 * marks left empty, so SIGKILL'd receivers do not leave dead listeners that
 * every fs event dispatches to (B_BAD_PORT_ID). owner<=0 (port already torn
 * down) counts as a match. */
static void node_monitor_team_exit(pid_t team)
{
	nm_dbg("team_exit team=%d\n", team);
	struct fsnotify_mark *fs_mark, *tmp_mark;
	struct nexus_mark *mark;
	struct nexus_listener *listener, *tmp;
	struct nexus_mark **marks_to_remove;
	int marks_count = 0, marks_capacity = 16, i;
	unsigned long flags;

	if (!nexus_fsn_group)
		return;

	marks_to_remove = kmalloc_array(marks_capacity, sizeof(*marks_to_remove),
		GFP_KERNEL);
	if (!marks_to_remove)
		return;

	mutex_lock(&nexus_fsn_group->mark_mutex);
	list_for_each_entry_safe(fs_mark, tmp_mark,
		&nexus_fsn_group->marks_list, g_list) {
		mark = get_nexus_mark(fs_mark);

		// Called from team teardown with mark->lock (a spinlock) held:
		// the port owner lookup takes only the port id table spinlock.
		spin_lock_irqsave(&mark->lock, flags);
		list_for_each_entry_safe(listener, tmp, &mark->listeners, list) {
			pid_t owner = nexus_port_team_of_locked(
				(uint32_t)listener->port);
			if (owner == team || owner <= 0) {
				list_del(&listener->list);
				nm_listener_free(listener);
			}
		}
		if (list_empty(&mark->listeners)) {
			if (marks_count >= marks_capacity) {
				int new_cap = marks_capacity * 2;
				struct nexus_mark **new_arr = krealloc(marks_to_remove,
					new_cap * sizeof(*marks_to_remove), GFP_KERNEL);
				if (new_arr) {
					marks_to_remove = new_arr;
					marks_capacity = new_cap;
				}
			}
			if (marks_count < marks_capacity) {
				refcount_inc(&fs_mark->refcnt);
				marks_to_remove[marks_count++] = mark;
			}
		}
		spin_unlock_irqrestore(&mark->lock, flags);
	}
	mutex_unlock(&nexus_fsn_group->mark_mutex);

	for (i = 0; i < marks_count; i++) {
		/* Drop synchronously: vref_team_exit runs right after and warns on orphans. */
		nexus_mark_drop_vrefs_eagerly(marks_to_remove[i]);
		fsnotify_destroy_mark(&marks_to_remove[i]->fs_mark, nexus_fsn_group);
		fsnotify_put_mark(&marks_to_remove[i]->fs_mark);
	}
	kfree(marks_to_remove);

	/* Last nexus team gone: drain any leaked marks so shutdown umount
	 * isn't blocked by inode pins. */
	if (hlist_empty(&nexus_teams)) {
		struct fsnotify_mark **leaks;
		int leaks_count = 0, leaks_cap = 16;

		leaks = kmalloc_array(leaks_cap, sizeof(*leaks), GFP_KERNEL);
		if (!leaks)
			return;

		mutex_lock(&nexus_fsn_group->mark_mutex);
		list_for_each_entry_safe(fs_mark, tmp_mark,
			&nexus_fsn_group->marks_list, g_list) {
			mark = get_nexus_mark(fs_mark);
			pr_warn_ratelimited("nexus_nm: orphan mark dev=%u:%u ino=%lu\n",
				MAJOR(mark->device), MINOR(mark->device),
				(unsigned long)mark->inode);
			if (leaks_count >= leaks_cap) {
				struct fsnotify_mark **nm = krealloc(leaks,
					(leaks_cap * 2) * sizeof(*leaks), GFP_KERNEL);
				if (!nm)
					continue;
				leaks = nm;
				leaks_cap *= 2;
			}
			refcount_inc(&fs_mark->refcnt);
			leaks[leaks_count++] = fs_mark;
		}
		mutex_unlock(&nexus_fsn_group->mark_mutex);

		for (i = 0; i < leaks_count; i++) {
			nexus_mark_drop_vrefs_eagerly(get_nexus_mark(leaks[i]));
			fsnotify_destroy_mark(leaks[i], nexus_fsn_group);
			fsnotify_put_mark(leaks[i]);
		}
		kfree(leaks);
	}
}

#if IS_ENABLED(CONFIG_BPF_LSM) && IS_ENABLED(CONFIG_DEBUG_INFO_BTF_MODULES)
/* Called from the sb_umount BPF LSM hook, before the umount busy check. */
__bpf_kfunc_start_defs();

__bpf_kfunc int nexus_release_mount(struct vfsmount *mnt, unsigned int flags)
{
	long ret;

	if (flags & MNT_EXPIRE)
		return 0;
	ret = nexus_vref_revoke_mnt(mnt, nexus_nm_mount_pins,
		nexus_nm_release_mount, flags & MNT_DETACH);
	return ret == -EBUSY ? 0 : min_t(long, ret, 0);
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(nexus_nm_kfunc_ids)
#ifdef KF_TRUSTED_ARGS
BTF_ID_FLAGS(func, nexus_release_mount, KF_SLEEPABLE | KF_TRUSTED_ARGS)
#else
BTF_ID_FLAGS(func, nexus_release_mount, KF_SLEEPABLE)
#endif
BTF_KFUNCS_END(nexus_nm_kfunc_ids)

static int nexus_nm_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	const char *fn = prog->aux->attach_func_name;

	if (!btf_id_set8_contains(&nexus_nm_kfunc_ids, kfunc_id))
		return 0;
	if (prog->expected_attach_type != BPF_LSM_MAC || fn == NULL ||
	    strcmp(fn, "bpf_lsm_sb_umount") != 0)
		return -EACCES;
	return 0;
}

static const struct btf_kfunc_id_set nexus_nm_kfunc_set = {
	.owner	= THIS_MODULE,
	.set	= &nexus_nm_kfunc_ids,
	.filter	= nexus_nm_kfunc_filter,
};
#endif

static int __init nexus_node_monitor_init(void)
{
	int ret, i;

	nm_info("initializing nexus node monitor (fs_caps checksum=0x%08x)\n",
		FS_CAPS_CHECKSUM);

	for (i = 0; i < NM_SHARDS; i++) {
		INIT_LIST_HEAD(&nm_shards[i].queue);
		INIT_LIST_HEAD(&nm_shards[i].lost);
		spin_lock_init(&nm_shards[i].lock);
		hash_init(nm_shards[i].receivers);
		INIT_WORK(&nm_shards[i].work, nm_dispatch_work);
	}

#if IS_ENABLED(CONFIG_BPF_LSM) && IS_ENABLED(CONFIG_DEBUG_INFO_BTF_MODULES)
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_LSM,
		&nexus_nm_kfunc_set);
	if (ret)
		nm_warn("umount kfunc registration failed: %d\n", ret);
#endif

	nm_dispatch_wq = alloc_workqueue("nexus_nm", WQ_UNBOUND, NM_SHARDS);
	if (!nm_dispatch_wq) {
		nm_err("failed to allocate dispatch workqueue\n");
		return -ENOMEM;
	}

	nexus_fsn_group = fsnotify_alloc_group(&nexus_fsn_ops, 0);
	if (IS_ERR(nexus_fsn_group)) {
		nm_err("failed to allocate fsnotify group: %ld\n",
			PTR_ERR(nexus_fsn_group));
		destroy_workqueue(nm_dispatch_wq);
		nm_dispatch_wq = NULL;
		return PTR_ERR(nexus_fsn_group);
	}

	nm_sb_group = fsnotify_alloc_group(&nm_sb_ops, 0);
	if (IS_ERR(nm_sb_group)) {
		nm_warn("sb group allocation failed; live queries use "
			"inode marks only\n");
		nm_sb_group = NULL;
	}

	nm_life_group = fsnotify_alloc_group(&nm_life_ops, 0);
	if (IS_ERR(nm_life_group)) {
		nm_warn("sb lifetime group allocation failed\n");
		nm_life_group = NULL;
	}

	if (nexus_register_team_exit(node_monitor_team_exit) < 0)
		nm_warn("team-exit callback registration failed; "
			"listeners from crashed teams will accumulate\n");

	if (nexus_volume_init())
		nm_warn("volume subsystem init failed\n");
	if (nexus_query_init())
		nm_warn("query subsystem init failed\n");
	if (nexus_attr_init())
		nm_warn("attr subsystem init failed\n");
	if (nexus_index_init())
		nm_warn("index subsystem init failed\n");

	// Register miscdev last so the device only appears after every
	// subsystem is ready; otherwise userspace races subsystem sentinels.
	ret = misc_register(&nexus_nm_miscdev);
	if (ret) {
		nm_err("failed to register misc device: %d\n", ret);
		nexus_unregister_team_exit(node_monitor_team_exit);
		nexus_index_exit();
		nexus_attr_exit();
		nexus_query_exit();
		nexus_volume_exit();
		nm_sb_watch_exit();
		nm_life_exit();
		fsnotify_put_group(nexus_fsn_group);
		destroy_workqueue(nm_dispatch_wq);
		nm_dispatch_wq = NULL;
		return ret;
	}

	nm_info("loaded successfully: /dev/%s\n", NEXUS_NODE_MONITOR_DEVICE);
	return 0;
}

static void __exit nexus_node_monitor_exit(void)
{
	struct pending_move *pm, *tmp;
	struct workqueue_struct *wq;
	struct deferred_notification *notif, *tnotif;
	struct nm_receiver *r;
	struct hlist_node *rtmp;
	LIST_HEAD(ndrain);
	LIST_HEAD(ldrain);
	unsigned long flags;
	int bucket, i;
	LIST_HEAD(qdrain);

	nm_info("unloading\n");

#if NEXUS_NM_DEBUG
	nm_info("stats: watches=%d events=%d messages=%d\n",
		atomic_read(&stat_watches),
		atomic_read(&stat_events),
		atomic_read(&stat_messages));
#endif
	{
		int dropped = atomic_read(&stat_attr_dropped_atomic);
		if (dropped > 0)
			nm_warn("xattr events dropped in atomic context: %d\n",
				dropped);
	}

	nm_info("teardown step=team_exit_unreg\n");
	nexus_unregister_team_exit(node_monitor_team_exit);

	nm_info("teardown step=subsystems_exit\n");
	nexus_index_exit();
	nexus_attr_exit();
	nexus_query_exit();
	nexus_volume_exit();
	nm_sb_watch_exit();
	nm_life_exit();

	// Deregister miscdev first so no new ioctls land while we tear down.
	nm_info("teardown step=misc_deregister\n");
	misc_deregister(&nexus_nm_miscdev);

	// Stop new enqueues first (the NULL check in send_queued_notifications
	// guards on this pointer) so no callback races a freed workqueue.
	wq = nm_dispatch_wq;
	WRITE_ONCE(nm_dispatch_wq, NULL);
	if (wq)
		flush_workqueue(wq);
	/* Unwatching waits out a room wake in progress, which may still queue
	 * the work, so the last flush comes after. */
	for (i = 0; i < NM_SHARDS; i++) {
		hash_for_each_safe(nm_shards[i].receivers, bucket, rtmp, r,
			hash)
			nm_receiver_free(r);
	}
	if (wq) {
		flush_workqueue(wq);
		destroy_workqueue(wq);
	}

	for (i = 0; i < NM_SHARDS; i++) {
		spin_lock_irqsave(&nm_shards[i].lock, flags);
		list_splice_init(&nm_shards[i].queue, &ndrain);
		list_splice_init(&nm_shards[i].lost, &ldrain);
		spin_unlock_irqrestore(&nm_shards[i].lock, flags);
	}
	/* dput/iput may sleep: detach under the lock, drop after it. */
	spin_lock_irqsave(&nm_query_lock, flags);
	list_splice_init(&nm_query_queue, &qdrain);
	nm_query_depth = 0;
	spin_unlock_irqrestore(&nm_query_lock, flags);
	list_for_each_entry_safe(notif, tnotif, &ndrain, list) {
		list_del(&notif->list);
		nm_notif_done(notif);
	}
	{
		struct nm_lost *lost, *tlost;

		list_for_each_entry_safe(lost, tlost, &ldrain, list) {
			list_del(&lost->list);
			kfree(lost);
		}
	}
	{
		struct nm_query_item *qitem, *tqitem;

		list_for_each_entry_safe(qitem, tqitem, &qdrain, list) {
			list_del(&qitem->list);
			dput(qitem->ev.dentry);
			iput(qitem->ev.inode);
			kfree(qitem);
		}
	}

	// destroy_group isn't exported on 6.12. After misc_deregister no new
	// ioctls can create marks; put_group runs the final destroy when
	// outstanding mark refs drop.
	nm_info("teardown step=fsnotify_put_group\n");
	fsnotify_put_group(nexus_fsn_group);
	nm_info("teardown step=fsnotify_put_group_done\n");

	cancel_delayed_work_sync(&pending_move_flush_work);

	spin_lock_irqsave(&move_lock, flags);
	list_for_each_entry_safe(pm, tmp, &pending_moves, list) {
		/* old_dir_vref_id is mark->vref_id, do not drop */
		list_del(&pm->list);
		nm_pending_move_free(pm);
	}
	spin_unlock_irqrestore(&move_lock, flags);

	nm_info("unloaded\n");
}

module_init(nexus_node_monitor_init);
module_exit(nexus_node_monitor_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Dario Casalinuovo");
MODULE_DESCRIPTION("Nexus node monitor");
MODULE_VERSION("0.9");
