// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026. Dario Casalinuovo
 */

#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/idr.h>
#include <linux/cred.h>
#include <linux/pid.h>
#include <linux/kref.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/pid_namespace.h>
#include <linux/random.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "errors.h"
#include "nexus.h"
#include "nexus_private.h"
#include "vref.h"

static DEFINE_HASHTABLE(fd_hashmap, 14);
static DEFINE_MUTEX(fd_map_lock);
static DEFINE_IDA(vref_ida);

#define NEXUS_VREF_SLOT_BITS	19
#define NEXUS_VREF_MAX_SLOTS	(1 << NEXUS_VREF_SLOT_BITS)
#define NEXUS_VREF_GEN_BITS	12
#define NEXUS_VREF_GEN_MASK	((1u << NEXUS_VREF_GEN_BITS) - 1)

static uint32_t nexus_vref_slot_gen[NEXUS_VREF_MAX_SLOTS];
static unsigned int vref_cursor;

/* Slots one uid may hold, so no user can drain the pool. Root is not capped. */
#define NEXUS_VREF_PER_UID	(1 << 18)

struct vref_uid_acct {
	struct hlist_node	node;
	kuid_t			uid;
	unsigned int		slots;
};

static DEFINE_HASHTABLE(vref_uid_hash, 6);
static DEFINE_SPINLOCK(vref_uid_lock);

static struct vref_uid_acct *vref_uid_find(kuid_t uid)
{
	struct vref_uid_acct *a;

	hash_for_each_possible(vref_uid_hash, a, node, __kuid_val(uid))
		if (uid_eq(a->uid, uid))
			return a;
	return NULL;
}

static int vref_uid_charge(kuid_t uid)
{
	struct vref_uid_acct *a, *fresh;
	int ret = 0;

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	spin_lock(&vref_uid_lock);
	a = vref_uid_find(uid);
	if (!a && fresh) {
		a = fresh;
		fresh = NULL;
		a->uid = uid;
		hash_add(vref_uid_hash, &a->node, __kuid_val(uid));
	}
	if (!a)
		ret = -ENOMEM;
	else if (a->slots >= NEXUS_VREF_PER_UID && !uid_eq(uid, GLOBAL_ROOT_UID))
		ret = -ENOSPC;
	else
		a->slots++;
	spin_unlock(&vref_uid_lock);
	kfree(fresh);
	if (ret == -ENOSPC)
		pr_warn_ratelimited("nexus: uid %u over its vref budget\n",
			from_kuid(&init_user_ns, uid));
	return ret;
}

static void vref_uid_uncharge(kuid_t uid)
{
	struct vref_uid_acct *a;

	spin_lock(&vref_uid_lock);
	a = vref_uid_find(uid);
	if (a && --a->slots == 0) {
		hash_del(&a->node);
		kfree(a);
	}
	spin_unlock(&vref_uid_lock);
}

static void vref_slot_free(struct nexus_vref_slot *slot)
{
	list_del(&slot->node);
	vref_uid_uncharge(slot->uid);
	kfree(slot);
}

/* Real uid of a team, or INVALID_UID once it is gone. */
static kuid_t vref_team_uid(pid_t team)
{
	struct task_struct *t;
	struct pid *pid;
	kuid_t uid = INVALID_UID;

	if (team == current->tgid)
		return current_uid();
	pid = find_get_pid(team);
	if (!pid)
		return uid;
	t = get_pid_task(pid, PIDTYPE_TGID);
	put_pid(pid);
	if (t) {
		uid = task_uid(t);
		put_task_struct(t);
	}
	return uid;
}

static int nexus_vref_id_alloc(void)
{
	int slot, id, start;

	start = READ_ONCE(vref_cursor);
	slot = ida_alloc_range(&vref_ida, start, NEXUS_VREF_MAX_SLOTS - 1,
		GFP_KERNEL);
	if (slot == -ENOSPC && start > 0)
		slot = ida_alloc_range(&vref_ida, 0, start - 1, GFP_KERNEL);
	if (slot < 0)
		return slot;
	WRITE_ONCE(vref_cursor, (slot + 1) & (NEXUS_VREF_MAX_SLOTS - 1));

	if (slot == 0 && nexus_vref_slot_gen[0] == 0)
		nexus_vref_slot_gen[0] = 1;

	id = (int)((nexus_vref_slot_gen[slot] << NEXUS_VREF_SLOT_BITS)
		| (uint32_t)slot);
	return id;
}

static void nexus_vref_id_free(int id)
{
	int slot = id & (NEXUS_VREF_MAX_SLOTS - 1);

	nexus_vref_slot_gen[slot] = (nexus_vref_slot_gen[slot] + 1)
		& NEXUS_VREF_GEN_MASK;
	if (nexus_vref_slot_gen[slot] == 0)
		nexus_vref_slot_gen[slot] = 1;
	ida_free(&vref_ida, slot);
}

extern struct hlist_head nexus_teams;


static bool
is_rejected_fs(unsigned long magic)
{
	switch (magic) {
	case SOCKFS_MAGIC:
	case ANON_INODE_FS_MAGIC:
	case PIPEFS_MAGIC:
		return true;
	default:
		return false;
	}
}


/* Caller must hold fd_map_lock. Returns NULL if no entry matches. */
static struct nexus_vref *
find_entry_locked(int32_t id)
{
	struct nexus_vref *entry;

	hash_for_each_possible(fd_hashmap, entry, node, id) {
		if (entry->id == id)
			return entry;
	}
	return NULL;
}



static void
nexus_vref_destroy(struct kref *kref)
{
	struct nexus_vref *entry
		= container_of(kref, struct nexus_vref, ref_count);
	struct nexus_vref_slot *slot, *tmp;

	hash_del(&entry->node);

	list_for_each_entry_safe(slot, tmp, &entry->slots, node) {
		vref_slot_free(slot);
	}

	path_put(&entry->path);
	nexus_vref_id_free(entry->id);
	kfree(entry);
}


int32_t
nexus_vref_create_from_file(struct file *file)
{
	struct nexus_vref *entry;
	struct super_block *sb;
	int id;

	if (!file || !file->f_path.dentry || !file->f_path.dentry->d_inode)
		return -ENOENT;

	sb = file->f_path.dentry->d_sb;
	if (is_rejected_fs(sb->s_magic))
		return -ENOTSUPP;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	/* Pin the live path: dentry + vfsmount. Identity is read live from
	 * path.dentry->d_inode at open/resolve time; the held dentry tracks
	 * the file across rename and overlay copy-up. */
	entry->path = file->f_path;
	path_get(&entry->path);
	entry->mode = file->f_mode;

	id = nexus_vref_id_alloc();
	if (id < 0) {
		path_put(&entry->path);
		kfree(entry);
		return -ENOMEM;
	}

	mutex_lock(&fd_map_lock);
	kref_init(&entry->ref_count);
	entry->id = id;
	INIT_LIST_HEAD(&entry->slots);
	mutex_init(&entry->slots_lock);
	hash_add(fd_hashmap, &entry->node, entry->id);
	mutex_unlock(&fd_map_lock);

	return entry->id;
}


/* Pin the given path (dentry + vfsmount). Held dentry is d_move'd in place
 * on rename, so the vref keeps resolving across moves. */
int32_t
nexus_vref_create_from_path(const struct path *src, fmode_t mode)
{
	struct nexus_vref *entry;
	int id;

	if (!src || !src->dentry || !src->mnt)
		return -EINVAL;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	entry->path = *src;
	path_get(&entry->path);
	entry->mode = mode;

	id = nexus_vref_id_alloc();
	if (id < 0) {
		path_put(&entry->path);
		kfree(entry);
		return -ENOMEM;
	}

	mutex_lock(&fd_map_lock);
	kref_init(&entry->ref_count);
	entry->id = id;
	INIT_LIST_HEAD(&entry->slots);
	mutex_init(&entry->slots_lock);
	hash_add(fd_hashmap, &entry->node, entry->id);
	mutex_unlock(&fd_map_lock);

	return entry->id;
}

static fmode_t
nexus_vref_backing_mode(const struct nexus_vref *entry)
{
	return entry->mode;
}

/* Open(2)-equivalent check on the pinned path with the caller's creds:
 * the final inode only, since the kernel holds the dentry and does no
 * path walk. allowed_mode is applied by the caller and only narrows. */
static int
nexus_vref_check_open(const struct path *path, fmode_t open_mode)
{
	struct inode *inode;
	int mask = 0;

	if (path->dentry == NULL || path->dentry->d_inode == NULL)
		return -ENOENT;

	inode = path->dentry->d_inode;

	if (open_mode & FMODE_READ)
		mask |= MAY_READ;
	if (open_mode & FMODE_WRITE)
		mask |= MAY_WRITE;
	if (mask == 0)
		return 0;

	/* may_open rule: no write through a read-only mount. */
	if ((mask & MAY_WRITE)
		&& ((path->mnt->mnt_flags & MNT_READONLY)
			|| sb_rdonly(path->mnt->mnt_sb)))
		return -EROFS;

	return inode_permission(mnt_idmap(path->mnt), inode, mask | MAY_OPEN);
}

static u64
nexus_current_team_start(void)
{
	return current->group_leader->start_boottime;
}

static u64
nexus_team_start(pid_t tgid)
{
	struct task_struct *t;
	u64 start = 0;

	rcu_read_lock();
	t = pid_task(find_pid_ns(tgid, &init_pid_ns), PIDTYPE_TGID);
	if (t)
		start = t->group_leader->start_boottime;
	rcu_read_unlock();

	return start;
}

static bool
nexus_slot_is_current(const struct nexus_vref_slot *s)
{
	return s->owner_team == current->tgid
		&& s->owner_start == nexus_current_team_start();
}

static int
nexus_vref_add_slot_for(struct nexus_vref *entry, pid_t target_team,
	fmode_t allowed_mode, vref_key *out_key)
{
	struct nexus_vref_slot *slot;
	u64 start;
	uint64_t key;
	kuid_t uid;
	int ret;

	start = (target_team == current->tgid)
		? nexus_current_team_start()
		: nexus_team_start(target_team);
	if (start == 0)
		return -ESRCH;

	uid = vref_team_uid(target_team);
	if (!uid_valid(uid))
		return -ESRCH;
	ret = vref_uid_charge(uid);
	if (ret)
		return ret;
	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot) {
		vref_uid_uncharge(uid);
		return -ENOMEM;
	}
	slot->uid = uid;

	do {
		key = get_random_u64();
	} while (key == 0);

	slot->key = key;
	slot->owner_team = target_team;
	slot->owner_start = start;
	slot->allowed_mode = allowed_mode;

	mutex_lock(&entry->slots_lock);
	list_add(&slot->node, &entry->slots);
	mutex_unlock(&entry->slots_lock);

	kref_get(&entry->ref_count);
	*out_key = key;
	return B_OK;
}

static int
nexus_vref_add_slot(struct nexus_vref *entry, vref_key *out_key)
{
	return nexus_vref_add_slot_for(entry, current->tgid,
		nexus_vref_backing_mode(entry), out_key);
}

bool
nexus_vref_caller_owns(struct nexus_vref *entry)
{
	struct nexus_vref_slot *s;
	bool owns = false;
	mutex_lock(&entry->slots_lock);
	list_for_each_entry(s, &entry->slots, node) {
		if (nexus_slot_is_current(s)) {
			owns = true;
			break;
		}
	}
	mutex_unlock(&entry->slots_lock);
	return owns;
}

static int
nexus_vref_drop_slot(struct nexus_vref *entry, vref_key key)
{
	struct nexus_vref_slot *slot, *tmp;
	int ret = -EINVAL;

	mutex_lock(&entry->slots_lock);
	list_for_each_entry_safe(slot, tmp, &entry->slots, node) {
		if (slot->key != key || !nexus_slot_is_current(slot))
			continue;
		vref_slot_free(slot);
		ret = B_OK;
		break;
	}
	mutex_unlock(&entry->slots_lock);

	if (ret == B_OK)
		kref_put(&entry->ref_count, nexus_vref_destroy);
	return ret;
}


static long
nexus_vref_create(struct nexus_vref_create __user *uarg)
{
	struct nexus_vref_create k;
	struct file *file;
	struct nexus_vref *entry = NULL;
	int32_t id;
	int ret;

	if (copy_from_user(&k, uarg, sizeof(k)))
		return -EFAULT;

	file = fget_raw(k.fd);
	if (!file)
		return -EBADF;

	id = nexus_vref_create_from_file(file);
	fput(file);
	if (id < 0)
		return id;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(id);
	if (entry == NULL) {
		mutex_unlock(&fd_map_lock);
		return -ENOENT;
	}
	ret = nexus_vref_add_slot(entry, &k.key);
	/* Drop the creation ref from nexus_vref_create_from_file. On success the
	 * slot owns the vref and it dies with its last slot, instead of leaking
	 * at kref==1 with its path/mount pin until shutdown. On failure this
	 * destroys the slot-less vref. Unreachable either way, VREF_ACQUIRE and
	 * OPEN require owning a slot. */
	kref_put(&entry->ref_count, nexus_vref_destroy);
	mutex_unlock(&fd_map_lock);
	if (ret != B_OK)
		return ret;

	k.id = id;
	if (copy_to_user(uarg, &k, sizeof(k)))
		return -EFAULT;
	return 0;
}


static long
nexus_vref_acquire(struct nexus_vref_op __user *uarg)
{
	struct nexus_vref_op k;
	struct nexus_vref *entry;
	int ret;

	if (copy_from_user(&k, uarg, sizeof(k)))
		return -EFAULT;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(k.id);
	if (entry == NULL) {
		mutex_unlock(&fd_map_lock);
		return -EINVAL;
	}

	if (!nexus_vref_caller_owns(entry)) {
		struct nexus_vref_slot *s;
		pid_t first_owner = -1;

		mutex_lock(&entry->slots_lock);
		s = list_first_entry_or_null(&entry->slots,
			struct nexus_vref_slot, node);
		if (s != NULL)
			first_owner = s->owner_team;
		mutex_unlock(&entry->slots_lock);

		mutex_unlock(&fd_map_lock);
		pr_warn_ratelimited("nexus_vref: ACQUIRE EPERM "
			"id=%d caller=%d(%s) owner=%d\n",
			k.id, current->tgid, current->comm, first_owner);
		return -EPERM;
	}

	ret = nexus_vref_add_slot(entry, &k.key);
	mutex_unlock(&fd_map_lock);
	if (ret != B_OK)
		return ret;

	if (copy_to_user(uarg, &k, sizeof(k)))
		return -EFAULT;
	return 0;
}

static long
nexus_vref_open(struct nexus_vref_open __user *uarg)
{
	struct nexus_vref_open k;
	struct nexus_vref *entry;
	struct nexus_vref_slot *slot;
	struct file *file;
	int fd, ret = -EINVAL;

	struct path path = { .mnt = NULL, .dentry = NULL };
	fmode_t open_mode = 0;
	bool held_kref = false;
	bool path_only;

	if (copy_from_user(&k, uarg, sizeof(k)))
		return -EFAULT;

	path_only = (k.requested_mode & NEXUS_VREF_OPEN_PATH) != 0;
	k.requested_mode &= ~NEXUS_VREF_OPEN_PATH;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(k.id);
	if (entry == NULL) {
		mutex_unlock(&fd_map_lock);
		return -EINVAL;
	}

	mutex_lock(&entry->slots_lock);
	list_for_each_entry(slot, &entry->slots, node) {
		if (slot->key != k.key || !nexus_slot_is_current(slot))
			continue;
		open_mode = k.requested_mode == 0
			? slot->allowed_mode
			: ((fmode_t)k.requested_mode & slot->allowed_mode);
		ret = (open_mode == 0 && !path_only) ? -EACCES : B_OK;
		break;
	}
	mutex_unlock(&entry->slots_lock);

	/* A gone node (or one on an unmounted volume) keeps its identity but
	 * cannot be opened. */
	if (ret == B_OK && (entry->path.dentry == NULL
	    || (!path_only && d_unlinked(entry->path.dentry))))
		ret = B_ENTRY_NOT_FOUND;

	if (ret == B_OK) {
		/* Pin the held path; kref keeps entry alive for the open, which
		 * must run outside fd_map_lock. */
		path = entry->path;
		path_get(&path);
		kref_get(&entry->ref_count);
		held_kref = true;
	}
	mutex_unlock(&fd_map_lock);

	if (ret != B_OK)
		return ret;

	if (!path_only && !d_is_symlink(path.dentry)) {
		ret = nexus_vref_check_open(&path, open_mode);
		if (ret != B_OK)
			goto out;
	}

	/* dentry_open takes open(2) flags; passing READ|WRITE fmode bits
	 * reads as an invalid access mode and the fd fails every I/O. */
	file = dentry_open(&path,
		path_only || d_is_symlink(path.dentry)
			|| !(open_mode & (FMODE_READ | FMODE_WRITE)) ? O_PATH | O_NOFOLLOW
			: (open_mode & FMODE_READ) && (open_mode & FMODE_WRITE) ? O_RDWR
			: (open_mode & FMODE_WRITE) ? O_WRONLY : O_RDONLY,
		current_cred());

	if (IS_ERR(file)) {
		ret = B_NOT_ALLOWED;
		goto out;
	}
	/* Unlinked between the check and the open. */
	if (!path_only && d_unlinked(file->f_path.dentry)) {
		fput(file);
		ret = B_ENTRY_NOT_FOUND;
		goto out;
	}
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		fput(file);
		ret = B_NO_MEMORY;
		goto out;
	}
	fd_install(fd, file);
	k.fd_out = fd;
	ret = B_OK;

out:
	path_put(&path);
	if (held_kref) {
		mutex_lock(&fd_map_lock);
		kref_put(&entry->ref_count, nexus_vref_destroy);
		mutex_unlock(&fd_map_lock);
	}
	if (ret != B_OK)
		return ret;
	if (copy_to_user(uarg, &k, sizeof(k)))
		return -EFAULT;
	return 0;
}


static long
nexus_vref_release(struct nexus_vref_op __user *uarg)
{
	struct nexus_vref_op k;
	struct nexus_vref *entry;
	int ret = -EINVAL;

	if (copy_from_user(&k, uarg, sizeof(k)))
		return -EFAULT;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(k.id);
	if (entry != NULL)
		ret = nexus_vref_drop_slot(entry, k.key);
	mutex_unlock(&fd_map_lock);

	return ret;
}


struct nexus_vref *
nexus_vref_kref_acquire(int32_t id)
{
	struct nexus_vref *entry;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(id);
	if (entry != NULL)
		kref_get(&entry->ref_count);
	mutex_unlock(&fd_map_lock);
	return entry;
}

void
nexus_vref_kref_release(struct nexus_vref *entry)
{
	if (entry == NULL)
		return;
	mutex_lock(&fd_map_lock);
	kref_put(&entry->ref_count, nexus_vref_destroy);
	mutex_unlock(&fd_map_lock);
}

int
nexus_vref_mint_slot_for(struct nexus_vref *entry, pid_t target_team,
	uint64_t *out_key)
{
	if (entry == NULL || out_key == NULL)
		return -EINVAL;
	return nexus_vref_add_slot_for(entry, target_team,
		nexus_vref_backing_mode(entry), out_key);
}




int
nexus_vref_grant_slot_for_id(int32_t id, pid_t target_team, vref_key *out_key)
{
	struct nexus_vref *entry;
	struct nexus_vref_slot *s;
	bool already_owns = false;
	u64 tstart;
	int ret;

	*out_key = 0;
	if (target_team <= 0)
		return -EINVAL;

	entry = nexus_vref_kref_acquire(id);
	if (entry == NULL)
		return -ENOENT;

	tstart = nexus_team_start(target_team);
	if (tstart == 0) {
		nexus_vref_kref_release(entry);
		return -ESRCH;
	}

	mutex_lock(&entry->slots_lock);
	list_for_each_entry(s, &entry->slots, node) {
		if (s->owner_team == target_team && s->owner_start == tstart) {
			already_owns = true;
			break;
		}
	}
	mutex_unlock(&entry->slots_lock);

	if (already_owns) {
		nexus_vref_kref_release(entry);
		return B_OK;
	}

	ret = nexus_vref_add_slot_for(entry, target_team,
		nexus_vref_backing_mode(entry), out_key);
	nexus_vref_kref_release(entry);
	return ret;
}


/* Drops a slot the calling team was granted; *key came from the grant. */
void
nexus_vref_drop_granted_slot(int32_t id, vref_key key)
{
	struct nexus_vref *entry;

	if (key == 0)
		return;
	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(id);
	if (entry != NULL)
		nexus_vref_drop_slot(entry, key);
	mutex_unlock(&fd_map_lock);
}


EXPORT_SYMBOL(nexus_vref_grant_slot_for_id);
EXPORT_SYMBOL(nexus_vref_drop_granted_slot);
EXPORT_SYMBOL(nexus_vref_ioctl);
EXPORT_SYMBOL(nexus_vref_create_from_file);
EXPORT_SYMBOL(nexus_vref_create_from_path);
EXPORT_SYMBOL(nexus_vref_drop_kernel_ref);
EXPORT_SYMBOL(nexus_vref_acquire_kernel_ref);


void
nexus_vref_drop_kernel_ref(int32_t id)
{
	struct nexus_vref *entry;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(id);
	if (entry != NULL)
		kref_put(&entry->ref_count, nexus_vref_destroy);
	mutex_unlock(&fd_map_lock);
}


/* Identity of the inode a vref pins, NULL when unknown. Never to be
 * dereferenced: the vref may be dropped right after. */
const struct inode *
nexus_vref_pinned_iptr(int32_t id)
{
	struct nexus_vref *entry;
	const struct inode *ip = NULL;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(id);
	if (entry != NULL && entry->path.dentry)
		ip = d_inode(entry->path.dentry);
	mutex_unlock(&fd_map_lock);
	return ip;
}
EXPORT_SYMBOL(nexus_vref_pinned_iptr);


bool
nexus_vref_acquire_kernel_ref(int32_t id)
{
	struct nexus_vref *entry;

	mutex_lock(&fd_map_lock);
	entry = find_entry_locked(id);
	if (entry != NULL)
		kref_get(&entry->ref_count);
	mutex_unlock(&fd_map_lock);
	return entry != NULL;
}


/* Unmount: vrefs on the volume keep their ids but stop pinning it. The
 * caller holds no extra mount ref (may_umount expects the umount's own).
 * force skips the busy test. */
long
nexus_vref_revoke_mnt(struct vfsmount *mnt,
	unsigned int (*pins)(struct vfsmount *),
	void (*release)(struct vfsmount *), bool force)
{
	struct nexus_vref *entry;
	struct path *held;
	unsigned int n = 0, i = 0, marks;
	bool busy = false;
	int bkt;

	marks = pins(mnt);
	mutex_lock(&fd_map_lock);
	hash_for_each(fd_hashmap, bkt, entry, node)
		if (entry->path.mnt == mnt)
			n++;
	held = n ? kmalloc_array(n, sizeof(*held), GFP_KERNEL) : NULL;
	if (n && !held) {
		mutex_unlock(&fd_map_lock);
		return -ENOMEM;
	}
	hash_for_each(fd_hashmap, bkt, entry, node) {
		if (entry->path.mnt != mnt || i == n)
			continue;
		held[i++] = entry->path;
		if (!force)
			mntput(entry->path.mnt);
	}
	/* Only when nothing else holds it: a volume still in use keeps its
	 * refs and watches working. */
	n = i;
	if (!force) {
		for (i = 0; i < marks; i++)
			mntput(mnt);
		busy = !may_umount(mnt);
		for (i = 0; i < n + marks; i++)
			mntget(mnt);
	}
	if (!busy)
		hash_for_each(fd_hashmap, bkt, entry, node)
			if (entry->path.mnt == mnt)
				entry->path = (struct path){};
	mutex_unlock(&fd_map_lock);

	if (!busy) {
		for (i = 0; i < n; i++)
			path_put(&held[i]);
		release(mnt);
	}
	kfree(held);
	if (busy)
		return -EBUSY;
	return n + marks;
}
EXPORT_SYMBOL(nexus_vref_revoke_mnt);


/* Allowed to whoever may unmount. */
long
nexus_vref_revoke_mount(struct nexus_vref_revoke __user *uarg,
	unsigned int (*pins)(struct vfsmount *),
	void (*release)(struct vfsmount *))
{
	struct nexus_vref_revoke k;
	struct path target;
	long ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&k, uarg, sizeof(k)))
		return -EFAULT;
	ret = user_path_at(AT_FDCWD, u64_to_user_ptr(k.path), 0, &target);
	if (ret)
		return ret;
	if (target.dentry != target.mnt->mnt_root) {
		path_put(&target);
		return -EINVAL;
	}
	ret = nexus_vref_revoke_mnt(target.mnt, pins, release, false);
	path_put(&target);
	return ret;
}
EXPORT_SYMBOL(nexus_vref_revoke_mount);


long
nexus_vref_ioctl(unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
		case NEXUS_VREF_CREATE:
			return nexus_vref_create(
				(struct nexus_vref_create __user *)arg);

		case NEXUS_VREF_ACQUIRE:
			return nexus_vref_acquire(
				(struct nexus_vref_op __user *)arg);

		case NEXUS_VREF_RELEASE:
			return nexus_vref_release(
				(struct nexus_vref_op __user *)arg);

		case NEXUS_VREF_OPEN:
			return nexus_vref_open(
				(struct nexus_vref_open __user *)arg);

		default:
			return -ENOTTY;
	}
}


int
nexus_vref_init(void)
{
	/* Invoked last by nexus_team_destroy (not via the generic array). */
	return 0;
}


/* Caller must hold fd_map_lock. */
static void
drain_all_locked(bool log)
{
	struct nexus_vref *entry;
	struct hlist_node *tmp;
	int bkt;

	hash_for_each_safe(fd_hashmap, bkt, tmp, entry, node) {
		struct nexus_vref_slot *slot, *stmp;
		int reaped = 0;

		if (log)
			pr_warn_ratelimited("nexus: orphan vref id=%d\n", entry->id);

		mutex_lock(&entry->slots_lock);
		list_for_each_entry_safe(slot, stmp, &entry->slots, node) {
			vref_slot_free(slot);
			reaped++;
		}
		mutex_unlock(&entry->slots_lock);
		while (reaped--)
			kref_put(&entry->ref_count, nexus_vref_destroy);
		kref_put(&entry->ref_count, nexus_vref_destroy);
	}
}


void
nexus_vref_exit(void)
{
	/* Not registered via the generic array, no unregister needed. */

	mutex_lock(&fd_map_lock);
	drain_all_locked(false);
	mutex_unlock(&fd_map_lock);

	ida_destroy(&vref_ida);
}


void
nexus_vref_team_exit(pid_t team)
{
	struct nexus_vref *entry;
	struct hlist_node *tmp;
	int bkt;

	mutex_lock(&fd_map_lock);
	hash_for_each_safe(fd_hashmap, bkt, tmp, entry, node) {
		struct nexus_vref_slot *slot, *stmp;
		int reaped = 0;

		mutex_lock(&entry->slots_lock);
		list_for_each_entry_safe(slot, stmp, &entry->slots, node) {
			if (slot->owner_team == (int)team) {
				vref_slot_free(slot);
				reaped++;
			}
		}
		mutex_unlock(&entry->slots_lock);
		while (reaped--)
			kref_put(&entry->ref_count, nexus_vref_destroy);
	}

	/* Last nexus team gone: anything left is a leak pinning mnt refs;
	 * drain so shutdown remount-ro / umount can proceed. */
	if (hlist_empty(&nexus_teams))
		drain_all_locked(true);

	mutex_unlock(&fd_map_lock);
}

/* /proc/nexus/vrefs: id, refs, owning teams, path. Root only. */
int nexus_vrefs_show(struct seq_file *m, void *v)
{
	struct nexus_vref *entry;
	struct nexus_vref_slot *slot;
	int bkt;

	mutex_lock(&fd_map_lock);
	hash_for_each(fd_hashmap, bkt, entry, node) {
		seq_printf(m, "%d\t%u\t", entry->id,
			   kref_read(&entry->ref_count));
		mutex_lock(&entry->slots_lock);
		list_for_each_entry(slot, &entry->slots, node)
			seq_printf(m, "%d,", slot->owner_team);
		mutex_unlock(&entry->slots_lock);
		seq_putc(m, '\t');
		if (entry->path.mnt)
			seq_path(m, &entry->path, "\t\n");
		seq_putc(m, '\n');
	}
	mutex_unlock(&fd_map_lock);
	return 0;
}
