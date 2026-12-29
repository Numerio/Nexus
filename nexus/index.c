// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#include <linux//kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/anon_inodes.h>
#include <linux/spinlock.h>
#include <linux/xattr.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/dirent.h>
#include <linux/namei.h>
#include <linux/stat.h>
#include <linux/mnt_idmapping.h>
#include <linux/version.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/uidgid.h>
#include <linux/mutex.h>
#include <linux/hashtable.h>
#include <linux/rwsem.h>
#include <linux/stringhash.h>
#include <linux/bitops.h>
#include <linux/nsproxy.h>
#include <linux/fs_struct.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>

#include "index.h"
#include "index_order.h"
#include "nexus_vfs_compat.h"
#include "nexus_xattr.h"
#include "index_journal.h"
#include "index_journal_fmt.h"
#include "index_store.h"
#include "nexus.h"
#include "volume.h"
#include "query.h"
#include "node_monitor.h"


/* xattr key names for index metadata (stored on the marker file) */
#define IDX_XATTR_TYPE  NEXUS_ATTR_PREFIX "index_type"
#define IDX_XATTR_FLAGS NEXUS_ATTR_PREFIX "index_flags"

#define INDEXES_ROOT      "/system/indexes"

#define UUID_STR_LEN NEXUS_VOL_ID_LEN
#define IDX_PATH_MAX 384

/* <uuid> is the volume identity from nexus_uuid_for_inode(): the fs uuid,
 * with ".<subvolume id>" appended on btrfs.
 * Store layout: <root>/<uuid>/system/<name> is visible to everyone and
 * managed by admins, <root>/<uuid>/users/<uid>/<name> belongs to one user. */
#define IDX_USER_MAX      64
#define IDX_MIGRATE_BATCH 32

struct idx_ent {
	char  name[256];
	__u32 type;
	__u32 flags;
};

static DEFINE_MUTEX(idx_migrate_lock);

static bool idx_store_ctx_ok(void);

static int idx_vol_check(struct inode *inode);
static void idx_vol_path_hint(struct file *f);

/* The root of f's mount as a path, only when the mount shows f's whole
 * volume: the superblock, or on btrfs a subvolume root holding f (a bind
 * mount of a subdirectory does not). No reference is taken. NULL
 * otherwise. */
static const struct path *idx_full_vol_path(struct file *f, struct path *out)
{
	struct vfsmount *mnt = f->f_path.mnt;
	struct inode *ri = d_inode(mnt->mnt_root);

	if (mnt->mnt_root != mnt->mnt_sb->s_root &&
	    !(nexus_inode_is_btrfs(ri) && ri->i_ino == 256))
		return NULL;
	if (!nexus_same_volume(file_inode(f), ri))
		return NULL;
	out->mnt = mnt;
	out->dentry = mnt->mnt_root;
	return out;
}

static int resolve_target(int target_fd, struct file **filep,
			  struct inode **inodep, char uuid[UUID_STR_LEN])
{
	struct file *f;
	struct inode *inode;
	int ret;

	if (!idx_store_ctx_ok())
		return -EPERM;

	f = fget(target_fd);
	if (!f)
		return -EBADF;

	inode = file_inode(f);

	ret = nexus_uuid_for_inode(inode, uuid);
	if (ret) {
		fput(f);
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;
	}

	ret = idx_vol_check(inode);
	if (ret) {
		fput(f);
		return ret;
	}
	idx_vol_path_hint(f);

	*filep  = f;
	*inodep = inode;
	return 0;
}

static int check_index_caps(struct inode *inode, bool need_write)
{
	return nexus_check_caps(inode, NX_FS_HAS_QUERY, need_write);
}

static bool str_has_suffix(const char *s, const char *suf)
{
	size_t sl = strlen(s), fl = strlen(suf);

	return sl > fl && strcmp(s + sl - fl, suf) == 0;
}

static int validate_index_name(const char name[256])
{
	size_t len = strnlen(name, 256);

	if (len == 0 || len == 256)
		return -EINVAL;

	if (memchr(name, '/', len))
		return -EINVAL;

	/* "." and ".." collide with directory entries. */
	if (!strcmp(name, ".") || !strcmp(name, ".."))
		return -EINVAL;

	/* Store sidecar suffixes: .data, .jnl, .dirty. */
	if (str_has_suffix(name, ".data") || str_has_suffix(name, ".jnl")
			|| str_has_suffix(name, ".dirty"))
		return -EINVAL;

	return (int)len;
}

static __u32 idx_caller_uid(void)
{
	return from_kuid(&init_user_ns, current_fsuid());
}

static bool idx_caller_is_admin(void)
{
	return idx_caller_uid() == 0 || capable(CAP_SYS_ADMIN);
}

static int build_uuid_dir_path(const char *uuid, char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s", INDEXES_ROOT, uuid);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

static int build_system_dir_path(const char *uuid, char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s/system", INDEXES_ROOT, uuid);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

static int build_users_dir_path(const char *uuid, char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s/users", INDEXES_ROOT, uuid);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

static int build_user_dir_path(const char *uuid, __u32 uid, char *buf,
			       size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s/users/%u", INDEXES_ROOT, uuid, uid);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

/* The directory the caller creates and removes in. */
static int build_own_dir_path(const char *uuid, char *buf, size_t bufsz)
{
	if (idx_caller_is_admin())
		return build_system_dir_path(uuid, buf, bufsz);
	return build_user_dir_path(uuid, idx_caller_uid(), buf, bufsz);
}

static int build_marker_path(const char *dir, const char *name,
			     char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s", dir, name);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

/* Resolve an absolute store path as init sees it. Kernel threads run on
 * init_fs, whose root is the pre-switch_root rootfs, so they look up from
 * pid 1's root instead. */
int idx_store_path(const char *abs, unsigned int flags, struct path *out)
{
	struct path root = { };
	struct task_struct *init;
	struct pid *pid;
	int ret;

	if (!(current->flags & PF_KTHREAD))
		return kern_path(abs, flags, out);

	rcu_read_lock();
	pid = get_pid(find_pid_ns(1, &init_pid_ns));
	rcu_read_unlock();
	init = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!init)
		return -ENOENT;

	task_lock(init);
	if (init->fs)
		get_fs_root(init->fs, &root);
	task_unlock(init);
	put_task_struct(init);
	if (!root.dentry)
		return -ENOENT;

	ret = vfs_path_lookup(root.dentry, root.mnt, abs, flags, out);
	path_put(&root);
	return ret;
}

/* Store paths are absolute: resolve them only where they mean what init
 * sees, never in a private mount namespace or under a chroot. */
static bool idx_store_ctx_ok(void)
{
	struct path root, init_root = { };
	struct task_struct *init;
	struct pid *pid;
	bool ok = false;

	if (current->flags & PF_KTHREAD)
		return true;

	rcu_read_lock();
	pid = get_pid(find_pid_ns(1, &init_pid_ns));
	rcu_read_unlock();
	init = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!init)
		return false;

	task_lock(init);
	if (init->fs && init->nsproxy && current->nsproxy
	    && init->nsproxy->mnt_ns == current->nsproxy->mnt_ns) {
		get_fs_root(init->fs, &init_root);
		ok = true;
	}
	task_unlock(init);
	put_task_struct(init);
	if (!ok)
		return false;

	get_fs_root(current->fs, &root);
	ok = path_equal(&root, &init_root);
	path_put(&root);
	path_put(&init_root);
	return ok;
}

/* The store is written by the kernel, whoever the caller is. */
static struct cred *idx_store_creds(const struct cred **old)
{
	struct cred *c;

	if (!idx_store_ctx_ok())
		return NULL;
	c = prepare_creds();
	if (!c)
		return NULL;
	c->fsuid = GLOBAL_ROOT_UID;
	c->fsgid = GLOBAL_ROOT_GID;
	cap_raise(c->cap_effective, CAP_DAC_OVERRIDE);
	cap_raise(c->cap_effective, CAP_CHOWN);
	*old = override_creds(c);
	return c;
}

static void idx_store_creds_put(struct cred *c, const struct cred *old)
{
	revert_creds(old);
	put_cred(c);
}

static int idx_tighten_mode(struct dentry *d, umode_t mode)
{
	struct inode *inode = d_inode(d);
	struct iattr ia = {
		.ia_valid = ATTR_MODE | ATTR_CTIME,
		.ia_mode = (inode->i_mode & ~0777) | (inode->i_mode & 0777 & mode),
	};
	int ret;

	inode_lock(inode);
	ret = notify_change(&nop_mnt_idmap, d, &ia, NULL);
	inode_unlock(inode);
	return ret;
}

static int ensure_dir(const char *path, umode_t mode)
{
	struct path parent_path;
	struct dentry *child;
	const char *slash;
	char parent_buf[IDX_PATH_MAX];
	const char *basename;
	int ret;
	size_t parent_len;

	slash = strrchr(path, '/');
	if (!slash || slash == path)
		return -EINVAL;

	basename = slash + 1;
	parent_len = (size_t)(slash - path);
	if (parent_len == 0 || parent_len >= sizeof(parent_buf))
		return -EINVAL;

	memcpy(parent_buf, path, parent_len);
	parent_buf[parent_len] = '\0';

	ret = idx_store_path(parent_buf, LOOKUP_DIRECTORY, &parent_path);
	if (ret)
		return ret;

	inode_lock(d_inode(parent_path.dentry));
	child = nexus_lookup_one(basename, parent_path.dentry);
	if (IS_ERR(child)) {
		ret = PTR_ERR(child);
		goto out_unlock;
	}

	if (d_is_positive(child)) {
		ret = d_is_dir(child) ? 0 : -ENOTDIR;
		inode_unlock(d_inode(parent_path.dentry));
		/* A directory made before the mode was tightened: tighten it. */
		if (!ret && (d_inode(child)->i_mode & 0777 & ~mode))
			ret = idx_tighten_mode(child, mode);
		dput(child);
		path_put(&parent_path);
		return ret;
	}

	ret = nexus_vfs_mkdir(d_inode(parent_path.dentry), child, mode);
	dput(child);

out_unlock:
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

struct idx_scan {
	struct dir_context ctx;
	struct idx_ent *ents;
	int n;
	int max;
	unsigned int count;
};

static bool idx_scan_actor(struct dir_context *ctx, const char *name,
			   int namlen, loff_t off, u64 ino, unsigned int type)
{
	struct idx_scan *sc = container_of(ctx, struct idx_scan, ctx);

	if (type != DT_REG)
		return true;
	sc->count++;
	if (!sc->ents)
		return true;
	if (sc->n >= sc->max)
		return false;
	if (namlen <= 0 || namlen >= (int)sizeof(sc->ents[0].name))
		return true;
	memcpy(sc->ents[sc->n].name, name, namlen);
	sc->ents[sc->n].name[namlen] = '\0';
	sc->n++;
	return true;
}

/* Walk the regular files of dir; ents may be NULL to only count. */
static int idx_scan_dir(const char *dir, struct idx_ent *ents, int max,
			unsigned int *count)
{
	struct idx_scan sc = {
		.ctx.actor = idx_scan_actor,
		.ents = ents,
		.max = max,
	};
	struct path p;
	struct file *f;
	int ret;

	ret = idx_store_path(dir, LOOKUP_DIRECTORY, &p);
	if (ret)
		return ret;
	f = dentry_open(&p, O_RDONLY | O_DIRECTORY, current_cred());
	path_put(&p);
	if (IS_ERR(f))
		return PTR_ERR(f);
	ret = iterate_dir(f, &sc.ctx);
	fput(f);
	if (ret)
		return ret;
	if (count)
		*count = sc.count;
	return ents ? sc.n : 0;
}

static int idx_make_marker(const char *dir, const char *name, __u32 type,
			   __u32 flags, umode_t mode)
{
	struct path parent_path;
	struct dentry *marker;
	__u32 le_val;
	int ret;

	ret = idx_store_path(dir, LOOKUP_DIRECTORY, &parent_path);
	if (ret)
		return ret;

	inode_lock(d_inode(parent_path.dentry));

	marker = nexus_lookup_one(name, parent_path.dentry);
	if (IS_ERR(marker)) {
		ret = PTR_ERR(marker);
		goto out_unlock;
	}

	if (d_is_positive(marker)) {
		ret = -EEXIST;
		goto out_dput;
	}

	ret = nexus_vfs_create(d_inode(parent_path.dentry), marker, mode);
	if (ret)
		goto out_dput;

	le_val = cpu_to_le32(type);
	ret = vfs_setxattr(&nop_mnt_idmap, marker, IDX_XATTR_TYPE,
			   &le_val, sizeof(le_val), 0);
	if (ret)
		goto out_dput;

	le_val = cpu_to_le32(flags);
	ret = vfs_setxattr(&nop_mnt_idmap, marker, IDX_XATTR_FLAGS,
			   &le_val, sizeof(le_val), 0);

out_dput:
	dput(marker);
out_unlock:
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

static int idx_unlink_marker(const char *dir, const char *name)
{
	struct path parent_path;
	struct dentry *marker;
	int ret;

	ret = idx_store_path(dir, LOOKUP_DIRECTORY, &parent_path);
	if (ret)
		return ret;

	inode_lock(d_inode(parent_path.dentry));

	marker = nexus_lookup_one(name, parent_path.dentry);
	if (IS_ERR(marker)) {
		ret = PTR_ERR(marker);
		goto out_unlock;
	}

	if (!d_is_positive(marker)) {
		ret = -ENOENT;
		goto out_dput;
	}

	ret = vfs_unlink(&nop_mnt_idmap, d_inode(parent_path.dentry),
			 marker, NULL);

out_dput:
	dput(marker);
out_unlock:
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

/* Flat markers from before the per-user store become system indexes. Done
 * on first access to a volume, since volumes are not known at module load.
 * The users/ directory is created last and marks the volume as migrated. */
static int idx_migrate_volume(const char *uuid)
{
	char uuid_dir[IDX_PATH_MAX];
	char users_dir[IDX_PATH_MAX];
	char sys_dir[IDX_PATH_MAX];
	char path[IDX_PATH_MAX];
	const struct cred *old;
	struct idx_ent *ents;
	struct cred *c;
	struct path p;
	int ret, n, i;

	ret = build_uuid_dir_path(uuid, uuid_dir, sizeof(uuid_dir));
	if (!ret)
		ret = build_users_dir_path(uuid, users_dir, sizeof(users_dir));
	if (!ret)
		ret = build_system_dir_path(uuid, sys_dir, sizeof(sys_dir));
	if (ret)
		return ret;

	ret = idx_store_path(users_dir, LOOKUP_DIRECTORY, &p);
	if (!ret) {
		path_put(&p);
		return 0;
	}
	if (ret != -ENOENT)
		return ret;
	ret = idx_store_path(uuid_dir, LOOKUP_DIRECTORY, &p);
	if (ret)
		return ret == -ENOENT ? 0 : ret;
	path_put(&p);

	ents = kmalloc_array(IDX_MIGRATE_BATCH, sizeof(*ents), GFP_KERNEL);
	if (!ents)
		return -ENOMEM;
	c = idx_store_creds(&old);
	if (!c) {
		kfree(ents);
		return -ENOMEM;
	}

	mutex_lock(&idx_migrate_lock);
	ret = idx_store_path(users_dir, LOOKUP_DIRECTORY, &p);
	if (!ret) {
		path_put(&p);
		goto out;
	}

	do {
		n = idx_scan_dir(uuid_dir, ents, IDX_MIGRATE_BATCH, NULL);
		if (n < 0) {
			ret = n;
			goto out;
		}

		/* Read and remove first: a marker may be named "system". */
		for (i = 0; i < n; i++) {
			ssize_t x;
			__u32 le;

			ents[i].type = 0;
			ents[i].flags = 0;
			ret = build_marker_path(uuid_dir, ents[i].name, path,
						sizeof(path));
			if (ret)
				goto out;
			ret = idx_store_path(path, 0, &p);
			if (ret)
				goto out;
			x = vfs_getxattr(&nop_mnt_idmap, p.dentry,
					 IDX_XATTR_TYPE, &le, sizeof(le));
			if (x >= 0)
				ents[i].type = le32_to_cpu(le);
			x = vfs_getxattr(&nop_mnt_idmap, p.dentry,
					 IDX_XATTR_FLAGS, &le, sizeof(le));
			if (x >= 0)
				ents[i].flags = le32_to_cpu(le);
			path_put(&p);

			ret = idx_unlink_marker(uuid_dir, ents[i].name);
			if (ret)
				goto out;
		}

		ret = ensure_dir(sys_dir, 0755);
		if (ret)
			goto out;
		for (i = 0; i < n; i++) {
			ret = idx_make_marker(sys_dir, ents[i].name,
					      ents[i].type, ents[i].flags, 0644);
			if (ret && ret != -EEXIST)
				goto out;
		}
	} while (n == IDX_MIGRATE_BATCH);

	ret = ensure_dir(sys_dir, 0755);
	if (!ret)
		ret = ensure_dir(users_dir, 0711);
out:
	mutex_unlock(&idx_migrate_lock);
	idx_store_creds_put(c, old);
	kfree(ents);
	return ret;
}

/* Make sure the caller's own directory exists (store creds required). */
static int ensure_indexes_tree(const char *uuid, bool admin, __u32 uid)
{
	char path[IDX_PATH_MAX];
	int ret;

	ret = ensure_dir(INDEXES_ROOT, 0755);
	if (ret)
		return ret;

	ret = build_uuid_dir_path(uuid, path, sizeof(path));
	if (ret)
		return ret;
	ret = ensure_dir(path, 0755);
	if (ret)
		return ret;

	ret = idx_migrate_volume(uuid);
	if (ret)
		return ret;

	if (admin)
		return 0;
	ret = build_user_dir_path(uuid, uid, path, sizeof(path));
	if (ret)
		return ret;
	/* Private: only the store (root) may look inside. */
	return ensure_dir(path, 0700);
}

/* Look the marker up in the caller's directory, then in system/. */
static int idx_find_marker(const char *uuid, const char *name,
			   struct path *out)
{
	char dir[IDX_PATH_MAX];
	char path[IDX_PATH_MAX];
	int ret;
	/* Callers may hold the store creds; the real cred is the caller. */
	const struct cred *rc = current_real_cred();
	__u32 uid = from_kuid(&init_user_ns, rc->fsuid);

	if (uid != 0 && !cap_raised(rc->cap_effective, CAP_SYS_ADMIN)) {
		ret = build_user_dir_path(uuid, uid, dir, sizeof(dir));
		if (ret)
			return ret;
		ret = build_marker_path(dir, name, path, sizeof(path));
		if (ret)
			return ret;
		ret = idx_store_path(path, 0, out);
		if (ret != -ENOENT && ret != -ENOTDIR)
			return ret;
	}

	ret = build_system_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		return ret;
	ret = build_marker_path(dir, name, path, sizeof(path));
	if (ret)
		return ret;
	return idx_store_path(path, 0, out);
}


static struct file *idx_open_dir(const char *dir);

/* Index data is kept once per volume and attribute under data/:
 * data/<name> holds the index type and data/<name>.data the ordered store.
 * The entry exists while at least one marker with that name does. */
#define IDX_DATA_SUFFIX ".data"
#define IDX_VALUE_MAX   1024

static DEFINE_MUTEX(idx_data_lock);

static int build_data_dir_path(const char *uuid, char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s/data", INDEXES_ROOT, uuid);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

static int idx_build_entry_path(const char *uuid, const char *name,
				char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s/data/%s", INDEXES_ROOT, uuid,
			 name);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

static int idx_build_data_path(const char *uuid, const char *name,
			       char *buf, size_t bufsz)
{
	int n = snprintf(buf, bufsz, "%s/%s/data/%s%s", INDEXES_ROOT, uuid,
			 name, IDX_DATA_SUFFIX);

	if (n < 0 || (size_t)n >= bufsz)
		return -ENAMETOOLONG;
	return 0;
}

/* Read the entry's index_type; missing xattr = string. */
static int idx_read_entry_type(const char *entry_path, u32 *type_out)
{
	struct path mp;
	__u32 le_val;
	ssize_t xret;
	int ret;

	ret = idx_store_path(entry_path, 0, &mp);
	if (ret)
		return ret;
	xret = vfs_getxattr(&nop_mnt_idmap, mp.dentry, IDX_XATTR_TYPE,
			    &le_val, sizeof(le_val));
	path_put(&mp);
	if (xret < 0)
		*type_out = IDXO_TYPE_STRING;
	else
		*type_out = le32_to_cpu(le_val);
	return 0;
}

/* Take a hold on the data entry, creating it for the first holder. Caller
 * runs with the store creds. A different type is refused. */
static int __idx_data_attach(struct inode *inode, const struct path *root,
			     const char *uuid, const char *name, __u32 type,
			     __u32 flags)
{
	char dir[IDX_PATH_MAX];
	char entry[IDX_PATH_MAX];
	char data[IDX_PATH_MAX];
	struct path p;
	u32 have;
	int ret;

	lockdep_assert_held(&idx_data_lock);

	ret = build_data_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		return ret;
	ret = idx_build_entry_path(uuid, name, entry, sizeof(entry));
	if (ret)
		return ret;
	ret = idx_build_data_path(uuid, name, data, sizeof(data));
	if (ret)
		return ret;

	ret = idx_store_path(entry, 0, &p);
	if (ret == 0) {
		path_put(&p);
		ret = idx_read_entry_type(entry, &have);
		/* Same answer as an existing name: no cross-user type oracle. */
		if (!ret && have != type)
			ret = -EEXIST;
		goto out;
	}
	if (ret != -ENOENT)
		goto out;

	ret = ensure_dir(dir, 0755);
	if (ret && ret != -EEXIST)
		goto out;
	ret = idx_make_marker(dir, name, type, flags, 0600);
	if (ret)
		goto out;
	if (root)
		(void)idx_store_rebuild_queue(root, name, data);
	else if (inode)
		nexus_index_mark_dirty(inode);
out:
	return ret;
}

static int idx_data_attach(struct inode *inode, const char *uuid,
			   const char *name, __u32 type, __u32 flags)
{
	int ret;

	mutex_lock(&idx_data_lock);
	ret = __idx_data_attach(inode, NULL, uuid, name, type, flags);
	mutex_unlock(&idx_data_lock);
	return ret;
}

#define IDX_HOLDER_BATCH 32

struct idx_holder {
	struct dir_context ctx;
	unsigned int uids[IDX_HOLDER_BATCH];
	int count;
};

/*
 * Only collects uids: overlay iterates with the dir locked exclusive,
 * so a lookup from here would deadlock on it.
 */
static bool idx_holder_actor(struct dir_context *ctx, const char *dname,
			     int namlen, loff_t off, u64 ino,
			     unsigned int type)
{
	struct idx_holder *h = container_of(ctx, struct idx_holder, ctx);
	unsigned int uid;
	char tmp[16];

	if (type != DT_DIR || namlen <= 0 || namlen >= (int)sizeof(tmp))
		return true;
	memcpy(tmp, dname, namlen);
	tmp[namlen] = '\0';
	if (kstrtouint(tmp, 10, &uid))
		return true;
	h->uids[h->count++] = uid;
	return h->count < IDX_HOLDER_BATCH;
}

static bool idx_has_holder(const char *uuid, const char *name)
{
	struct idx_holder h = { .ctx.actor = idx_holder_actor };
	char dir[IDX_PATH_MAX];
	char udir[IDX_PATH_MAX];
	char path[IDX_PATH_MAX];
	struct path p;
	struct file *f;
	bool found = false;
	int i;

	if (!build_system_dir_path(uuid, dir, sizeof(dir)) &&
	    !build_marker_path(dir, name, path, sizeof(path)) &&
	    idx_store_path(path, 0, &p) == 0) {
		path_put(&p);
		return true;
	}
	if (build_users_dir_path(uuid, dir, sizeof(dir)))
		return false;
	f = idx_open_dir(dir);
	if (IS_ERR_OR_NULL(f))
		return false;
	do {
		h.count = 0;
		if (iterate_dir(f, &h.ctx) < 0)
			break;
		for (i = 0; i < h.count && !found; i++) {
			if (build_user_dir_path(uuid, h.uids[i], udir,
						sizeof(udir)) ||
			    build_marker_path(udir, name, path, sizeof(path)))
				continue;
			if (idx_store_path(path, 0, &p) == 0) {
				path_put(&p);
				found = true;
			}
		}
	} while (!found && h.count == IDX_HOLDER_BATCH);
	fput(f);
	return found;
}

/* Drop the data entry once the last marker for the attribute is gone. */
static void __idx_data_release(const char *uuid, const char *name)
{
	char dir[IDX_PATH_MAX];
	char data[IDX_PATH_MAX];

	lockdep_assert_held(&idx_data_lock);

	if (!idx_has_holder(uuid, name) &&
	    !build_data_dir_path(uuid, dir, sizeof(dir)) &&
	    !idx_build_data_path(uuid, name, data, sizeof(data))) {
		(void)idx_store_unlink_sidecars(data);
		(void)idx_unlink_marker(dir, name);
	}
}

static void idx_data_release(const char *uuid, const char *name)
{
	mutex_lock(&idx_data_lock);
	__idx_data_release(uuid, name);
	mutex_unlock(&idx_data_lock);
}


/* Listing: the caller's own indexes first, then the system ones. */
struct idx_dir_ctx {
	struct file *backing[2];
	loff_t pos[2];
	int phase;
};

struct idx_fwd {
	struct dir_context ctx;
	struct dir_context *outer;
	bool skip_dots;
	bool full;
};

static bool idx_fwd_actor(struct dir_context *ctx, const char *name,
			  int namlen, loff_t off, u64 ino, unsigned int type)
{
	struct idx_fwd *fw = container_of(ctx, struct idx_fwd, ctx);

	if (fw->skip_dots && name[0] == '.' &&
	    (namlen == 1 || (namlen == 2 && name[1] == '.')))
		return true;
	if (!dir_emit(fw->outer, name, namlen, ino, type)) {
		fw->full = true;
		return false;
	}
	return true;
}

static int idx_dir_iterate(struct file *file, struct dir_context *ctx)
{
	struct idx_dir_ctx *idctx = file->private_data;
	bool have_first;
	int ret;

	if (!idctx)
		return 0;
	have_first = idctx->backing[0] != NULL;

	while (idctx->phase < 2) {
		int ph = idctx->phase;
		struct file *b = idctx->backing[ph];
		struct idx_fwd fw = {
			.ctx.actor = idx_fwd_actor,
			.outer = ctx,
			.skip_dots = ph == 1 && have_first,
		};

		if (!b) {
			idctx->phase++;
			continue;
		}
		/* iterate_dir() takes the backing dir's lock; overlay's iterator
		 * expects it held. */
		b->f_pos = idctx->pos[ph];
		ret = iterate_dir(b, &fw.ctx);
		idctx->pos[ph] = b->f_pos;
		if (ret)
			return ret;
		if (fw.full)
			return 0;
		idctx->phase++;
	}
	return 0;
}

static int idx_dir_release(struct inode *inode, struct file *file)
{
	struct idx_dir_ctx *idctx = file->private_data;
	int i;

	if (idctx) {
		for (i = 0; i < 2; i++)
			if (idctx->backing[i])
				fput(idctx->backing[i]);
		kfree(idctx);
		file->private_data = NULL;
	}
	return 0;
}

static const struct file_operations idx_dir_fops = {
	.owner          = THIS_MODULE,
	.iterate_shared = idx_dir_iterate,
	.release        = idx_dir_release,
	.llseek         = default_llseek,
};

static struct file *idx_open_dir(const char *dir)
{
	const struct cred *old;
	struct cred *c = idx_store_creds(&old);
	struct path p;
	struct file *f;
	int ret;

	if (!c)
		return ERR_PTR(-ENOMEM);

	ret = idx_store_path(dir, LOOKUP_DIRECTORY, &p);
	if (ret) {
		idx_store_creds_put(c, old);
		return ret == -ENOENT ? NULL : ERR_PTR(ret);
	}
	f = dentry_open(&p, O_RDONLY | O_DIRECTORY, c);
	path_put(&p);
	idx_store_creds_put(c, old);
	return f;
}


long nexus_index_ioctl_dir_open(unsigned long arg)
{
	struct nexus_index_dir_open req;
	struct file *target_file;
	struct inode *inode;
	char uuid[UUID_STR_LEN];
	char dir[IDX_PATH_MAX];
	struct idx_dir_ctx *idctx;
	struct file *f;
	int fd, ret, i;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	ret = resolve_target(req.target_fd, &target_file, &inode, uuid);
	if (ret)
		return ret;

	ret = check_index_caps(inode, false);
	if (ret)
		goto out_fput;

	ret = idx_migrate_volume(uuid);
	if (ret)
		goto out_fput;

	idctx = kzalloc(sizeof(*idctx), GFP_KERNEL);
	if (!idctx) {
		ret = -ENOMEM;
		goto out_fput;
	}

	if (!idx_caller_is_admin()) {
		ret = build_own_dir_path(uuid, dir, sizeof(dir));
		if (ret)
			goto out_free;
		f = idx_open_dir(dir);
		if (IS_ERR(f)) {
			ret = PTR_ERR(f);
			goto out_free;
		}
		idctx->backing[0] = f;
	}

	ret = build_system_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		goto out_free;
	f = idx_open_dir(dir);
	if (IS_ERR(f)) {
		ret = PTR_ERR(f);
		goto out_free;
	}
	idctx->backing[1] = f;

	fd = anon_inode_getfd("[nexus-index-dir]", &idx_dir_fops, idctx,
			      O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ret = fd;
		goto out_free;
	}

	fput(target_file);
	return fd;

out_free:
	for (i = 0; i < 2; i++)
		if (idctx->backing[i])
			fput(idctx->backing[i]);
	kfree(idctx);
out_fput:
	fput(target_file);
	return ret;
}


long nexus_index_ioctl_create(unsigned long arg)
{
	struct nexus_index_create req;
	struct file *target_file;
	struct inode *inode;
	char uuid[UUID_STR_LEN];
	char dir[IDX_PATH_MAX];
	const struct cred *old;
	struct cred *c;
	unsigned int count = 0;
	struct path vp;
	bool admin;
	__u32 uid;
	int ret;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	req.name[sizeof(req.name) - 1] = '\0';

	ret = validate_index_name(req.name);
	if (ret < 0)
		return ret;

	ret = resolve_target(req.target_fd, &target_file, &inode, uuid);
	if (ret)
		return ret;

	ret = check_index_caps(inode, true);
	if (ret)
		goto out_fput;

	ret = build_own_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		goto out_fput;

	/* Caller identity before the store creds replace fsuid. */
	admin = idx_caller_is_admin();
	uid = idx_caller_uid();
	c = idx_store_creds(&old);
	if (!c) {
		ret = -ENOMEM;
		goto out_fput;
	}

	ret = ensure_indexes_tree(uuid, admin, uid);
	if (ret)
		goto out_creds;

	if (!admin) {
		ret = idx_scan_dir(dir, NULL, 0, &count);
		if (ret < 0)
			goto out_creds;
		if (count >= IDX_USER_MAX) {
			ret = -ENOSPC;
			goto out_creds;
		}
	}

	mutex_lock(&idx_data_lock);
	ret = __idx_data_attach(inode, idx_full_vol_path(target_file, &vp),
				uuid, req.name, req.type, req.flags);
	if (!ret) {
		ret = idx_make_marker(dir, req.name, req.type, req.flags, 0600);
		if (ret)
			__idx_data_release(uuid, req.name);
	}
	mutex_unlock(&idx_data_lock);

out_creds:
	idx_store_creds_put(c, old);
out_fput:
	fput(target_file);
	return ret;
}


long nexus_index_ioctl_remove(unsigned long arg)
{
	struct nexus_index_remove req;
	struct file *target_file;
	struct inode *inode;
	char uuid[UUID_STR_LEN];
	char dir[IDX_PATH_MAX];
	const struct cred *old;
	struct cred *c;
	int ret;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	req.name[sizeof(req.name) - 1] = '\0';

	ret = validate_index_name(req.name);
	if (ret < 0)
		return ret;

	ret = resolve_target(req.target_fd, &target_file, &inode, uuid);
	if (ret)
		return ret;

	ret = check_index_caps(inode, true);
	if (ret)
		goto out_fput;

	ret = idx_migrate_volume(uuid);
	if (ret)
		goto out_fput;

	ret = build_own_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		goto out_fput;

	c = idx_store_creds(&old);
	if (!c) {
		ret = -ENOMEM;
		goto out_fput;
	}
	ret = idx_unlink_marker(dir, req.name);
	if (!ret)
		idx_data_release(uuid, req.name);
	idx_store_creds_put(c, old);

out_fput:
	fput(target_file);
	return ret;
}


static long idx_stat_common(unsigned long arg, bool v2);

long nexus_index_ioctl_stat(unsigned long arg)
{
	return idx_stat_common(arg, false);
}

long nexus_index_ioctl_stat2(unsigned long arg)
{
	return idx_stat_common(arg, true);
}


/* Index content storage: the ordered layer over the marker file.
 *
 * Content lives in <name>.data (see index_order.h) under one rw_semaphore
 * per index, with no inode_lock held across user copies. An in-memory
 * ino -> key map keeps "old value out, new value in" O(log n). */

struct idxo_ino_ent {
	struct hlist_node	node;
	u64			ino;
	u32			klen;
	u8			sb, mb;		/* piggyback buckets */
	bool			buckets;	/* the two bytes are valid */
	u8			key[];
};

struct idx_content_lock {
	struct hlist_node	node;
	char			path[IDX_PATH_MAX];
	struct rw_semaphore	rwsem;
	int			refcount;
	/* ino -> last indexed key, valid once the first update walks the tree. */
	struct hlist_head	ino_map[64];
	bool			ino_map_valid;
	bool			replayed;	/* journal handled for this boot */
	bool			rebuild_queued;
};

static DEFINE_HASHTABLE(idx_content_locks, 6);
static DEFINE_SPINLOCK(idx_content_locks_lock);

static struct idx_content_lock *idx_content_lock_get(const char *path)
{
	struct idx_content_lock *lk, *new_lk = NULL;
	unsigned long flags;
	u32 h;

retry:
	h = full_name_hash(NULL, path, strlen(path)) & (BIT(6) - 1);

	spin_lock_irqsave(&idx_content_locks_lock, flags);
	hash_for_each_possible(idx_content_locks, lk, node, h) {
		if (strcmp(lk->path, path) == 0) {
			lk->refcount++;
			spin_unlock_irqrestore(&idx_content_locks_lock, flags);
			kfree(new_lk);
			return lk;
		}
	}

	if (new_lk) {
		hash_add(idx_content_locks, &new_lk->node, h);
		spin_unlock_irqrestore(&idx_content_locks_lock, flags);
		return new_lk;
	}
	spin_unlock_irqrestore(&idx_content_locks_lock, flags);

	new_lk = kmalloc(sizeof(*new_lk), GFP_KERNEL);
	if (!new_lk)
		return NULL;
	strscpy(new_lk->path, path, sizeof(new_lk->path));
	init_rwsem(&new_lk->rwsem);
	new_lk->refcount = 1;
	new_lk->ino_map_valid = false;
	new_lk->replayed = false;
	new_lk->rebuild_queued = false;
	{
		int i;

		for (i = 0; i < 64; i++)
			INIT_HLIST_HEAD(&new_lk->ino_map[i]);
	}
	goto retry;
}

static void idx_ino_map_free(struct idx_content_lock *lk)
{
	int bkt;
	struct hlist_node *tmp;
	struct idxo_ino_ent *ent;

	hash_for_each_safe(lk->ino_map, bkt, tmp, ent, node) {
		hash_del(&ent->node);
		kfree(ent);
	}
	lk->ino_map_valid = false;
}

static void idx_content_lock_put(struct idx_content_lock *lk)
{
	unsigned long flags;

	if (!lk)
		return;
	spin_lock_irqsave(&idx_content_locks_lock, flags);
	lk->refcount--;
	if (lk->refcount == 0) {
		hash_del(&lk->node);
		spin_unlock_irqrestore(&idx_content_locks_lock, flags);
		/* Clean drain at idle: fold .data, reset the log. */
		(void)idx_jnl_drain(lk->path);
		idx_ino_map_free(lk);
		kfree(lk);
		return;
	}
	spin_unlock_irqrestore(&idx_content_locks_lock, flags);
}

/* A value type indexes into a marker of idx_type when: both are
 * stringy (B_STRING_TYPE / raw), or the codes match exactly. */
static bool idx_type_compatible(u32 idx_type, u32 value_type)
{
	if (idxo_key_is_stringy(idx_type) && idxo_key_is_stringy(value_type))
		return true;
	return idx_type == value_type;
}

/* Kernel-backed idxo_ops on the .data file */

static int idx_kread(void *ctx, u64 off, void *buf, u32 len)
{
	struct file *f = ctx;
	loff_t pos = (loff_t)off;
	ssize_t n = kernel_read(f, buf, len, &pos);

	if (n < 0)
		return (int)n;
	return (n == (ssize_t)len) ? 0 : -EIO;
}

static int idx_kwrite(void *ctx, u64 off, const void *buf, u32 len)
{
	struct file *f = ctx;
	loff_t pos = (loff_t)off;
	ssize_t n = kernel_write(f, buf, len, &pos);

	if (n < 0)
		return (int)n;
	return (n == (ssize_t)len) ? 0 : -EIO;
}

static u64 idx_ksize(void *ctx)
{
	struct file *f = ctx;

	return (u64)i_size_read(file_inode(f));
}

static int idx_ktruncate(void *ctx, u64 len)
{
	struct file *f = ctx;

	return vfs_truncate(&f->f_path, (loff_t)len);
}

static void *idx_kalloc(u32 size)
{
	return kvmalloc(size, GFP_KERNEL);
}

static void idx_kfree(void *ptr)
{
	kvfree(ptr);
}

/* Largest legacy record stream converted in memory. */
#define IDX_MIGRATE_MAX	(256LL << 20)

/* Open the .data file and load the tree. migrate=true converts a legacy
 * record stream in place. An image of a type other than expected_type is
 * refused with -EINVAL: callers fall back to the scan or skip. */
static int idx_tree_open(const char *data_path, bool migrate,
			 u32 expected_type, struct idxo_tree *tree,
			 struct idxo_ops *ops, struct file **filep)
{
	struct path p;
	struct file *f;
	int ret;

	ret = idx_store_path(data_path, 0, &p);
	if (ret)
		return ret;
	f = dentry_open(&p, O_RDWR | O_CLOEXEC, current_cred());
	path_put(&p);
	if (IS_ERR(f))
		return PTR_ERR(f);

	ops->read = idx_kread;
	ops->write = idx_kwrite;
	ops->size = idx_ksize;
	ops->truncate = idx_ktruncate;
	ops->alloc = idx_kalloc;
	ops->free = idx_kfree;

	tree->ops = ops;
	tree->ctx = f;
	memset(&tree->super, 0, sizeof(tree->super));

	ret = idxo_open(tree);
	if (ret == -ENOENT) {
		ret = idxo_format(tree, expected_type);
	} else if (ret == 0) {
		if (tree->super.type != expected_type)
			ret = -EINVAL;
	} else if (ret == -EBADMSG && migrate) {
		loff_t sz = i_size_read(file_inode(f));
		u8 *old = NULL;

		if (sz > IDX_MIGRATE_MAX) {
			ret = -EFBIG;
			goto fail;
		}
		if (sz > 0) {
			old = kvmalloc((size_t)sz, GFP_KERNEL);
			if (!old) {
				ret = -ENOMEM;
				goto fail;
			}
			{
				loff_t r = 0;
				ssize_t n = kernel_read(f, old, sz, &r);

				if (n != sz) {
					kvfree(old);
					ret = (n < 0) ? (int)n : -EIO;
					goto fail;
				}
			}
			ret = idxo_migrate_records(tree, expected_type, old,
						   (u64)sz);
			kvfree(old);
		} else {
			ret = idxo_format(tree, expected_type);
		}
	}
fail:
	if (ret) {
		fput(f);
		return ret;
	}
	*filep = f;
	return 0;
}

/* In-memory ino -> key map (update path) */

static struct idxo_ino_ent *idx_map_lookup(struct idx_content_lock *lk, u64 ino)
{
	struct idxo_ino_ent *ent;
	u32 h = (u32)(ino & 63);

	hlist_for_each_entry(ent, &lk->ino_map[h], node) {
		if (ent->ino == ino)
			return ent;
	}
	return NULL;
}

static void idx_map_del(struct idx_content_lock *lk, u64 ino)
{
	struct idxo_ino_ent *ent = idx_map_lookup(lk, ino);

	if (ent) {
		hash_del(&ent->node);
		kfree(ent);
	}
}

static int idx_map_set(struct idx_content_lock *lk, u64 ino,
		       const u8 *key, u32 klen, u8 sb, u8 mb, bool buckets)
{
	struct idxo_ino_ent *ent;
	u32 h = (u32)(ino & 63);

	idx_map_del(lk, ino);
	ent = kmalloc(sizeof(*ent) + klen, GFP_KERNEL);
	if (!ent)
		return -ENOMEM;
	ent->ino = ino;
	ent->klen = klen;
	ent->sb = sb;
	ent->mb = mb;
	ent->buckets = buckets;
	memcpy(ent->key, key, klen);
	hash_add(lk->ino_map, &ent->node, h);
	return 0;
}

struct idx_map_build_ctx {
	struct idx_content_lock *lk;
	int			 err;
};

static int idx_map_build_cb(u32 type, const u8 *key, u32 key_len,
			    u64 node_ino, u64 parent_ino, void *ctx)
{
	struct idx_map_build_ctx *mb = ctx;

	(void)type;
	(void)parent_ino;
	/* A second key for one ino keeps the first seen. */
	if (idx_map_lookup(mb->lk, node_ino))
		return 0;
	/* Buckets are not persisted in the tree. They are valid from live
	 * updates and replay. */
	return idx_map_set(mb->lk, node_ino, key, key_len, 0, 0, false);
}

static int idx_map_build(struct idx_content_lock *lk, struct idxo_tree *tree)
{
	struct idx_map_build_ctx mb = { .lk = lk, .err = 0 };
	int ret;

	ret = idxo_for_each_entry(tree, idx_map_build_cb, &mb);
	if (ret) {
		idx_ino_map_free(lk);
		return ret;
	}
	lk->ino_map_valid = true;
	return 0;
}

/* Journal hooks: append before apply, replay on first touch */

static void idx_buckets_for_inode(struct inode *inode, u8 *sb, u8 *mb)
{
	struct timespec64 ts;
	s64 now, age;

	*sb = 0;
	*mb = 0;
	if (!inode)
		return;

	*sb = idx_bucket_size((u64)i_size_read(inode));

	ts = inode_get_mtime(inode);
	now = (s64)ktime_get_real_seconds();
	age = now - (s64)ts.tv_sec;
	if (age < 0)
		age = 0;
	*mb = idx_bucket_mtime_age((u64)age);
}

/* Ensure the .data file of lk->path exists; caller holds the write
 * lock. */
static int idx_ensure_data_path_locked(const char *data_path)
{
	char uuid_dir[IDX_PATH_MAX];
	char dname[256 + sizeof(IDX_DATA_SUFFIX)];
	const char *slash;
	struct path parent_path;
	struct dentry *d;
	int ret;

	slash = strrchr(data_path, '/');
	if (!slash || slash == data_path)
		return -EINVAL;
	if ((size_t)(slash - data_path) >= sizeof(uuid_dir))
		return -ENAMETOOLONG;
	memcpy(uuid_dir, data_path, slash - data_path);
	uuid_dir[slash - data_path] = '\0';
	ret = snprintf(dname, sizeof(dname), "%s", slash + 1);
	if (ret < 0 || (size_t)ret >= sizeof(dname))
		return -ENAMETOOLONG;

	ret = idx_store_path(uuid_dir, LOOKUP_DIRECTORY, &parent_path);
	if (ret)
		return ret;

	inode_lock(d_inode(parent_path.dentry));
	d = nexus_lookup_one(dname, parent_path.dentry);
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
	} else if (d_is_positive(d)) {
		dput(d);
		ret = 0;
	} else {
		ret = nexus_vfs_create(d_inode(parent_path.dentry), d, 0600);
		dput(d);
	}
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

struct idx_tree_scratch {
	struct idxo_tree	tree;
	struct idxo_ops		ops;
};

struct idx_enum_scratch {
	struct idxo_tree	tree;
	struct idxo_ops		ops;
	u8			key[IDXO_KEY_MAX + 1];
	u8			upper[IDXO_KEY_MAX];
	char			marker_path[IDX_PATH_MAX];
	char			data_path[IDX_PATH_MAX];
};

/* Tree apply core. Caller holds lk->rwsem for write and has validated the
 * key. Buckets land in the ino map only. */
struct idx_parent_find {
	u64	node_ino;
	u64	parent_ino;
};

static int idx_parent_find_emit(const u8 *key, u32 key_len, u64 node_ino,
				u64 parent_ino, void *ctx)
{
	struct idx_parent_find *pf = ctx;

	(void)key;
	(void)key_len;
	if (node_ino != pf->node_ino)
		return 0;
	pf->parent_ino = parent_ino;
	return 1;
}

static int idx_apply_put_locked_body(struct idx_content_lock *lk, u32 idx_type,
				const u8 *key, u32 key_len,
				u64 node_ino, u64 parent_ino,
				u8 sb, u8 mb, bool buckets, bool keep_parent,
				struct idx_tree_scratch *s)
{
	struct file *dataf = NULL;
	int ret;

	ret = idx_ensure_data_path_locked(lk->path);
	if (ret)
		return ret;

	ret = idx_tree_open(lk->path, true, idx_type, &s->tree, &s->ops, &dataf);
	if (ret)
		return ret;

	if (!lk->ino_map_valid) {
		ret = idx_map_build(lk, &s->tree);
		if (ret)
			goto out;
	}

	{
		struct idxo_ino_ent *ent = idx_map_lookup(lk, node_ino);
		bool same_key = ent && ent->klen == key_len
			&& memcmp(ent->key, key, key_len) == 0;

		/* A hard-linked node stays under the parent it was indexed
		 * with; only a move changes it. */
		if (keep_parent && ent) {
			struct idx_parent_find pf = { node_ino, 0 };

			idxo_lookup_exact(&s->tree, ent->key, ent->klen,
					  idx_parent_find_emit, &pf);
			if (pf.parent_ino)
				parent_ino = pf.parent_ino;
		}

		if (ent && !same_key) {
			idxo_remove(&s->tree, ent->key, ent->klen, node_ino);
			idx_map_del(lk, node_ino);
			ent = NULL;
		}
		/* idxo_insert dedups memberships and refreshes parent_ino. */
		ret = idxo_insert(&s->tree, key, key_len, node_ino, parent_ino);
		if (ret == 0) {
			ret = idx_map_set(lk, node_ino, key, key_len,
					  sb, mb, buckets);
			if (ret)
				idx_map_del(lk, node_ino);
		}
	}
out:
	fput(dataf);
	return ret;
}

static int idx_apply_put_locked(struct idx_content_lock *lk, u32 idx_type,
				const u8 *key, u32 key_len,
				u64 node_ino, u64 parent_ino,
				u8 sb, u8 mb, bool buckets, bool keep_parent)
{
	struct idx_tree_scratch *s = kzalloc(sizeof(*s), GFP_KERNEL);
	int ret;

	if (!s)
		return -ENOMEM;
	ret = idx_apply_put_locked_body(lk, idx_type, key, key_len, node_ino,
					parent_ino, sb, mb, buckets, keep_parent, s);
	kfree(s);
	return ret;
}

static int idx_apply_remove_locked_body(struct idx_content_lock *lk,
				   u32 idx_type, u64 node_ino, struct idx_tree_scratch *s)
{
	struct file *dataf = NULL;
	int ret;

	ret = idx_tree_open(lk->path, true, idx_type, &s->tree, &s->ops, &dataf);
	if (ret) {
		return (ret == -ENOENT) ? 0 : ret;
	}

	if (!lk->ino_map_valid) {
		ret = idx_map_build(lk, &s->tree);
		if (ret)
			goto out;
	}

	{
		struct idxo_ino_ent *ent = idx_map_lookup(lk, node_ino);

		if (ent) {
			ret = idxo_remove(&s->tree, ent->key, ent->klen, node_ino);
			if (ret == -ENOENT)
				ret = 0; /* already gone */
			idx_map_del(lk, node_ino);
		} else {
			ret = 0;
		}
	}
out:
	fput(dataf);
	return ret;
}

static int idx_apply_remove_locked(struct idx_content_lock *lk,
				   u32 idx_type, u64 node_ino)
{
	struct idx_tree_scratch *s = kzalloc(sizeof(*s), GFP_KERNEL);
	int ret;

	if (!s)
		return -ENOMEM;
	ret = idx_apply_remove_locked_body(lk, idx_type, node_ino, s);
	kfree(s);
	return ret;
}

struct idx_replay_ctx {
	struct idx_content_lock *lk;
	u32			  idx_type;
};

static int idx_replay_put(void *ctx, u64 node_ino, u64 parent_ino,
			  const void *value, u32 value_len, u32 rec_flags,
			  u8 sb, u8 mb)
{
	struct idx_replay_ctx *rc = ctx;
	u8 *key;
	u32 key_len = 0;
	int ret;

	key = kmalloc(IDXO_KEY_MAX, GFP_KERNEL);
	if (!key)
		return -ENOMEM;
	ret = idxo_key_from_value(rc->idx_type, value, value_len,
				  key, &key_len);
	if (!ret)
		ret = idx_apply_put_locked(rc->lk, rc->idx_type, key, key_len,
					   node_ino, parent_ino, sb, mb,
					   rec_flags & IDX_REC_F_BUCKETS,
					   rec_flags & IDX_REC_F_KEEP_PARENT);
	kfree(key);
	return ret;
}

static int idx_replay_remove(void *ctx, u64 node_ino)
{
	struct idx_replay_ctx *rc = ctx;

	return idx_apply_remove_locked(rc->lk, rc->idx_type, node_ino);
}

/* Replay the leftover journal into the tree, caller holds the write lock.
 * Failure marks the index dirty and queues a rebuild. */
static void idx_ensure_replayed_locked(struct idx_content_lock *lk,
				       struct inode *any_inode,
				       const char *index_name,
				       u32 idx_type)
{
	struct idx_replay_ctx rc = { .lk = lk, .idx_type = idx_type };
	struct idx_jnl_apply_ops ops = {
		.put = idx_replay_put,
		.remove = idx_replay_remove,
		.ctx = &rc,
	};
	int ret;

	if (lk->replayed)
		return;
	lk->replayed = true;

	ret = idx_jnl_replay(lk->path, &ops);
	if (ret == -EUCLEAN || ret < 0) {
		pr_warn("nexus_idx: WARN: %s: journal replay failed (%d), scheduling rebuild\n",
			lk->path, ret);
		(void)idx_store_dirty_set(lk->path);
		nexus_index_mark_dirty(any_inode);
	}
}

/* Per-volume registry: the first index use on a volume takes one sb watch
 * reference, so foreign changes reach the index from then on. The entry
 * dies with the superblock. */
struct idx_vol {
	struct list_head	list;
	struct super_block	*sb;
	char			uuid[UUID_STR_LEN];
	bool			conflict;
	bool			pending;	/* rebuild waits for a path */
};

static LIST_HEAD(idx_vols);
static DEFINE_SPINLOCK(idx_vols_lock);
static DEFINE_MUTEX(idx_vols_create);

/* Caller holds idx_vols_lock. */
static struct idx_vol *idx_vol_lookup(struct super_block *sb)
{
	struct idx_vol *v;

	list_for_each_entry(v, &idx_vols, list)
		if (v->sb == sb)
			return v;
	return NULL;
}

/* Two live superblocks with one uuid would share a store directory:
 * both are refused. Caller holds idx_vols_lock. Returns true when a
 * new conflict appeared. */
static bool idx_vol_recompute_conflicts(void)
{
	struct idx_vol *a, *b;
	bool fresh = false;

	list_for_each_entry(a, &idx_vols, list) {
		bool c = false;

		list_for_each_entry(b, &idx_vols, list)
			if (a != b && !strncmp(a->uuid, b->uuid,
						  UUID_STRING_LEN)) {
				c = true;
				break;
			}
		if (c && !a->conflict)
			fresh = true;
		a->conflict = c;
	}
	return fresh;
}

/* -EOPNOTSUPP on a conflicting volume, so queries walk. */
static int idx_vol_check(struct inode *inode)
{
	struct idx_vol *v;
	int ret = 0;

	if (!inode || !inode->i_sb)
		return 0;
	if (nexus_volume_policy(inode) & NEXUS_VOLUME_POLICY_INDEX_OFF)
		return -EOPNOTSUPP;
	spin_lock(&idx_vols_lock);
	v = idx_vol_lookup(inode->i_sb);
	if (v && v->conflict)
		ret = -EOPNOTSUPP;
	spin_unlock(&idx_vols_lock);
	return ret;
}

static bool idx_vol_state_dirty(struct super_block *sb);
static void idx_store_root_resolve(void);
static void idx_vq_add(struct super_block *sb);
static void idx_vq_remove(struct super_block *sb);

static int idx_vol_register(struct inode *inode)
{
	struct super_block *sb;
	struct idx_vol *v;
	bool fresh;
	int ret;

	if (!inode || !inode->i_sb)
		return -EINVAL;
	sb = inode->i_sb;

	spin_lock(&idx_vols_lock);
	v = idx_vol_lookup(sb);
	ret = (v && v->conflict) ? -EOPNOTSUPP : 0;
	spin_unlock(&idx_vols_lock);
	if (v)
		return ret;

	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v)
		return -ENOMEM;
	ret = nexus_uuid_for_inode(inode, v->uuid);
	if (ret) {
		kfree(v);
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;
	}
	v->sb = sb;
	v->pending = idx_vol_state_dirty(sb);

	mutex_lock(&idx_vols_create);
	spin_lock(&idx_vols_lock);
	if (idx_vol_lookup(sb)) {
		spin_unlock(&idx_vols_lock);
		mutex_unlock(&idx_vols_create);
		kfree(v);
		return idx_vol_check(inode);
	}
	spin_unlock(&idx_vols_lock);
	if (idx_store_ctx_ok())
		idx_store_root_resolve();
	idx_vq_add(sb);
	if (!nexus_nm_sb_watch_get(sb)) {
		idx_vq_remove(sb);
		mutex_unlock(&idx_vols_create);
		kfree(v);
		return -EOPNOTSUPP;
	}
	spin_lock(&idx_vols_lock);
	list_add_tail(&v->list, &idx_vols);
	fresh = idx_vol_recompute_conflicts();
	ret = v->conflict ? -EOPNOTSUPP : 0;
	spin_unlock(&idx_vols_lock);
	mutex_unlock(&idx_vols_create);
	if (fresh)
		pr_warn_ratelimited("nexus_idx: volumes share uuid %s, indexes disabled on both\n",
				    v->uuid);
	return ret;
}

/* A kick without a path could not walk: remember it for the next index
 * operation that has the volume's path. */
static void idx_vol_set_pending(struct super_block *sb)
{
	struct idx_vol *v;

	spin_lock(&idx_vols_lock);
	v = idx_vol_lookup(sb);
	if (v)
		v->pending = true;
	spin_unlock(&idx_vols_lock);
}

static void idx_rebuild_volume(struct inode *vol, const struct path *root);
static void idx_vol_state_drop(struct super_block *sb);

/* Queue the rebuild a volume is waiting for, from the volume's own path. */
static void idx_vol_path_take(struct super_block *sb, const struct path *vp)
{
	struct inode *vol = d_inode(vp->dentry);
	struct idx_vol *v;
	bool take = false;

	if (!vol)
		return;
	spin_lock(&idx_vols_lock);
	v = idx_vol_lookup(sb);
	if (v && v->pending && !v->conflict) {
		v->pending = false;
		take = true;
	}
	spin_unlock(&idx_vols_lock);
	if (take && !nexus_index_is_dirty(vol)) {
		/* Another subvolume is the dirty one: keep waiting. */
		idx_vol_set_pending(sb);
		take = false;
	}
	if (take)
		idx_rebuild_volume(vol, vp);
}

static void idx_vol_path_hint(struct file *f)
{
	struct path vp;

	if (idx_full_vol_path(f, &vp))
		idx_vol_path_take(f->f_path.mnt->mnt_sb, &vp);
}

/* A query found the volume dirty: when its root shows the whole
 * volume (the superblock, or a btrfs subvolume), the pending rebuild can
 * be queued from it. */
void nexus_index_query_hint(const struct path *root)
{
	struct super_block *sb = root->mnt->mnt_sb;
	struct inode *ri = d_inode(root->dentry);

	if (root->mnt->mnt_root != root->dentry || !ri)
		return;
	if (root->dentry != sb->s_root &&
	    !(nexus_inode_is_btrfs(ri) && ri->i_ino == 256))
		return;
	if (!idx_store_ctx_ok() || !sb->s_root->d_inode)
		return;
	if (idx_vol_register(sb->s_root->d_inode))
		return;
	idx_vol_path_take(sb, root);
}

/* The superblock is going away and its watch with it (mark teardown). */
static void idx_kicks_purge(struct super_block *sb);

int nexus_index_vol_register(struct inode *volume_root)
{
	return idx_vol_register(volume_root);
}

void nexus_index_sb_gone(struct super_block *sb)
{
	struct idx_vol *v;

	nexus_volume_policy_sb_gone(sb);
	nexus_query_nested_sb_gone(sb);
	idx_vol_state_drop(sb);
	idx_vq_remove(sb);
	idx_kicks_purge(sb);
	spin_lock(&idx_vols_lock);
	v = idx_vol_lookup(sb);
	if (v)
		list_del(&v->list);
	idx_vol_recompute_conflicts();
	spin_unlock(&idx_vols_lock);
	kfree(v);
}


/* Foreign changes on a volume with an index in use are applied per inode by
 * a worker; the handler only queues. A full queue or a failed allocation
 * falls back to a volume-wide rebuild. */
#define IDX_Q_MAX	4096

struct idx_qitem {
	struct list_head	list;
	struct inode		*inode;		/* igrab'd; NULL for a delete */
	u64			ino;
	u64			parent;		/* 0: take it from the dentry */
	int			op;
	char			name[];		/* xattr events: index name */
};

struct idx_vq {
	struct list_head	list;
	struct super_block	*sb;
	struct list_head	items;
	unsigned int		n;
	bool			draining;
	bool			dying;
	wait_queue_head_t	wq;
};

static LIST_HEAD(idx_vqs);
static LIST_HEAD(idx_q_trash);
static DEFINE_SPINLOCK(idx_vq_lock);
static void idx_q_work_fn(struct work_struct *work);
static DECLARE_WORK(idx_q_work, idx_q_work_fn);

/* Caller holds idx_vq_lock. */
static struct idx_vq *idx_vq_find(struct super_block *sb)
{
	struct idx_vq *q;

	list_for_each_entry(q, &idx_vqs, list)
		if (q->sb == sb)
			return q;
	return NULL;
}

static void idx_q_free_items(struct list_head *items)
{
	struct idx_qitem *it, *tmp;

	list_for_each_entry_safe(it, tmp, items, list) {
		list_del(&it->list);
		if (it->inode)
			iput(it->inode);
		kfree(it);
	}
}

static void idx_vq_add(struct super_block *sb)
{
	struct idx_vq *q, *dup;
	unsigned long flags;

	q = kzalloc(sizeof(*q), GFP_KERNEL);
	if (!q)
		return;
	q->sb = sb;
	INIT_LIST_HEAD(&q->items);
	init_waitqueue_head(&q->wq);
	spin_lock_irqsave(&idx_vq_lock, flags);
	dup = idx_vq_find(sb);
	if (!dup)
		list_add_tail(&q->list, &idx_vqs);
	spin_unlock_irqrestore(&idx_vq_lock, flags);
	if (dup)
		kfree(q);
}

/* Drops what is queued and waits for a drain in progress, so no item
 * outlives the superblock. */
static void idx_vq_remove(struct super_block *sb)
{
	struct idx_vq *q;
	struct idx_qitem *it, *tmp;
	LIST_HEAD(drop);
	unsigned long flags;

	spin_lock_irqsave(&idx_vq_lock, flags);
	list_for_each_entry_safe(it, tmp, &idx_q_trash, list)
		if (it->inode && it->inode->i_sb == sb)
			list_move(&it->list, &drop);
	q = idx_vq_find(sb);
	if (q) {
		q->dying = true;
		list_splice_init(&q->items, &drop);
		q->n = 0;
	}
	spin_unlock_irqrestore(&idx_vq_lock, flags);
	idx_q_free_items(&drop);
	if (!q)
		return;
	wait_event(q->wq, !READ_ONCE(q->draining));
	spin_lock_irqsave(&idx_vq_lock, flags);
	list_del(&q->list);
	spin_unlock_irqrestore(&idx_vq_lock, flags);
	kfree(q);
}

/* The store's own directory, resolved once from init's view: changes
 * inside it are the engine's own churn, not foreign ones. */
static struct dentry *idx_store_root;

static void idx_store_root_resolve(void)
{
	struct path p;

	if (READ_ONCE(idx_store_root))
		return;
	if (idx_store_path(INDEXES_ROOT, LOOKUP_DIRECTORY, &p))
		return;
	if (cmpxchg(&idx_store_root, NULL, p.dentry))
		dput(p.dentry);
	mntput(p.mnt);
}

/* True when the entry's parent directory lies inside the store. */
bool nexus_index_dentry_in_store(struct dentry *d)
{
	struct dentry *root = READ_ONCE(idx_store_root);

	return root && d && is_subdir(READ_ONCE(d->d_parent), root);
}

/* Atomic context. */
void nexus_index_event(struct inode *inode, int op, u64 parent_ino,
		       struct inode *dir, const char *xattr_name)
{
	struct idx_qitem *it, *last;
	struct idx_vq *q;
	const char *name = "";
	unsigned long flags;
	bool overflow = false;

	if (!inode || !inode->i_sb)
		return;
	if (op == NEXUS_IDX_EV_XATTR) {
		if (!xattr_name || !nexus_xattr_is_prefixed(xattr_name))
			return;
		name = nexus_xattr_strip(xattr_name);
		if (!name[0])
			return;
	}

	spin_lock_irqsave(&idx_vq_lock, flags);
	q = idx_vq_find(inode->i_sb);
	if (q && q->dying) {
		spin_unlock_irqrestore(&idx_vq_lock, flags);
		return;
	}
	if (q && !list_empty(&q->items)) {
		last = list_last_entry(&q->items, struct idx_qitem, list);
		if (last->op == op && last->ino == inode->i_ino
		    && !strcmp(last->name, name)) {
			spin_unlock_irqrestore(&idx_vq_lock, flags);
			return;
		}
	}
	spin_unlock_irqrestore(&idx_vq_lock, flags);
	if (!q)
		goto dirty;

	it = kmalloc(sizeof(*it) + strlen(name) + 1, GFP_ATOMIC);
	if (!it)
		goto drop_all;
	it->op = op;
	it->ino = inode->i_ino;
	it->parent = parent_ino;
	strcpy(it->name, name);
	it->inode = NULL;
	if (op != NEXUS_IDX_EV_DELETE) {
		it->inode = igrab(inode);
		if (!it->inode) {
			kfree(it);
			return;
		}
	} else if (dir && nexus_inode_is_btrfs(inode)) {
		/* The parent names the subvolume the gone entry lived in. */
		it->inode = igrab(dir);
	}

	spin_lock_irqsave(&idx_vq_lock, flags);
	q = idx_vq_find(inode->i_sb);
	if (!q || q->dying) {
		list_add(&it->list, &idx_q_trash);
		spin_unlock_irqrestore(&idx_vq_lock, flags);
		goto kick;
	}
	if (q->n >= IDX_Q_MAX) {
		overflow = true;
		list_splice_init(&q->items, &idx_q_trash);
		q->n = 0;
		list_add(&it->list, &idx_q_trash);
	} else {
		list_add_tail(&it->list, &q->items);
		q->n++;
	}
	spin_unlock_irqrestore(&idx_vq_lock, flags);
	if (overflow)
		goto dirty;
kick:
	queue_work(nexus_wq, &idx_q_work);
	return;

drop_all:
	spin_lock_irqsave(&idx_vq_lock, flags);
	q = idx_vq_find(inode->i_sb);
	if (q) {
		list_splice_init(&q->items, &idx_q_trash);
		q->n = 0;
	}
	spin_unlock_irqrestore(&idx_vq_lock, flags);
	queue_work(nexus_wq, &idx_q_work);
dirty:
	nexus_index_mark_dirty_all(inode);
}

struct idx_nm {
	struct list_head	list;
	char			name[256];
};

struct idx_names {
	struct dir_context	ctx;
	struct list_head	names;
	int			err;
};

static bool idx_names_actor(struct dir_context *ctx, const char *dname,
			    int namlen, loff_t off, u64 ino,
			    unsigned int type)
{
	struct idx_names *in = container_of(ctx, struct idx_names, ctx);
	struct idx_nm *n;

	if (type != DT_REG || namlen <= 0 || namlen >= 256)
		return true;
	if (namlen > 5 && !memcmp(dname + namlen - 5, IDX_DATA_SUFFIX, 5))
		return true;
	if (namlen > 4 && !memcmp(dname + namlen - 4, ".jnl", 4))
		return true;
	if (namlen > 6 && !memcmp(dname + namlen - 6, ".dirty", 6))
		return true;
	n = kmalloc(sizeof(*n), GFP_KERNEL);
	if (!n) {
		in->err = -ENOMEM;
		return false;
	}
	memcpy(n->name, dname, namlen);
	n->name[namlen] = '\0';
	list_add_tail(&n->list, &in->names);
	return true;
}

/* The index names of a volume, listed from its store directory. */
static int idx_list_names(struct inode *root, struct list_head *out)
{
	struct idx_names in = { .names = LIST_HEAD_INIT(in.names) };
	char uuid[UUID_STR_LEN];
	char dir[IDX_PATH_MAX];
	const struct cred *old;
	struct file *f;
	struct cred *c;
	int ret;

	INIT_LIST_HEAD(out);
	ret = nexus_uuid_for_inode(root, uuid);
	if (ret)
		return ret;
	ret = build_data_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		return ret;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	in.ctx.actor = idx_names_actor;
	f = idx_open_dir(dir);
	if (IS_ERR(f)) {
		ret = PTR_ERR(f);
	} else if (f) {
		ret = iterate_dir(f, &in.ctx);
		fput(f);
	}
	idx_store_creds_put(c, old);
	if (!ret)
		ret = in.err;
	list_splice_tail_init(&in.names, out);
	return ret;
}

static void idx_names_free(struct list_head *names)
{
	struct idx_nm *n, *tmp;

	list_for_each_entry_safe(n, tmp, names, list) {
		list_del(&n->list);
		kfree(n);
	}
}

/* Re-put one inode's record for an index from its current xattr.
 * remove_gone: drop the record when the attribute is absent. */
static int idx_q_reput(struct inode *root, struct dentry *d,
		       struct inode *inode, u64 parent, const char *name,
		       bool remove_gone, bool keep_parent)
{
	char xn[XATTR_NAME_MAX + 1];
	ssize_t sz, got;
	u8 *buf;
	int ret;

	ret = nexus_xattr_build(name, strlen(name), xn, sizeof(xn));
	if (ret)
		return 0;
	sz = vfs_getxattr(&nop_mnt_idmap, d, xn, NULL, 0);
	if (sz < 0 && sz != -ENODATA && sz != -ERANGE)
		return sz == -EOPNOTSUPP ? 0 : (int)sz;
	if (sz <= 4) {
		if (remove_gone)
			return nexus_index_content_remove(root, name,
							  inode->i_ino);
		return 0;
	}
	buf = kvmalloc(sz, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	got = vfs_getxattr(&nop_mnt_idmap, d, xn, buf, sz);
	if (got > 4) {
		__le32 type;

		memcpy(&type, buf, sizeof(type));
		ret = nexus_index_content_update(inode, name, inode->i_ino,
				parent, buf + 4, (size_t)got - 4,
				le32_to_cpu(type), keep_parent);
		if (ret == -EINVAL || ret == -EOPNOTSUPP)
			ret = 0;
	} else if (got == -ENODATA && remove_gone) {
		ret = nexus_index_content_remove(root, name, inode->i_ino);
	} else {
		ret = got < 0 ? (int)got : 0;
	}
	kvfree(buf);
	return ret;
}

static int idx_q_apply(struct inode *root, struct idx_qitem *it,
		       struct list_head *names, bool *have_names)
{
	struct dentry *d = NULL;
	struct idx_nm *n;
	u64 parent = it->parent;
	int ret = 0, e;

	if (it->inode && !nexus_same_volume(it->inode, root)) {
		LIST_HEAD(local);
		bool have = false;

		ret = idx_q_apply(it->inode, it, &local, &have);
		idx_names_free(&local);
		return ret;
	}

	if (it->op == NEXUS_IDX_EV_DELETE) {
		/* root is the parent's subvolume when the event carried the
		 * parent; a subvolume root (ino 256) lives in another one. */
		if (nexus_inode_is_btrfs(root) &&
		    (!it->inode || it->ino == 256)) {
			if (it->inode)
				nexus_index_mark_dirty(root);
			else
				nexus_index_mark_dirty_all(root);
			return 0;
		}
		if (!*have_names) {
			ret = idx_list_names(root, names);
			if (ret)
				return ret;
			*have_names = true;
		}
		list_for_each_entry(n, names, list) {
			e = nexus_index_content_remove(root, n->name, it->ino);
			if (e)
				ret = e;
		}
		return ret;
	}

	d = d_find_alias(it->inode);
	if (!d && parent) {
		/* No cached name: the event's parent is enough, and a
		 * disconnected alias still reads the attributes. */
		d = d_obtain_alias(igrab(it->inode));
		if (IS_ERR(d))
			d = NULL;
	}
	if (!d)
		return 0;	/* unlinked since */
	if (!parent) {
		struct dentry *p = dget_parent(d);

		if (d_inode(p))
			parent = d_inode(p)->i_ino;
		dput(p);
	}

	if (it->op == NEXUS_IDX_EV_XATTR) {
		ret = idx_q_reput(root, d, it->inode, parent, it->name, true,
				  true);
	} else {
		if (!*have_names) {
			ret = idx_list_names(root, names);
			if (ret)
				goto out;
			*have_names = true;
		}
		list_for_each_entry(n, names, list) {
			e = idx_q_reput(root, d, it->inode, parent, n->name,
					false, false);
			if (e)
				ret = e;
		}
	}
out:
	dput(d);
	return ret;
}

static void idx_q_drain(struct super_block *sb, struct list_head *batch)
{
	struct inode *root = sb->s_root ? d_inode(sb->s_root) : NULL;
	struct list_head names;
	bool have_names = false;
	bool err = !root;
	struct idx_qitem *it, *tmp;

	INIT_LIST_HEAD(&names);
	list_for_each_entry_safe(it, tmp, batch, list) {
		if (root && idx_q_apply(root, it, &names, &have_names))
			err = true;
		list_del(&it->list);
		if (it->inode)
			iput(it->inode);
		kfree(it);
	}
	idx_names_free(&names);
	if (err && root)
		nexus_index_mark_dirty_all(root);
}

static void idx_q_work_fn(struct work_struct *work)
{
	idx_store_root_resolve();
	for (;;) {
		struct idx_vq *q, *found = NULL;
		LIST_HEAD(batch);
		LIST_HEAD(trash);
		unsigned long flags;

		spin_lock_irqsave(&idx_vq_lock, flags);
		list_splice_init(&idx_q_trash, &trash);
		list_for_each_entry(q, &idx_vqs, list) {
			if (!list_empty(&q->items) && !q->draining
			    && !q->dying) {
				found = q;
				break;
			}
		}
		if (found) {
			list_splice_init(&found->items, &batch);
			found->n = 0;
			found->draining = true;
		}
		spin_unlock_irqrestore(&idx_vq_lock, flags);
		idx_q_free_items(&trash);
		if (!found)
			break;
		idx_q_drain(found->sb, &batch);
		spin_lock_irqsave(&idx_vq_lock, flags);
		found->draining = false;
		spin_unlock_irqrestore(&idx_vq_lock, flags);
		wake_up(&found->wq);
	}
}

/* Content API: attr hook, query path, stat */

static int __nexus_index_content_update(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, size_t value_len,
			       u32 value_type, bool keep_parent)
{
	char uuid[UUID_STR_LEN];
	char marker_path[IDX_PATH_MAX];
	char data_path[IDX_PATH_MAX];
	struct idx_content_lock *lk = NULL;
	u8 *key;
	u32 key_len = 0;
	u32 idx_type = IDXO_TYPE_STRING;
	u8 sb = 0, mb = 0;
	int ret;

	if (!inode || !index_name || !value || node_ino == 0)
		return -EINVAL;
	if (value_len == 0)
		return -EINVAL;
	if (value_len > IDX_VALUE_MAX)
		value_len = IDX_VALUE_MAX;

	ret = nexus_uuid_for_inode(inode, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;

	/* Only index when the marker file exists (index was created). */
	ret = idx_build_entry_path(uuid, index_name, marker_path,
				    sizeof(marker_path));
	if (ret)
		return ret;
	{
		struct path mp;
		int mret = idx_store_path(marker_path, 0, &mp);

		if (mret)
			return (mret == -ENOENT) ? 0 : mret;
		path_put(&mp);
	}

	ret = idx_vol_register(inode);
	if (ret)
		return ret;
	ret = idx_read_entry_type(marker_path, &idx_type);
	if (ret)
		return ret;

	/* Reject values whose type differs from the marker's index_type. */
	if (!idx_type_compatible(idx_type, value_type))
		return -EINVAL;

	key = kmalloc(IDXO_KEY_MAX, GFP_KERNEL);
	if (!key)
		return -ENOMEM;
	ret = idxo_key_from_value(idx_type, value, (u32)value_len,
				  key, &key_len);
	if (ret)
		goto out_free;

	ret = idx_build_data_path(uuid, index_name, data_path,
				  sizeof(data_path));
	if (ret)
		goto out_free;

	lk = idx_content_lock_get(data_path);
	if (!lk) {
		ret = -ENOMEM;
		goto out_free;
	}

	down_write(&lk->rwsem);

	idx_ensure_replayed_locked(lk, inode, index_name, idx_type);

	/* Piggyback the two bucket columns. */
	idx_buckets_for_inode(inode, &sb, &mb);

	/* Journal first, then apply. A failed append is not fatal. */
	{
		int jret = idx_jnl_append(data_path, IDX_JNL_OP_PUT,
					   IDX_REC_F_BUCKETS | (keep_parent
						? IDX_REC_F_KEEP_PARENT : 0),
					   node_ino,
					   parent_ino, value, (u32)value_len,
					   sb, mb);

		if (jret && jret != -EAGAIN)
			pr_warn("nexus_idx: WARN: jnl append failed (%d), applying without WAL\n",
				jret);
	}

	ret = idx_apply_put_locked(lk, idx_type, key, key_len, node_ino,
				   parent_ino, sb, mb, true, keep_parent);
	if (ret)
		goto out_unlock;

	/* Cap-exceed: fold into the base structure and truncate. */
	if (idx_jnl_size(data_path) >= IDX_JNL_CAP_DEFAULT)
		(void)idx_jnl_drain(data_path);

out_unlock:
	up_write(&lk->rwsem);
	idx_content_lock_put(lk);
out_free:
	kfree(key);
	return ret;
}

static int __nexus_index_content_remove(struct inode *volume_root, const char *index_name,
			       u64 node_ino)
{
	char uuid[UUID_STR_LEN];
	char data_path[IDX_PATH_MAX];
	struct idx_content_lock *lk = NULL;
	u32 idx_type = IDXO_TYPE_STRING;
	char marker_path[IDX_PATH_MAX];
	int ret;

	if (!volume_root || !index_name || node_ino == 0)
		return -EINVAL;

	ret = nexus_uuid_for_inode(volume_root, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;

	ret = idx_build_data_path(uuid, index_name, data_path,
				  sizeof(data_path));
	if (ret)
		return ret;

	ret = idx_build_entry_path(uuid, index_name, marker_path,
				    sizeof(marker_path));
	if (ret)
		return ret;
	{
		struct path mp;
		int mret = idx_store_path(marker_path, 0, &mp);

		if (mret)
			return (mret == -ENOENT) ? 0 : mret;
		path_put(&mp);
	}
	ret = idx_vol_register(volume_root);
	if (ret)
		return ret;
	ret = idx_read_entry_type(marker_path, &idx_type);
	if (ret)
		return ret;

	lk = idx_content_lock_get(data_path);
	if (!lk)
		return -ENOMEM;

	down_write(&lk->rwsem);

	idx_ensure_replayed_locked(lk, volume_root, index_name, idx_type);

	(void)idx_jnl_append(data_path, IDX_JNL_OP_REMOVE, 0,
			     node_ino, 0, NULL, 0, 0, 0);

	ret = idx_apply_remove_locked(lk, idx_type, node_ino);
	if (ret)
		goto out_unlock;

	if (idx_jnl_size(data_path) >= IDX_JNL_CAP_DEFAULT)
		(void)idx_jnl_drain(data_path);

out_unlock:
	up_write(&lk->rwsem);
	idx_content_lock_put(lk);
	return ret;
}

/* Non-journaled tree applies for the rebuild walk, which replays
 * authoritative xattrs. */
static int __nexus_index_tree_apply_put(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, u32 value_len,
			       u32 rec_flags, u8 size_bucket, u8 mtime_bucket)
{
	char uuid[UUID_STR_LEN];
	char marker_path[IDX_PATH_MAX];
	char data_path[IDX_PATH_MAX];
	struct idx_content_lock *lk;
	u32 idx_type = IDXO_TYPE_STRING;
	u8 *key;
	u32 key_len = 0;
	int ret;

	if (!inode || !index_name || !value || node_ino == 0)
		return -EINVAL;
	if (value_len == 0)
		return -EINVAL;
	if (value_len > IDX_VALUE_MAX)
		value_len = IDX_VALUE_MAX;

	ret = nexus_uuid_for_inode(inode, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;

	ret = idx_build_entry_path(uuid, index_name, marker_path,
				    sizeof(marker_path));
	if (ret)
		return ret;
	{
		struct path mp;
		int mret = idx_store_path(marker_path, 0, &mp);

		if (mret)
			return (mret == -ENOENT) ? 0 : mret;
		path_put(&mp);
	}
	ret = idx_read_entry_type(marker_path, &idx_type);
	if (ret)
		return ret;

	key = kmalloc(IDXO_KEY_MAX, GFP_KERNEL);
	if (!key)
		return -ENOMEM;
	ret = idxo_key_from_value(idx_type, value, value_len, key, &key_len);
	if (ret)
		goto out;

	ret = idx_build_data_path(uuid, index_name, data_path,
				  sizeof(data_path));
	if (ret)
		goto out;

	lk = idx_content_lock_get(data_path);
	if (!lk) {
		ret = -ENOMEM;
		goto out;
	}

	down_write(&lk->rwsem);
	ret = idx_apply_put_locked(lk, idx_type, key, key_len, node_ino,
				   parent_ino, size_bucket, mtime_bucket,
				   rec_flags & IDX_REC_F_BUCKETS, false);
	up_write(&lk->rwsem);
	idx_content_lock_put(lk);
out:
	kfree(key);
	return ret;
}

static int __nexus_index_tree_apply_remove(struct inode *volume_root,
				  const char *index_name, u64 node_ino)
{
	char uuid[UUID_STR_LEN];
	char data_path[IDX_PATH_MAX];
	struct idx_content_lock *lk;
	u32 idx_type = IDXO_TYPE_STRING;
	char marker_path[IDX_PATH_MAX];
	int ret;

	if (!volume_root || !index_name || node_ino == 0)
		return -EINVAL;

	ret = nexus_uuid_for_inode(volume_root, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;

	ret = idx_build_data_path(uuid, index_name, data_path,
				  sizeof(data_path));
	if (ret)
		return ret;

	ret = idx_build_entry_path(uuid, index_name, marker_path,
				    sizeof(marker_path));
	if (ret)
		return ret;
	ret = idx_read_entry_type(marker_path, &idx_type);
	if (ret)
		return ret;

	lk = idx_content_lock_get(data_path);
	if (!lk)
		return -ENOMEM;

	down_write(&lk->rwsem);
	ret = idx_apply_remove_locked(lk, idx_type, node_ino);
	up_write(&lk->rwsem);
	idx_content_lock_put(lk);
	return ret;
}

/* Opaque lock handles for index_store.c (rebuild plumbing). */
void *nexus_index_lock_get(const char *data_path)
{
	return idx_content_lock_get(data_path);
}

void nexus_index_lock_put(void *lk)
{
	idx_content_lock_put(lk);
}

bool nexus_index_lock_rebuild_queued(void *lk)
{
	return ((struct idx_content_lock *)lk)->rebuild_queued;
}

void nexus_index_lock_rebuild_queued_set(void *lk, bool queued)
{
	((struct idx_content_lock *)lk)->rebuild_queued = queued;
}

void nexus_index_lock_mark_replayed(void *lk)
{
	((struct idx_content_lock *)lk)->replayed = true;
}

static u64 __nexus_index_content_size(struct inode *volume_root, const char *index_name)
{
	char uuid[UUID_STR_LEN];
	char data_path[IDX_PATH_MAX];
	struct idx_content_lock *lk = NULL;
	struct file *dataf = NULL;
	u64 bytes = 0;
	int ret;

	if (!volume_root || !index_name)
		return 0;

	ret = nexus_uuid_for_inode(volume_root, uuid);
	if (ret)
		return 0;

	ret = idx_build_data_path(uuid, index_name, data_path,
				  sizeof(data_path));
	if (ret)
		return 0;

	lk = idx_content_lock_get(data_path);
	if (!lk)
		return 0;

	down_read(&lk->rwsem);

	/* Selectivity signal: the .data size. No migration on the read path. */
	{
		struct path p;

		ret = idx_store_path(data_path, 0, &p);
		if (ret == 0) {
			dataf = dentry_open(&p, O_RDONLY | O_CLOEXEC,
					    current_cred());
			path_put(&p);
			if (!IS_ERR(dataf)) {
				bytes = (u64)i_size_read(file_inode(dataf));
				fput(dataf);
				dataf = NULL;
			}
		}
	}

	up_read(&lk->rwsem);
	idx_content_lock_put(lk);
	return bytes;
}

static int __nexus_index_probe(struct inode *volume_root, const char *index_name,
		      u32 *type_out)
{
	char uuid[UUID_STR_LEN];
	char marker_path[IDX_PATH_MAX];
	int ret;

	if (!volume_root || !index_name)
		return -EINVAL;

	ret = nexus_uuid_for_inode(volume_root, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;

	ret = idx_build_entry_path(uuid, index_name, marker_path,
				    sizeof(marker_path));
	if (ret)
		return ret;

	ret = idx_read_entry_type(marker_path, type_out);
	if (ret)
		return ret;
	return idx_vol_register(volume_root);
}

/* Collect (parent, node) pairs under the index rwsem and resolve after it
 * drops, so the emit callback cannot ABBA with the rebuild walk. */
struct idx_enum_collect {
	u64		*parents;
	u64		*nodes;
	size_t		n;
	size_t		cap;
};

static int idx_enum_bridge_emit(const u8 *key, u32 key_len,
				u64 node_ino, u64 parent_ino, void *ctx)
{
	struct idx_enum_collect *c = ctx;

	(void)key;
	(void)key_len;

	if (c->n == c->cap) {
		size_t newcap = c->cap ? c->cap * 2 : 256;
		u64 *pp, *np;

		pp = krealloc(c->parents, newcap * sizeof(*pp),
			      GFP_KERNEL_ACCOUNT);
		if (!pp)
			return -ENOMEM;
		c->parents = pp;
		np = krealloc(c->nodes, newcap * sizeof(*np),
			      GFP_KERNEL_ACCOUNT);
		if (!np)
			return -ENOMEM;
		c->nodes = np;
		c->cap = newcap;
	}
	c->parents[c->n] = parent_ino;
	c->nodes[c->n] = node_ino;
	c->n++;
	return 0;
}

/* Dirty state is per volume (superblock, plus the subvolume on btrfs), as
 * a generation pair: a foreign mutation bumps dirty_gen, a clean rebuild
 * batch that started at G sets clean_gen = G. A change whose subvolume
 * cannot be resolved (atomic context) bumps dirty_gen of the superblock's
 * IDX_SUBVOL_ALL record instead; each volume state keeps in ack_all the
 * value its rebuild started from and is dirty while that differs. A state
 * exists only while its volume is dirty or rebuilding, or once the
 * superblock record exists (it holds ack_all). */
#define IDX_SUBVOL_ALL	((u64)-1)

struct idx_vol_state {
	struct list_head	list;
	struct super_block	*sb;
	u64			subvol;
	int			dirty_gen;
	int			clean_gen;
	int			batch_gen;
	int			ack_all;
	int			batch_all;
	int			inflight;
	bool			failed;
};

static LIST_HEAD(idx_vol_states);
static DEFINE_SPINLOCK(idx_vol_lock);

struct idx_kick {
	struct list_head	list;
	struct inode		*vol;	/* s_root, igrab'd */
};

static LIST_HEAD(idx_kicks);
static DEFINE_SPINLOCK(idx_kicks_lock);
static void idx_dirty_work_fn(struct work_struct *work);
static DECLARE_WORK(idx_dirty_work, idx_dirty_work_fn);

/* Caller holds idx_vol_lock. */
static struct idx_vol_state *idx_vol_find(struct super_block *sb, u64 subvol)
{
	struct idx_vol_state *vs;

	list_for_each_entry(vs, &idx_vol_states, list)
		if (vs->sb == sb && vs->subvol == subvol)
			return vs;
	return NULL;
}

/* Caller holds idx_vol_lock. */
static int idx_vol_all_gen(struct super_block *sb)
{
	struct idx_vol_state *vs = idx_vol_find(sb, IDX_SUBVOL_ALL);

	return vs ? vs->dirty_gen : 0;
}

static bool idx_vs_dirty(const struct idx_vol_state *vs, int all)
{
	return all != (vs ? vs->ack_all : 0) ||
	       (vs && vs->dirty_gen != vs->clean_gen);
}

/* The key of an inode's volume state. May sleep. */
static int idx_vol_key(struct inode *inode, u64 *subvol)
{
	*subvol = 0;
	if (!nexus_inode_is_btrfs(inode))
		return 0;
	return nexus_inode_subvol(inode, subvol);
}

static void idx_vol_state_drop(struct super_block *sb)
{
	struct idx_vol_state *vs, *tmp;
	LIST_HEAD(drop);
	unsigned long flags;

	spin_lock_irqsave(&idx_vol_lock, flags);
	list_for_each_entry_safe(vs, tmp, &idx_vol_states, list)
		if (vs->sb == sb)
			list_move(&vs->list, &drop);
	spin_unlock_irqrestore(&idx_vol_lock, flags);
	list_for_each_entry_safe(vs, tmp, &drop, list) {
		list_del(&vs->list);
		kfree(vs);
	}
}

/* Drops the pending kicks of a superblock going away. */
static void idx_kicks_purge(struct super_block *sb)
{
	struct idx_kick *k, *tmp;
	LIST_HEAD(drop);
	unsigned long flags;

	spin_lock_irqsave(&idx_kicks_lock, flags);
	list_for_each_entry_safe(k, tmp, &idx_kicks, list)
		if (k->vol->i_sb == sb)
			list_move(&k->list, &drop);
	spin_unlock_irqrestore(&idx_kicks_lock, flags);
	list_for_each_entry_safe(k, tmp, &drop, list) {
		list_del(&k->list);
		iput(k->vol);
		kfree(k);
	}
	flush_work(&idx_dirty_work);
}

/* One pending kick per volume; callable from atomic context. */
static void idx_dirty_kick(struct inode *inode)
{
	struct idx_kick *k, *it;
	struct inode *vol;
	unsigned long flags;

	if (!inode || !inode->i_sb || !inode->i_sb->s_root)
		return;
	vol = inode->i_sb->s_root->d_inode;

	spin_lock_irqsave(&idx_kicks_lock, flags);
	list_for_each_entry(it, &idx_kicks, list) {
		if (it->vol->i_sb == vol->i_sb) {
			spin_unlock_irqrestore(&idx_kicks_lock, flags);
			return;
		}
	}
	spin_unlock_irqrestore(&idx_kicks_lock, flags);

	k = kmalloc(sizeof(*k), GFP_ATOMIC);
	if (!k)
		return;
	k->vol = igrab(vol);
	if (!k->vol) {
		kfree(k);
		return;
	}

	spin_lock_irqsave(&idx_kicks_lock, flags);
	list_for_each_entry(it, &idx_kicks, list) {
		if (it->vol->i_sb == vol->i_sb) {
			spin_unlock_irqrestore(&idx_kicks_lock, flags);
			iput(k->vol);
			kfree(k);
			return;
		}
	}
	list_add_tail(&k->list, &idx_kicks);
	spin_unlock_irqrestore(&idx_kicks_lock, flags);
	queue_work(nexus_wq, &idx_dirty_work);
}

/* Find or create the state. Caller holds idx_vol_lock. NULL on allocation
 * failure. */
static struct idx_vol_state *idx_vol_get(struct super_block *sb, u64 subvol)
{
	struct idx_vol_state *vs = idx_vol_find(sb, subvol);

	if (vs)
		return vs;
	vs = kzalloc(sizeof(*vs), GFP_ATOMIC);
	if (!vs)
		return NULL;
	vs->sb = sb;
	vs->subvol = subvol;
	list_add(&vs->list, &idx_vol_states);
	return vs;
}

static void idx_mark_dirty_key(struct inode *inode, u64 subvol)
{
	struct idx_vol_state *vs;
	unsigned long flags;

	spin_lock_irqsave(&idx_vol_lock, flags);
	vs = idx_vol_get(inode->i_sb, subvol);
	if (vs)
		vs->dirty_gen++;
	spin_unlock_irqrestore(&idx_vol_lock, flags);
	/* No state: the volume cannot be tracked, but the kick still repairs it. */
	idx_dirty_kick(inode);
}

/* May sleep. */
void nexus_index_mark_dirty(struct inode *inode)
{
	u64 subvol;

	if (!inode || !inode->i_sb)
		return;
	if (idx_vol_key(inode, &subvol))
		subvol = IDX_SUBVOL_ALL;
	idx_mark_dirty_key(inode, subvol);
}

/* Every volume of the superblock; callable from atomic context. */
void nexus_index_mark_dirty_all(struct inode *inode)
{
	if (!inode || !inode->i_sb)
		return;
	idx_mark_dirty_key(inode, IDX_SUBVOL_ALL);
}

/* Any volume of the superblock has a change not yet rebuilt. */
static bool idx_vol_state_dirty(struct super_block *sb)
{
	struct idx_vol_state *vs;
	unsigned long flags;
	bool dirty = false;
	int all;

	spin_lock_irqsave(&idx_vol_lock, flags);
	all = idx_vol_all_gen(sb);
	list_for_each_entry(vs, &idx_vol_states, list) {
		if (vs->sb != sb)
			continue;
		if (vs->subvol == IDX_SUBVOL_ALL ? vs->dirty_gen != 0 :
		    idx_vs_dirty(vs, all)) {
			dirty = true;
			break;
		}
	}
	spin_unlock_irqrestore(&idx_vol_lock, flags);
	return dirty;
}

bool nexus_index_is_dirty(struct inode *inode)
{
	struct idx_vol_state *vs;
	unsigned long flags;
	bool dirty;
	u64 subvol;

	if (!inode || !inode->i_sb)
		return false;
	if (idx_vol_key(inode, &subvol))
		return idx_vol_state_dirty(inode->i_sb);
	spin_lock_irqsave(&idx_vol_lock, flags);
	vs = idx_vol_find(inode->i_sb, subvol);
	dirty = idx_vs_dirty(vs, idx_vol_all_gen(inode->i_sb));
	spin_unlock_irqrestore(&idx_vol_lock, flags);
	return dirty;
}

/* No rebuild in flight and none failed: the batch generation is clean. */
static void idx_dirty_settle(struct inode *vol)
{
	struct idx_vol_state *vs;
	unsigned long flags;
	bool dirty, rekick;
	u64 subvol;
	int all;

	if (idx_vol_key(vol, &subvol))
		return;
	spin_lock_irqsave(&idx_vol_lock, flags);
	vs = idx_vol_find(vol->i_sb, subvol);
	if (!vs || vs->inflight != 0 || vs->failed) {
		spin_unlock_irqrestore(&idx_vol_lock, flags);
		return;
	}
	all = idx_vol_all_gen(vol->i_sb);
	if (vs->batch_gen - vs->clean_gen > 0)
		vs->clean_gen = vs->batch_gen;
	vs->ack_all = vs->batch_all;
	dirty = idx_vs_dirty(vs, all);
	/* Other subvolumes may not have seen the superblock-wide change. */
	rekick = dirty || (all != 0 && nexus_inode_is_btrfs(vol));
	if (!dirty && all == 0) {
		list_del(&vs->list);
		kfree(vs);
	}
	spin_unlock_irqrestore(&idx_vol_lock, flags);
	if (rekick)
		idx_dirty_kick(vol);
}

void nexus_index_rebuild_begin(struct inode *vol)
{
	struct idx_vol_state *vs;
	unsigned long flags;
	u64 subvol;

	if (idx_vol_key(vol, &subvol))
		return;
	spin_lock_irqsave(&idx_vol_lock, flags);
	vs = idx_vol_get(vol->i_sb, subvol);
	if (vs)
		vs->inflight++;
	spin_unlock_irqrestore(&idx_vol_lock, flags);
}

void nexus_index_rebuild_end(struct inode *vol, bool ok)
{
	struct idx_vol_state *vs;
	unsigned long flags;
	u64 subvol;

	if (idx_vol_key(vol, &subvol))
		return;
	spin_lock_irqsave(&idx_vol_lock, flags);
	vs = idx_vol_find(vol->i_sb, subvol);
	if (vs) {
		if (!ok)
			vs->failed = true;
		if (vs->inflight > 0)
			vs->inflight--;
	}
	spin_unlock_irqrestore(&idx_vol_lock, flags);
	idx_dirty_settle(vol);
}

struct idx_rebuild_all {
	struct dir_context	ctx;
	struct inode		*vol;
	const struct path	*root;
	const char		*uuid;
	unsigned int		queued;
	struct list_head	names;
};

struct idx_rebuild_name {
	struct list_head	node;
	char			name[256];
};

/* Only collects names: the dirty markers are created in the directory
 * being read, so they are written after the listing ends. */
static bool idx_rebuild_all_actor(struct dir_context *ctx, const char *dname,
				  int namlen, loff_t off, u64 ino,
				  unsigned int type)
{
	struct idx_rebuild_all *ra =
		container_of(ctx, struct idx_rebuild_all, ctx);
	struct idx_rebuild_name *n;

	if (type != DT_REG || namlen <= 0 || namlen >= (int)sizeof(n->name))
		return true;
	n = kmalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return false;
	memcpy(n->name, dname, namlen);
	n->name[namlen] = '\0';
	if (str_has_suffix(n->name, IDX_DATA_SUFFIX)
	    || str_has_suffix(n->name, ".jnl")
	    || str_has_suffix(n->name, ".dirty")) {
		kfree(n);
		return true;
	}
	list_add_tail(&n->node, &ra->names);
	return true;
}

/* root is the volume's own path, or NULL when the caller has none: the
 * rebuild then waits in the registry for an operation that does. */
static void idx_rebuild_volume(struct inode *vol, const struct path *root)
{
	struct idx_rebuild_all *ra;
	char *uuid, *dir;
	struct file *f;
	const struct cred *old;
	struct cred *c;

	if (!root) {
		idx_vol_set_pending(vol->i_sb);
		return;
	}

	ra = kzalloc(sizeof(*ra), GFP_KERNEL);
	uuid = kmalloc(UUID_STR_LEN, GFP_KERNEL);
	dir = kmalloc(IDX_PATH_MAX, GFP_KERNEL);
	if (!ra || !uuid || !dir)
		goto out;
	if (nexus_uuid_for_inode(vol, uuid))
		goto out;
	if (build_data_dir_path(uuid, dir, IDX_PATH_MAX))
		goto out;

	{
		struct idx_vol_state *vs;
		unsigned long flags;
		u64 subvol;

		if (idx_vol_key(vol, &subvol))
			goto out;
		spin_lock_irqsave(&idx_vol_lock, flags);
		vs = idx_vol_get(vol->i_sb, subvol);
		if (vs) {
			vs->batch_gen = vs->dirty_gen;
			vs->batch_all = idx_vol_all_gen(vol->i_sb);
			vs->failed = false;
		}
		spin_unlock_irqrestore(&idx_vol_lock, flags);
	}

	c = idx_store_creds(&old);
	if (!c)
		goto out;
	ra->ctx.actor = idx_rebuild_all_actor;
	ra->vol = vol;
	ra->root = root;
	ra->uuid = uuid;
	INIT_LIST_HEAD(&ra->names);
	f = idx_open_dir(dir);
	if (!IS_ERR_OR_NULL(f)) {
		(void)iterate_dir(f, &ra->ctx);
		fput(f);
	}
	{
		struct idx_rebuild_name *n, *tmp;
		char *data = kmalloc(IDX_PATH_MAX, GFP_KERNEL);
		bool off = nexus_volume_policy(vol) &
			   NEXUS_VOLUME_POLICY_INDEX_OFF;

		list_for_each_entry_safe(n, tmp, &ra->names, node) {
			if (data && !idx_build_data_path(uuid, n->name, data,
							 IDX_PATH_MAX)) {
				(void)idx_store_dirty_set(data);
				if (!off &&
				    idx_store_rebuild_queue(ra->root, n->name,
							    data) == 0)
					ra->queued++;
			}
			list_del(&n->node);
			kfree(n);
		}
		kfree(data);
	}
	idx_store_creds_put(c, old);

	/* No index on the volume: nothing to rebuild, the batch is clean. */
	if (ra->queued == 0)
		idx_dirty_settle(vol);
out:
	kfree(dir);
	kfree(uuid);
	kfree(ra);
}

static void idx_dirty_work_fn(struct work_struct *work)
{
	for (;;) {
		struct idx_kick *k;
		unsigned long flags;

		spin_lock_irqsave(&idx_kicks_lock, flags);
		k = list_first_entry_or_null(&idx_kicks, struct idx_kick, list);
		if (k)
			list_del(&k->list);
		spin_unlock_irqrestore(&idx_kicks_lock, flags);
		if (!k)
			break;
		idx_rebuild_volume(k->vol, NULL);
		iput(k->vol);
		kfree(k);
	}
}

static u64 idx_path_size(const char *path)
{
	struct path p;
	struct kstat st;
	u64 sz = 0;

	if (idx_store_path(path, 0, &p))
		return 0;
	if (!vfs_getattr(&p, &st, STATX_SIZE, AT_STATX_SYNC_AS_STAT))
		sz = st.size;
	path_put(&p);
	return sz;
}

/* Entry count and store size of one index; the data file is only opened
 * when it exists, since opening formats a missing one. */
static void idx_stat_store(struct inode *vol, const char *uuid,
			   const char *name, u32 type,
			   struct nexus_index_stat2 *r)
{
	char data[IDX_PATH_MAX];
	char jnl[IDX_PATH_MAX];
	struct idx_content_lock *lk;
	struct {
		struct idxo_tree tree;
		struct idxo_ops ops;
	} *t;
	struct file *f;
	struct path p;
	u64 dsz;
	size_t n;

	if (idx_build_data_path(uuid, name, data, sizeof(data)))
		return;
	dsz = idx_path_size(data);
	r->store_bytes = dsz;
	n = strlen(data);
	if (n > strlen(IDX_DATA_SUFFIX) &&
	    n - strlen(IDX_DATA_SUFFIX) + 5 <= sizeof(jnl)) {
		memcpy(jnl, data, n - strlen(IDX_DATA_SUFFIX));
		strcpy(jnl + n - strlen(IDX_DATA_SUFFIX), ".jnl");
		r->store_bytes += idx_path_size(jnl);
	}

	if (idx_store_dirty_exists(data))
		r->state = NEXUS_INDEX_DIRTY;
	if (nexus_index_is_dirty(vol))
		r->state = NEXUS_INDEX_DIRTY;

	lk = idx_content_lock_get(data);
	if (!lk)
		return;
	if (lk->rebuild_queued)
		r->state = NEXUS_INDEX_REBUILDING;
	if (dsz && !idx_store_path(data, 0, &p)) {
		path_put(&p);
		t = kzalloc(sizeof(*t), GFP_KERNEL);
		if (t) {
			down_read(&lk->rwsem);
			if (!idx_tree_open(data, false, type, &t->tree,
					   &t->ops, &f)) {
				r->entries = t->tree.super.entry_count;
				fput(f);
			}
			up_read(&lk->rwsem);
			kfree(t);
		}
	}
	idx_content_lock_put(lk);
}

static long idx_stat_common(unsigned long arg, bool v2)
{
	struct nexus_index_stat2 req2;
	struct nexus_index_stat req;
	struct file *target_file;
	struct inode *inode;
	char uuid[UUID_STR_LEN];
	struct path mpath;
	struct kstat kst;
	__u32 le_val;
	ssize_t xret;
	struct cred *c;
	const struct cred *old;
	bool admin;
	int ret;

	if (copy_from_user(v2 ? (void *)&req2 : (void *)&req,
			   (void __user *)arg, v2 ? sizeof(req2) : sizeof(req)))
		return -EFAULT;
	if (v2)
		req = req2.base;
	memset(&req2, 0, sizeof(req2));

	req.name[sizeof(req.name) - 1] = '\0';

	ret = validate_index_name(req.name);
	if (ret < 0)
		return ret;

	ret = resolve_target(req.target_fd, &target_file, &inode, uuid);
	if (ret)
		return ret;

	ret = check_index_caps(inode, false);
	if (ret)
		goto out_fput;

	/* Caller identity before the store creds replace fsuid. */
	admin = idx_caller_is_admin();
	c = idx_store_creds(&old);
	if (!c) {
		ret = -ENOMEM;
		goto out_fput;
	}
	ret = idx_migrate_volume(uuid);
	if (ret)
		goto out_creds;

	ret = idx_find_marker(uuid, req.name, &mpath);
	if (ret)
		goto out_creds;

	xret = vfs_getxattr(&nop_mnt_idmap, mpath.dentry, IDX_XATTR_TYPE,
			    &le_val, sizeof(le_val));
	if (xret < 0) {
		ret = (int)xret;
		goto out_path;
	}
	req.type = le32_to_cpu(le_val);

	xret = vfs_getxattr(&nop_mnt_idmap, mpath.dentry, IDX_XATTR_FLAGS,
			    &le_val, sizeof(le_val));
	if (xret < 0)
		req.flags = 0;
	else
		req.flags = le32_to_cpu(le_val);

	ret = vfs_getattr(&mpath, &kst, STATX_MTIME | STATX_CTIME,
			  AT_STATX_SYNC_AS_STAT);
	if (ret)
		goto out_path;

	/* The store is shared across users: its size is not theirs to see. */
	req.size = 0;
	req.modification_time = (__s64)kst.mtime.tv_sec;
	req.creation_time     = (__s64)kst.ctime.tv_sec;
	req.uid               = 0;
	req.gid               = 0;

	if (v2) {
		req2.base = req;
		idx_stat_store(inode, uuid, req.name, req.type, &req2);
		if (!admin) {
			req2.entries = 0;
			req2.store_bytes = 0;
		}
		if (copy_to_user((void __user *)arg, &req2, sizeof(req2))) {
			ret = -EFAULT;
			goto out_path;
		}
	} else if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
		ret = -EFAULT;
		goto out_path;
	}
	ret = 0;

out_path:
	path_put(&mpath);
out_creds:
	idx_store_creds_put(c, old);
out_fput:
	fput(target_file);
	return ret;
}

/* Queue a rebuild of one index, or of every index of the volume when
 * the name is empty. The dirty marker is set first, so a crash before
 * the worker ends still leaves the index flagged. */
long nexus_index_ioctl_rebuild(unsigned long arg)
{
	struct nexus_index_rebuild req;
	struct file *target_file;
	struct inode *inode;
	char uuid[UUID_STR_LEN];
	struct path vp, mpath;
	const struct cred *old;
	struct cred *c;
	char *data;
	int ret;

	if (!idx_caller_is_admin())
		return -EPERM;
	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	req.name[sizeof(req.name) - 1] = '\0';
	if (req.name[0]) {
		ret = validate_index_name(req.name);
		if (ret < 0)
			return ret;
	}

	ret = resolve_target(req.target_fd, &target_file, &inode, uuid);
	if (ret)
		return ret;
	ret = check_index_caps(inode, true);
	if (ret)
		goto out_fput;
	if (!idx_full_vol_path(target_file, &vp)) {
		ret = -EXDEV;
		goto out_fput;
	}

	if (!req.name[0]) {
		idx_rebuild_volume(inode, &vp);
		ret = 0;
		goto out_fput;
	}

	data = kmalloc(IDX_PATH_MAX, GFP_KERNEL);
	if (!data) {
		ret = -ENOMEM;
		goto out_fput;
	}
	c = idx_store_creds(&old);
	if (!c) {
		ret = -ENOMEM;
		goto out_free;
	}
	ret = idx_migrate_volume(uuid);
	if (ret)
		goto out_creds;
	ret = idx_find_marker(uuid, req.name, &mpath);
	if (ret)
		goto out_creds;
	path_put(&mpath);
	ret = idx_build_data_path(uuid, req.name, data, IDX_PATH_MAX);
	if (ret)
		goto out_creds;
	ret = idx_store_dirty_set(data);
	if (!ret)
		ret = idx_store_rebuild_queue(&vp, req.name, data);
out_creds:
	idx_store_creds_put(c, old);
out_free:
	kfree(data);
out_fput:
	fput(target_file);
	return ret;
}

static int __nexus_index_enum_body(struct inode *volume_root, const char *index_name,
		     const char *value, size_t value_len, bool is_glob,
		     int (*emit)(u64 parent_ino, u64 node_ino, void *ctx),
		     void *ctx, const struct cred *caller, struct idx_enum_scratch *s)
{
	char uuid[UUID_STR_LEN];
	struct idx_content_lock *lk = NULL;
	struct file *dataf = NULL;
	struct idx_enum_collect collect = { 0 };
	u32 key_len = 0;
	u32 idx_type = IDXO_TYPE_STRING;
	size_t i;
	int ret;

	if (!volume_root || !index_name || !value || !emit)
		return -EINVAL;
	if (value_len == 0 || (is_glob && value_len > IDXO_KEY_MAX))
		return -EINVAL;

	ret = nexus_uuid_for_inode(volume_root, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;

	ret = idx_build_entry_path(uuid, index_name, s->marker_path,
				    sizeof(s->marker_path));
	if (ret)
		return ret;
	ret = idx_read_entry_type(s->marker_path, &idx_type);
	if (ret)
		return ret;
	ret = idx_vol_register(volume_root);
	if (ret)
		return ret;

	if (is_glob && !idxo_key_is_stringy(idx_type))
		return -EINVAL;

	ret = idx_build_data_path(uuid, index_name, s->data_path,
				  sizeof(s->data_path));
	if (ret)
		return ret;

	/* Dirty from an earlier boot: walk, and rebuild once. */
	if (idx_store_dirty_exists(s->data_path)) {
		if (!nexus_index_is_dirty(volume_root))
			nexus_index_mark_dirty(volume_root);
		return -EAGAIN;
	}

	lk = idx_content_lock_get(s->data_path);
	if (!lk)
		return -ENOMEM;

	/* down_write: opening may migrate a legacy .data image. */
	down_write(&lk->rwsem);

	ret = idx_tree_open(s->data_path, true, idx_type, &s->tree, &s->ops, &dataf);
	if (ret)
		goto out_unlock;

	if (!is_glob) {
		ret = idxo_key_from_string(idx_type, value, (u32)value_len,
					   s->key, &key_len);
		if (ret)
			goto out_fput;
		ret = idxo_lookup_exact(&s->tree, s->key, key_len,
					idx_enum_bridge_emit, &collect);
	} else {
		int has_glob = 0;
		u32 plen = idxo_glob_prefix(value, (u32)value_len, &has_glob);
		u32 upper_len = 0;
		int uret;

		if (plen == 0) {
			/* No literal prefix to bound the range: the caller scans. */
			ret = -EOPNOTSUPP;
			goto out_fput;
		}
		memcpy(s->key, value, plen);
		key_len = plen;
		uret = idxo_glob_upper(value, plen, s->upper, &upper_len);
		if (uret == -ERANGE) {
			/* All-0xFF prefix: unbounded above. */
			ret = idxo_lookup_range(&s->tree, s->key, key_len,
						NULL, 0,
						idx_enum_bridge_emit,
						&collect);
		} else if (uret) {
			ret = uret;
			goto out_fput;
		} else {
			ret = idxo_lookup_range(&s->tree, s->key, key_len,
						s->upper, upper_len,
						idx_enum_bridge_emit,
						&collect);
		}
	}

out_fput:
	fput(dataf);
out_unlock:
	up_write(&lk->rwsem);
	idx_content_lock_put(lk);
	if (ret != 0)
		goto out_free;

	/* Resolve outside the index rwsem: the emit callback may iterate
	 * directories. */
	{
		const struct cred *sv = override_creds(caller);

		for (i = 0; i < collect.n; i++) {
			ret = emit(collect.parents[i], collect.nodes[i], ctx);
			if (ret != 0)
				break;
		}
		revert_creds(sv);
	}

out_free:
	kfree(collect.parents);
	kfree(collect.nodes);
	return ret;
}

static int __nexus_index_enum(struct inode *volume_root, const char *index_name,
		     const char *value, size_t value_len, bool is_glob,
		     int (*emit)(u64 parent_ino, u64 node_ino, void *ctx),
		     void *ctx, const struct cred *caller)
{
	struct idx_enum_scratch *s = kzalloc(sizeof(*s), GFP_KERNEL);
	int ret;

	if (!s)
		return -ENOMEM;
	ret = __nexus_index_enum_body(volume_root, index_name, value, value_len, is_glob, emit, ctx, caller, s);
	kfree(s);
	return ret;
}


/* The store is root-owned: every content operation runs with the store
 * credentials, whoever triggered it. */

static int idx_marker_type(const char *uuid, const char *name, u32 *type,
			   u32 *flags)
{
	struct path mp;
	__u32 le;
	int ret;

	ret = idx_find_marker(uuid, name, &mp);
	if (ret)
		return ret;
	*type = IDXO_TYPE_STRING;
	*flags = 0;
	if (vfs_getxattr(&nop_mnt_idmap, mp.dentry, IDX_XATTR_TYPE, &le,
			 sizeof(le)) == sizeof(le))
		*type = le32_to_cpu(le);
	if (vfs_getxattr(&nop_mnt_idmap, mp.dentry, IDX_XATTR_FLAGS, &le,
			 sizeof(le)) == sizeof(le))
		*flags = le32_to_cpu(le);
	path_put(&mp);
	return 0;
}

/* The caller must see the index (its own or a system one). Markers made
 * before the data layer get their data entry here. */
static int idx_visible_adopt(struct inode *inode, const char *index_name)
{
	char uuid[UUID_STR_LEN];
	const struct cred *old;
	struct cred *c;
	u32 type, flags;
	int ret;

	ret = nexus_uuid_for_inode(inode, uuid);
	if (ret)
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;
	ret = idx_migrate_volume(uuid);
	if (ret)
		return ret;
	ret = idx_marker_type(uuid, index_name, &type, &flags);
	if (ret)
		return ret;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = idx_data_attach(inode, uuid, index_name, type, flags);
	idx_store_creds_put(c, old);
	return ret;
}

/* Outside the store context the change is re-applied by the worker. */
static void idx_defer_xattr(struct inode *inode, const char *index_name,
			    u64 parent_ino)
{
	char xn[XATTR_NAME_MAX + 1];

	if (nexus_xattr_build(index_name, strlen(index_name), xn, sizeof(xn)))
		return;
	nexus_index_event(inode, NEXUS_IDX_EV_XATTR, parent_ino, NULL, xn);
}

int nexus_index_content_update(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, size_t value_len,
			       u32 value_type, bool keep_parent)
{
	const struct cred *old;
	struct cred *c;
	int ret;

	if (!idx_store_ctx_ok()) {
		idx_defer_xattr(inode, index_name, parent_ino);
		return 0;
	}
	/* The stale marker was set when the index went off. */
	if (nexus_volume_policy(inode) & NEXUS_VOLUME_POLICY_INDEX_OFF)
		return 0;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = __nexus_index_content_update(inode, index_name, node_ino,
					   parent_ino, value, value_len,
					   value_type, keep_parent);
	idx_store_creds_put(c, old);
	return ret;
}

int nexus_index_content_remove(struct inode *volume_root,
			       const char *index_name, u64 node_ino)
{
	const struct cred *old;
	struct cred *c;
	int ret;

	if (!idx_store_ctx_ok()) {
		idx_defer_xattr(volume_root, index_name, 0);
		return 0;
	}
	if (nexus_volume_policy(volume_root) & NEXUS_VOLUME_POLICY_INDEX_OFF)
		return 0;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = __nexus_index_content_remove(volume_root, index_name, node_ino);
	idx_store_creds_put(c, old);
	return ret;
}

int nexus_index_tree_apply_put(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, u32 value_len,
			       u32 rec_flags, u8 size_bucket, u8 mtime_bucket)
{
	const struct cred *old;
	struct cred *c;
	int ret;

	ret = idx_vol_check(inode);
	if (ret)
		return ret;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = __nexus_index_tree_apply_put(inode, index_name, node_ino,
					   parent_ino, value, value_len,
					   rec_flags, size_bucket,
					   mtime_bucket);
	idx_store_creds_put(c, old);
	return ret;
}

int nexus_index_tree_apply_remove(struct inode *volume_root,
				  const char *index_name, u64 node_ino)
{
	const struct cred *old;
	struct cred *c;
	int ret;

	ret = idx_vol_check(volume_root);
	if (ret)
		return ret;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = __nexus_index_tree_apply_remove(volume_root, index_name,
					      node_ino);
	idx_store_creds_put(c, old);
	return ret;
}

u64 nexus_index_content_size(struct inode *volume_root,
			     const char *index_name)
{
	const struct cred *old;
	struct cred *c;
	u64 ret;

	if (idx_vol_check(volume_root))
		return 0;
	c = idx_store_creds(&old);
	if (!c)
		return 0;
	ret = __nexus_index_content_size(volume_root, index_name);
	idx_store_creds_put(c, old);
	return ret;
}

int nexus_index_probe(struct inode *volume_root, const char *index_name,
		      u32 *type_out)
{
	const struct cred *old;
	struct cred *c;
	int ret;

	if (!volume_root || !index_name)
		return -EINVAL;
	ret = idx_vol_check(volume_root);
	if (!ret)
		ret = idx_visible_adopt(volume_root, index_name);
	if (ret)
		return ret;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = __nexus_index_probe(volume_root, index_name, type_out);
	idx_store_creds_put(c, old);
	return ret;
}

int nexus_index_enum(struct inode *volume_root, const char *index_name,
		     const char *value, size_t value_len, bool is_glob,
		     int (*emit)(u64 parent_ino, u64 node_ino, void *ctx),
		     void *ctx)
{
	const struct cred *old;
	struct cred *c;
	int ret;

	if (!volume_root || !index_name)
		return -EINVAL;
	ret = idx_vol_check(volume_root);
	if (!ret)
		ret = idx_visible_adopt(volume_root, index_name);
	if (ret)
		return ret;
	c = idx_store_creds(&old);
	if (!c)
		return -ENOMEM;
	ret = __nexus_index_enum(volume_root, index_name, value, value_len,
				 is_glob, emit, ctx, old);
	idx_store_creds_put(c, old);
	return ret;
}

int nexus_index_init(void)
{
	int ret;

	ret = nexus_index_journal_init();
	if (ret)
		return ret;
	ret = nexus_index_store_init();
	if (ret) {
		nexus_index_journal_exit();
		return ret;
	}
	pr_info("nexus_idx: initialized\n");
	return 0;
}

void nexus_index_exit(void)
{
	cancel_work_sync(&idx_dirty_work);
	cancel_work_sync(&idx_q_work);
	idx_q_free_items(&idx_q_trash);
	if (idx_store_root) {
		dput(idx_store_root);
		idx_store_root = NULL;
	}
	for (;;) {
		struct idx_kick *k = list_first_entry_or_null(&idx_kicks,
						struct idx_kick, list);

		if (!k)
			break;
		list_del(&k->list);
		iput(k->vol);
		kfree(k);
	}
	/* Module exit: pop each lock under the spinlock, drain outside it. */
	for (;;) {
		struct idx_content_lock *lk;
		unsigned long flags;
		char path[IDX_PATH_MAX];
		int bkt;
		bool found = false;

		spin_lock_irqsave(&idx_content_locks_lock, flags);
		hash_for_each(idx_content_locks, bkt, lk, node) {
			strscpy(path, lk->path, sizeof(path));
			hash_del(&lk->node);
			found = true;
			break;
		}
		spin_unlock_irqrestore(&idx_content_locks_lock, flags);
		if (!found)
			break;
		(void)idx_jnl_drain(path);
		idx_ino_map_free(lk);
		kfree(lk);
	}

	for (;;) {
		struct idx_vol *v;

		spin_lock(&idx_vols_lock);
		v = list_first_entry_or_null(&idx_vols, struct idx_vol, list);
		if (v)
			list_del(&v->list);
		spin_unlock(&idx_vols_lock);
		if (!v)
			break;
		nexus_nm_sb_watch_put(v->sb);
		kfree(v);
	}

	nexus_index_store_exit();
	nexus_index_journal_exit();
	pr_info("nexus_idx: exited\n");
}
