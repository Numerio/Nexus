// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#include <linux/kernel.h>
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

#include "index.h"
#include "nexus.h"
#include "nexus_vfs_compat.h"
#include "nexus_xattr.h"
#include "volume.h"


#define idx_err(fmt, ...)  pr_err("nexus_idx: ERROR: " fmt, ##__VA_ARGS__)
#define idx_warn(fmt, ...) pr_warn("nexus_idx: WARN: "  fmt, ##__VA_ARGS__)

/* xattr key names for index metadata (stored on the marker file) */
#define IDX_XATTR_TYPE  NEXUS_ATTR_PREFIX "index_type"
#define IDX_XATTR_FLAGS NEXUS_ATTR_PREFIX "index_flags"

#define INDEXES_ROOT      "/system/indexes"
#define INDEXES_ROOT_LEN  16

#define UUID_STR_LEN 37
#define IDX_PATH_MAX 384

/* Store layout: <root>/<uuid>/system/<name> is visible to everyone and
 * managed by admins, <root>/<uuid>/users/<uid>/<name> belongs to one user. */
#define IDX_USER_MAX      64
#define IDX_MIGRATE_BATCH 32

struct idx_ent {
	char  name[256];
	__u32 type;
	__u32 flags;
};

static DEFINE_MUTEX(idx_migrate_lock);

static int resolve_target(int target_fd, struct file **filep,
			  struct inode **inodep, char uuid[UUID_STR_LEN])
{
	struct file *f;
	struct inode *inode;
	int ret;

	f = fget(target_fd);
	if (!f)
		return -EBADF;

	inode = file_inode(f);

	ret = nexus_uuid_for_inode(inode, uuid);
	if (ret) {
		fput(f);
		return (ret == -ENODATA) ? -EOPNOTSUPP : ret;
	}

	*filep  = f;
	*inodep = inode;
	return 0;
}

static int check_index_caps(struct inode *inode, bool need_write)
{
	return nexus_check_caps(inode, NX_FS_HAS_QUERY, need_write);
}

static int validate_index_name(const char name[256])
{
	size_t len = strnlen(name, 256);

	if (len == 0 || len == 256)
		return -EINVAL;

	if (memchr(name, '/', len))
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

/* The store is written by the kernel, whoever the caller is. */
static struct cred *idx_store_creds(const struct cred **old)
{
	struct cred *c = prepare_creds();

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

static int ensure_dir(const char *path)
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

	ret = kern_path(parent_buf, LOOKUP_DIRECTORY, &parent_path);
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
		dput(child);
		goto out_unlock;
	}

	ret = nexus_vfs_mkdir(d_inode(parent_path.dentry), child, 0755);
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

	ret = kern_path(dir, LOOKUP_DIRECTORY, &p);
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
			   __u32 flags)
{
	struct path parent_path;
	struct dentry *marker;
	__u32 le_val;
	int ret;

	ret = kern_path(dir, LOOKUP_DIRECTORY, &parent_path);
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

	ret = nexus_vfs_create(d_inode(parent_path.dentry), marker, 0644);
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

	ret = kern_path(dir, LOOKUP_DIRECTORY, &parent_path);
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

	ret = kern_path(users_dir, LOOKUP_DIRECTORY, &p);
	if (!ret) {
		path_put(&p);
		return 0;
	}
	if (ret != -ENOENT)
		return ret;
	ret = kern_path(uuid_dir, LOOKUP_DIRECTORY, &p);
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
	ret = kern_path(users_dir, LOOKUP_DIRECTORY, &p);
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
			ret = kern_path(path, 0, &p);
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

		ret = ensure_dir(sys_dir);
		if (ret)
			goto out;
		for (i = 0; i < n; i++) {
			ret = idx_make_marker(sys_dir, ents[i].name,
					      ents[i].type, ents[i].flags);
			if (ret && ret != -EEXIST)
				goto out;
		}
	} while (n == IDX_MIGRATE_BATCH);

	ret = ensure_dir(sys_dir);
	if (!ret)
		ret = ensure_dir(users_dir);
out:
	mutex_unlock(&idx_migrate_lock);
	idx_store_creds_put(c, old);
	kfree(ents);
	return ret;
}

/* Make sure the caller's own directory exists (store creds required). */
static int ensure_indexes_tree(const char *uuid)
{
	char path[IDX_PATH_MAX];
	int ret;

	ret = ensure_dir(INDEXES_ROOT);
	if (ret)
		return ret;

	ret = build_uuid_dir_path(uuid, path, sizeof(path));
	if (ret)
		return ret;
	ret = ensure_dir(path);
	if (ret)
		return ret;

	ret = idx_migrate_volume(uuid);
	if (ret)
		return ret;

	if (idx_caller_is_admin())
		return 0;
	ret = build_user_dir_path(uuid, idx_caller_uid(), path, sizeof(path));
	if (ret)
		return ret;
	return ensure_dir(path);
}

/* Look the marker up in the caller's directory, then in system/. */
static int idx_find_marker(const char *uuid, const char *name,
			   struct path *out)
{
	char dir[IDX_PATH_MAX];
	char path[IDX_PATH_MAX];
	int ret;

	if (!idx_caller_is_admin()) {
		ret = build_own_dir_path(uuid, dir, sizeof(dir));
		if (ret)
			return ret;
		ret = build_marker_path(dir, name, path, sizeof(path));
		if (ret)
			return ret;
		ret = kern_path(path, 0, out);
		if (ret != -ENOENT && ret != -ENOTDIR)
			return ret;
	}

	ret = build_system_dir_path(uuid, dir, sizeof(dir));
	if (ret)
		return ret;
	ret = build_marker_path(dir, name, path, sizeof(path));
	if (ret)
		return ret;
	return kern_path(path, 0, out);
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
		fw.ctx.pos = idctx->pos[ph];
		ret = b->f_op->iterate_shared(b, &fw.ctx);
		idctx->pos[ph] = fw.ctx.pos;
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
	struct path p;
	struct file *f;
	int ret;

	ret = kern_path(dir, LOOKUP_DIRECTORY, &p);
	if (ret)
		return ret == -ENOENT ? NULL : ERR_PTR(ret);
	f = dentry_open(&p, O_RDONLY | O_DIRECTORY, current_cred());
	path_put(&p);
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

	c = idx_store_creds(&old);
	if (!c) {
		ret = -ENOMEM;
		goto out_fput;
	}

	ret = ensure_indexes_tree(uuid);
	if (ret)
		goto out_creds;

	if (!idx_caller_is_admin()) {
		ret = idx_scan_dir(dir, NULL, 0, &count);
		if (ret < 0)
			goto out_creds;
		if (count >= IDX_USER_MAX) {
			ret = -ENOSPC;
			goto out_creds;
		}
	}

	ret = idx_make_marker(dir, req.name, req.type, req.flags);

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
	idx_store_creds_put(c, old);

out_fput:
	fput(target_file);
	return ret;
}


long nexus_index_ioctl_stat(unsigned long arg)
{
	struct nexus_index_stat req;
	struct file *target_file;
	struct inode *inode;
	char uuid[UUID_STR_LEN];
	struct path mpath;
	struct kstat kst;
	__u32 le_val;
	ssize_t xret;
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

	ret = check_index_caps(inode, false);
	if (ret)
		goto out_fput;

	ret = idx_migrate_volume(uuid);
	if (ret)
		goto out_fput;

	ret = idx_find_marker(uuid, req.name, &mpath);
	if (ret)
		goto out_fput;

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

	req.size              = 0;
	req.modification_time = (__s64)kst.mtime.tv_sec;
	req.creation_time     = (__s64)kst.ctime.tv_sec;
	req.uid               = 0;
	req.gid               = 0;

	if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
		ret = -EFAULT;
		goto out_path;
	}
	ret = 0;

out_path:
	path_put(&mpath);
out_fput:
	fput(target_file);
	return ret;
}


int nexus_index_init(void)
{
	pr_info("nexus_idx: initialized\n");
	return 0;
}

void nexus_index_exit(void)
{
	pr_info("nexus_idx: exited\n");
}
