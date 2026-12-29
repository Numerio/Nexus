// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_store.c: sidecar files and the background rebuild walk.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/xattr.h>
#include <linux/namei.h>
#include <linux/dirent.h>
#include <linux/stat.h>
#include <linux/mnt_idmapping.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>
#include <linux/string.h>
#include <linux/version.h>

#include "index_store.h"
#include "index.h"
#include "index_journal.h"
#include "index_journal_fmt.h"
#include "nexus.h"
#include "nexus_vfs_compat.h"
#include "volume.h"
#include "nexus_xattr.h"
#include "volume.h"

#define st_info(fmt, ...) pr_info("nexus_idx: " fmt, ##__VA_ARGS__)

#define IDX_DATA_SUFFIX  ".data"
#define IDX_DIRTY_SUFFIX ".dirty"

#define IDX_REBUILD_MAX_DEPTH 2048
#define ATTR_PREFIX_STR      NEXUS_ATTR_PREFIX

/* Same values index.c uses for its marker paths. */
#ifndef INDEXES_ROOT
#define INDEXES_ROOT      "/system/indexes"
#endif
#ifndef UUID_STR_LEN
#define UUID_STR_LEN 64
#endif
#ifndef IDX_PATH_MAX
#define IDX_PATH_MAX 384
#endif

#define st_lookup_one nexus_lookup_one

/* Replace the trailing suffix of an absolute sibling path. */
static int idx_sibling_path(const char *data_path, const char *old_sfx,
			    const char *new_sfx, char *buf, size_t bufsz)
{
	size_t base;

	if (strlen(data_path) < strlen(old_sfx))
		return -EINVAL;
	base = strlen(data_path) - strlen(old_sfx);
	if (strcmp(data_path + base, old_sfx) != 0)
		return -EINVAL;
	if (base + strlen(new_sfx) + 1 > bufsz)
		return -ENAMETOOLONG;
	memcpy(buf, data_path, base);
	strcpy(buf + base, new_sfx);
	return 0;
}

/* Create an empty sibling file; parent must be locked by the caller. */
static int idx_ensure_sibling(struct dentry *parent_dentry, const char *fname)
{
	struct dentry *d;
	int ret;

	d = st_lookup_one(fname, parent_dentry);
	if (IS_ERR(d))
		return PTR_ERR(d);

	if (d_is_positive(d)) {
		dput(d);
		return 0;
	}

	ret = nexus_vfs_create(d_inode(parent_dentry), d, 0600);
	dput(d);
	return ret;
}

/* Unlink an absolute path; -ENOENT is not an error. */
static int idx_unlink_abs(const char *path)
{
	struct path parent_path;
	struct dentry *d;
	const char *slash;
	int ret;

	slash = strrchr(path, '/');
	if (!slash || slash == path)
		return -EINVAL;

	{
		char dir[IDX_PATH_MAX];
		size_t dlen = slash - path;

		if (dlen >= sizeof(dir))
			return -ENAMETOOLONG;
		memcpy(dir, path, dlen);
		dir[dlen] = '\0';
		ret = idx_store_path(dir, LOOKUP_DIRECTORY, &parent_path);
	}
	if (ret)
		return (ret == -ENOENT) ? 0 : ret;

	inode_lock(d_inode(parent_path.dentry));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
	{
		struct qstr q = QSTR(slash + 1);

		d = lookup_one(&nop_mnt_idmap, &q, parent_path.dentry);
	}
#else
	d = lookup_one_len(slash + 1, parent_path.dentry, strlen(slash + 1));
#endif
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
	} else if (d_is_positive(d)) {
		ret = vfs_unlink(&nop_mnt_idmap, d_inode(parent_path.dentry),
				 d, NULL);
		dput(d);
	} else {
		dput(d);
		ret = 0;
	}
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

/* Dirty flag: "<name>.dirty" sibling, present while a rebuild is pending. */

static int idx_dirty_set_op(const char *data_path)
{
	char dirty_path[IDX_PATH_MAX];
	char uuid_dir[IDX_PATH_MAX];
	char fname[sizeof(IDX_DIRTY_SUFFIX) + 256];
	const char *slash;
	struct path parent_path;
	int ret;

	ret = idx_sibling_path(data_path, IDX_DATA_SUFFIX, IDX_DIRTY_SUFFIX,
			       dirty_path, sizeof(dirty_path));
	if (ret)
		return ret;

	slash = strrchr(dirty_path, '/');
	if (!slash || slash == dirty_path)
		return -EINVAL;
	if ((size_t)(slash - dirty_path) >= sizeof(uuid_dir))
		return -ENAMETOOLONG;
	memcpy(uuid_dir, dirty_path, (size_t)(slash - dirty_path));
	uuid_dir[slash - dirty_path] = '\0';
	snprintf(fname, sizeof(fname), "%s", slash + 1);

	ret = idx_store_path(uuid_dir, LOOKUP_DIRECTORY, &parent_path);
	if (ret)
		return ret;

	inode_lock(d_inode(parent_path.dentry));
	ret = idx_ensure_sibling(parent_path.dentry, fname);
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

static int idx_dirty_clear_op(const char *data_path)
{
	char dirty_path[IDX_PATH_MAX];
	int ret;

	ret = idx_sibling_path(data_path, IDX_DATA_SUFFIX, IDX_DIRTY_SUFFIX,
			       dirty_path, sizeof(dirty_path));
	if (ret)
		return ret;

	return idx_unlink_abs(dirty_path);
}

int idx_store_dirty_set(const char *data_path)
{
	return idx_dirty_set_op(data_path);
}

int idx_store_dirty_clear(const char *data_path)
{
	return idx_dirty_clear_op(data_path);
}

int idx_store_dirty_exists(const char *data_path)
{
	char dirty_path[IDX_PATH_MAX];
	struct path p;
	int ret;

	ret = idx_sibling_path(data_path, IDX_DATA_SUFFIX, IDX_DIRTY_SUFFIX,
			       dirty_path, sizeof(dirty_path));
	if (ret)
		return 0;
	ret = idx_store_path(dirty_path, 0, &p);
	if (ret)
		return 0;
	path_put(&p);
	return 1;
}

/* Background rebuild walk: re-create the tree from user.beos.<name>. */

struct idx_rebuild_work {
	struct work_struct	 work;
	struct list_head	 node;
	bool			 stop;
	struct inode		*vol_root;	/* s_root, igrab'd */
	u64			 vol_subvol;
	bool			 vol_subvol_ok;
	struct path		 root;		/* volume root, path_get'd */
	void			*lk;		/* index.c lock ref */
	char			 index_name[256];
	char			 data_path[IDX_PATH_MAX];
};

static DEFINE_SPINLOCK(idx_rebuild_lock);
static LIST_HEAD(idx_rebuild_list);
static DECLARE_WAIT_QUEUE_HEAD(idx_rebuild_wq);

struct idx_rebuild_dir {
	struct list_head	 node;
	struct path		 path;
	int			 depth;
};

struct idx_rebuild_iter {
	struct idx_rebuild_work	*rw;
	struct dir_context	 base;
	struct path		 root_path;
	const char		*index_name;
	struct list_head	 pending;
	char			 xattr_name[XATTR_NAME_MAX + 1];
	char			 nbuf[256];
	char			*payload;
	size_t			 payload_cap;
	int			 depth;
	int			 err;
	u64			 scanned;
	u64			 indexed;
};

/* Directories are only queued here, never iterated: the walk is
 * driven iteratively by idx_rebuild_work_fn to keep the stack flat. */
static bool idx_rebuild_emit(struct dir_context *ctx, const char *name,
			     int namlen, loff_t offset, u64 ino,
			     unsigned int d_type)
{
	struct idx_rebuild_iter *wi =
		container_of(ctx, struct idx_rebuild_iter, base);
	struct dentry *child;
	struct inode *inode;

	(void)offset;
	(void)ino;
	(void)d_type;

	if (READ_ONCE(wi->rw->stop))
		return false;
	if (namlen <= 0 || namlen > 255)
		return true;
	if (name[0] == '.' && (namlen == 1 || (namlen == 2 && name[1] == '.')))
		return true;

	memcpy(wi->nbuf, name, namlen);
	wi->nbuf[namlen] = '\0';

	child = st_lookup_one(wi->nbuf, wi->root_path.dentry);
	if (IS_ERR(child)) {
		int e = PTR_ERR(child);

		if (e == -ESTALE || e == -ENOENT || e == -ENOTDIR)
			return true;
		wi->err = e;
		return false;
	}

	inode = d_inode(child);
	if (!inode) {
		dput(child);
		return true;
	}
	/* Another subvolume has its own index: the query walk covers it. */
	if (wi->rw->vol_subvol_ok ?
	    !nexus_inode_in_subvol(inode, wi->rw->vol_subvol) :
	    !nexus_same_volume(inode, wi->rw->vol_root)) {
		dput(child);
		return true;
	}
	wi->scanned++;

	if (S_ISREG(inode->i_mode)) {
		ssize_t got;

		got = vfs_getxattr(&nop_mnt_idmap, child, wi->xattr_name,
				   NULL, 0);
		if (got > 4 && (size_t)got > wi->payload_cap) {
			kvfree(wi->payload);
			wi->payload_cap = 0;
			wi->payload = kvmalloc(got, GFP_KERNEL);
			if (!wi->payload) {
				dput(child);
				wi->err = -ENOMEM;
				return false;
			}
			wi->payload_cap = got;
		}
		if (got > 4)
			got = vfs_getxattr(&nop_mnt_idmap, child,
					   wi->xattr_name, wi->payload,
					   wi->payload_cap);
		if (got > 4) {
			/* Payload is a 4-byte le type then the data. */
			struct timespec64 ts;
			s64 now, age;
			u8 sb, mb;
			u64 parent_ino = 0;
			int pret;

			if (wi->root_path.dentry->d_inode)
				parent_ino =
				  wi->root_path.dentry->d_inode->i_ino;

			sb = idx_bucket_size((u64)i_size_read(inode));
			ts = inode_get_mtime(inode);
			now = (s64)ktime_get_real_seconds();
			age = now - (s64)ts.tv_sec;
			if (age < 0)
				age = 0;
			mb = idx_bucket_mtime_age((u64)age);

			pret = nexus_index_tree_apply_put(inode,
					wi->index_name,
					inode->i_ino, parent_ino,
					wi->payload + 4, (u32)got - 4,
					IDX_REC_F_BUCKETS, sb, mb);
			if (pret)
				wi->err = pret;
			else
				wi->indexed++;
		}
	} else if (S_ISDIR(inode->i_mode) &&
		   wi->depth >= IDX_REBUILD_MAX_DEPTH) {
		/* An incomplete rebuild must leave the index dirty. */
		if (!wi->err)
			wi->err = -ELOOP;
		dput(child);
		return false;
	} else if (S_ISDIR(inode->i_mode)) {
		struct idx_rebuild_dir *d = kmalloc(sizeof(*d), GFP_KERNEL);

		if (!d) {
			if (!wi->err)
				wi->err = -ENOMEM;
			dput(child);
			return false;
		}
		d->path.dentry = dget(child);
		d->path.mnt = mntget(wi->root_path.mnt);
		d->depth = wi->depth + 1;
		list_add(&d->node, &wi->pending);
	}

	dput(child);
	return !READ_ONCE(wi->rw->stop);
}

/* Drops the refs the queue path handed over. The queued flag is cleared
 * by the caller before the work leaves idx_rebuild_list. */
static void idx_rebuild_finish(struct idx_rebuild_work *rw, bool ok)
{
	nexus_index_rebuild_end(rw->vol_root, ok);
	path_put(&rw->root);
	iput(rw->vol_root);
	nexus_index_lock_put(rw->lk);
	kfree(rw);
}

static void idx_rebuild_work_fn(struct work_struct *work)
{
	struct idx_rebuild_work *rw =
		container_of(work, struct idx_rebuild_work, work);
	struct idx_rebuild_iter *itp = NULL;
	struct idx_rebuild_dir *d, *tmp;
	struct file *rootf = NULL;
	const char *data_path = rw->data_path;
	int ret;

	if (READ_ONCE(rw->stop)) {
		ret = -ECANCELED;
		goto out;
	}

	rootf = dentry_open(&rw->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC,
			    current_cred());
	if (IS_ERR(rootf)) {
		ret = PTR_ERR(rootf);
		rootf = NULL;
		goto out;
	}

	itp = kzalloc(sizeof(*itp), GFP_KERNEL);
	if (!itp) {
		ret = -ENOMEM;
		goto out;
	}
	itp->rw = rw;
	itp->base.actor = idx_rebuild_emit;
	INIT_LIST_HEAD(&itp->pending);
	itp->index_name = rw->index_name;
	snprintf(itp->xattr_name, sizeof(itp->xattr_name), "%s%s",
		 ATTR_PREFIX_STR, rw->index_name);

	itp->root_path = rootf->f_path;
	path_get(&itp->root_path);
	itp->depth = 0;
	ret = iterate_dir(rootf, &itp->base);
	path_put(&itp->root_path);
	fput(rootf);
	rootf = NULL;
	if (ret < 0 && itp->err == 0)
		itp->err = ret;

	while (!READ_ONCE(rw->stop) && !itp->err &&
	       !list_empty(&itp->pending)) {
		struct file *f;
		int cret;

		d = list_first_entry(&itp->pending, struct idx_rebuild_dir,
				     node);
		list_del(&d->node);
		f = dentry_open(&d->path, O_RDONLY | O_DIRECTORY | O_CLOEXEC,
				current_cred());
		if (IS_ERR(f)) {
			cret = PTR_ERR(f);
			if (!(cret == -ESTALE || cret == -ENOENT ||
			      cret == -ENOTDIR))
				itp->err = cret;
		} else {
			itp->root_path = d->path;
			itp->depth = d->depth;
			itp->base.pos = 0;
			cret = iterate_dir(f, &itp->base);
			if (cret < 0 && itp->err == 0)
				itp->err = cret;
			fput(f);
		}
		path_put(&d->path);
		kfree(d);
	}

	if (READ_ONCE(rw->stop))
		ret = -ECANCELED;
	else
		ret = itp->err;

	st_info("rebuild %s: scanned=%llu indexed=%llu err=%d\n",
		rw->index_name, (unsigned long long)itp->scanned,
		(unsigned long long)itp->indexed, ret);

out:
	if (rootf)
		fput(rootf);
	if (itp) {
		list_for_each_entry_safe(d, tmp, &itp->pending, node) {
			path_put(&d->path);
			kfree(d);
		}
		kvfree(itp->payload);
		kfree(itp);
	}
	/* Fold and clear the dirty flag only on full success. */
	if (ret == 0) {
		(void)idx_jnl_drain(data_path);
		(void)idx_store_dirty_clear(data_path);
		nexus_index_lock_mark_replayed(rw->lk);
	}
	/* Cancel waits for the list, so the flag must drop before the work
	 * leaves it: a requeue after cancel must not race this. */
	nexus_index_lock_rebuild_queued_set(rw->lk, false);
	spin_lock(&idx_rebuild_lock);
	list_del(&rw->node);
	spin_unlock(&idx_rebuild_lock);
	wake_up_all(&idx_rebuild_wq);
	idx_rebuild_finish(rw, ret == 0 || ret == -ECANCELED);
}

static bool idx_rebuild_on_sb(struct super_block *sb)
{
	struct idx_rebuild_work *rw;
	bool found = false;

	spin_lock(&idx_rebuild_lock);
	list_for_each_entry(rw, &idx_rebuild_list, node)
		if (rw->vol_root->i_sb == sb) {
			found = true;
			break;
		}
	spin_unlock(&idx_rebuild_lock);
	return found;
}

void idx_store_rebuild_cancel(struct super_block *sb)
{
	struct idx_rebuild_work *rw, *tmp;
	LIST_HEAD(dropped);

	spin_lock(&idx_rebuild_lock);
	list_for_each_entry_safe(rw, tmp, &idx_rebuild_list, node) {
		if (rw->vol_root->i_sb != sb)
			continue;
		WRITE_ONCE(rw->stop, true);
		if (cancel_work(&rw->work)) {
			/* The work never runs: clear the flag while the list
			 * still shows it, so list-empty always implies the
			 * flag is gone. */
			nexus_index_lock_rebuild_queued_set(rw->lk, false);
			list_move(&rw->node, &dropped);
		}
	}
	spin_unlock(&idx_rebuild_lock);

	list_for_each_entry_safe(rw, tmp, &dropped, node) {
		list_del(&rw->node);
		idx_rebuild_finish(rw, true);
	}
	/* A concurrent waiter only sleeps while the list is non-empty; it
	 * must see the drops above or it waits forever. */
	wake_up_all(&idx_rebuild_wq);
	wait_event(idx_rebuild_wq, !idx_rebuild_on_sb(sb));
}

int idx_store_rebuild_queue(const struct path *root, const char *index_name,
			    const char *data_path)
{
	void *lk;
	struct idx_rebuild_work *rw;
	int ret;

	if (!root || !index_name || !index_name[0])
		return -EINVAL;

	lk = nexus_index_lock_get(data_path);
	if (!lk)
		return -ENOMEM;

	if (nexus_index_lock_rebuild_queued(lk)) {
		nexus_index_lock_put(lk);
		return 0;
	}

	rw = kzalloc(sizeof(*rw), GFP_KERNEL);
	if (!rw) {
		nexus_index_lock_put(lk);
		return -ENOMEM;
	}
	rw->vol_root = igrab(d_inode(root->dentry));
	if (!rw->vol_root) {
		kfree(rw);
		nexus_index_lock_put(lk);
		return -ENOENT;
	}
	rw->vol_subvol_ok = !nexus_inode_is_btrfs(rw->vol_root) ||
		!nexus_inode_subvol(rw->vol_root, &rw->vol_subvol);
	rw->root = *root;
	path_get(&rw->root);
	strscpy(rw->index_name, index_name, sizeof(rw->index_name));
	strscpy(rw->data_path, data_path, sizeof(rw->data_path));
	rw->lk = lk; /* ref transferred */
	INIT_WORK(&rw->work, idx_rebuild_work_fn);
	nexus_index_lock_rebuild_queued_set(lk, true);

	nexus_index_rebuild_begin(rw->vol_root);
	spin_lock(&idx_rebuild_lock);
	list_add_tail(&rw->node, &idx_rebuild_list);
	ret = queue_work(nexus_wq, &rw->work);
	if (!ret)
		list_del(&rw->node);
	spin_unlock(&idx_rebuild_lock);
	if (!ret) {
		nexus_index_rebuild_end(rw->vol_root, true);
		/* Already queued: drop the transferred refs. */
		nexus_index_lock_rebuild_queued_set(lk, false);
		path_put(&rw->root);
		iput(rw->vol_root);
		nexus_index_lock_put(lk);
		kfree(rw);
	}
	return 0;
}

int idx_store_unlink_sidecars(const char *data_path)
{
	int ret = idx_unlink_abs(data_path);

	(void)idx_jnl_unlink(data_path);
	(void)idx_dirty_clear_op(data_path);
	return ret;
}

int nexus_index_store_init(void)
{
	return 0;
}

void nexus_index_store_exit(void)
{
}
