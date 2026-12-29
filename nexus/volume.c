// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/uuid.h>
#include <linux/magic.h>
#include <linux/mnt_idmapping.h>
#include <linux/stat.h>

#include "nexus.h"
#include "nexus_private.h"
#include "node_monitor.h"
#include "volume.h"
#include "fs_caps.h"
#include "index.h"
#include "query.h"
#include <linux/xattr.h>
#include <linux/capability.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

int nexus_volume_init(void) { return 0; }
void nexus_volume_exit(void) {}

/* First inode number of a btrfs subvolume root. */
#define NX_BTRFS_ROOT_INO	256

#define NEXUS_VOL_POLICY_QUERY_XATTR	"trusted.vos.query"
#define NEXUS_VOL_POLICY_INDEX_XATTR	"trusted.vos.index"

uint32_t nexus_caps_for_inode(struct inode *inode)
{
	const char *n;
	uint32_t caps = 0;

	if (!inode || !inode->i_sb || !inode->i_sb->s_type)
		return 0;
	n = inode->i_sb->s_type->name;

	if (fs_caps_kernel_is_pseudo(n))
		return 0;

	u32 tf = fs_caps_kernel_caps_for(n);
	if (tf & FS_CAP_ATTR)
		caps |= NX_FS_HAS_ATTR;
	if (tf & FS_CAP_QUERY)
		caps |= NX_FS_HAS_QUERY;
	if (tf & FS_CAP_NODEMON)
		caps |= NX_FS_SUPPORTS_NODE_MONITORING
			| NX_FS_SUPPORTS_MONITOR_CHILDREN;
	if (tf == 0)
		caps = NX_FS_HAS_ATTR | NX_FS_HAS_QUERY
			| NX_FS_SUPPORTS_NODE_MONITORING
			| NX_FS_SUPPORTS_MONITOR_CHILDREN;

	if (inode->i_sb->s_flags & SB_RDONLY)
		caps |= NX_FS_IS_READONLY;

	if (nexus_volume_policy(inode) & NEXUS_VOLUME_POLICY_QUERY_OFF)
		caps &= ~NX_FS_HAS_QUERY;

	return caps;
}

/* One capability gate: a missing feature answers EOPNOTSUPP, a write
 * on a read-only mount answers EROFS. */
int nexus_check_caps(struct inode *inode, uint32_t need_mask, bool need_write)
{
	uint32_t caps = nexus_caps_for_inode(inode);

	if (!(caps & need_mask))
		return -EOPNOTSUPP;
	if (need_write && (caps & NX_FS_IS_READONLY))
		return -EROFS;
	return 0;
}

/* A btrfs superblock holds every subvolume and each reuses inode numbers,
 * so the subvolume id is part of a file's volume identity. */
bool nexus_inode_is_btrfs(struct inode *inode)
{
	return inode && inode->i_sb &&
	       inode->i_sb->s_magic == BTRFS_SUPER_MAGIC;
}

/* One getattr gives a btrfs inode's subvolume id and its st_dev; it takes
 * only the dentry, so no mount is needed. */
static int nx_resolve(struct inode *inode, u64 *subvol, dev_t *dev)
{
	struct path path = { };
	struct kstat stat;
	int ret;

	if (!nexus_inode_is_btrfs(inode)) {
		*subvol = 0;
		*dev = inode->i_sb->s_dev;
		return 0;
	}
	if (!inode->i_op || !inode->i_op->getattr)
		return -ENODATA;
	path.dentry = d_find_any_alias(inode);
	if (!path.dentry)
		return -ENODATA;
	memset(&stat, 0, sizeof(stat));
	ret = inode->i_op->getattr(&nop_mnt_idmap, &path, &stat,
				   STATX_BASIC_STATS | STATX_SUBVOL,
				   AT_STATX_SYNC_AS_STAT);
	dput(path.dentry);
	if (ret)
		return ret;
	if (!(stat.result_mask & STATX_SUBVOL))
		return -ENODATA;
	*subvol = stat.subvol;
	*dev = stat.dev ? stat.dev : inode->i_sb->s_dev;
	return 0;
}

int nexus_inode_subvol(struct inode *inode, u64 *id)
{
	dev_t dev;

	return nx_resolve(inode, id, &dev);
}

dev_t nexus_inode_vol_dev(struct inode *inode)
{
	u64 subvol;
	dev_t dev;

	if (nx_resolve(inode, &subvol, &dev))
		return inode->i_sb->s_dev;
	return dev;
}

/* True when both inodes belong to one volume identity: the same
 * superblock and, on btrfs, the same subvolume. */
bool nexus_same_volume(struct inode *a, struct inode *b)
{
	u64 sa, sb;

	if (a == b)
		return true;
	if (!a || !b || a->i_sb != b->i_sb)
		return false;
	if (!nexus_inode_is_btrfs(a))
		return true;
	if (nexus_inode_subvol(a, &sa) || nexus_inode_subvol(b, &sb))
		return false;
	return sa == sb;
}

/* True when inode is in subvolume id of its superblock. */
bool nexus_inode_in_subvol(struct inode *inode, u64 id)
{
	u64 s;

	if (!nexus_inode_is_btrfs(inode))
		return true;
	return !nexus_inode_subvol(inode, &s) && s == id;
}

/* Index store key: the filesystem uuid, plus ".<subvolume id>" on btrfs.
 * out holds NEXUS_VOL_ID_LEN bytes. */
int nexus_uuid_for_inode(struct inode *inode, char *out)
{
	if (!inode || !inode->i_sb || !out)
		return -EINVAL;

	/* tmpfs, proc, sys and the like carry the zero uuid */
	if (uuid_is_null((uuid_t *)&inode->i_sb->s_uuid))
		return -ENODATA;

	if (nexus_inode_is_btrfs(inode)) {
		u64 subvol;
		int ret = nexus_inode_subvol(inode, &subvol);

		if (ret)
			return ret;
		snprintf(out, NEXUS_VOL_ID_LEN, "%pUb.%llu",
			 &inode->i_sb->s_uuid, subvol);
		return 0;
	}

	snprintf(out, NEXUS_VOL_ID_LEN, "%pUb", &inode->i_sb->s_uuid);
	return 0;
}

uint64_t nexus_volume_sentinel_dev(void)
{
	return nexus_core_dev();
}

LIST_HEAD(nexus_sbs);
DEFINE_SPINLOCK(nexus_sbs_lock);

struct nexus_sb *nexus_sb_find(struct super_block *sb)
{
	struct nexus_sb *n;

	list_for_each_entry(n, &nexus_sbs, list)
		if (n->sb == sb)
			return n;
	return NULL;
}

struct nexus_sb *nexus_sb_get(struct super_block *sb)
{
	struct nexus_sb *n, *fresh;
	unsigned long flags;

	spin_lock_irqsave(&nexus_sbs_lock, flags);
	n = nexus_sb_find(sb);
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
	if (n)
		return n;

	/* No entry without a teardown hook on its superblock. */
	if (nexus_nm_sb_life_ensure(sb))
		return NULL;
	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return NULL;
	fresh->sb = sb;
	INIT_LIST_HEAD(&fresh->vols);
	INIT_LIST_HEAD(&fresh->vq_items);
	init_waitqueue_head(&fresh->vq_wq);
	spin_lock_irqsave(&nexus_sbs_lock, flags);
	n = nexus_sb_find(sb);
	if (!n) {
		list_add_tail(&fresh->list, &nexus_sbs);
		n = fresh;
		fresh = NULL;
	}
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
	kfree(fresh);
	return n;
}

/* Caller holds nexus_sbs_lock. */
static struct nexus_vol *nx_vol_find(struct nexus_sb *nsb, u64 subvol)
{
	struct nexus_vol *v;

	list_for_each_entry(v, &nsb->vols, list)
		if (v->subvol == subvol)
			return v;
	return NULL;
}

struct nexus_vol *nexus_vol_get(struct inode *inode)
{
	struct nexus_sb *nsb;
	struct nexus_vol *v, *fresh;
	unsigned long flags;
	u64 subvol;
	dev_t dev;

	if (!inode || !inode->i_sb || nx_resolve(inode, &subvol, &dev))
		return NULL;
	nsb = nexus_sb_get(inode->i_sb);
	if (!nsb)
		return NULL;
	spin_lock_irqsave(&nexus_sbs_lock, flags);
	v = nx_vol_find(nsb, subvol);
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
	if (v)
		return v;
	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return NULL;
	fresh->nsb = nsb;
	fresh->subvol = subvol;
	fresh->dev = dev;
	spin_lock_irqsave(&nexus_sbs_lock, flags);
	v = nx_vol_find(nsb, subvol);
	if (!v) {
		list_add(&fresh->list, &nsb->vols);
		v = fresh;
		fresh = NULL;
	}
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
	kfree(fresh);
	return v;
}

void nexus_sb_gone(struct super_block *sb)
{
	struct nexus_sb *nsb;
	struct nexus_vol *v, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&nexus_sbs_lock, flags);
	nsb = nexus_sb_find(sb);
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
	if (!nsb)
		return;
	/* Still listed while the index worker drains, so it cannot make a
	 * second entry for this superblock. */
	nexus_index_sb_gone(nsb);
	spin_lock_irqsave(&nexus_sbs_lock, flags);
	list_del(&nsb->list);
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
	list_for_each_entry_safe(v, tmp, &nsb->vols, list) {
		if (v->nested)
			nexus_query_nested_put(v->nested);
		iput(v->pol_root);
		kfree(v);
	}
	kfree(nsb);
}

/* The volume root: the superblock root, or the subvolume root on btrfs.
 * Returns a referenced dentry. */
struct dentry *nexus_volume_root_dentry(struct inode *inode, u64 *subvol)
{
	struct dentry *d, *p;

	*subvol = 0;
	if (!nexus_inode_is_btrfs(inode)) {
		if (!inode->i_sb->s_root)
			return NULL;
		return dget(inode->i_sb->s_root);
	}
	if (nexus_inode_subvol(inode, subvol))
		*subvol = 0;
	d = d_find_any_alias(inode);
	while (d && !IS_ROOT(d) && d->d_inode &&
	       d->d_inode->i_ino != NX_BTRFS_ROOT_INO) {
		p = dget_parent(d);
		dput(d);
		d = p;
	}
	return d;
}

static bool nx_vpol_read_off(struct dentry *root, const char *name)
{
	char buf[8];
	ssize_t n;

	if (!root->d_inode)
		return false;
	n = __vfs_getxattr(root, root->d_inode, name, buf, sizeof(buf));
	return n >= 3 && !memcmp(buf, "off", 3) &&
	       (n == 3 || buf[3] == '\n');
}

/* Caller holds nexus_sbs_lock. */
static bool nx_vpol_ctime_same(struct nexus_vol *vol)
{
	struct timespec64 now = inode_get_ctime(vol->pol_root);

	return timespec64_equal(&now, &vol->pol_ctime);
}

uint32_t nexus_volume_policy(struct inode *inode)
{
	struct nexus_vol *vol;
	struct dentry *root;
	uint32_t flags = 0;
	unsigned long irq;
	bool changed, was_off;
	u64 subvol;

	if (!inode || !inode->i_sb)
		return 0;
	vol = nexus_vol_get(inode);
	if (!vol)
		return 0;
	spin_lock_irqsave(&nexus_sbs_lock, irq);
	if (vol->pol_valid && !vol->pol_stale && vol->pol_root &&
	    nx_vpol_ctime_same(vol)) {
		flags = vol->pol_flags;
		spin_unlock_irqrestore(&nexus_sbs_lock, irq);
		return flags;
	}
	spin_unlock_irqrestore(&nexus_sbs_lock, irq);

	root = nexus_volume_root_dentry(inode, &subvol);
	if (!root)
		return 0;
	if (nx_vpol_read_off(root, NEXUS_VOL_POLICY_QUERY_XATTR))
		flags |= NEXUS_VOLUME_POLICY_QUERY_OFF;
	if (nx_vpol_read_off(root, NEXUS_VOL_POLICY_INDEX_XATTR))
		flags |= NEXUS_VOLUME_POLICY_INDEX_OFF;

	spin_lock_irqsave(&nexus_sbs_lock, irq);
	was_off = vol->pol_flags & NEXUS_VOLUME_POLICY_INDEX_OFF;
	/* A first sight of "off" may follow a reboot. */
	changed = vol->pol_valid ?
		  was_off != !!(flags & NEXUS_VOLUME_POLICY_INDEX_OFF) :
		  !!(flags & NEXUS_VOLUME_POLICY_INDEX_OFF);
	vol->pol_flags = flags;
	vol->pol_valid = true;
	vol->pol_stale = false;
	if (!vol->pol_root && root->d_inode)
		vol->pol_root = igrab(root->d_inode);
	if (vol->pol_root)
		vol->pol_ctime = inode_get_ctime(vol->pol_root);
	spin_unlock_irqrestore(&nexus_sbs_lock, irq);
	/* Off marks the index stale, on rebuilds it. */
	if (changed && root->d_inode)
		nexus_index_mark_dirty(root->d_inode);
	dput(root);
	return flags;
}

/* Atomic context: only marks. */
void nexus_volume_policy_xattr_event(struct super_block *sb,
	const char *name)
{
	struct nexus_sb *nsb;
	struct nexus_vol *v;
	unsigned long flags;

	if (!name || strncmp(name, "trusted.vos.", 12))
		return;
	spin_lock_irqsave(&nexus_sbs_lock, flags);
	nsb = nexus_sb_find(sb);
	if (nsb)
		list_for_each_entry(v, &nsb->vols, list)
			v->pol_stale = true;
	spin_unlock_irqrestore(&nexus_sbs_lock, flags);
}

static int nx_vpol_write(struct dentry *root, const char *name, bool off)
{
	int ret;

	if (off)
		return vfs_setxattr(&nop_mnt_idmap, root, name, "off", 3, 0);
	ret = vfs_removexattr(&nop_mnt_idmap, root, name);
	return ret == -ENODATA ? 0 : ret;
}

long nexus_volume_ioctl_set_policy(unsigned long arg)
{
	struct nexus_volume_policy req;
	struct dentry *root;
	struct file *file;
	struct inode *inode;
	u64 subvol;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.flags & ~(NEXUS_VOLUME_POLICY_QUERY_OFF |
			  NEXUS_VOLUME_POLICY_INDEX_OFF))
		return -EINVAL;

	file = fget_raw(req.target_fd);
	if (!file)
		return -EBADF;
	inode = file_inode(file);
	root = nexus_volume_root_dentry(inode, &subvol);
	if (!root) {
		fput(file);
		return -ENODEV;
	}
	ret = mnt_want_write_file(file);
	if (ret) {
		dput(root);
		fput(file);
		return ret;
	}
	ret = nx_vpol_write(root, NEXUS_VOL_POLICY_QUERY_XATTR,
			    req.flags & NEXUS_VOLUME_POLICY_QUERY_OFF);
	if (!ret)
		ret = nx_vpol_write(root, NEXUS_VOL_POLICY_INDEX_XATTR,
				    req.flags &
				    NEXUS_VOLUME_POLICY_INDEX_OFF);
	mnt_drop_write_file(file);
	dput(root);
	if (!ret) {
		nexus_volume_policy_xattr_event(inode->i_sb,
						NEXUS_VOL_POLICY_QUERY_XATTR);
		(void)nexus_volume_policy(inode);
	}
	fput(file);
	return ret;
}

long nexus_volume_ioctl_get_policy(unsigned long arg)
{
	struct nexus_volume_policy req;
	struct file *file;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	file = fget_raw(req.target_fd);
	if (!file)
		return -EBADF;
	req.flags = nexus_volume_policy(file_inode(file));
	fput(file);
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

long nexus_volume_ioctl_query_flags(unsigned long arg)
{
	struct nexus_query_volume_flags req;
	struct file *file;
	uint32_t caps;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	file = fget_raw(req.target_fd);
	if (!file)
		return -EBADF;

	caps = nexus_caps_for_inode(file_inode(file));
	fput(file);

	req.flags = caps;
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}
