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

int nexus_volume_init(void) { return 0; }
void nexus_volume_exit(void) {}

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

/* getattr takes only the dentry on btrfs, so no mount is needed. */
static int nexus_inode_subvol(struct inode *inode, u64 *id)
{
	struct path path = { };
	struct kstat stat;
	int ret = -ENODATA;

	if (!inode->i_op || !inode->i_op->getattr)
		return -ENODATA;
	path.dentry = d_find_any_alias(inode);
	if (!path.dentry)
		return -ENODATA;
	memset(&stat, 0, sizeof(stat));
	ret = inode->i_op->getattr(&nop_mnt_idmap, &path, &stat,
				   STATX_SUBVOL, AT_STATX_SYNC_AS_STAT);
	dput(path.dentry);
	if (ret)
		return ret;
	if (!(stat.result_mask & STATX_SUBVOL))
		return -ENODATA;
	*id = stat.subvol;
	return 0;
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
