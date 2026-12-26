/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

/* Version-gated VFS helper wrappers, shared by every subsystem that
 * looks up or creates children under a pinned parent dentry. */

#ifndef _NEXUS_VFS_COMPAT_H
#define _NEXUS_VFS_COMPAT_H

#include <linux/version.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/mnt_idmapping.h>

/* Linux 7.2 reworked the directory-modification VFS helpers: lookup_one_len()
 * is gone, vfs_mkdir() returns a dentry, vfs_create() takes the parent dentry.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
static inline struct dentry *nexus_lookup_one(const char *name,
					       struct dentry *base)
{
	struct qstr q = QSTR(name);

	return lookup_one(&nop_mnt_idmap, &q, base);
}

static inline struct dentry *nexus_lookup_one_unlocked(const char *name,
						       struct dentry *base)
{
	struct qstr q = QSTR(name);

	return lookup_one_unlocked(&nop_mnt_idmap, &q, base);
}

static inline int nexus_vfs_mkdir(struct inode *dir, struct dentry *dentry,
				   umode_t mode)
{
	struct dentry *res;

	res = vfs_mkdir(&nop_mnt_idmap, dir, dentry, mode, NULL);
	return IS_ERR(res) ? PTR_ERR(res) : 0;
}

static inline int nexus_vfs_create(struct inode *dir, struct dentry *dentry,
				    umode_t mode)
{
	return vfs_create(&nop_mnt_idmap, dentry, mode, NULL);
}
#else
static inline struct dentry *nexus_lookup_one(const char *name,
					       struct dentry *base)
{
	return lookup_one_len(name, base, strlen(name));
}

static inline struct dentry *nexus_lookup_one_unlocked(const char *name,
						       struct dentry *base)
{
	return lookup_one_unlocked(&nop_mnt_idmap, name, base,
				   strlen(name));
}

static inline int nexus_vfs_mkdir(struct inode *dir, struct dentry *dentry,
				   umode_t mode)
{
	return vfs_mkdir(&nop_mnt_idmap, dir, dentry, mode);
}

static inline int nexus_vfs_create(struct inode *dir, struct dentry *dentry,
				    umode_t mode)
{
	return vfs_create(&nop_mnt_idmap, dir, dentry, mode, false);
}
#endif

/* The fd-file rework of 6.10 folded struct fd. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
#define FD_FILE(f) fd_file(f)
#else
#define FD_FILE(f) ((f).file)
#endif

/* The alias list is reached through for_each_alias() from 7.3 on. */
#ifndef for_each_alias
#define for_each_alias(dentry, inode) \
	hlist_for_each_entry(dentry, &(inode)->i_dentry, d_u.d_alias)
#endif

#endif /* _NEXUS_VFS_COMPAT_H */
