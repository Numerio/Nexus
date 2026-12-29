/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#ifndef _NEXUS_VOLUME_H
#define _NEXUS_VOLUME_H

#include <linux/types.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/uuid.h>
struct inode;
struct dentry;
struct super_block;
struct q_nested_cache;

#define NX_FS_IS_READONLY               0x00000001
#define NX_FS_IS_REMOVABLE              0x00000002
#define NX_FS_IS_PERSISTENT             0x00000004
#define NX_FS_IS_SHARED                 0x00000008
#define NX_FS_HAS_MIME                  0x00010000
#define NX_FS_HAS_ATTR                  0x00020000
#define NX_FS_HAS_QUERY                 0x00040000
#define NX_FS_SUPPORTS_NODE_MONITORING  0x00200000
#define NX_FS_SUPPORTS_MONITOR_CHILDREN 0x00400000

int  nexus_volume_init(void);
void nexus_volume_exit(void);

uint32_t nexus_caps_for_inode(struct inode *inode);
int nexus_check_caps(struct inode *inode, uint32_t need_mask, bool need_write);
/* fs uuid (36), ".", u64 subvolume id (20), NUL */
#define NEXUS_VOL_ID_LEN 64

int nexus_uuid_for_inode(struct inode *inode, char *out);
bool nexus_inode_is_btrfs(struct inode *inode);
/* The st_dev userland sees for inode: per subvolume on btrfs. May sleep. */
dev_t nexus_inode_vol_dev(struct inode *inode);
bool nexus_same_volume(struct inode *a, struct inode *b);
/* The btrfs subvolume id of an inode. May sleep. */
int nexus_inode_subvol(struct inode *inode, u64 *id);
bool nexus_inode_in_subvol(struct inode *inode, u64 id);
/* The volume root dentry, referenced; its subvolume id in *subvol. */
struct dentry *nexus_volume_root_dentry(struct inode *inode, u64 *subvol);
uint64_t nexus_volume_sentinel_dev(void);

/*
 * Per superblock state, found by superblock pointer and freed from the
 * superblock's lifetime mark (nm_life_group). One nexus_vol per btrfs
 * subvolume, or a single one for the whole filesystem elsewhere. Every
 * field is guarded by nexus_sbs_lock, which atomic callers may take.
 */
struct nexus_vol {
	struct list_head	list;
	struct nexus_sb		*nsb;
	u64			subvol;		/* 0 off btrfs */
	dev_t			dev;		/* st_dev userland sees */

	uint32_t		pol_flags;	/* policy cache */
	bool			pol_valid;
	bool			pol_stale;
	/* Root, igrab'd until the superblock goes; an xattr write bumps its
	 * ctime, which invalidates the cache on unwatched volumes too. */
	struct inode		*pol_root;
	struct timespec64	pol_ctime;

	/* Index dirty generations: a foreign mutation bumps dirty_gen, a
	 * rebuild batch that started at G sets clean_gen = G. A change that
	 * names no subvolume bumps nsb->all_gen; ack_all is the value a
	 * rebuild of this volume started from. */
	int			dirty_gen;
	int			clean_gen;
	int			batch_gen;
	int			ack_all;
	int			batch_all;
	int			inflight;
	bool			failed;

	struct q_nested_cache	*nested;	/* nested-subvolume roots */
};

struct nexus_sb {
	struct list_head	list;
	struct super_block	*sb;
	struct list_head	vols;

	/* Index registry: one live superblock per filesystem uuid. */
	char			uuid[UUID_STRING_LEN + 1];
	bool			registered;
	bool			conflict;
	bool			pending;	/* rebuild waits for a path */
	int			all_gen;

	/* Foreign changes waiting for the index worker. */
	bool			vq_on;
	bool			vq_draining;
	bool			vq_dying;
	unsigned int		vq_n;
	struct list_head	vq_items;
	wait_queue_head_t	vq_wq;
};

extern spinlock_t nexus_sbs_lock;
extern struct list_head nexus_sbs;

/* Caller holds nexus_sbs_lock; usable from atomic context. */
struct nexus_sb *nexus_sb_find(struct super_block *sb);
/* Process context: the entry of sb, created with its lifetime mark. */
struct nexus_sb *nexus_sb_get(struct super_block *sb);
/* Process context: the volume of inode from one getattr, created when
 * new. NULL when it cannot be resolved; never a stand-in subvolume 0. */
struct nexus_vol *nexus_vol_get(struct inode *inode);
/* Lifetime mark teardown: frees the superblock's whole state. */
void nexus_sb_gone(struct super_block *sb);
long nexus_volume_ioctl_query_flags(unsigned long arg);
long nexus_volume_ioctl_set_policy(unsigned long arg);
long nexus_volume_ioctl_get_policy(unsigned long arg);
/* NEXUS_VOLUME_POLICY_* bits for the volume of inode. May sleep. */
uint32_t nexus_volume_policy(struct inode *inode);
/* Atomic context. */
void nexus_volume_policy_xattr_event(struct super_block *sb,
	const char *name);

#endif /* _NEXUS_VOLUME_H */
