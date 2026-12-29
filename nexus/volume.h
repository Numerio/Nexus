/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#ifndef _NEXUS_VOLUME_H
#define _NEXUS_VOLUME_H

#include <linux/types.h>
struct inode;
struct dentry;
struct super_block;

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
bool nexus_same_volume(struct inode *a, struct inode *b);
/* The btrfs subvolume id of an inode. May sleep. */
int nexus_inode_subvol(struct inode *inode, u64 *id);
bool nexus_inode_in_subvol(struct inode *inode, u64 id);
/* The volume root dentry, referenced; its subvolume id in *subvol. */
struct dentry *nexus_volume_root_dentry(struct inode *inode, u64 *subvol);
uint64_t nexus_volume_sentinel_dev(void);
long nexus_volume_ioctl_query_flags(unsigned long arg);
long nexus_volume_ioctl_set_policy(unsigned long arg);
long nexus_volume_ioctl_get_policy(unsigned long arg);
/* NEXUS_VOLUME_POLICY_* bits for the volume of inode. May sleep. */
uint32_t nexus_volume_policy(struct inode *inode);
void nexus_volume_policy_sb_gone(struct super_block *sb);
/* Atomic context. */
void nexus_volume_policy_xattr_event(struct super_block *sb,
	const char *name);

#endif /* _NEXUS_VOLUME_H */
