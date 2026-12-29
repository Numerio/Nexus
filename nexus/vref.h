// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026. Dario Casalinuovo
 */
#ifndef _NEXUS_VREF_H
#define _NEXUS_VREF_H

#include <linux/file.h>
#include <linux/types.h>

int      nexus_vref_init(void);
void     nexus_vref_exit(void);
void     nexus_vref_team_exit(pid_t team);
long     nexus_vref_ioctl(unsigned int cmd, unsigned long arg);
/* Unmount: pins/release cover the watches on the mount. */
struct nexus_vref_revoke;
struct vfsmount;
long     nexus_vref_revoke_mount(struct nexus_vref_revoke __user *uarg,
		unsigned int (*pins)(struct vfsmount *),
		void (*release)(struct vfsmount *));
long     nexus_vref_revoke_mnt(struct vfsmount *mnt,
		unsigned int (*pins)(struct vfsmount *),
		void (*release)(struct vfsmount *), bool force);
int32_t  nexus_vref_create_from_file(struct file *file);
int      nexus_vref_grant_slot_for_id(int32_t id, pid_t target_team,
		uint64_t *out_key);
void     nexus_vref_drop_granted_slot(int32_t id, uint64_t key);
/* Pins the given path (dentry + vfsmount) for the vref's lifetime. */
int32_t  nexus_vref_create_from_path(const struct path *src, fmode_t mode);
void     nexus_vref_drop_kernel_ref(int32_t id);
/* Bump kref on id; true if found. Use to extend lifetime past the original
 * holder (e.g., a queued notification's embedded id until delivery). */
bool     nexus_vref_acquire_kernel_ref(int32_t id);
const struct inode *nexus_vref_pinned_iptr(int32_t id);

struct nexus_vref;
struct nexus_vref *nexus_vref_kref_acquire(int32_t id);
void               nexus_vref_kref_release(struct nexus_vref *entry);
/* True when the calling team holds a slot on the entry. */
bool               nexus_vref_caller_owns(struct nexus_vref *entry);
int                nexus_vref_mint_slot_for(struct nexus_vref *entry,
						pid_t target_team, uint64_t *out_key);

struct seq_file;
int                nexus_vrefs_show(struct seq_file *m, void *v);

#endif
