/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#ifndef _NEXUS_INDEX_H
#define _NEXUS_INDEX_H

#include <linux/types.h>

struct inode;
struct dentry;
struct path;
struct super_block;
struct nexus_sb;

int  nexus_index_init(void);
void nexus_index_exit(void);

long nexus_index_ioctl_dir_open(unsigned long arg);
long nexus_index_ioctl_create(unsigned long arg);
long nexus_index_ioctl_remove(unsigned long arg);
long nexus_index_ioctl_stat(unsigned long arg);
long nexus_index_ioctl_stat2(unsigned long arg);
long nexus_index_ioctl_rebuild(unsigned long arg);

/* Content storage: the write's type must match the marker's index_type
 * (missing = string), else -EINVAL. */
int nexus_index_content_update(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, size_t value_len,
			       u32 value_type, bool keep_parent);
int nexus_index_content_remove(struct inode *volume_root, const char *index_name,
			       u64 node_ino);
u64 nexus_index_content_size(struct inode *volume_root, const char *index_name);

/* Enumerate the ordered store. The caller re-checks the predicate per
 * candidate. Returns the pair count, or -ENOENT when no index exists
 * and the caller scans instead. */
int nexus_index_probe(struct inode *volume_root, const char *index_name,
		      u32 *type_out);
int nexus_index_enum(struct inode *volume_root, const char *index_name,
		     const char *value, size_t value_len, bool is_glob,
		     int (*emit)(u64 parent_ino, u64 node_ino, void *ctx),
		     void *ctx);

/* Dirty bit for mutations the attribute ioctls do not see. Queries walk
 * while it is set, and setting it queues a background rebuild. */
void nexus_index_mark_dirty(struct inode *inode);
/* Every volume of the superblock; callable from atomic context. */
void nexus_index_mark_dirty_all(struct inode *inode);
int  nexus_index_vol_register(struct inode *volume_root);
bool nexus_index_is_dirty(struct inode *inode);

/* Queue a pending rebuild from a query's root path. */
void nexus_index_query_hint(const struct path *root);

/* A foreign change seen by the volume watch (atomic context). The record
 * is fixed per inode by a worker; a full queue marks the volume dirty. */
enum {
	NEXUS_IDX_EV_DELETE,	/* the node is gone */
	NEXUS_IDX_EV_MOVE,	/* moved or renamed; parent_ino is the new one */
	NEXUS_IDX_EV_XATTR,	/* xattr_name written or removed */
};
bool nexus_index_dentry_in_store(struct dentry *d);

/* Resolve an absolute store path (any context, kernel threads included). */
int idx_store_path(const char *abs, unsigned int flags, struct path *out);
void nexus_index_event(struct inode *inode, int op, u64 parent_ino,
		       struct inode *dir,
		       const char *xattr_name);

/* Non-journaled applies for the rebuild walk. */
int nexus_index_tree_apply_put(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, u32 value_len,
			       u32 rec_flags, u8 size_bucket, u8 mtime_bucket);
int nexus_index_tree_apply_remove(struct inode *volume_root,
				  const char *index_name, u64 node_ino);

/* Opaque per-index lock handles for index_store.c. */
void *nexus_index_lock_get(const char *data_path);
void  nexus_index_lock_put(void *lk);
bool  nexus_index_lock_rebuild_queued(void *lk);
void  nexus_index_lock_rebuild_queued_set(void *lk, bool queued);
void  nexus_index_lock_mark_replayed(void *lk);

/* Rebuild accounting for the dirty state (index_store.c). */
void  nexus_index_rebuild_begin(struct inode *vol);
void  nexus_index_rebuild_end(struct inode *vol, bool ok);

/* The superblock is going away: drops its queued changes (unlinked). */
void nexus_index_sb_gone(struct nexus_sb *nsb);

#endif /* _NEXUS_INDEX_H */
