/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#ifndef _NEXUS_INDEX_H
#define _NEXUS_INDEX_H

#include <linux/types.h>

struct inode;

int  nexus_index_init(void);
void nexus_index_exit(void);

long nexus_index_ioctl_dir_open(unsigned long arg);
long nexus_index_ioctl_create(unsigned long arg);
long nexus_index_ioctl_remove(unsigned long arg);
long nexus_index_ioctl_stat(unsigned long arg);

/* Content storage: one rw_semaphore per index, no inode_lock held
 * across any user copy. Called from the attribute path when a named
 * index exists on the volume. Values are typed: the write's type must
 * match the marker's index_type (missing index_type = string), else
 * -EINVAL. */
int nexus_index_content_update(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, size_t value_len,
			       u32 value_type);
int nexus_index_content_remove(struct inode *volume_root, const char *index_name,
			       u64 node_ino);
u64 nexus_index_content_size(struct inode *volume_root, const char *index_name);

/* Query path: probe the marker (0 = index exists, type_out gets its
 * index_type) and enumerate the ordered store. Exact match parses
 * `value` per the index type; is_glob enumerates the literal-prefix
 * range (string indexes only); the caller re-checks the predicate per
 * candidate. Returns the number of (parent,node) pairs emitted, or
 * a negative errno (-ENOENT when the index does not exist; callers
 * fall back to the scan path). */
int nexus_index_probe(struct inode *volume_root, const char *index_name,
		      u32 *type_out);
int nexus_index_enum(struct inode *volume_root, const char *index_name,
		     const char *value, size_t value_len, bool is_glob,
		     int (*emit)(u64 parent_ino, u64 node_ino, void *ctx),
		     void *ctx);

/* Non-journaled applies for the background rebuild walk (journal
 * replay drives the locked helpers inside index.c). Buckets ride in
 * the call; they land in the ino map. */
int nexus_index_tree_apply_put(struct inode *inode, const char *index_name,
			       u64 node_ino, u64 parent_ino,
			       const void *value, u32 value_len,
			       u32 rec_flags, u8 size_bucket, u8 mtime_bucket);
int nexus_index_tree_apply_remove(struct inode *volume_root,
				  const char *index_name, u64 node_ino);

/* Opaque per-index lock handles for index_store.c (rebuild plumbing);
 * refcounted like the table internal to index.c. */
void *nexus_index_lock_get(const char *data_path);
void  nexus_index_lock_put(void *lk);
bool  nexus_index_lock_rebuild_queued(void *lk);
void  nexus_index_lock_rebuild_queued_set(void *lk, bool queued);
void  nexus_index_lock_mark_replayed(void *lk);

#endif /* _NEXUS_INDEX_H */
