/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_store.h: sidecar and rebuild plumbing for the index engine.
 */

#ifndef _NEXUS_INDEX_STORE_H
#define _NEXUS_INDEX_STORE_H

#include <linux/types.h>

struct inode;
struct path;
struct super_block;

/* "<name>.dirty" sibling: set when replay or a walk fails, cleared by a
 * rebuild. */
int  idx_store_dirty_set(const char *data_path);
int  idx_store_dirty_clear(const char *data_path);
int  idx_store_dirty_exists(const char *data_path);

void idx_store_rebuild_cancel(struct super_block *sb);

/* Queue a background rebuild walk for one index, from the root of the
 * indexed volume (a path showing the whole superblock). Does not block. */
int  idx_store_rebuild_queue(const struct path *root,
			     const char *index_name,
			     const char *data_path);

/* Index removal: delete the sidecars. Missing files are fine. */
int  idx_store_unlink_sidecars(const char *data_path);

int  nexus_index_store_init(void);
void nexus_index_store_exit(void);

#endif /* _NEXUS_INDEX_STORE_H */
