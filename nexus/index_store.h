/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_store.h: sidecar and rebuild plumbing for the nexus index
 * engine (the durability shell over the IDXORD01 tree).
 */

#ifndef _NEXUS_INDEX_STORE_H
#define _NEXUS_INDEX_STORE_H

#include <linux/types.h>

struct inode;

/* Dirty flag ("<name>.dirty" sibling): set when a journal replay or
 * walk fails, cleared by a successful background rebuild. */
int  idx_store_dirty_set(const char *data_path);
int  idx_store_dirty_clear(const char *data_path);
int  idx_store_dirty_exists(const char *data_path);

/* Queue a background rebuild walk for one index.  Non-blocking: queues
 * work on system_wq; the walk re-creates tree entries from the
 * user.beos.<name> xattrs and folds the journal on success. */
int  idx_store_rebuild_queue(struct inode *any_inode,
			     const char *index_name,
			     const char *data_path);

/* Index removal: delete the .data/.jnl/.dirty sidecars.  Missing
 * files are not errors. */
int  idx_store_unlink_sidecars(const char *data_path);

int  nexus_index_store_init(void);
void nexus_index_store_exit(void);

#endif /* _NEXUS_INDEX_STORE_H */
