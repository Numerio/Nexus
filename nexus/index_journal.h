/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_journal.h: BEJNL001 write-ahead journal for the index store.
 */

#ifndef _NEXUS_INDEX_JOURNAL_H
#define _NEXUS_INDEX_JOURNAL_H

#include <linux/types.h>

struct file;

int  nexus_index_journal_init(void);
void nexus_index_journal_exit(void);

/* Append one entry. The journal is created lazily and drained first
 * when full. Bucket bytes are stored with IDX_REC_F_BUCKETS. */
int  idx_jnl_append(const char *data_path, u8 op, u8 rec_flags,
		    u64 node_ino, u64 parent_ino,
		    const void *value, u32 value_len,
		    u8 size_bucket, u8 mtime_bucket);

/* Fold + truncate: make .data durable, then reset the log. */
int  idx_jnl_drain(const char *data_path);

/* Replay callbacks into the tree. Bucket bytes arrive with
 * IDX_REC_F_BUCKETS. */
struct idx_jnl_apply_ops {
	int  (*put)(void *ctx, u64 node_ino, u64 parent_ino,
		    const void *value, u32 value_len, u32 rec_flags,
		    u8 size_bucket, u8 mtime_bucket);
	int  (*remove)(void *ctx, u64 node_ino);
	void *ctx;
};

/* Replay a leftover journal through 'ops'. Returns 0 (absent or
 * replayed), -EUCLEAN (corrupt or over cap: mark dirty and rebuild) or
 * another -errno. */
int  idx_jnl_replay(const char *data_path,
		    const struct idx_jnl_apply_ops *ops);

/* Current on-disk journal size in bytes (0 when absent). */
u64  idx_jnl_size(const char *data_path);

/* Delete the journal sidecar (index removal). */
int  idx_jnl_unlink(const char *data_path);

#endif /* _NEXUS_INDEX_JOURNAL_H */
