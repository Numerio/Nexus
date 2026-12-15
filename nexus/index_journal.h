/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_journal.h: BEJNL001 write-ahead journal for the nexus index
 * .data store (journal with rebuild fallback).
 *
 * Sequence per mutation: append to "<name>.jnl" (cheap), then apply to
 * "<name>.data".  On clean drain (idle content lock / module exit) or
 * when the journal reaches its 1-4 MB cap, the journal folds into the
 * base structure (fsync .data, then truncate the log).  On open, a
 * leftover journal is replayed idempotently; a torn tail is truncated
 * away, while real corruption or a journal over cap marks the index
 * dirty and schedules a BACKGROUND rebuild.  A clean replay (return 0)
 * always leaves the log reset to its 32-byte header.
 */

#ifndef _NEXUS_INDEX_JOURNAL_H
#define _NEXUS_INDEX_JOURNAL_H

#include <linux/types.h>

struct file;

int  nexus_index_journal_init(void);
void nexus_index_journal_exit(void);

/* Append one entry.  'data_path' is the sibling .data path (the .jnl
 * path is derived from it).  'value' is the user value; when
 * rec_flags & IDX_REC_F_BUCKETS the two bucket bytes are taken from
 * size_bucket/mtime_bucket and stored with the entry.  The journal is
 * created lazily on first append; a full journal is drained (folded)
 * before appending an entry that would not fit. */
int  idx_jnl_append(const char *data_path, u8 op, u8 rec_flags,
		    u64 node_ino, u64 parent_ino,
		    const void *value, u32 value_len,
		    u8 size_bucket, u8 mtime_bucket);

/* Fold + truncate: make .data durable, then reset the log. */
int  idx_jnl_drain(const char *data_path);

/* Apply hook points for replay: the content layer owns the base
 * structure, so the journal parses entries and hands every PUT/REMOVE
 * to these callbacks (the target is the IDXORD01 tree). The put
 * callback receives the two piggybacked bucket bytes when
 * rec_flags & IDX_REC_F_BUCKETS. */
struct idx_jnl_apply_ops {
	int  (*put)(void *ctx, u64 node_ino, u64 parent_ino,
		    const void *value, u32 value_len, u32 rec_flags,
		    u8 size_bucket, u8 mtime_bucket);
	int  (*remove)(void *ctx, u64 node_ino);
	void *ctx;
};

/* Replay a leftover journal through 'ops'.  Return codes:
 *   0            journal absent or fully replayed (torn tail truncated)
 *   -EUCLEAN     real corruption / cap-exceeded: caller must mark the
 *                index dirty and queue a background rebuild
 *   <0           I/O error (also dirty-worthy for the caller)
 */
int  idx_jnl_replay(const char *data_path,
		    const struct idx_jnl_apply_ops *ops);

/* Current on-disk journal size in bytes (0 when absent). */
u64  idx_jnl_size(const char *data_path);

/* Delete the journal sidecar (index removal). */
int  idx_jnl_unlink(const char *data_path);

#endif /* _NEXUS_INDEX_JOURNAL_H */
