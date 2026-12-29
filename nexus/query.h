// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

#ifndef _NEXUS_QUERY_H
#define _NEXUS_QUERY_H

#include <linux/types.h>
#include <linux/fs.h>
#include <linux/limits.h>

struct dentry;
struct inode;

/* One deferred fsnotify event for the live-query fan-out. Either the
 * dentry or the ihold'd inode is set. */
struct nexus_query_event {
	u32		opcode;
	bool		leaving;	/* delete or move-from side */
	dev_t		device;
	struct dentry	*dentry;
	struct inode	*inode;
	char		name[NAME_MAX + 1];
};

int  nexus_query_init(void);
void nexus_query_exit(void);
long nexus_query_ioctl_open(unsigned long arg);

struct super_block;
struct q_nested_cache;

/* Nested-subvolume cache: bump (atomic context) when a directory change
 * may move a subvolume root; drop a volume's entry. */
void nexus_query_nested_bump(void);
void nexus_query_nested_put(struct q_nested_cache *c);

/* True while a live query is registered. */
bool nexus_query_have_live(void);

/* Evaluate one deferred event against every registered live query.
 * Sleepable context only (dispatch worker). Does not consume ev. */
void nexus_query_process_event(struct nexus_query_event *ev);

#endif /* _NEXUS_QUERY_H */
