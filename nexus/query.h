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

/* One deferred fsnotify event for the live-query fan-out; owned by
 * the dispatch queue item until process_event returns. Either the
 * dentry or the ihold'd inode is set; the worker resolves an inode
 * to an alias dentry when the event payload carried no dentry. */
struct nexus_query_event {
	u32		opcode;
	dev_t		device;
	struct dentry	*dentry;
	struct inode	*inode;
	char		name[NAME_MAX + 1];
};

int  nexus_query_init(void);
void nexus_query_exit(void);
long nexus_query_ioctl_open(unsigned long arg);

/* True while at least one live query is registered; the fsnotify
 * path bails out before allocating an event when this is false. */
bool nexus_query_have_live(void);

/* Evaluate one deferred event against every registered live query.
 * Sleepable context only (dispatch worker). Does not consume ev. */
void nexus_query_process_event(struct nexus_query_event *ev);

#endif /* _NEXUS_QUERY_H */
