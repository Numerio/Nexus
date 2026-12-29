#!/bin/sh
# Copyright 2026, Dario Casalinuovo. All rights reserved.
# Distributed under the terms of the MIT License.
#
# Rejects ->s_dev used as an identity outside volume.c. (s_dev, ino)
# repeats across btrfs subvolumes; identity is the inode pointer, or the
# volume dev from nexus_inode_vol_dev(). Allowed: prints and
# same-superblock tags, listed below.
dir=$(dirname "$0")
bad=$(cd "$dir" && grep -n '\bs_dev\b' *.c *.h \
	| grep -v '^volume\.c:' \
	| grep -Ev '^[a-z_]+\.[ch]:[0-9]+:[[:space:]]*(/?\*|//)' \
	| grep -Ev '(nm_dbg|nm_err|nm_warn|nm_info|pr_[a-z]+|printk)[a-z_]*\(' \
	| grep -Ev 'device = inode->i_sb->s_dev;' \
	| grep -Ev 'nm_queue_query_event\(qop, inode->i_sb->s_dev' \
	| grep -Ev 'new_encode_dev\(inode->i_sb->s_dev\)' \
	| grep -Ev 'raw s_dev|differs from s_dev|per btrfs subvolume')
if [ -n "$bad" ]; then
	echo "check-sdev: ->s_dev used as identity outside volume.c:" >&2
	echo "$bad" >&2
	exit 1
fi
exit 0
