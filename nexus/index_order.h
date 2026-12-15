// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * IDXORD01: typed ordered index core.
 *
 * Pure mechanics for the ordered structure that sits on top of the index
 * <name>.data content store: a fixed-node (4K) B+tree keyed by the typed
 * attribute value, with inline-3 inode refs per key and
 * fragment records appended to the .data tail on overflow. No new file:
 * the whole tree + fragment tail live in <name>.data.
 *
 * This header and index_order.c are deliberately dual-compilable:
 *   - kernel build (__KERNEL__): linux/types.h, le32_to_cpu & co.
 *   - userspace model build:     stdint.h + the LE helpers below.
 * The host model test (nexus/tests/index_order_model.c) compiles the same
 * .c against a memory-backed idxo_ops and is the mechanical verification
 * of insert / lookup / duplicate-fragment / migration logic.
 *
 * On-disk layout (all integers little-endian):
 *
 *   file offset 0        struct idxo_super   (exactly one node, 4096B)
 *   node 1..N-1          struct idxo_node    (exactly 4096B each)
 *
 * Overflow inode refs live in dedicated fragment NODES (kind
 * IDXO_NODE_FRAG) chained by node number off the leaf entry. A
 * byte-appended tail is unsound here: the node region grows by node
 * number past any fixed tail base and would collide with
 * already-appended fragments. Fragment nodes keep the whole store
 * inside the fixed-node region, so everything is still <name>.data,
 * mmap-friendly 4K records.
 *
 * Node data payloads:
 *   leaf entry     { le32 key_len, le32 nrefs, u8 key[key_len] (padded),
 *                    3 x idxo_ref inline, le64 frag }   entry 8-aligned
 *   internal entry { le32 key_len, u8 key[key_len] (padded), le64 child }
 *
 *   internal node: keys[i] = smallest key of subtree rooted at child[i];
 *   leftmost child lives in node.link. leaf node: node.link = right
 *   sibling (for range scans).
 */

#ifndef _NEXUS_INDEX_ORDER_H
#define _NEXUS_INDEX_ORDER_H

#ifdef __KERNEL__

#include <linux/types.h>
#include <linux/string.h>

#else /* userspace model build */

#include <stdint.h>
#include <string.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int16_t  s16;
typedef int32_t  s32;
typedef int64_t  s64;

static inline u16 idxo_get_le16(const void *p)
{
	const u8 *b = p;
	return (u16)b[0] | ((u16)b[1] << 8);
}
static inline u32 idxo_get_le32(const void *p)
{
	const u8 *b = p;
	return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16)
		| ((u32)b[3] << 24);
}
static inline u64 idxo_get_le64(const void *p)
{
	return (u64)idxo_get_le32(p) | ((u64)idxo_get_le32((const u8 *)p + 4) << 32);
}
static inline void idxo_put_le16(void *p, u16 v)
{
	u8 *b = p;
	b[0] = (u8)v;
	b[1] = (u8)(v >> 8);
}
static inline void idxo_put_le32(void *p, u32 v)
{
	u8 *b = p;
	b[0] = (u8)v;
	b[1] = (u8)(v >> 8);
	b[2] = (u8)(v >> 16);
	b[3] = (u8)(v >> 24);
}
static inline void idxo_put_le64(void *p, u64 v)
{
	idxo_put_le32(p, (u32)v);
	idxo_put_le32((u8 *)p + 4, (u32)(v >> 32));
}

#define idxo_le16(p)        idxo_get_le16(p)
#define idxo_le32(p)        idxo_get_le32(p)
#define idxo_le64(p)        idxo_get_le64(p)
#define idxo_set_le16(p, v) idxo_put_le16((p), (v))
#define idxo_set_le32(p, v) idxo_put_le32((p), (v))
#define idxo_set_le64(p, v) idxo_put_le64((p), (v))

#endif /* __KERNEL__ */

#ifdef __KERNEL__
#define idxo_le16(p)        le16_to_cpu(*(const __le16 *)(p))
#define idxo_le32(p)        le32_to_cpu(*(const __le32 *)(p))
#define idxo_le64(p)        le64_to_cpu(*(const __le64 *)(p))
#define idxo_set_le16(p, v) (*( __le16 *)(p) = cpu_to_le16(v))
#define idxo_set_le32(p, v) (*( __le32 *)(p) = cpu_to_le32(v))
#define idxo_set_le64(p, v) (*( __le64 *)(p) = cpu_to_le64(v))
#endif

/* ------------------------------------------------------------------ *
 * Constants
 * ------------------------------------------------------------------ */

#define IDXO_MAGIC		"IDXORD01"
#define IDXO_MAGIC_LEN		8
#define IDXO_NODE_SIZE		4096u
#define IDXO_VERSION		1u
#define IDXO_INLINE_REFS	3u
#define IDXO_KEY_MAX		1024u
#define IDXO_SUPER_BYTES	64u
#define IDXO_NODE_HDR_BYTES	32u

/* Be type codes (TypeConstants.h), stored in the superblock and matched
 * against the marker's user.beos.index_type xattr. 0 (B_RAW_TYPE) is
 * treated as string: raw bytes, bytewise order. */
#define IDXO_TYPE_RAW		0x00000000u
#define IDXO_TYPE_BOOL		0x424f4f4cu	/* 'BOOL' */
#define IDXO_TYPE_DOUBLE	0x44424c45u	/* 'DBLE' */
#define IDXO_TYPE_FLOAT		0x464c4f54u	/* 'FLOT' */
#define IDXO_TYPE_INT32		0x4c4f4e47u	/* 'LONG' */
#define IDXO_TYPE_INT64		0x4c4c4e47u	/* 'LLNG' */
#define IDXO_TYPE_STRING	0x43535452u	/* 'CSTR' */
#define IDXO_TYPE_UINT32	0x554c4e47u	/* 'ULNG' */
#define IDXO_TYPE_UINT64	0x554c4c47u	/* 'ULLG' */

#define IDXO_NODE_LEAF		1u
#define IDXO_NODE_INTERNAL	2u
#define IDXO_NODE_FRAG		3u

/* ------------------------------------------------------------------ *
 * On-disk structures
 * ------------------------------------------------------------------ */

struct idxo_super {
	u8	magic[IDXO_MAGIC_LEN];
	u32	version;
	u32	node_size;
	u32	type;		/* Be type code of every key in this tree */
	u32	flags;		/* reserved, 0 */
	u64	root;		/* root node number */
	u64	node_count;	/* nodes in use (incl. superblock node 0) */
	u64	frag_next;	/* append offset of the next fragment */
	u64	entry_count;	/* distinct keys */
	u64	ino_count;	/* total (key, inode) memberships */
	u8	pad[IDXO_NODE_SIZE - IDXO_SUPER_BYTES];
};

struct idxo_node {
	u64	self;		/* node number (fsck aid) */
	u64	link;		/* leaf: right sibling; internal: leftmost child */
	u32	kind;
	u32	nkeys;
	u32	pad0;		/* pad the header to a full 32 bytes */
	u32	pad1;
	u8	data[IDXO_NODE_SIZE - IDXO_NODE_HDR_BYTES];
};

struct idxo_ref {
	u64	node_ino;
	u64	parent_ino;
};

/* Fragment node payload (node header + this):
 *   le32 nrefs; pad4; refs[nrefs] x idxo_ref
 * node.link = next fragment node in the chain (0 = end). */

/* ------------------------------------------------------------------ *
 * I/O abstraction (kernel file vs. model memory image)
 * ------------------------------------------------------------------ */

struct idxo_ops {
	/* 0 on full success, negative errno otherwise. */
	int  (*read)(void *ctx, u64 off, void *buf, u32 len);
	int  (*write)(void *ctx, u64 off, const void *buf, u32 len);
	u64  (*size)(void *ctx);
	int  (*truncate)(void *ctx, u64 len);
	void *(*alloc)(u32 size);
	void (*free)(void *ptr);
};

struct idxo_tree {
	const struct idxo_ops *ops;
	void		*ctx;
	struct idxo_super super;	/* cached image, kept in sync */
};

/* ------------------------------------------------------------------ *
 * Key codec
 * ------------------------------------------------------------------ */

int  idxo_key_is_stringy(u32 type);
int  idxo_key_from_value(u32 type, const u8 *val, u32 val_len,
			 u8 *out, u32 *out_len);
int  idxo_key_from_string(u32 type, const char *s, u32 s_len,
			  u8 *out, u32 *out_len);
int  idxo_key_compare(u32 type, const u8 *a, u32 a_len,
		      const u8 *b, u32 b_len);

/* Literal prefix of a glob pattern (bytes before the first '*' or '?').
 * Returns the prefix length; if the pattern has no metachars, returns
 * s_len and *has_glob = 0. */
u32  idxo_glob_prefix(const char *s, u32 s_len, int *has_glob);

/* Exclusive upper bound for strings starting with `prefix`: the prefix
 * with its last non-0xFF byte incremented. -ERANGE when the prefix is
 * all 0xFF (unbounded; callers then scan without an upper bound). */
int  idxo_glob_upper(const char *prefix, u32 plen, u8 *out, u32 *out_len);

/* ------------------------------------------------------------------ *
 * Tree mechanics
 * ------------------------------------------------------------------ */

typedef int (*idxo_emit_fn)(const u8 *key, u32 key_len,
			    u64 node_ino, u64 parent_ino, void *ctx);
typedef int (*idxo_entry_fn)(u32 type, const u8 *key, u32 key_len,
			     u64 node_ino, u64 parent_ino, void *ctx);

/* File is empty: write a fresh superblock + root leaf. */
int idxo_format(struct idxo_tree *t, u32 type);
/* Read + validate the superblock. -ENOENT on empty file, -EBADMSG on
 * a file that is neither empty nor a valid IDXORD01 image. */
int idxo_open(struct idxo_tree *t);

int idxo_insert(struct idxo_tree *t, const u8 *key, u32 key_len,
		u64 node_ino, u64 parent_ino);
int idxo_remove(struct idxo_tree *t, const u8 *key, u32 key_len,
		u64 node_ino);

int idxo_lookup_exact(struct idxo_tree *t, const u8 *key, u32 key_len,
		      idxo_emit_fn emit, void *ctx);
/* [from, to) in key order; to == NULL means unbounded above. */
int idxo_lookup_range(struct idxo_tree *t,
		      const u8 *from, u32 from_len,
		      const u8 *to, u32 to_len,
		      idxo_emit_fn emit, void *ctx);
/* Every membership in key order (build in-memory maps, migration). */
int idxo_for_each_entry(struct idxo_tree *t, idxo_entry_fn fn, void *ctx);

/* Rebuild from a legacy linear record stream (struct idx_rec:
 * le64 node_ino, le64 parent_ino, le32 value_len, le32 flags, value[]
 * 8-padded; value_len == 0 marks an invalidated record). Reads up to
 * old_size bytes from offset 0, formats the tree fresh with `type`, and
 * re-inserts every live record. Records whose value does not encode for
 * `type` are skipped. */
int idxo_migrate_records(struct idxo_tree *t, u32 type,
			 const u8 *old, u64 old_size);

#endif /* _NEXUS_INDEX_ORDER_H */
