// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * IDXORD01 typed ordered index core, layout in index_order.h.
 *
 * No kernel headers, no floating point, no locks: the caller serializes
 * per index. Crash consistency belongs to the journal layer.
 *
 * Node invariants:
 *   - internal node: keys[i] = smallest key of subtree child[i], the
 *     leftmost child lives in node.link;
 *   - leaf node: node.link = right sibling;
 *   - nrefs <= 3 implies no fragments, nrefs >= 4 implies the three
 *     inline slots are filled and the rest sit in the chain at entry.frag;
 *   - underfull leaves are tolerated, there is no merge or rebalance.
 */

#include "index_order.h"

#ifndef __KERNEL__
#include <stdbool.h>
#include <errno.h>
#else
#include <linux/errno.h>
#endif

/* Little helpers */

static u32 idxo_align8(u32 v)
{
	return (v + 7u) & ~7u;
}

static u32 idxo_leaf_entry_size(u32 klen)
{
	return idxo_align8(8u + klen) + IDXO_INLINE_REFS * 16u + 8u;
}

static u32 idxo_int_entry_size(u32 klen)
{
	return idxo_align8(4u + klen) + 8u;
}

#define IDXO_DATA_SIZE (IDXO_NODE_SIZE - IDXO_NODE_HDR_BYTES)
#define IDXO_MAX_DEPTH 16

/* Keep the node-carrying helpers out of line: inlining blew the 16KB
 * kernel stack (17760-byte frame in idxo_insert). Callers that need a
 * second node buffer use the ops heap. */
#ifdef __KERNEL__
#define idxo_noinline noinline
#else
#define idxo_noinline
#endif

static int idxo_rop(struct idxo_tree *t, u64 off, void *buf, u32 len)
{
	return t->ops->read(t->ctx, off, buf, len);
}

static int idxo_wop(struct idxo_tree *t, u64 off, const void *buf, u32 len)
{
	return t->ops->write(t->ctx, off, buf, len);
}

static void *idxo_alloc(struct idxo_tree *t, u32 size)
{
	return t->ops->alloc(size);
}

static void idxo_free(struct idxo_tree *t, void *p)
{
	if (p)
		t->ops->free(p);
}

static int idxo_read_node(struct idxo_tree *t, u64 no, struct idxo_node *n)
{
	int ret;

	if (no == 0 || no >= t->super.node_count)
		return -EBADMSG;
	ret = idxo_rop(t, no * IDXO_NODE_SIZE, n, IDXO_NODE_SIZE);
	if (ret)
		return ret;
	if (idxo_le64(&n->self) != no)
		return -EBADMSG;
	if (idxo_le32(&n->kind) != IDXO_NODE_LEAF
	    && idxo_le32(&n->kind) != IDXO_NODE_INTERNAL
	    && idxo_le32(&n->kind) != IDXO_NODE_FRAG)
		return -EBADMSG;
	return 0;
}

static int idxo_write_node(struct idxo_tree *t, u64 no,
			   const struct idxo_node *n)
{
	return idxo_wop(t, no * IDXO_NODE_SIZE, n, IDXO_NODE_SIZE);
}

static idxo_noinline int idxo_write_super_body(struct idxo_tree *t, struct idxo_super *s)
{

	memset(s, 0, sizeof(*s));
	memcpy(s->magic, IDXO_MAGIC, IDXO_MAGIC_LEN);
	idxo_set_le32(&s->version, t->super.version);
	idxo_set_le32(&s->node_size, t->super.node_size);
	idxo_set_le32(&s->type, t->super.type);
	idxo_set_le32(&s->flags, t->super.flags);
	idxo_set_le64(&s->root, t->super.root);
	idxo_set_le64(&s->node_count, t->super.node_count);
	idxo_set_le64(&s->frag_next, t->super.frag_next);
	idxo_set_le64(&s->entry_count, t->super.entry_count);
	idxo_set_le64(&s->ino_count, t->super.ino_count);
	return idxo_wop(t, 0, s, IDXO_NODE_SIZE);
}

static int idxo_write_super(struct idxo_tree *t)
{
	struct idxo_super *s;
	int ret;

	if (!t)
		return -EINVAL;
	s = idxo_alloc(t, sizeof(*s));
	if (!s)
		return -ENOMEM;
	ret = idxo_write_super_body(t, s);
	idxo_free(t, s);
	return ret;
}

static idxo_noinline int idxo_read_super_body(struct idxo_tree *t, struct idxo_super *s)
{
	int ret;

	ret = idxo_rop(t, 0, s, IDXO_NODE_SIZE);
	if (ret)
		return ret;
	if (memcmp(s->magic, IDXO_MAGIC, IDXO_MAGIC_LEN) != 0)
		return -EBADMSG;
	if (idxo_le32(&s->version) != IDXO_VERSION
	    || idxo_le32(&s->node_size) != IDXO_NODE_SIZE)
		return -EBADMSG;

	t->super.version = idxo_le32(&s->version);
	t->super.node_size = idxo_le32(&s->node_size);
	t->super.type = idxo_le32(&s->type);
	t->super.flags = idxo_le32(&s->flags);
	t->super.root = idxo_le64(&s->root);
	t->super.node_count = idxo_le64(&s->node_count);
	t->super.frag_next = idxo_le64(&s->frag_next);
	t->super.entry_count = idxo_le64(&s->entry_count);
	t->super.ino_count = idxo_le64(&s->ino_count);
	if (t->super.root == 0 || t->super.node_count < 2)
		return -EBADMSG;
	return 0;
}

static int idxo_read_super(struct idxo_tree *t)
{
	struct idxo_super *s;
	int ret;

	if (!t)
		return -EINVAL;
	s = idxo_alloc(t, sizeof(*s));
	if (!s)
		return -ENOMEM;
	ret = idxo_read_super_body(t, s);
	idxo_free(t, s);
	return ret;
}

/* Key codec */

int idxo_key_is_stringy(u32 type)
{
	return type == IDXO_TYPE_STRING || type == IDXO_TYPE_RAW;
}

int idxo_key_from_value(u32 type, const u8 *val, u32 val_len,
			u8 *out, u32 *out_len)
{
	u32 need;

	if (!val || !out || !out_len || val_len == 0)
		return -EINVAL;

	switch (type) {
	case IDXO_TYPE_INT32:
	case IDXO_TYPE_UINT32:
	case IDXO_TYPE_FLOAT:
		need = 4;
		break;
	case IDXO_TYPE_INT64:
	case IDXO_TYPE_UINT64:
	case IDXO_TYPE_DOUBLE:
		need = 8;
		break;
	case IDXO_TYPE_BOOL:
		need = 1;
		break;
	case IDXO_TYPE_STRING:
		/* Strings arrive NUL-terminated; the key is the text alone. */
		while (val_len > 0 && val[val_len - 1] == '\0')
			val_len--;
		if (val_len == 0)
			return -EINVAL;
		/* Longer text is keyed by its prefix; queries re-check. */
		if (val_len > IDXO_KEY_MAX)
			val_len = IDXO_KEY_MAX;
		need = val_len;
		break;
	case IDXO_TYPE_RAW:
		if (val_len > IDXO_KEY_MAX)
			val_len = IDXO_KEY_MAX;
		need = val_len;
		break;
	default:
		return -EINVAL;
	}

	if (val_len != need)
		return -EINVAL;

	/* Host-order payloads are already the little-endian key encoding. */
	memcpy(out, val, val_len);
	*out_len = val_len;
	return 0;
}

static int idxo_parse_u64(const char *s, u32 len, bool want_signed, u64 *out)
{
	u64 acc = 0;
	u32 i = 0;
	bool neg = false;

	if (len == 0)
		return -EINVAL;
	if (s[0] == '+') {
		i = 1;
	} else if (s[0] == '-') {
		if (!want_signed)
			return -EINVAL;
		neg = true;
		i = 1;
	}
	if (i >= len)
		return -EINVAL;
	for (; i < len; i++) {
		u64 d;

		if (s[i] < '0' || s[i] > '9')
			return -EINVAL;
		d = (u64)(s[i] - '0');
		if (acc > 0xFFFFFFFFFFFFFFFFull / 10ull)
			return -ERANGE;
		acc *= 10ull;
		if (acc > 0xFFFFFFFFFFFFFFFFull - d)
			return -ERANGE;
		acc += d;
	}
	if (neg) {
		if (acc > 0x8000000000000000ull)
			return -ERANGE;
		*out = (acc == 0x8000000000000000ull)
			? 0x8000000000000000ull : (u64)(-(s64)acc);
	} else {
		*out = acc;
	}
	return 0;
}

/* "0x" / "0X" + 1..max_digits hex digits: the raw bit pattern, as
 * QueryPredicate.cpp serializes floats and doubles. */
static int idxo_parse_hex_bits(const char *s, u32 len, u32 max_digits,
			       u64 *out)
{
	u64 acc = 0;
	u32 i, digits = 0;

	if (len < 3 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X'))
		return -EINVAL;
	for (i = 2; i < len; i++) {
		u64 d;
		char c = s[i];

		if (c >= '0' && c <= '9')
			d = (u64)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (u64)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			d = (u64)(c - 'A' + 10);
		else
			return -EINVAL;
		if (++digits > max_digits)
			return -EINVAL;
		acc = (acc << 4) | d;
	}
	if (digits == 0)
		return -EINVAL;
	*out = acc;
	return 0;
}

int idxo_key_from_string(u32 type, const char *s, u32 s_len,
			 u8 *out, u32 *out_len)
{
	u64 v;
	int ret;

	if (!s || !out || !out_len)
		return -EINVAL;

	if (idxo_key_is_stringy(type)) {
		if (s_len > IDXO_KEY_MAX)
			s_len = IDXO_KEY_MAX;
		if (s_len)
			memcpy(out, s, s_len);
		*out_len = s_len;
		return 0;
	}

	if (s_len > IDXO_KEY_MAX)
		return -EINVAL;

	switch (type) {
	case IDXO_TYPE_INT32:
		ret = idxo_parse_u64(s, s_len, true, &v);
		if (ret)
			return ret;
		if (v != (u64)(s64)(s32)v)
			return -ERANGE;
		idxo_set_le32(out, (u32)v);
		*out_len = 4;
		return 0;
	case IDXO_TYPE_UINT32:
		ret = idxo_parse_u64(s, s_len, false, &v);
		if (ret)
			return ret;
		if (v > 0xFFFFFFFFull)
			return -ERANGE;
		idxo_set_le32(out, (u32)v);
		*out_len = 4;
		return 0;
	case IDXO_TYPE_INT64:
		ret = idxo_parse_u64(s, s_len, true, &v);
		if (ret)
			return ret;
		idxo_set_le64(out, v);
		*out_len = 8;
		return 0;
	case IDXO_TYPE_UINT64:
		ret = idxo_parse_u64(s, s_len, false, &v);
		if (ret)
			return ret;
		idxo_set_le64(out, v);
		*out_len = 8;
		return 0;
	case IDXO_TYPE_FLOAT:
		/* Bit-pattern form only, the kernel must not execute floating point.
		 * Decimal literals fall back to the walk. */
		ret = idxo_parse_hex_bits(s, s_len, 8, &v);
		if (ret)
			return ret;
		idxo_set_le32(out, (u32)v);
		*out_len = 4;
		return 0;
	case IDXO_TYPE_DOUBLE:
		ret = idxo_parse_hex_bits(s, s_len, 16, &v);
		if (ret)
			return ret;
		idxo_set_le64(out, v);
		*out_len = 8;
		return 0;
	case IDXO_TYPE_BOOL:
		if (s_len == 1 && s[0] == '1') {
			out[0] = 1;
			*out_len = 1;
			return 0;
		}
		if (s_len == 1 && s[0] == '0') {
			out[0] = 0;
			*out_len = 1;
			return 0;
		}
		return -EINVAL;
	default:
		return -EINVAL;
	}
}

int idxo_key_compare(u32 type, const u8 *a, u32 a_len,
		     const u8 *b, u32 b_len)
{
	u32 n;

	switch (type) {
	case IDXO_TYPE_INT32: {
		s32 x = (s32)idxo_le32(a);
		s32 y = (s32)idxo_le32(b);

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	case IDXO_TYPE_UINT32: {
		u32 x = idxo_le32(a);
		u32 y = idxo_le32(b);

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	case IDXO_TYPE_INT64: {
		s64 x = (s64)idxo_le64(a);
		s64 y = (s64)idxo_le64(b);

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	case IDXO_TYPE_UINT64: {
		u64 x = idxo_le64(a);
		u64 y = idxo_le64(b);

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	case IDXO_TYPE_FLOAT: {
		u32 x = idxo_le32(a);
		u32 y = idxo_le32(b);

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	case IDXO_TYPE_DOUBLE: {
		u64 x = idxo_le64(a);
		u64 y = idxo_le64(b);

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	case IDXO_TYPE_BOOL: {
		u8 x = a[0] ? 1 : 0;
		u8 y = b[0] ? 1 : 0;

		return (x < y) ? -1 : ((x > y) ? 1 : 0);
	}
	default:
		/* String / raw: unsigned bytewise, shorter prefix first. */
		n = (a_len < b_len) ? a_len : b_len;
		if (n) {
			int c = memcmp(a, b, n);

			if (c)
				return (c < 0) ? -1 : 1;
		}
		if (a_len == b_len)
			return 0;
		return (a_len < b_len) ? -1 : 1;
	}
}

int idxo_glob_upper(const char *prefix, u32 plen, u8 *out, u32 *out_len)
{
	if (!prefix || !out || !out_len || plen == 0 || plen > IDXO_KEY_MAX)
		return -EINVAL;
	memcpy(out, prefix, plen);
	while (plen > 0) {
		if (out[plen - 1] != 0xFF) {
			out[plen - 1]++;
			*out_len = plen;
			return 0;
		}
		plen--;
	}
	/* All-0xFF prefix: unbounded above. */
	return -ERANGE;
}

u32 idxo_glob_prefix(const char *s, u32 s_len, int *has_glob)
{
	u32 i;

	for (i = 0; i < s_len; i++) {
		if (s[i] == '*' || s[i] == '?' || s[i] == '[' || s[i] == '\\') {
			if (has_glob)
				*has_glob = 1;
			return i;
		}
	}
	if (has_glob)
		*has_glob = 0;
	return s_len;
}

/* Node entry accessors */

struct idxo_leaf_ent {
	u32	off;
	u32	key_len;
	u32	nrefs;		/* host-order mirror of *nrefs_p */
	u8	*nrefs_p;	/* le32 in the node image */
	const u8 *key;
	u8	*refs;		/* 3 x (le64 node_ino, le64 parent_ino) */
	u8	*frag;		/* le64 first-fragment offset */
};

struct idxo_int_ent {
	u32	off;
	u32	key_len;
	const u8 *key;
	u8	*child;		/* le64 */
};

static int idxo_leaf_ent_at(struct idxo_node *n, u32 off,
			    struct idxo_leaf_ent *e)
{
	u8 *d = n->data;
	u32 klen, esz;

	if (off + 8u > IDXO_DATA_SIZE)
		return -EBADMSG;
	klen = idxo_le32(d + off);
	if (klen == 0 || klen > IDXO_KEY_MAX)
		return -EBADMSG;
	esz = idxo_leaf_entry_size(klen);
	if (off + esz > IDXO_DATA_SIZE)
		return -EBADMSG;
	e->off = off;
	e->key_len = klen;
	e->nrefs_p = d + off + 4;
	e->nrefs = idxo_le32(e->nrefs_p);
	e->key = d + off + 8;
	e->refs = d + off + idxo_align8(8u + klen);
	e->frag = e->refs + IDXO_INLINE_REFS * 16u;
	return 0;
}

static int idxo_int_ent_at(struct idxo_node *n, u32 off,
			   struct idxo_int_ent *e)
{
	u8 *d = n->data;
	u32 klen, esz;

	if (off + 4u > IDXO_DATA_SIZE)
		return -EBADMSG;
	klen = idxo_le32(d + off);
	if (klen == 0 || klen > IDXO_KEY_MAX)
		return -EBADMSG;
	esz = idxo_int_entry_size(klen);
	if (off + esz > IDXO_DATA_SIZE)
		return -EBADMSG;
	e->off = off;
	e->key_len = klen;
	e->key = d + off + 4;
	e->child = d + off + idxo_align8(4u + klen);
	return 0;
}

/* Find key in leaf; *slot = match or insert position. 1 = found. */
static int idxo_leaf_find(struct idxo_tree *t, struct idxo_node *n,
			  const u8 *key, u32 klen, u32 *slot)
{
	u32 i, off = 0;
	u32 nk = idxo_le32(&n->nkeys);

	if (nk > (IDXO_DATA_SIZE / 8u) + 1u)
		return -EBADMSG;
	for (i = 0; i < nk; i++) {
		struct idxo_leaf_ent e;
		int c, ret;

		ret = idxo_leaf_ent_at(n, off, &e);
		if (ret)
			return ret;
		c = idxo_key_compare(t->super.type, key, klen, e.key, e.key_len);
		if (c == 0) {
			*slot = i;
			return 1;
		}
		if (c < 0) {
			*slot = i;
			return 0;
		}
		off += idxo_leaf_entry_size(e.key_len);
	}
	*slot = i;
	return 0;
}

/* Byte offset of entry index `idx` (idx clamped to nkeys). */
static int idxo_leaf_off_of(struct idxo_node *n, u32 idx, u32 *out)
{
	u32 i, off = 0;
	u32 nk = idxo_le32(&n->nkeys);

	for (i = 0; i < idx && i < nk; i++) {
		struct idxo_leaf_ent e;
		int ret = idxo_leaf_ent_at(n, off, &e);

		if (ret)
			return ret;
		off += idxo_leaf_entry_size(e.key_len);
	}
	*out = off;
	return 0;
}

/* Descend to the leaf owning `key`. Path[] gets the node numbers,
 * ins_path[] the separator slot each level would take if that level's
 * child splits (0 = descended via leftmost). */
static idxo_noinline int idxo_find_leaf_body(struct idxo_tree *t, const u8 *key,
					u32 klen, u64 *path, u32 *ins_path,
					u32 *depth, u64 *leaf_no, struct idxo_node *n)
{
	u64 no = t->super.root;
	int ret;

	*depth = 0;
	for (;;) {
		ret = idxo_read_node(t, no, n);
		if (ret)
			return ret;
		if (idxo_le32(&n->kind) == IDXO_NODE_LEAF) {
			*leaf_no = no;
			return 0;
		}
		if (idxo_le32(&n->kind) != IDXO_NODE_INTERNAL)
			return -EBADMSG;
		if (*depth >= IDXO_MAX_DEPTH)
			return -EBADMSG;
		path[*depth] = no;

		{
			u64 child = idxo_le64(&n->link);
			u32 i, off = 0, chosen = 0;
			u32 nk = idxo_le32(&n->nkeys);

			for (i = 0; i < nk; i++) {
				struct idxo_int_ent e;
				int c, ret2 = idxo_int_ent_at(n, off, &e);

				if (ret2)
					return ret2;
				c = idxo_key_compare(t->super.type, key, klen,
						     e.key, e.key_len);
				if (c < 0)
					break;
				child = idxo_le64(e.child);
				chosen = i + 1;
				off += idxo_int_entry_size(e.key_len);
			}
			ins_path[*depth] = chosen;
			(*depth)++;
			no = child;
		}
	}
}

static int idxo_find_leaf(struct idxo_tree *t, const u8 *key,
					u32 klen, u64 *path, u32 *ins_path,
					u32 *depth, u64 *leaf_no)
{
	struct idxo_node *n;
	int ret;

	if (!t)
		return -EINVAL;
	n = idxo_alloc(t, sizeof(*n));
	if (!n)
		return -ENOMEM;
	ret = idxo_find_leaf_body(t, key, klen, path, ins_path, depth, leaf_no, n);
	idxo_free(t, n);
	return ret;
}

/* Node allocation, internal insert/split, root growth */

static int idxo_alloc_node(struct idxo_tree *t, u32 kind,
			   u64 *out_no, struct idxo_node *n)
{
	u64 no = t->super.node_count;

	memset(n, 0, IDXO_NODE_SIZE);
	idxo_set_le64(&n->self, no);
	idxo_set_le64(&n->link, 0);
	idxo_set_le32(&n->kind, kind);
	idxo_set_le32(&n->nkeys, 0);
	t->super.node_count = no + 1;
	*out_no = no;
	return idxo_write_node(t, no, n);
}

/* Insert (sep, right) as separator entry index `ins` in an internal
 * node. Fails -E2BIG when the node is full (caller splits). */
static int idxo_int_insert(struct idxo_tree *t, struct idxo_node *n, u32 ins,
			   const u8 *sep, u32 sep_len, u64 right)
{
	u32 esz, nk, i, total = 0, at;

	(void)t;

	if (sep_len == 0 || sep_len > IDXO_KEY_MAX)
		return -EINVAL;
	esz = idxo_int_entry_size(sep_len);
	nk = idxo_le32(&n->nkeys);

	for (i = 0; i < nk; i++) {
		struct idxo_int_ent e;
		int ret = idxo_int_ent_at(n, total, &e);

		if (ret)
			return ret;
		total += idxo_int_entry_size(e.key_len);
	}
	if (ins > nk)
		ins = nk;

	at = 0;
	for (i = 0; i < ins; i++) {
		struct idxo_int_ent e;
		int ret = idxo_int_ent_at(n, at, &e);

		if (ret)
			return ret;
		at += idxo_int_entry_size(e.key_len);
	}

	if (total + esz > IDXO_DATA_SIZE)
		return -E2BIG;

	memmove(n->data + at + esz, n->data + at, total - at);
	memset(n->data + at, 0, esz);
	idxo_set_le32(n->data + at, sep_len);
	memcpy(n->data + at + 4, sep, sep_len);
	idxo_set_le64(n->data + at + idxo_align8(4u + sep_len), right);
	idxo_set_le32(&n->nkeys, nk + 1);
	return 0;
}

/* Split a full internal node. Right half becomes *right_no; the key of
 * entry[mid] is the separator to push up (copied to sep/sep_len). */
static idxo_noinline int idxo_int_split_body(struct idxo_tree *t, u64 no,
					struct idxo_node *n,
					u8 *sep, u32 *sep_len, u64 *right_no, struct idxo_node *r)
{
	u32 nk = idxo_le32(&n->nkeys);
	u32 mid = nk / 2;
	u32 i, off = 0, at = 0, roff = 0;
	u64 rn;
	int ret;

	if (nk < 2)
		return -EBADMSG;

	for (i = 0; i < mid; i++) {
		struct idxo_int_ent e;

		ret = idxo_int_ent_at(n, off, &e);
		if (ret)
			return ret;
		off += idxo_int_entry_size(e.key_len);
	}

	/* entry[mid] supplies separator + its child becomes right's leftmost */
	u64 mid_child;

	{
		struct idxo_int_ent se;
		u32 esz;

		ret = idxo_int_ent_at(n, off, &se);
		if (ret)
			return ret;
		memcpy(sep, se.key, se.key_len);
		*sep_len = se.key_len;
		esz = idxo_int_entry_size(se.key_len);
		mid_child = idxo_le64(se.child);
		off += esz;
		at = off;
	}

	ret = idxo_alloc_node(t, IDXO_NODE_INTERNAL, &rn, r);
	if (ret)
		return ret;
	idxo_set_le64(&r->link, mid_child);

	for (i = mid + 1; i < nk; i++) {
		struct idxo_int_ent e;
		u32 esz;

		ret = idxo_int_ent_at(n, at, &e);
		if (ret)
			return ret;
		esz = idxo_int_entry_size(e.key_len);
		memcpy(r->data + roff, n->data + at, esz);
		roff += esz;
		at += esz;
	}
	idxo_set_le32(&r->nkeys, nk - mid - 1);

	idxo_set_le32(&n->nkeys, mid);
	ret = idxo_write_node(t, rn, r);
	if (ret)
		return ret;
	ret = idxo_write_node(t, no, n);
	if (ret)
		return ret;
	*right_no = rn;
	return 0;
}

static int idxo_int_split(struct idxo_tree *t, u64 no,
					struct idxo_node *n,
					u8 *sep, u32 *sep_len, u64 *right_no)
{
	struct idxo_node *r;
	int ret;

	if (!t)
		return -EINVAL;
	r = idxo_alloc(t, sizeof(*r));
	if (!r)
		return -ENOMEM;
	ret = idxo_int_split_body(t, no, n, sep, sep_len, right_no, r);
	idxo_free(t, r);
	return ret;
}

static idxo_noinline int idxo_grow_root_body(struct idxo_tree *t, const u8 *sep,
					u32 sep_len, u64 left, u64 right, struct idxo_node *nr)
{
	u64 new_root;
	int ret;

	ret = idxo_alloc_node(t, IDXO_NODE_INTERNAL, &new_root, nr);
	if (ret)
		return ret;
	idxo_set_le64(&nr->link, left);
	ret = idxo_int_insert(t, nr, 0, sep, sep_len, right);
	if (ret)
		return ret;
	ret = idxo_write_node(t, new_root, nr);
	if (ret)
		return ret;
	t->super.root = new_root;
	return 0;
}

static int idxo_grow_root(struct idxo_tree *t, const u8 *sep,
					u32 sep_len, u64 left, u64 right)
{
	struct idxo_node *nr;
	int ret;

	if (!t)
		return -EINVAL;
	nr = idxo_alloc(t, sizeof(*nr));
	if (!nr)
		return -ENOMEM;
	ret = idxo_grow_root_body(t, sep, sep_len, left, right, nr);
	idxo_free(t, nr);
	return ret;
}

/* Fragment nodes (overflow refs past the inline three)
 *
 * A normal 4K node of kind IDXO_NODE_FRAG: le32 nrefs, 4 pad bytes, then
 * (le64 node_ino, le64 parent_ino) pairs, link = next fragment (0 = end).
 * Refs append to the last node while it has room, else a new head is
 * pushed. Unlinked fragment nodes are not reused. */

#define IDXO_FRAG_NODE_REFS ((IDXO_DATA_SIZE - 8u) / 16u)

static int idxo_frag_node_read(struct idxo_tree *t, u64 no,
			       struct idxo_node *n, u32 *nrefs)
{
	int ret;

	ret = idxo_read_node(t, no, n);
	if (ret)
		return ret;
	if (idxo_le32(&n->kind) != IDXO_NODE_FRAG)
		return -EBADMSG;
	*nrefs = idxo_le32(n->data);
	if (*nrefs == 0 || *nrefs > IDXO_FRAG_NODE_REFS)
		return -EBADMSG;
	return 0;
}

/* Append (ino,parent) to the chain rooted at *head (updating *head when
 * a new node is pushed). */
static idxo_noinline int idxo_frag_push_body(struct idxo_tree *t, u64 ino,
					u64 parent, u64 *head, struct idxo_node *n)
{
	u64 cur = *head, prev = 0;
	u32 nrefs = 0;
	u32 guard = 0;
	int ret;

	while (cur) {
		ret = idxo_frag_node_read(t, cur, n, &nrefs);
		if (ret)
			return ret;
		prev = cur;
		if (nrefs < IDXO_FRAG_NODE_REFS)
			break;
		cur = idxo_le64(&n->link);
		if (++guard > 0x1000000u)
			return -EBADMSG;
	}

	if (cur) {
		idxo_set_le32(n->data, nrefs + 1);
		idxo_set_le64(n->data + 8 + nrefs * 16, ino);
		idxo_set_le64(n->data + 8 + nrefs * 16 + 8, parent);
		return idxo_write_node(t, cur, n);
	}

	/* fn lives on the ops heap: with n it would be two node images in one
	 * frame under the caller's leaf buffer. */
	{
		u64 no;
		struct idxo_node *fn;
		u64 old_head = *head;

		fn = idxo_alloc(t, sizeof(*fn));
		if (!fn)
			return -ENOMEM;
		ret = idxo_alloc_node(t, IDXO_NODE_FRAG, &no, fn);
		if (ret) {
			idxo_free(t, fn);
			return ret;
		}
		idxo_set_le64(&fn->link, old_head);
		idxo_set_le32(fn->data, 1);
		idxo_set_le64(fn->data + 8, ino);
		idxo_set_le64(fn->data + 16, parent);
		ret = idxo_write_node(t, no, fn);
		idxo_free(t, fn);
		if (ret)
			return ret;
		*head = no;
		(void)prev;
		return 0;
	}
}

static int idxo_frag_push(struct idxo_tree *t, u64 ino,
					u64 parent, u64 *head)
{
	struct idxo_node *n;
	int ret;

	if (!t)
		return -EINVAL;
	n = idxo_alloc(t, sizeof(*n));
	if (!n)
		return -ENOMEM;
	ret = idxo_frag_push_body(t, ino, parent, head, n);
	idxo_free(t, n);
	return ret;
}

/* Walk a fragment chain, emitting every ref. With find_ino != 0, stop at
 * that inode and return 1 with *found_no and *found_slot set. */
static idxo_noinline int idxo_frag_walk_body(struct idxo_tree *t,
					const u8 *frag_field,
					const u8 *key, u32 key_len,
					idxo_emit_fn visit, void *vctx,
					u64 find_ino, u64 *found_no,
					u32 *found_slot, struct idxo_node *n)
{
	u64 no = idxo_le64(frag_field);
	u32 guard = 0;

	while (no) {
		u32 nrefs, i;
		int ret = idxo_frag_node_read(t, no, n, &nrefs);

		if (ret)
			return ret;
		for (i = 0; i < nrefs; i++) {
			u64 ino = idxo_le64(n->data + 8 + i * 16);

			if (visit) {
				int r = visit(key, key_len, ino,
					      idxo_le64(n->data + 8 + i * 16
							+ 8), vctx);

				if (r)
					return r;
			}
			if (find_ino && ino == find_ino) {
				if (found_no)
					*found_no = no;
				if (found_slot)
					*found_slot = i;
				return 1;
			}
		}
		no = idxo_le64(&n->link);
		if (++guard > 0x1000000u)
			return -EBADMSG;
	}
	return 0;
}

static int idxo_frag_walk(struct idxo_tree *t,
					const u8 *frag_field,
					const u8 *key, u32 key_len,
					idxo_emit_fn visit, void *vctx,
					u64 find_ino, u64 *found_no,
					u32 *found_slot)
{
	struct idxo_node *n;
	int ret;

	if (!t)
		return -EINVAL;
	n = idxo_alloc(t, sizeof(*n));
	if (!n)
		return -ENOMEM;
	ret = idxo_frag_walk_body(t, frag_field, key, key_len, visit, vctx, find_ino, found_no, found_slot, n);
	idxo_free(t, n);
	return ret;
}

static int idxo_emit_entry_refs(struct idxo_tree *t, struct idxo_leaf_ent *e,
				idxo_emit_fn emit, void *ctx)
{
	u32 i;

	for (i = 0; i < IDXO_INLINE_REFS; i++) {
		u64 ino = idxo_le64(e->refs + i * 16);
		int r;

		if (!ino)
			continue;
		r = emit(e->key, e->key_len, ino,
			 idxo_le64(e->refs + i * 16 + 8), ctx);
		if (r)
			return r;
	}
	if (idxo_le64(e->frag)) {
		int r = idxo_frag_walk(t, e->frag, e->key, e->key_len,
					emit, ctx, 0, NULL, NULL);

		if (r < 0)
			return r;
	}
	return 0;
}

/* Public operations */

static idxo_noinline int idxo_format_body(struct idxo_tree *t, u32 type, struct idxo_node *leaf)
{
	int ret;

	if (!t || !t->ops || !t->ops->write)
		return -EINVAL;

	/* Start from a clean image: migration must not leave legacy bytes. */
	if (t->ops->truncate) {
		int ret = t->ops->truncate(t->ctx, 0);

		if (ret)
			return ret;
	}

	memset(&t->super, 0, sizeof(t->super));
	memcpy(t->super.magic, IDXO_MAGIC, IDXO_MAGIC_LEN);
	t->super.version = IDXO_VERSION;
	t->super.node_size = IDXO_NODE_SIZE;
	t->super.type = type;
	t->super.root = 1;
	t->super.node_count = 2;
	t->super.frag_next = 2ull * IDXO_NODE_SIZE;

	memset(leaf, 0, IDXO_NODE_SIZE);
	idxo_set_le64(&leaf->self, 1);
	idxo_set_le32(&leaf->kind, IDXO_NODE_LEAF);

	ret = idxo_write_super(t);
	if (ret)
		return ret;
	return idxo_write_node(t, 1, leaf);
}

int idxo_format(struct idxo_tree *t, u32 type)
{
	struct idxo_node *leaf;
	int ret;

	if (!t || !t->ops)
		return -EINVAL;
	leaf = idxo_alloc(t, sizeof(*leaf));
	if (!leaf)
		return -ENOMEM;
	ret = idxo_format_body(t, type, leaf);
	idxo_free(t, leaf);
	return ret;
}

int idxo_open(struct idxo_tree *t)
{
	if (!t || !t->ops || !t->ops->read)
		return -EINVAL;
	if (t->ops->size(t->ctx) == 0)
		return -ENOENT;
	return idxo_read_super(t);
}

static idxo_noinline int idxo_insert_body(struct idxo_tree *t, const u8 *key, u32 key_len,
		u64 node_ino, u64 parent_ino, struct idxo_node *leaf)
{
	u64 path[IDXO_MAX_DEPTH];
	u32 ins_path[IDXO_MAX_DEPTH];
	u32 depth = 0, slot = 0;
	u64 leaf_no = 0;
	int ret, found;
	u32 esz, nk, total = 0, off = 0, i;

	if (!t || !key || node_ino == 0 || key_len == 0
	    || key_len > IDXO_KEY_MAX)
		return -EINVAL;

	ret = idxo_find_leaf(t, key, key_len, path, ins_path, &depth,
			     &leaf_no);
	if (ret)
		return ret;
	ret = idxo_read_node(t, leaf_no, leaf);
	if (ret)
		return ret;
	if (idxo_le32(&leaf->kind) != IDXO_NODE_LEAF)
		return -EBADMSG;

	found = idxo_leaf_find(t, leaf, key, key_len, &slot);
	if (found) {
		struct idxo_leaf_ent e;

		ret = idxo_leaf_off_of(leaf, slot, &off);
		if (ret)
			return ret;
		ret = idxo_leaf_ent_at(leaf, off, &e);
		if (ret)
			return ret;

		for (i = 0; i < IDXO_INLINE_REFS; i++) {
			if (idxo_le64(e.refs + i * 16) == node_ino) {
				idxo_set_le64(e.refs + i * 16 + 8, parent_ino);
				return idxo_write_node(t, leaf_no, leaf);
			}
		}
		if (idxo_le64(e.frag)) {
			u64 fno = 0;
			u32 fslot = 0;
			int r = idxo_frag_walk(t, e.frag, NULL, 0, NULL, NULL,
					       node_ino, &fno, &fslot);

			if (r < 0)
				return r;
			if (r == 1) {
				/* Heap: coexists with the caller's leaf-> */
				struct idxo_node *fn;
				u32 nrefs;

				fn = idxo_alloc(t, sizeof(*fn));
				if (!fn)
					return -ENOMEM;
				ret = idxo_frag_node_read(t, fno, fn, &nrefs);
				if (ret) {
					idxo_free(t, fn);
					return ret;
				}
				idxo_set_le64(fn->data + 8 + fslot * 16 + 8,
					      parent_ino);
				ret = idxo_write_node(t, fno, fn);
				idxo_free(t, fn);
				return ret;
			}
		}

		{
			u32 n = e.nrefs;

			if (n < IDXO_INLINE_REFS) {
				idxo_set_le32(e.nrefs_p, n + 1);
				idxo_set_le64(e.refs + n * 16, node_ino);
				idxo_set_le64(e.refs + n * 16 + 8, parent_ino);
			} else {
				u64 head = idxo_le64(e.frag);

				ret = idxo_frag_push(t, node_ino, parent_ino,
						     &head);
				if (ret)
					return ret;
				idxo_set_le64(e.frag, head);
				idxo_set_le32(e.nrefs_p, n + 1);
			}
			t->super.ino_count++;
			return idxo_write_node(t, leaf_no, leaf);
		}
	}

	esz = idxo_leaf_entry_size(key_len);
	nk = idxo_le32(&leaf->nkeys);
	for (i = 0; i < nk; i++) {
		struct idxo_leaf_ent e;

		ret = idxo_leaf_ent_at(leaf, total, &e);
		if (ret)
			return ret;
		total += idxo_leaf_entry_size(e.key_len);
	}
	ret = idxo_leaf_off_of(leaf, slot, &off);
	if (ret)
		return ret;

	if (total + esz <= IDXO_DATA_SIZE) {
		memmove(leaf->data + off + esz, leaf->data + off, total - off);
		memset(leaf->data + off, 0, esz);
		idxo_set_le32(leaf->data + off, key_len);
		idxo_set_le32(leaf->data + off + 4, 1);
		memcpy(leaf->data + off + 8, key, key_len);
		idxo_set_le64(leaf->data + off + idxo_align8(8u + key_len),
			      node_ino);
		idxo_set_le64(leaf->data + off + idxo_align8(8u + key_len) + 8,
			      parent_ino);
		idxo_set_le32(&leaf->nkeys, nk + 1);
		t->super.entry_count++;
		t->super.ino_count++;
		ret = idxo_write_node(t, leaf_no, leaf);
		if (ret)
			return ret;
		return idxo_write_super(t);
	}

	/* Leaf is full: build old + new in a temp image and split at the
	 * midpoint. right and the parent are heap buffers, three node images
	 * would overflow the kernel stack. */
	{
		u32 new_total = total + esz;
		u8 *tmp;
		u32 mid_off = 0, seen = 0, right_nkeys = 0;
		struct idxo_node *right;
		u64 right_no;
		u8 sep[IDXO_KEY_MAX];
		u32 sep_len = 0;

		tmp = idxo_alloc(t, new_total);
		if (!tmp)
			return -ENOMEM;
		right = idxo_alloc(t, sizeof(*right));
		if (!right) {
			idxo_free(t, tmp);
			return -ENOMEM;
		}
		memcpy(tmp, leaf->data, total);
		memmove(tmp + off + esz, tmp + off, total - off);
		memset(tmp + off, 0, esz);
		idxo_set_le32(tmp + off, key_len);
		idxo_set_le32(tmp + off + 4, 1);
		memcpy(tmp + off + 8, key, key_len);
		idxo_set_le64(tmp + off + idxo_align8(8u + key_len), node_ino);
		idxo_set_le64(tmp + off + idxo_align8(8u + key_len) + 8,
			      parent_ino);

		/* The right half starts at the midpoint entry boundary. */
		{
			u32 target = (nk + 1) / 2;
			u32 q = 0;

			while (seen < target && q < new_total) {
				u32 klen = idxo_le32(tmp + q);
				u32 bsz;

				if (klen == 0 || klen > IDXO_KEY_MAX) {
					idxo_free(t, right);
					idxo_free(t, tmp);
					return -EBADMSG;
				}
				bsz = idxo_leaf_entry_size(klen);
				if (q + bsz > new_total) {
					idxo_free(t, right);
					idxo_free(t, tmp);
					return -EBADMSG;
				}
				q += bsz;
				seen++;
			}
			mid_off = q;
		}
		if (mid_off >= new_total) {
			idxo_free(t, right);
			idxo_free(t, tmp);
			return -EBADMSG;
		}

		{
			u32 klen = idxo_le32(tmp + mid_off);

			if (klen == 0 || klen > IDXO_KEY_MAX
			    || mid_off + idxo_leaf_entry_size(klen)
			    > new_total) {
				idxo_free(t, right);
				idxo_free(t, tmp);
				return -EBADMSG;
			}
			memcpy(sep, tmp + mid_off + 8, klen);
			sep_len = klen;
		}

		ret = idxo_alloc_node(t, IDXO_NODE_LEAF, &right_no, right);
		if (ret) {
			idxo_free(t, right);
			idxo_free(t, tmp);
			return ret;
		}
		{
			u32 q = mid_off, roff = 0;

			while (q < new_total) {
				u32 klen = idxo_le32(tmp + q);
				u32 bsz;

				if (klen == 0 || klen > IDXO_KEY_MAX
				    || q + idxo_leaf_entry_size(klen)
				    > new_total) {
					idxo_free(t, right);
					idxo_free(t, tmp);
					return -EBADMSG;
				}
				bsz = idxo_leaf_entry_size(klen);
				if (roff + bsz > IDXO_DATA_SIZE) {
					idxo_free(t, right);
					idxo_free(t, tmp);
					return -EBADMSG;
				}
				memcpy(right->data + roff, tmp + q, bsz);
				roff += bsz;
				q += bsz;
				right_nkeys++;
			}
		}
		idxo_set_le32(&right->nkeys, right_nkeys);
		idxo_set_le64(&right->link, idxo_le64(&leaf->link));

		memcpy(leaf->data, tmp, mid_off);
		if (mid_off < IDXO_DATA_SIZE)
			memset(leaf->data + mid_off, 0, IDXO_DATA_SIZE - mid_off);
		idxo_set_le32(&leaf->nkeys, seen);
		idxo_set_le64(&leaf->link, right_no);
		idxo_free(t, tmp);

		ret = idxo_write_node(t, right_no, right);
		idxo_free(t, right);
		if (ret)
			return ret;
		ret = idxo_write_node(t, leaf_no, leaf);
		if (ret)
			return ret;

		t->super.entry_count++;
		t->super.ino_count++;

		{
			u64 child = right_no;
			u32 d = depth;
			u64 grow_left = (depth == 0) ? leaf_no : path[0];
			struct idxo_node *parent;

			parent = idxo_alloc(t, sizeof(*parent));
			if (!parent)
				return -ENOMEM;
			while (d > 0) {
				u64 pno;
				u32 ins;

				d--;
				pno = path[d];
				ins = ins_path[d];
				ret = idxo_read_node(t, pno, parent);
				if (ret)
					goto out_parent;
				if (idxo_le32(&parent->kind)
				    != IDXO_NODE_INTERNAL) {
					ret = -EBADMSG;
					goto out_parent;
				}

				ret = idxo_int_insert(t, parent, ins, sep,
						      sep_len, child);
				if (ret == -E2BIG) {
					ret = idxo_int_split(t, pno, parent,
							     sep, &sep_len,
							     &child);
					if (ret)
						goto out_parent;
					continue;
				}
				if (ret)
					goto out_parent;
				ret = idxo_write_node(t, pno, parent);
				if (ret)
					goto out_parent;
				ret = idxo_write_super(t);
				goto out_parent;
			}
			idxo_free(t, parent);

			ret = idxo_grow_root(t, sep, sep_len, grow_left,
					     child);
			if (ret)
				return ret;
			return idxo_write_super(t);
		out_parent:
			idxo_free(t, parent);
			return ret;
		}
	}
}

int idxo_insert(struct idxo_tree *t, const u8 *key, u32 key_len,
		u64 node_ino, u64 parent_ino)
{
	struct idxo_node *leaf;
	int ret;

	if (!t)
		return -EINVAL;
	leaf = idxo_alloc(t, sizeof(*leaf));
	if (!leaf)
		return -ENOMEM;
	ret = idxo_insert_body(t, key, key_len, node_ino, parent_ino, leaf);
	idxo_free(t, leaf);
	return ret;
}

static idxo_noinline int idxo_remove_body(struct idxo_tree *t, const u8 *key, u32 key_len,
		u64 node_ino, struct idxo_node *leaf)
{
	u64 path[IDXO_MAX_DEPTH];
	u32 ins_path[IDXO_MAX_DEPTH];
	u32 depth = 0, slot = 0;
	u64 leaf_no = 0;
	struct idxo_leaf_ent e;
	u32 off;
	int ret, found, nrefs;

	if (!t || !key || node_ino == 0 || key_len == 0
	    || key_len > IDXO_KEY_MAX)
		return -EINVAL;

	ret = idxo_find_leaf(t, key, key_len, path, ins_path, &depth,
			     &leaf_no);
	if (ret)
		return ret;
	ret = idxo_read_node(t, leaf_no, leaf);
	if (ret)
		return ret;

	found = idxo_leaf_find(t, leaf, key, key_len, &slot);
	if (!found)
		return -ENOENT;
	ret = idxo_leaf_off_of(leaf, slot, &off);
	if (ret)
		return ret;
	ret = idxo_leaf_ent_at(leaf, off, &e);
	if (ret)
		return ret;

	nrefs = (int)e.nrefs;

	{
		u32 i;

		for (i = 0; i < IDXO_INLINE_REFS; i++) {
			if (idxo_le64(e.refs + i * 16) != node_ino)
				continue;
			/* The entry size is fixed, a zero hole is fine since scans skip it. */
			{
				u32 j;

				for (j = i + 1; j < IDXO_INLINE_REFS; j++) {
					memcpy(e.refs + (j - 1) * 16,
					       e.refs + j * 16, 16);
				}
				idxo_set_le64(e.refs
					      + (IDXO_INLINE_REFS - 1) * 16, 0);
				idxo_set_le64(e.refs
					      + (IDXO_INLINE_REFS - 1) * 16 + 8,
					      0);
			}
			idxo_set_le32(e.nrefs_p, (u32)(nrefs - 1));
			goto refs_done;
		}
	}

	if (idxo_le64(e.frag)) {
		u64 fno = 0;
		u32 fslot = 0;
		int r = idxo_frag_walk(t, e.frag, NULL, 0, NULL, NULL,
				       node_ino, &fno, &fslot);

		if (r < 0)
			return r;
		if (r == 1) {
			/* Heap: coexists with the caller's leaf-> */
			struct idxo_node *fn;
			u32 fnrefs;
			u32 j;

			fn = idxo_alloc(t, sizeof(*fn));
			if (!fn)
				return -ENOMEM;
			ret = idxo_frag_node_read(t, fno, fn, &fnrefs);
			if (ret) {
				idxo_free(t, fn);
				return ret;
			}
			if (fslot >= fnrefs) {
				idxo_free(t, fn);
				return -EBADMSG;
			}
			for (j = fslot + 1; j < fnrefs; j++)
				memcpy(fn->data + 8 + (j - 1) * 16,
				       fn->data + 8 + j * 16, 16);
			idxo_set_le64(fn->data + 8 + (fnrefs - 1) * 16, 0);
			idxo_set_le64(fn->data + 8 + (fnrefs - 1) * 16 + 8, 0);
			idxo_set_le32(fn->data, fnrefs - 1);

			if (fnrefs - 1 == 0) {
				u64 pred = 0, cur = idxo_le64(e.frag);
				u32 guard = 0;
				struct idxo_node *pn;

				pn = idxo_alloc(t, sizeof(*pn));
				if (!pn) {
					idxo_free(t, fn);
					return -ENOMEM;
				}
				while (cur && cur != fno) {
					u32 pnrefs;

					ret = idxo_frag_node_read(t, cur, pn,
								  &pnrefs);
					if (ret) {
						idxo_free(t, pn);
						idxo_free(t, fn);
						return ret;
					}
					pred = cur;
					cur = idxo_le64(&pn->link);
					if (++guard > 0x1000000u) {
						idxo_free(t, pn);
						idxo_free(t, fn);
						return -EBADMSG;
					}
				}
				if (cur != fno) {
					idxo_free(t, pn);
					idxo_free(t, fn);
					return -EBADMSG;
				}
				if (pred == 0) {
					idxo_set_le64(e.frag,
						      idxo_le64(&fn->link));
				} else {
					u32 pnrefs;

					ret = idxo_frag_node_read(t, pred, pn,
								  &pnrefs);
					if (ret) {
						idxo_free(t, pn);
						idxo_free(t, fn);
						return ret;
					}
					idxo_set_le64(&pn->link,
						      idxo_le64(&fn->link));
					ret = idxo_write_node(t, pred, pn);
					if (ret) {
						idxo_free(t, pn);
						idxo_free(t, fn);
						return ret;
					}
				}
				idxo_free(t, pn);
			} else {
				ret = idxo_write_node(t, fno, fn);
				if (ret) {
					idxo_free(t, fn);
					return ret;
				}
			}
			idxo_free(t, fn);
			idxo_set_le32(e.nrefs_p, (u32)(nrefs - 1));
			goto refs_done;
		}
	}

	return -ENOENT;

refs_done:
	t->super.ino_count--;

	if (idxo_le32(e.nrefs_p) == 0) {
		u32 nk = idxo_le32(&leaf->nkeys);
		u32 bsz = idxo_leaf_entry_size(e.key_len);

		memmove(leaf->data + off, leaf->data + off + bsz,
			IDXO_DATA_SIZE - off - bsz);
		memset(leaf->data + IDXO_DATA_SIZE - bsz, 0, bsz);
		idxo_set_le32(&leaf->nkeys, nk - 1);
		if (t->super.entry_count)
			t->super.entry_count--;
	}

	ret = idxo_write_node(t, leaf_no, leaf);
	if (ret)
		return ret;
	return idxo_write_super(t);
}

int idxo_remove(struct idxo_tree *t, const u8 *key, u32 key_len,
		u64 node_ino)
{
	struct idxo_node *leaf;
	int ret;

	if (!t)
		return -EINVAL;
	leaf = idxo_alloc(t, sizeof(*leaf));
	if (!leaf)
		return -ENOMEM;
	ret = idxo_remove_body(t, key, key_len, node_ino, leaf);
	idxo_free(t, leaf);
	return ret;
}

static idxo_noinline int idxo_lookup_exact_body(struct idxo_tree *t, const u8 *key, u32 key_len,
		      idxo_emit_fn emit, void *ctx, struct idxo_node *leaf)
{
	u64 path[IDXO_MAX_DEPTH];
	u32 ins_path[IDXO_MAX_DEPTH];
	u32 depth = 0, slot = 0;
	u64 leaf_no = 0;
	struct idxo_leaf_ent e;
	u32 off;
	int ret, found;

	if (!t || !key || !emit || key_len == 0 || key_len > IDXO_KEY_MAX)
		return -EINVAL;

	ret = idxo_find_leaf(t, key, key_len, path, ins_path, &depth,
			     &leaf_no);
	if (ret)
		return ret;
	ret = idxo_read_node(t, leaf_no, leaf);
	if (ret)
		return ret;

	found = idxo_leaf_find(t, leaf, key, key_len, &slot);
	if (!found)
		return 0;
	ret = idxo_leaf_off_of(leaf, slot, &off);
	if (ret)
		return ret;
	ret = idxo_leaf_ent_at(leaf, off, &e);
	if (ret)
		return ret;
	return idxo_emit_entry_refs(t, &e, emit, ctx);
}

int idxo_lookup_exact(struct idxo_tree *t, const u8 *key, u32 key_len,
		      idxo_emit_fn emit, void *ctx)
{
	struct idxo_node *leaf;
	int ret;

	if (!t)
		return -EINVAL;
	leaf = idxo_alloc(t, sizeof(*leaf));
	if (!leaf)
		return -ENOMEM;
	ret = idxo_lookup_exact_body(t, key, key_len, emit, ctx, leaf);
	idxo_free(t, leaf);
	return ret;
}

static idxo_noinline int idxo_lookup_range_body(struct idxo_tree *t,
		      const u8 *from, u32 from_len,
		      const u8 *to, u32 to_len,
		      idxo_emit_fn emit, void *ctx, struct idxo_node *leaf)
{
	u64 path[IDXO_MAX_DEPTH];
	u32 ins_path[IDXO_MAX_DEPTH];
	u32 depth = 0;
	u64 leaf_no = 0;
	u64 no;
	int ret;

	if (!t || !emit || !from)
		return -EINVAL;

	ret = idxo_find_leaf(t, from, from_len, path, ins_path, &depth,
			     &leaf_no);
	if (ret)
		return ret;

	no = leaf_no;
	for (;;) {
		u32 nk, i, off = 0;

		ret = idxo_read_node(t, no, leaf);
		if (ret)
			return ret;
		if (idxo_le32(&leaf->kind) != IDXO_NODE_LEAF)
			return -EBADMSG;
		nk = idxo_le32(&leaf->nkeys);

		for (i = 0; i < nk; i++) {
			struct idxo_leaf_ent e;
			int c;

			ret = idxo_leaf_ent_at(leaf, off, &e);
			if (ret)
				return ret;
			off += idxo_leaf_entry_size(e.key_len);

			c = idxo_key_compare(t->super.type,
					     e.key, e.key_len, from, from_len);
			if (c < 0)
				continue;
			if (to) {
				c = idxo_key_compare(t->super.type,
						     e.key, e.key_len,
						     to, to_len);
				if (c >= 0)
					return 0;
			}
			ret = idxo_emit_entry_refs(t, &e, emit, ctx);
			if (ret)
				return ret;
		}

		no = idxo_le64(&leaf->link);
		if (!no)
			return 0;
	}
}

int idxo_lookup_range(struct idxo_tree *t,
		      const u8 *from, u32 from_len,
		      const u8 *to, u32 to_len,
		      idxo_emit_fn emit, void *ctx)
{
	struct idxo_node *leaf;
	int ret;

	if (!t)
		return -EINVAL;
	leaf = idxo_alloc(t, sizeof(*leaf));
	if (!leaf)
		return -ENOMEM;
	ret = idxo_lookup_range_body(t, from, from_len, to, to_len, emit, ctx, leaf);
	idxo_free(t, leaf);
	return ret;
}

struct idxo_foreach_state {
	idxo_entry_fn	fn;
	void		*ctx;
	u32		type;
};

static int idxo_foreach_visit(const u8 *key, u32 key_len,
			      u64 ino, u64 parent, void *vctx)
{
	struct idxo_foreach_state *st = vctx;

	return st->fn(st->type, key, key_len, ino, parent, st->ctx);
}

static idxo_noinline int idxo_for_each_entry_body(struct idxo_tree *t, idxo_entry_fn fn, void *ctx, struct idxo_node *n)
{
	u64 no;
	struct idxo_foreach_state st;
	int ret;

	if (!t || !fn)
		return -EINVAL;

	st.fn = fn;
	st.ctx = ctx;
	st.type = t->super.type;

	no = t->super.root;
	for (;;) {
		ret = idxo_read_node(t, no, n);
		if (ret)
			return ret;
		if (idxo_le32(&n->kind) == IDXO_NODE_LEAF)
			break;
		if (idxo_le32(&n->kind) != IDXO_NODE_INTERNAL)
			return -EBADMSG;
		no = idxo_le64(&n->link);
		if (!no)
			return -EBADMSG;
	}

	for (;;) {
		u32 nk, i, off = 0;

		ret = idxo_read_node(t, no, n);
		if (ret)
			return ret;
		if (idxo_le32(&n->kind) != IDXO_NODE_LEAF)
			return -EBADMSG;
		nk = idxo_le32(&n->nkeys);
		for (i = 0; i < nk; i++) {
			struct idxo_leaf_ent e;

			ret = idxo_leaf_ent_at(n, off, &e);
			if (ret)
				return ret;
			off += idxo_leaf_entry_size(e.key_len);
			ret = idxo_emit_entry_refs(t, &e, idxo_foreach_visit,
						   &st);
			if (ret)
				return ret;
		}
		no = idxo_le64(&n->link);
		if (!no)
			return 0;
	}
}

int idxo_for_each_entry(struct idxo_tree *t, idxo_entry_fn fn, void *ctx)
{
	struct idxo_node *n;
	int ret;

	if (!t)
		return -EINVAL;
	n = idxo_alloc(t, sizeof(*n));
	if (!n)
		return -ENOMEM;
	ret = idxo_for_each_entry_body(t, fn, ctx, n);
	idxo_free(t, n);
	return ret;
}

int idxo_migrate_records(struct idxo_tree *t, u32 type,
			 const u8 *old, u64 old_size)
{
	u64 o = 0;
	int ret;

	if (!t || !old)
		return -EINVAL;

	ret = idxo_format(t, type);
	if (ret)
		return ret;

	while (o + 24ull <= old_size) {
		u64 ino = idxo_le64(old + o);
		u64 parent = idxo_le64(old + o + 8);
		u32 vlen = idxo_le32(old + o + 16);
		u64 rsz = 24ull + (((u64)vlen + 7ull) & ~7ull);
		u8 key[IDXO_KEY_MAX];
		u32 klen = 0;

		if (o + rsz > old_size)
			break;
		if (vlen != 0 && vlen <= IDXO_KEY_MAX
		    && idxo_key_from_value(type, old + o + 24, (u32)vlen,
					   key, &klen) == 0 && klen > 0) {
			ret = idxo_insert(t, key, klen, ino, parent);
			if (ret)
				return ret;
		}
		o += rsz;
	}
	return 0;
}
