// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * NEXUS_QUERY_OPEN lifecycle, result handle, phase-1 predicate grammar
 * (==, glob, &&, ||, !), brisk pinned-path walk, the ordered-index
 * fast path, and live-query delivery.
 *
 * Phase-2 operators (>, >=, <, <=, !=) are rejected with -EINVAL.
 *
 * Walk-safety: the volume root is path-pinned for the duration of the
 * walk; each child is re-looked-up by name (no cross-walk dentry
 * cache). Residual -ESTALE / -ENOENT on a re-lookup skips that entry.
 *
 * Result record format (getdents64):
 *   d_name = leaf name
 *   d_ino  = vref id of the parent directory, minted when the record
 *            is added and held for the life of the result handle
 *   d_type = DT_REG / DT_DIR / DT_LNK / ...
 *   d_off  = sequential walk cookie
 * The kit builds entry_ref(get_vref_dev(), d_ino, d_name), the same
 * virtual ref a BDirectory yields; the volume-root-only exception in
 * entry_ref-to-path resolution is untouched and is not a query path.
 *
 * Live queries: events are evaluated on the dispatch worker (never in
 * the fsnotify callback); each delivered update mints a vref for the
 * matched node and its parent directory, grants both to the receiving
 * team, and posts a B_QUERY_UPDATE with the field names the kits
 * read: opcode (int32), device (uint64, the sentinel dev), directory
 * and node (uint64 vref ids), name (string).
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/anon_inodes.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/dirent.h>
#include <linux/namei.h>
#include <linux/stat.h>
#include <linux/mnt_idmapping.h>
#include <linux/version.h>
#include <linux/ctype.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/fsnotify.h>
#include <linux/cred.h>
#include <linux/xattr.h>

#include "query.h"
#include "nexus_vfs_compat.h"
#include "nexus_xattr.h"
#include "vref.h"
#include "index.h"
#include "index_order.h"
#include "nexus.h"
#include "nexus_private.h"
#include "volume.h"
#include "node_monitor.h"
#include "kmsg.h"

#ifndef NEXUS_QUERY_DEBUG
#define NEXUS_QUERY_DEBUG 0
#endif

#if NEXUS_QUERY_DEBUG
#define q_dbg(fmt, ...) pr_info("nexus_query: DBG: " fmt, ##__VA_ARGS__)
#else
#define q_dbg(fmt, ...) do {} while (0)
#endif

#define q_err(fmt, ...)  pr_err("nexus_query: ERROR: " fmt, ##__VA_ARGS__)
#define q_info(fmt, ...) pr_info("nexus_query: " fmt, ##__VA_ARGS__)

/* fs_query.h flags, kept local so the kernel module does not include
 * userspace headers. Values match headers/os/kernel/fs_query.h. */
#define NX_B_LIVE_QUERY		(1u << 0)
#define NX_B_QUERY_NON_INDEXED	(1u << 1)
#define NX_B_QUERY_WATCH_ALL	(1u << 2)

/* B_QUERY_UPDATE ('QUPD' in AppDefs.h): live-query port code. */
#define NX_B_QUERY_UPDATE	0x51555044

#define QUERY_MAX_DEPTH		64
#define QUERY_MAX_PREDICATE	4096
#define QUERY_RESULT_SOFT_CAP	(1024 * 1024)

/* ------------------------------------------------------------------ *
 * Phase-1 predicate AST
 * ------------------------------------------------------------------ */

enum q_node_kind {
	Q_NODE_AND,
	Q_NODE_OR,
	Q_NODE_NOT,
	Q_NODE_CMP,	/* attr == value (exact or glob) */
};

struct q_node {
	enum q_node_kind kind;
	struct q_node *left;
	struct q_node *right;
	char *attr;
	char *value;
	bool is_glob;
};

struct q_parsed {
	struct q_node *root;
	char *predicate;
};

static void q_free_node(struct q_node *n)
{
	if (!n)
		return;
	q_free_node(n->left);
	q_free_node(n->right);
	kfree(n->attr);
	kfree(n->value);
	kfree(n);
}

/* ------------------------------------------------------------------ *
 * Tokenizer / recursive-descent parser (phase-1 only)
 *
 * Grammar (whitespace-insensitive):
 *   expr     := or_expr
 *   or_expr  := and_expr ( "||" and_expr )*
 *   and_expr := unary ( "&&" unary )*
 *   unary    := "!" unary | primary
 *   primary  := "(" expr ")" | cmp
 *   cmp      := attr "==" value
 *   value    := quoted-string | bare-token
 *
 * Phase-2 operators (>, >=, <, <=, !=) return -EINVAL.
 * ------------------------------------------------------------------ */

struct q_lex {
	const char *p;
	const char *end;
};

static void q_skip_ws(struct q_lex *lx)
{
	while (lx->p < lx->end && isspace((unsigned char)*lx->p))
		lx->p++;
}

static bool q_peek(struct q_lex *lx, const char *s)
{
	size_t n = strlen(s);

	q_skip_ws(lx);
	if ((size_t)(lx->end - lx->p) < n)
		return false;
	return memcmp(lx->p, s, n) == 0;
}

static void q_consume(struct q_lex *lx, const char *s)
{
	lx->p += strlen(s);
}

static char *q_unescape_dup(const char *start, const char *end)
{
	size_t len = (size_t)(end - start);
	char *out = kmalloc(len + 1, GFP_KERNEL);
	size_t i, o = 0;

	if (!out)
		return NULL;
	for (i = 0; i < len; i++) {
		if (start[i] == '\\' && i + 1 < len)
			i++;
		out[o++] = start[i];
	}
	out[o] = '\0';
	return out;
}

static char *q_parse_quoted(struct q_lex *lx)
{
	const char *start;
	char *out;

	q_skip_ws(lx);
	if (lx->p >= lx->end || *lx->p != '"')
		return ERR_PTR(-EINVAL);
	lx->p++;
	start = lx->p;
	while (lx->p < lx->end && *lx->p != '"') {
		if (*lx->p == '\\' && lx->p + 1 < lx->end)
			lx->p++;
		lx->p++;
	}
	if (lx->p >= lx->end)
		return ERR_PTR(-EINVAL);
	out = q_unescape_dup(start, lx->p);
	if (!out)
		return ERR_PTR(-ENOMEM);
	lx->p++;
	return out;
}

static char *q_parse_bare(struct q_lex *lx)
{
	const char *start;
	char *out;

	q_skip_ws(lx);
	start = lx->p;
	while (lx->p < lx->end && !isspace((unsigned char)*lx->p)
	       && *lx->p != '(' && *lx->p != ')'
	       && !(lx->p + 1 < lx->end && lx->p[0] == '=' && lx->p[1] == '=')
	       && !(lx->p + 1 < lx->end && lx->p[0] == '&' && lx->p[1] == '&')
	       && !(lx->p + 1 < lx->end && lx->p[0] == '|' && lx->p[1] == '|'))
		lx->p++;
	if (lx->p == start)
		return ERR_PTR(-EINVAL);
	out = kmemdup_nul(start, lx->p - start, GFP_KERNEL);
	if (!out)
		return ERR_PTR(-ENOMEM);
	return out;
}

static char *q_parse_value(struct q_lex *lx)
{
	q_skip_ws(lx);
	if (lx->p < lx->end && *lx->p == '"')
		return q_parse_quoted(lx);
	return q_parse_bare(lx);
}

static bool q_value_has_glob(const char *v)
{
	return strchr(v, '*') || strchr(v, '?');
}

static struct q_node *q_parse_or(struct q_lex *lx);

static struct q_node *q_parse_cmp(struct q_lex *lx)
{
	struct q_node *n;
	char *attr;
	char *value;

	attr = q_parse_bare(lx);
	if (IS_ERR(attr))
		return ERR_CAST(attr);

	q_skip_ws(lx);
	if (!q_peek(lx, "==")) {
		/* Phase-2 operators (>, >=, <, <=, !=) are rejected. */
		if (q_peek(lx, ">=") || q_peek(lx, "<=")
		    || q_peek(lx, "!=") || q_peek(lx, ">") || q_peek(lx, "<")) {
			kfree(attr);
			return ERR_PTR(-EINVAL);
		}
		kfree(attr);
		return ERR_PTR(-EINVAL);
	}
	q_consume(lx, "==");

	value = q_parse_value(lx);
	if (IS_ERR(value)) {
		kfree(attr);
		return ERR_CAST(value);
	}

	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n) {
		kfree(attr);
		kfree(value);
		return ERR_PTR(-ENOMEM);
	}
	n->kind = Q_NODE_CMP;
	n->attr = attr;
	n->value = value;
	n->is_glob = q_value_has_glob(value);
	return n;
}

static struct q_node *q_parse_unary(struct q_lex *lx)
{
	struct q_node *child;

	if (q_peek(lx, "!")) {
		struct q_node *n;

		q_consume(lx, "!");
		child = q_parse_unary(lx);
		if (IS_ERR(child))
			return child;
		n = kzalloc(sizeof(*n), GFP_KERNEL);
		if (!n) {
			q_free_node(child);
			return ERR_PTR(-ENOMEM);
		}
		n->kind = Q_NODE_NOT;
		n->left = child;
		return n;
	}

	if (q_peek(lx, "(")) {
		struct q_node *inner;

		q_consume(lx, "(");
		inner = q_parse_or(lx);
		if (IS_ERR(inner))
			return inner;
		if (!q_peek(lx, ")")) {
			q_free_node(inner);
			return ERR_PTR(-EINVAL);
		}
		q_consume(lx, ")");
		return inner;
	}

	return q_parse_cmp(lx);
}

static struct q_node *q_parse_and(struct q_lex *lx)
{
	struct q_node *left = q_parse_unary(lx);

	if (IS_ERR(left))
		return left;
	while (q_peek(lx, "&&")) {
		struct q_node *right, *n;

		q_consume(lx, "&&");
		right = q_parse_unary(lx);
		if (IS_ERR(right)) {
			q_free_node(left);
			return right;
		}
		n = kzalloc(sizeof(*n), GFP_KERNEL);
		if (!n) {
			q_free_node(left);
			q_free_node(right);
			return ERR_PTR(-ENOMEM);
		}
		n->kind = Q_NODE_AND;
		n->left = left;
		n->right = right;
		left = n;
	}
	return left;
}

static struct q_node *q_parse_or(struct q_lex *lx)
{
	struct q_node *left = q_parse_and(lx);

	if (IS_ERR(left))
		return left;
	while (q_peek(lx, "||")) {
		struct q_node *right, *n;

		q_consume(lx, "||");
		right = q_parse_and(lx);
		if (IS_ERR(right)) {
			q_free_node(left);
			return right;
		}
		n = kzalloc(sizeof(*n), GFP_KERNEL);
		if (!n) {
			q_free_node(left);
			q_free_node(right);
			return ERR_PTR(-ENOMEM);
		}
		n->kind = Q_NODE_OR;
		n->left = left;
		n->right = right;
		left = n;
	}
	return left;
}

static int q_parse_predicate(const char *pred, size_t len, struct q_parsed *out)
{
	struct q_lex lx;
	struct q_node *root;

	if (!pred || len == 0 || len > QUERY_MAX_PREDICATE)
		return -EINVAL;
	if (strnlen(pred, len) != len)
		return -EINVAL;

	lx.p = pred;
	lx.end = pred + len;

	root = q_parse_or(&lx);
	if (IS_ERR(root))
		return PTR_ERR(root);

	q_skip_ws(&lx);
	if (lx.p != lx.end) {
		q_free_node(root);
		return -EINVAL;
	}

	out->root = root;
	out->predicate = kmemdup_nul(pred, len, GFP_KERNEL);
	if (!out->predicate) {
		q_free_node(root);
		out->root = NULL;
		return -ENOMEM;
	}
	return 0;
}

static void q_parsed_free(struct q_parsed *p)
{
	if (!p)
		return;
	q_free_node(p->root);
	kfree(p->predicate);
	p->root = NULL;
	p->predicate = NULL;
}

/* ------------------------------------------------------------------ *
 * Glob match (fnmatch-like, case-sensitive, no path semantics)
 * ------------------------------------------------------------------ */

static bool q_glob_match(const char *pat, const char *str)
{
	const char *p = pat;
	const char *s = str;
	const char *star = NULL;
	const char *ss = NULL;

	while (*s) {
		/* The star branch must run before equality: a pattern '*'
		 * opposite a literal '*' in the value is a wildcard, not a
		 * matched pair, or "name==*\" misses files named "*x". */
		if (*p == '*') {
			star = p++;
			ss = s;
		} else if (*p == '?' || *p == *s) {
			p++;
			s++;
		} else if (star) {
			p = star + 1;
			s = ++ss;
		} else {
			return false;
		}
	}
	while (*p == '*')
		p++;
	return *p == '\0';
}

/* ------------------------------------------------------------------ *
 * Attribute read helper (user.beos.* xattrs, plus special "name")
 * ------------------------------------------------------------------ */

static int q_read_attr(struct dentry *dentry, const char *attr,
		       const char *name_override,
		       char **out_val, size_t *out_len)
{
	char xname[XATTR_NAME_MAX + 1];
	size_t alen;
	ssize_t len;
	char *buf;

	if (strcmp(attr, "name") == 0) {
		const char *n = name_override
			? name_override
			: (const char *)dentry->d_name.name;
		size_t nl = strlen(n);

		buf = kmemdup_nul(n, nl, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		*out_val = buf;
		*out_len = nl;
		return 0;
	}

	alen = strlen(attr);
	if (alen == 0 || alen > NEXUS_ATTR_NAME_MAX)
		return -EINVAL;
	if (nexus_xattr_build(attr, alen, xname, sizeof(xname)) != 0)
		return -ENAMETOOLONG;

	len = vfs_getxattr(&nop_mnt_idmap, dentry, xname, NULL, 0);
	if (len < 0)
		return (int)len;
	/* Attr payloads are 4-byte Be type + data (see attribute.c). */
	if (len < 4)
		return -ENODATA;

	buf = kvmalloc((size_t)len, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	len = vfs_getxattr(&nop_mnt_idmap, dentry, xname, buf, (size_t)len);
	if (len < 4) {
		kvfree(buf);
		return (len < 0) ? (int)len : -ENODATA;
	}

	*out_len = (size_t)len - 4;
	*out_val = kmemdup_nul(buf + 4, *out_len, GFP_KERNEL);
	kvfree(buf);
	if (!*out_val)
		return -ENOMEM;
	return 0;
}

static bool q_cmp_eq(const struct q_node *n, const char *val, size_t vlen)
{
	if (n->is_glob)
		return q_glob_match(n->value, val);
	return strlen(n->value) == vlen
	       && memcmp(n->value, val, vlen) == 0;
}

static bool q_eval_node(struct q_node *n, struct dentry *dentry,
			const char *name_override)
{
	char *val = NULL;
	size_t vlen = 0;
	bool result;

	switch (n->kind) {
	case Q_NODE_AND:
		return q_eval_node(n->left, dentry, name_override)
			&& q_eval_node(n->right, dentry, name_override);
	case Q_NODE_OR:
		return q_eval_node(n->left, dentry, name_override)
			|| q_eval_node(n->right, dentry, name_override);
	case Q_NODE_NOT:
		return !q_eval_node(n->left, dentry, name_override);
	case Q_NODE_CMP:
		if (q_read_attr(dentry, n->attr, name_override,
				&val, &vlen) != 0)
			return false;
		result = q_cmp_eq(n, val, vlen);
		kvfree(val);
		return result;
	default:
		return false;
	}
}

/* ------------------------------------------------------------------ *
 * Result list and the per-context directory vref cache
 * ------------------------------------------------------------------ */

struct q_live;

static void q_live_unregister(struct q_live *ql);

/* Minted vrefs are mode-locked read/write like every node_monitor
 * child vref: dentry_open ignores the write bit on directories. */
#define Q_VREF_MODE (FMODE_READ | FMODE_WRITE)

#define Q_DIRVREF_HASH_BITS 6

struct q_dir_vref {
	struct hlist_node	node;
	struct dentry		*dentry;
	int32_t			id;
};

struct q_result {
	struct list_head	list;
	u64			node_ino;
	int32_t			dir_vref;
	u8			dtype;
	char			name[];
};

struct query_ctx {
	struct q_parsed	parsed;
	dev_t		device;
	u64		root_ino;

	struct path	root_path;

	struct list_head	results;
	size_t		result_count;

	/* One vref per distinct parent directory that produced a
	 * record; the handle holds the creation ref until release. */
	struct hlist_head	dir_vrefs[1 << Q_DIRVREF_HASH_BITS];

	bool		is_live;
	port_id		port;
	int32_t		token;
	spinlock_t	lock;
	bool		torn_down;
	struct q_live	*live;
};

static unsigned char q_dtype_from_mode(umode_t mode)
{
	if (S_ISREG(mode))
		return DT_REG;
	if (S_ISDIR(mode))
		return DT_DIR;
	if (S_ISLNK(mode))
		return DT_LNK;
	if (S_ISCHR(mode))
		return DT_CHR;
	if (S_ISBLK(mode))
		return DT_BLK;
	if (S_ISFIFO(mode))
		return DT_FIFO;
	if (S_ISSOCK(mode))
		return DT_SOCK;
	return DT_UNKNOWN;
}

static struct q_dir_vref *q_dir_vref_find(struct query_ctx *ctx,
	struct dentry *dentry)
{
	struct q_dir_vref *e;

	hlist_for_each_entry(e,
		&ctx->dir_vrefs[hash_ptr(dentry, Q_DIRVREF_HASH_BITS)], node) {
		if (e->dentry == dentry)
			return e;
	}
	return NULL;
}

static int32_t q_dir_vref_get(struct query_ctx *ctx, struct dentry *dentry)
{
	struct q_dir_vref *e;
	struct path path;
	int32_t id;

	e = q_dir_vref_find(ctx, dentry);
	if (e)
		return e->id;

	path.mnt = ctx->root_path.mnt;
	path.dentry = dentry;
	id = nexus_vref_create_from_path(&path, Q_VREF_MODE);
	if (id < 0)
		return id;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		nexus_vref_drop_kernel_ref(id);
		return -ENOMEM;
	}
	e->dentry = dget(dentry);
	e->id = id;
	hlist_add_head(&e->node,
		&ctx->dir_vrefs[hash_ptr(dentry, Q_DIRVREF_HASH_BITS)]);
	return id;
}

static void q_dir_vrefs_release(struct query_ctx *ctx)
{
	struct q_dir_vref *e;
	struct hlist_node *tmp;
	int bkt;

	for (bkt = 0; bkt < (1 << Q_DIRVREF_HASH_BITS); bkt++) {
		hlist_for_each_entry_safe(e, tmp, &ctx->dir_vrefs[bkt], node) {
			hlist_del(&e->node);
			nexus_vref_drop_kernel_ref(e->id);
			dput(e->dentry);
			kfree(e);
		}
	}
}

static void q_dir_vrefs_grant(struct query_ctx *ctx, pid_t team)
{
	struct q_dir_vref *e;
	int bkt;

	if (team <= 0)
		return;

	for (bkt = 0; bkt < (1 << Q_DIRVREF_HASH_BITS); bkt++) {
		hlist_for_each_entry(e, &ctx->dir_vrefs[bkt], node)
			nexus_vref_grant_slot_for_id(e->id, team);
	}
}

static int q_add_result(struct query_ctx *ctx, struct dentry *parent,
			u64 node_ino, u8 dtype, const char *name, size_t nlen)
{
	struct q_result *r;
	int32_t dir_vref;

	if (ctx->result_count >= QUERY_RESULT_SOFT_CAP)
		return -ENOSPC;

	dir_vref = q_dir_vref_get(ctx, parent);
	if (dir_vref < 0)
		return dir_vref;

	r = kmalloc(sizeof(*r) + nlen + 1, GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	r->node_ino = node_ino;
	r->dir_vref = dir_vref;
	r->dtype = dtype;
	memcpy(r->name, name, nlen);
	r->name[nlen] = '\0';
	list_add_tail(&r->list, &ctx->results);
	ctx->result_count++;
	return 0;
}

/* ------------------------------------------------------------------ *
 * Brisk walk
 * ------------------------------------------------------------------ */

struct q_walk_iter {
	struct dir_context	base;
	struct query_ctx	*qctx;
	struct dentry		*parent;
	int			depth;
	int			err;
};

static bool q_emit_one(struct dir_context *ctx, const char *name, int namlen,
		       loff_t offset, u64 ino, unsigned int d_type)
{
	struct q_walk_iter *wi = container_of(ctx, struct q_walk_iter, base);
	struct query_ctx *qctx = wi->qctx;
	char nbuf[NAME_MAX + 1];
	struct dentry *child;
	struct inode *inode;
	bool match;

	(void)offset;
	(void)ino;
	(void)d_type;

	if (namlen <= 0 || namlen > NAME_MAX)
		return true;
	if (name[0] == '.' && (namlen == 1 || (namlen == 2 && name[1] == '.')))
		return true;

	memcpy(nbuf, name, namlen);
	nbuf[namlen] = '\0';

	/* Re-lookup the child by name under the pinned parent. */
	child = nexus_lookup_one(nbuf, wi->parent);
	if (IS_ERR(child)) {
		int e = PTR_ERR(child);

		/* Residual ESTALE or gone: skip, do not abort. */
		if (e == -ESTALE || e == -ENOENT || e == -ENOTDIR)
			return true;
		wi->err = e;
		return false;
	}

	inode = d_inode(child);
	if (!inode) {
		dput(child);
		return true;
	}

	match = q_eval_node(qctx->parsed.root, child, NULL);
	if (match) {
		int ret = q_add_result(qctx, wi->parent,
			inode->i_ino,
			q_dtype_from_mode(inode->i_mode),
			child->d_name.name,
			child->d_name.len);
		if (ret) {
			dput(child);
			wi->err = ret;
			return false;
		}
	}

	if (S_ISDIR(inode->i_mode) && wi->depth < QUERY_MAX_DEPTH) {
		struct q_walk_iter child_it;
		struct path child_path;
		struct file *childf;
		int cret;

		child_path.dentry = child;
		child_path.mnt = qctx->root_path.mnt;
		path_get(&child_path);

		childf = dentry_open(&child_path,
				      O_RDONLY | O_DIRECTORY | O_CLOEXEC,
				      current_cred());
		if (!IS_ERR(childf)) {
			memset(&child_it, 0, sizeof(child_it));
			child_it.base.actor = q_emit_one;
			child_it.base.pos = 0;
			child_it.qctx = qctx;
			child_it.parent = dget(child);
			child_it.depth = wi->depth + 1;
			cret = iterate_dir(childf, &child_it.base);
			if (cret < 0 && child_it.err == 0)
				child_it.err = cret;
			fput(childf);
			dput(child_it.parent);
			if (child_it.err && !wi->err)
				wi->err = child_it.err;
		} else {
			cret = PTR_ERR(childf);
			if (!(cret == -ESTALE || cret == -ENOENT
			      || cret == -ENOTDIR) && !wi->err)
				wi->err = cret;
		}
		path_put(&child_path);
	}

	dput(child);
	return true;
}

static int q_walk_volume(struct query_ctx *ctx)
{
	struct q_walk_iter it;
	struct file *rootf;
	int ret;

	rootf = dentry_open(&ctx->root_path,
			    O_RDONLY | O_DIRECTORY | O_CLOEXEC,
			    current_cred());
	if (IS_ERR(rootf)) {
		ret = PTR_ERR(rootf);
		if (ret == -ESTALE || ret == -ENOENT)
			return 0;
		return ret;
	}

	memset(&it, 0, sizeof(it));
	it.base.actor = q_emit_one;
	it.base.pos = 0;
	it.qctx = ctx;
	it.parent = dget(ctx->root_path.dentry);
	it.depth = 0;

	ret = iterate_dir(rootf, &it.base);
	if (ret < 0 && it.err == 0)
		it.err = ret;
	if (it.err)
		ret = it.err;

	dput(it.parent);
	fput(rootf);
	return ret;
}

/* ------------------------------------------------------------------ *
 * Result handle fops
 * ------------------------------------------------------------------ */

static int q_iterate(struct file *file, struct dir_context *dctx)
{
	struct query_ctx *ctx = file->private_data;
	struct q_result *r;
	loff_t pos = dctx->pos;

	if (!ctx)
		return 0;

	list_for_each_entry(r, &ctx->results, list) {
		if (pos > 0) {
			pos--;
			continue;
		}
		if (!dir_emit(dctx, r->name, strlen(r->name),
			      (ino_t)r->dir_vref, r->dtype))
			return 0;
		dctx->pos++;
	}
	return 0;
}

static int q_release(struct inode *inode, struct file *file)
{
	struct query_ctx *ctx = file->private_data;
	struct q_result *r, *tmp;

	(void)inode;
	if (!ctx)
		return 0;

	/* Listener teardown on close. */
	spin_lock(&ctx->lock);
	ctx->torn_down = true;
	spin_unlock(&ctx->lock);
	q_live_unregister(ctx->live);
	ctx->live = NULL;

	list_for_each_entry_safe(r, tmp, &ctx->results, list) {
		list_del(&r->list);
		kfree(r);
	}

	q_dir_vrefs_release(ctx);
	path_put(&ctx->root_path);
	q_parsed_free(&ctx->parsed);
	kfree(ctx);
	file->private_data = NULL;
	return 0;
}

static const struct file_operations q_result_fops = {
	.owner		= THIS_MODULE,
	.iterate_shared	= q_iterate,
	.release	= q_release,
	.llseek		= default_llseek,
};

/* ------------------------------------------------------------------ *
 * Live queries
 * ------------------------------------------------------------------ */

/* Port-queue overflow drop policy: nexus_write_port is non-blocking on
 * the kernel path (zero timeout). Any failure, including a full queue,
 * is a silent drop. Never block the worker, never retry. */
static void q_send_live(struct query_ctx *ctx, u32 opcode,
			int32_t node_vref, int32_t dir_vref, const char *name)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;
	int32_t op = (int32_t)opcode;
	uint64_t sentinel = nexus_volume_sentinel_dev();
	pid_t team;

	if (!ctx->is_live || ctx->port < 0)
		return;
	if (node_vref < 0 || dir_vref < 0)
		return;

	team = nexus_port_team_of(ctx->port);
	nexus_vref_grant_slot_for_id(dir_vref, team);
	nexus_vref_grant_slot_for_id(node_vref, team);

	kmsg_init(&msg, buf, sizeof(buf), NX_B_QUERY_UPDATE);
	kmsg_add_int32(&msg, "opcode", op);
	kmsg_add_uint64(&msg, "device", sentinel);
	kmsg_add_uint64(&msg, "directory", (uint64_t)dir_vref);
	kmsg_add_uint64(&msg, "node", (uint64_t)node_vref);
	if (name && name[0])
		kmsg_add_string(&msg, "name", name);
	kmsg_finalize(&msg, ctx->port, (uint32_t)ctx->token);

	nexus_write_port(ctx->port, NX_B_QUERY_UPDATE, msg.buffer, msg.size);
}

/* Live-query registry: one entry per open live query. The mutex (not a
 * spinlock) guards the table only; sends may sleep. */
struct q_live {
	struct hlist_node	node;
	struct query_ctx	*ctx;
};
static DEFINE_HASHTABLE(q_live_table, 6);
static DEFINE_MUTEX(q_live_table_lock);
/* Read without the table lock so the fsnotify path can bail out
 * before allocating an event; stale zeros only cost one queue slot. */
static atomic_t q_live_count = ATOMIC_INIT(0);

/* The event's dentry reference keeps the inode alive across the queue
 * hop so a DELETE can still be predicate-checked on the worker. */
bool nexus_query_have_live(void)
{
	return atomic_read(&q_live_count) != 0;
}

void nexus_query_process_event(struct nexus_query_event *ev)
{
	struct q_live *ql;
	struct dentry *dentry;
	struct dentry *alias = NULL;
	int bkt;

	if (!ev)
		return;

	dentry = ev->dentry;
	if (!dentry && ev->inode) {
		alias = d_find_any_alias(ev->inode);
		dentry = alias;
	}
	if (!dentry)
		goto out_iput;

	mutex_lock(&q_live_table_lock);
	hash_for_each(q_live_table, bkt, ql, node) {
		struct query_ctx *ctx = ql->ctx;
		struct path node_path;
		int32_t node_vref, dir_vref;
		bool dead, match;

		spin_lock(&ctx->lock);
		dead = ctx->torn_down;
		spin_unlock(&ctx->lock);
		if (dead || !ctx->is_live)
			continue;
		if (ctx->device != ev->device)
			continue;

		/* The captured name wins over dentry->d_name: a queued
		 * DELETE may have lost its d_name to the anonymous
		 * rename the VFS performs on some filesystems. */
		match = q_eval_node(ctx->parsed.root, dentry, ev->name);
		if (!match)
			continue;

		node_path.mnt = ctx->root_path.mnt;
		node_path.dentry = dentry;
		node_vref = nexus_vref_create_from_path(&node_path,
							Q_VREF_MODE);
		if (node_vref < 0)
			continue;
		dir_vref = q_dir_vref_get(ctx, dentry->d_parent);
		if (dir_vref < 0) {
			nexus_vref_drop_kernel_ref(node_vref);
			continue;
		}

		q_send_live(ctx, ev->opcode, node_vref, dir_vref, ev->name);

		nexus_vref_drop_kernel_ref(node_vref);
	}
	mutex_unlock(&q_live_table_lock);

	dput(alias);
out_iput:
	if (ev->inode)
		iput(ev->inode);
}

static int q_live_register(struct query_ctx *ctx, struct q_live **out)
{
	struct q_live *ql;

	ql = kzalloc(sizeof(*ql), GFP_KERNEL);
	if (!ql)
		return -ENOMEM;
	ql->ctx = ctx;

	mutex_lock(&q_live_table_lock);
	hash_add(q_live_table, &ql->node, (unsigned long)ctx);
	mutex_unlock(&q_live_table_lock);
	atomic_inc(&q_live_count);

	ctx->is_live = true;
	*out = ql;
	return 0;
}

static void q_live_unregister(struct q_live *ql)
{
	if (!ql)
		return;
	mutex_lock(&q_live_table_lock);
	hash_del(&ql->node);
	mutex_unlock(&q_live_table_lock);
	atomic_dec(&q_live_count);
	kfree(ql);
}

/* ------------------------------------------------------------------ *
 * Index path: when a predicate term references an existing index,
 * enumerate the IDXORD01 B+tree instead of walking the volume.
 * Selection: smallest content size first, tie lexicographic index
 * name. Every candidate is re-checked against the full parsed AST
 * (stale index entries drop out). B_QUERY_NON_INDEXED forces the
 * scan; any index-path problem falls back to the scan (the walk stays
 * the correctness backstop).
 * ------------------------------------------------------------------ */

#define Q_INDEX_MAX_ATTRS 8

struct q_index_cand {
	char		name[NEXUS_ATTR_NAME_MAX + 1];
	const char	*value;
	size_t		value_len;
	bool		is_glob;
	u32		type;
	u64		size;
};

static void q_collect_cmp(struct q_node *n, struct q_index_cand *cands,
			  u32 *n_cands)
{
	u32 i;

	if (!n)
		return;

	switch (n->kind) {
	case Q_NODE_AND:
	case Q_NODE_OR:
		q_collect_cmp(n->left, cands, n_cands);
		q_collect_cmp(n->right, cands, n_cands);
		return;
	case Q_NODE_NOT:
		q_collect_cmp(n->left, cands, n_cands);
		return;
	case Q_NODE_CMP:
		break;
	default:
		return;
	}

	if (!n->attr || !n->value)
		return;
	for (i = 0; i < *n_cands; i++) {
		if (strcmp(cands[i].name, n->attr) == 0)
			return;
	}
	if (*n_cands >= Q_INDEX_MAX_ATTRS)
		return;
	if (strlen(n->attr) > NEXUS_ATTR_NAME_MAX)
		return;

	strscpy(cands[*n_cands].name, n->attr,
		sizeof(cands[*n_cands].name));
	cands[*n_cands].value = n->value;
	cands[*n_cands].value_len = strlen(n->value);
	cands[*n_cands].is_glob = n->is_glob;
	(*n_cands)++;
}

struct q_resolve_iter {
	struct dir_context	base;
	u64			want_ino;
	char			name[NAME_MAX + 1];
	bool			found;
};

/* Match the candidate inode by number inside its parent directory,
 * then re-lookup by name (no cross-walk dentries). */
static bool q_resolve_actor(struct dir_context *dctx, const char *name,
			    int namlen, loff_t offset, u64 ino,
			    unsigned int d_type)
{
	struct q_resolve_iter *ri;

	ri = container_of(dctx, struct q_resolve_iter, base);
	(void)offset;
	(void)d_type;

	if (ino != ri->want_ino)
		return true;
	if (namlen <= 0 || namlen > NAME_MAX)
		return true;
	memcpy(ri->name, name, namlen);
	ri->name[namlen] = '\0';
	ri->found = true;
	return false;
}

static int q_index_emit_one(u64 parent_ino, u64 node_ino, void *ctx)
{
	struct query_ctx *qctx = ctx;
	struct super_block *sb = qctx->root_path.mnt->mnt_sb;
	struct inode *pinode;
	struct dentry *pdent;
	struct path ppath;
	struct file *pf;
	struct q_resolve_iter ri;
	struct dentry *child;
	int ret = 0;

	pinode = ilookup(sb, parent_ino);
	if (!pinode)
		return 0;	/* stale candidate: skip */
	if (!S_ISDIR(pinode->i_mode)) {
		iput(pinode);
		return 0;
	}
	pdent = d_find_any_alias(pinode);
	iput(pinode);
	if (!pdent)
		return 0;

	memset(&ri, 0, sizeof(ri));
	ri.base.actor = q_resolve_actor;
	ri.base.pos = 0;
	ri.want_ino = node_ino;

	ppath.mnt = qctx->root_path.mnt;
	ppath.dentry = pdent;
	pf = dentry_open(&ppath, O_RDONLY | O_DIRECTORY | O_CLOEXEC,
			 current_cred());
	if (IS_ERR(pf)) {
		dput(pdent);
		return 0;
	}
	iterate_dir(pf, &ri.base);
	fput(pf);

	if (!ri.found) {
		dput(pdent);
		return 0;
	}

	child = nexus_lookup_one(ri.name, pdent);
	dput(pdent);
	if (IS_ERR(child))
		return 0;

	/* Re-check the whole AST per candidate. */
	if (q_eval_node(qctx->parsed.root, child, NULL)) {
		struct inode *cinode = d_inode(child);

		ret = q_add_result(qctx, pdent,
				   cinode ? cinode->i_ino : node_ino,
				   cinode ? q_dtype_from_mode(cinode->i_mode)
					 : DT_UNKNOWN,
				   child->d_name.name, child->d_name.len);
	}
	dput(child);
	return ret;
}

/* 1 = index path produced the list; 0 = fall back to the walk. */
static int q_index_enumerate(struct query_ctx *ctx)
{
	struct q_index_cand cands[Q_INDEX_MAX_ATTRS];
	struct inode *root_inode = ctx->root_path.dentry->d_inode;
	u32 n_cands = 0, i;
	int best = -1;

	if (!root_inode)
		return 0;

	memset(cands, 0, sizeof(cands));
	q_collect_cmp(ctx->parsed.root, cands, &n_cands);
	if (n_cands == 0)
		return 0;

	for (i = 0; i < n_cands; i++) {
		u32 type = 0;

		if (nexus_index_probe(root_inode, cands[i].name, &type) != 0)
			continue;
		if (cands[i].is_glob && !idxo_key_is_stringy(type))
			continue;
		cands[i].type = type;
		cands[i].size = nexus_index_content_size(root_inode,
							 cands[i].name);
		if (best < 0) {
			best = (int)i;
		} else {
			const struct q_index_cand *b = &cands[best];

			if (cands[i].size < b->size
			    || (cands[i].size == b->size
				&& strcmp(cands[i].name, b->name) < 0))
				best = (int)i;
		}
	}
	if (best < 0)
		return 0;

	{
		int ret = nexus_index_enum(root_inode, cands[best].name,
					   cands[best].value,
					   cands[best].value_len,
					   cands[best].is_glob,
					   q_index_emit_one, ctx);

		if (ret < 0)
			return 0;
	}
	return 1;
}

/* ------------------------------------------------------------------ *
 * NEXUS_QUERY_OPEN
 * ------------------------------------------------------------------ */

long nexus_query_ioctl_open(unsigned long arg)
{
	struct nexus_query_open req;
	struct query_ctx *ctx = NULL;
	struct q_live *live = NULL;
	struct file *target_file = NULL;
	struct inode *inode;
	char *pred = NULL;
	int fd;
	int ret;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	if (req.predicate_len == 0 || req.predicate_len > QUERY_MAX_PREDICATE)
		return -EINVAL;
	if (req.predicate_addr == 0)
		return -EFAULT;

	target_file = fget(req.target_fd);
	if (!target_file)
		return -EBADF;
	inode = file_inode(target_file);

	/* FS_CAP_QUERY-less mounts answer EOPNOTSUPP. */
	{
		uint32_t caps = nexus_caps_for_inode(inode);

		if (!(caps & NX_FS_HAS_QUERY)) {
			ret = -EOPNOTSUPP;
			goto out_fput;
		}
	}

	pred = memdup_user_nul((void __user *)(uintptr_t)req.predicate_addr,
			       req.predicate_len);
	if (IS_ERR(pred)) {
		ret = PTR_ERR(pred);
		pred = NULL;
		goto out_fput;
	}

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx) {
		ret = -ENOMEM;
		goto out_free;
	}

	INIT_LIST_HEAD(&ctx->results);
	spin_lock_init(&ctx->lock);
	ctx->device = inode->i_sb->s_dev;
	ctx->port = req.port;
	ctx->token = req.token;
	ctx->is_live = (req.flags & NX_B_LIVE_QUERY) != 0;

	ret = q_parse_predicate(pred, req.predicate_len, &ctx->parsed);
	if (ret)
		goto out_free;

	/* Pin the volume root: walk the superblock root so the query
	 * covers the whole volume regardless of which fd was passed. */
	{
		struct path root;

		root.mnt = target_file->f_path.mnt;
		root.dentry = dget(inode->i_sb->s_root);
		mntget(root.mnt);
		ctx->root_path = root;
		ctx->root_ino = root.dentry->d_inode
			? root.dentry->d_inode->i_ino : 0;
	}

	/* Index path first; the brisk walk stays the fallback. */
	if ((req.flags & NX_B_QUERY_NON_INDEXED) == 0
	    && q_index_enumerate(ctx) == 1)
		ret = 0;
	else
		ret = q_walk_volume(ctx);
	if (ret)
		goto out_free;

	if (ctx->is_live) {
		ret = q_live_register(ctx, &live);
		if (ret)
			goto out_free;
		ctx->live = live;
	}

	/* The opener acquires these vrefs through VRefCache, which
	 * needs a slot owned by this team first. */
	q_dir_vrefs_grant(ctx, current->tgid);

	fd = anon_inode_getfd("[nexus-query]", &q_result_fops, ctx,
			      O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ret = fd;
		goto out_free;
	}

	fput(target_file);
	kfree(pred);
	return fd;

out_free:
	if (ctx) {
		q_live_unregister(ctx->live);
		ctx->live = NULL;
	}
	live = NULL;
	if (ctx) {
		struct q_result *r, *tmp;

		list_for_each_entry_safe(r, tmp, &ctx->results, list) {
			list_del(&r->list);
			kfree(r);
		}
		q_dir_vrefs_release(ctx);
		path_put(&ctx->root_path);
		q_parsed_free(&ctx->parsed);
		kfree(ctx);
	}
	kfree(pred);
out_fput:
	fput(target_file);
	return ret;
}

int nexus_query_init(void)
{
	q_info("initialized\n");
	return 0;
}

void nexus_query_exit(void)
{
	q_info("exited\n");
}
