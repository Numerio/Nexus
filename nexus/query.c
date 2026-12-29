// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * NEXUS_QUERY_OPEN: result handle, predicate grammar, typed attribute
 * comparison, the brisk walk, the ordered-index fast path and live queries.
 *
 * Results are read with getdents64: d_name is the leaf name, d_ino the
 * vref id of the parent directory (held for the life of the handle) and
 * d_off the walk cookie. The kit builds entry_ref(get_vref_dev(), d_ino,
 * d_name).
 *
 * Live queries are evaluated on the dispatch worker, never in the fsnotify
 * callback. An update mints vrefs for the node and its parent, grants them
 * to the receiving team and posts B_QUERY_UPDATE (opcode, device,
 * directory, node, name).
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
#include <linux/security.h>
#include <linux/xattr.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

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
#include <linux/memcontrol.h>
#include <linux/sched/mm.h>

#ifndef NEXUS_QUERY_DEBUG
#define NEXUS_QUERY_DEBUG 0
#endif

#if NEXUS_QUERY_DEBUG
#define q_dbg(fmt, ...) pr_info("nexus_query: DBG: " fmt, ##__VA_ARGS__)
#else
#define q_dbg(fmt, ...) do {} while (0)
#endif

#define q_info(fmt, ...) pr_info("nexus_query: " fmt, ##__VA_ARGS__)

/* fs_query.h flags, kept local to avoid userspace headers. */
#define NX_B_LIVE_QUERY		(1u << 0)
#define NX_B_QUERY_NON_INDEXED	(1u << 1)
#define NX_B_QUERY_WATCH_ALL	(1u << 2)

/* B_QUERY_UPDATE ('QUPD' in AppDefs.h): live-query port code. */
#define NX_B_QUERY_UPDATE	0x51555044

#define QUERY_MAX_DEPTH		64
#define QUERY_MAX_PREDICATE	4096
/* Parser AST depth cap, keeps the evaluator recursion inside the kernel
 * stack. Deeper input fails with -EINVAL. */
#define QUERY_MAX_AST_DEPTH	32
/* One query must not pin hundreds of MB of unaccounted kernel memory. */
#define QUERY_RESULT_SOFT_CAP	(64 * 1024)

/* Predicate AST */

enum q_node_kind {
	Q_NODE_AND,
	Q_NODE_OR,
	Q_NODE_NOT,
	Q_NODE_CMP,	/* attr op value */
};

struct q_node {
	enum q_node_kind kind;
	struct q_node *left;
	struct q_node *right;
	char *attr;
	char *value;
	int op;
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

static bool q_glob_match(const char *pat, const char *str);

/* Typed comparison core (pure, extracted by tests/Makefile)
 *
 * The attribute payload is a 4-byte little-endian type plus data. Integers
 * compare as sign+magnitude. Floats compare without the FPU: the decimal
 * literal (<= 19 significant digits) is held as D / 10^p and compared in
 * 128-bit integers against m * 2^e, equal within half an ulp of the
 * attribute's precision. Exponents beyond 128 bits, inf and nan never
 * match. */

/* QCMP-BEGIN */
#define Q_TC(a, b, c, d) (((u32)(a) << 24) | ((u32)(b) << 16) | \
			  ((u32)(c) << 8) | (u32)(d))
#define Q_T_LONG	Q_TC('L', 'O', 'N', 'G')
#define Q_T_ULNG	Q_TC('U', 'L', 'N', 'G')
#define Q_T_LLNG	Q_TC('L', 'L', 'N', 'G')
#define Q_T_ULLG	Q_TC('U', 'L', 'L', 'G')
#define Q_T_SHRT	Q_TC('S', 'H', 'R', 'T')
#define Q_T_USHT	Q_TC('U', 'S', 'H', 'T')
#define Q_T_BYTE	Q_TC('B', 'Y', 'T', 'E')
#define Q_T_UBYT	Q_TC('U', 'B', 'Y', 'T')
#define Q_T_BOOL	Q_TC('B', 'O', 'O', 'L')
#define Q_T_TIME	Q_TC('T', 'I', 'M', 'E')
#define Q_T_OFFT	Q_TC('O', 'F', 'F', 'T')
#define Q_T_FLOT	Q_TC('F', 'L', 'O', 'T')
#define Q_T_DBLE	Q_TC('D', 'B', 'L', 'E')
#define Q_T_CSTR	Q_TC('C', 'S', 'T', 'R')

enum q_op { Q_OP_EQ, Q_OP_NE, Q_OP_LT, Q_OP_GT, Q_OP_LE, Q_OP_GE };

struct q_num {
	bool neg;
	u64 mag;
};

struct q_dec {
	bool neg;
	u64 digits;
	unsigned int scale;	/* value = digits / 10^scale */
};
static u64 q_ld_le(const u8 *d, unsigned int w)
{
	u64 v = 0;
	unsigned int i;

	for (i = 0; i < w; i++)
		v |= (u64)d[i] << (8 * i);
	return v;
}

static unsigned int q_int_width(u32 type, bool *sgn)
{
	*sgn = true;
	switch (type) {
	case Q_T_LONG:
		return 4;
	case Q_T_LLNG:
	case Q_T_TIME:
	case Q_T_OFFT:
		return 8;
	case Q_T_SHRT:
		return 2;
	case Q_T_BYTE:
		return 1;
	}
	*sgn = false;
	switch (type) {
	case Q_T_ULNG:
		return 4;
	case Q_T_ULLG:
		return 8;
	case Q_T_USHT:
		return 2;
	case Q_T_UBYT:
	case Q_T_BOOL:
		return 1;
	}
	return 0;
}

/* [+-] decimal or 0x hex, whole string, no overflow. */
static bool q_parse_number(const char *s, struct q_num *o)
{
	unsigned int base = 10;
	bool neg = false;
	u64 v = 0;

	if (*s == '-' || *s == '+')
		neg = (*s++ == '-');
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		base = 16;
		s += 2;
	}
	if (!*s)
		return false;
	for (; *s; s++) {
		unsigned int d;

		if (*s >= '0' && *s <= '9')
			d = (unsigned int)(*s - '0');
		else if (base == 16 && *s >= 'a' && *s <= 'f')
			d = (unsigned int)(*s - 'a') + 10;
		else if (base == 16 && *s >= 'A' && *s <= 'F')
			d = (unsigned int)(*s - 'A') + 10;
		else
			return false;
		if (v > (~(u64)0 - d) / base)
			return false;
		v = v * base + d;
	}
	o->neg = neg && v;
	o->mag = v;
	return true;
}

static int q_num_cmp(const struct q_num *a, const struct q_num *b)
{
	int c;

	if (a->neg != b->neg)
		return a->neg ? -1 : 1;
	c = a->mag < b->mag ? -1 : a->mag > b->mag ? 1 : 0;
	return a->neg ? -c : c;
}

static bool q_op_apply(int op, int c)
{
	switch (op) {
	case Q_OP_EQ:
		return c == 0;
	case Q_OP_NE:
		return c != 0;
	case Q_OP_LT:
		return c < 0;
	case Q_OP_GT:
		return c > 0;
	case Q_OP_LE:
		return c <= 0;
	case Q_OP_GE:
		return c >= 0;
	}
	return false;
}

/* [+-] digits [. digits] [e[+-]digits]; at most 19 significant digits. */
static bool q_parse_dec(const char *s, struct q_dec *o)
{
	bool any = false, dot = false, exp_neg = false;
	unsigned int frac = 0, sig = 0, ex = 0;
	u64 v = 0;
	int scale;

	o->neg = false;
	if (*s == '-' || *s == '+')
		o->neg = (*s++ == '-');
	for (; *s; s++) {
		if (*s == '.' && !dot) {
			dot = true;
			continue;
		}
		if (*s < '0' || *s > '9')
			break;
		any = true;
		if (dot)
			frac++;
		if (v || *s != '0') {
			if (++sig > 19)
				return false;
			v = v * 10 + (u64)(*s - '0');
		}
	}
	if (!any)
		return false;
	if (*s == 'e' || *s == 'E') {
		s++;
		if (*s == '-' || *s == '+')
			exp_neg = (*s++ == '-');
		if (!*s)
			return false;
		for (; *s; s++) {
			if (*s < '0' || *s > '9')
				return false;
			ex = ex * 10 + (unsigned int)(*s - '0');
			if (ex > 400)
				return false;
		}
	} else if (*s) {
		return false;
	}
	scale = (int)frac - (exp_neg ? -(int)ex : (int)ex);
	while (scale > 0 && v && v % 10 == 0) {
		v /= 10;
		scale--;
	}
	while (scale < 0 && v) {
		if (v > ~(u64)0 / 10)
			return false;
		v *= 10;
		scale++;
	}
	if (scale < 0)
		scale = 0;
	if (scale > 19)
		return false;
	o->digits = v;
	o->scale = (unsigned int)scale;
	return true;
}

/* IEEE bits as an unsigned key ordered like the value. */
static u64 q_ieee_order(u64 b, size_t len)
{
	u64 sign = len == 4 ? 1ULL << 31 : 1ULL << 63;
	u64 mask = len == 4 ? 0xffffffffULL : ~0ULL;

	return (b & sign) ? (~b & mask) : (b | sign);
}

/* cmp(attr, literal) for FLOT/DBLE; false = unsupported, never matches. */
static bool q_float_cmp(u32 type, const u8 *d, size_t len, const char *val,
			int *out)
{
	typedef unsigned __int128 u128;
	struct q_dec L;
	bool vneg;
	u64 m, P = 1;
	int e;
	unsigned int i;
	u128 A, B, tol, diff;

	/* 0x literal: the raw bit pattern of the attribute's own type. */
	if (val[0] == '0' && (val[1] == 'x' || val[1] == 'X')) {
		size_t n = strlen(val + 2);
		u64 lit, a, l;

		if ((type == Q_T_FLOT && (len != 4 || n != 8))
		    || (type == Q_T_DBLE && (len != 8 || n != 16)))
			return false;
		if (kstrtou64(val + 2, 16, &lit))
			return false;
		a = q_ieee_order(q_ld_le(d, len), len);
		l = q_ieee_order(lit, len);
		*out = a < l ? -1 : (a > l ? 1 : 0);
		return true;
	}

	if (!q_parse_dec(val, &L))
		return false;
	if (type == Q_T_FLOT) {
		u64 b;
		unsigned int ex;

		if (len != 4)
			return false;
		b = q_ld_le(d, 4);
		vneg = b >> 31;
		ex = (unsigned int)(b >> 23) & 0xff;
		if (ex == 0xff)
			return false;
		m = b & 0x7fffff;
		e = -149;
		if (ex) {
			m |= 1u << 23;
			e = (int)ex - 150;
		}
	} else {
		u64 b;
		unsigned int ex;

		if (len != 8)
			return false;
		b = q_ld_le(d, 8);
		vneg = b >> 63;
		ex = (unsigned int)(b >> 52) & 0x7ff;
		if (ex == 0x7ff)
			return false;
		m = b & ((1ULL << 52) - 1);
		e = -1074;
		if (ex) {
			m |= 1ULL << 52;
			e = (int)ex - 1075;
		}
	}
	if (m == 0) {
		*out = L.digits == 0 ? 0 : (L.neg ? 1 : -1);
		return true;
	}
	if (L.digits == 0 || vneg != L.neg) {
		*out = vneg ? -1 : 1;
		return true;
	}
	for (i = 0; i < L.scale; i++)
		P *= 10;
	A = L.digits;
	B = (u128)m * P;
	tol = P;
	if (e < 0) {
		if (-e > 63)
			return false;
		A <<= -e;
	} else {
		if (e > 126 || (B >> (127 - e)) || (tol >> (127 - e)))
			return false;
		B <<= e;
		tol <<= e;
	}
	diff = A > B ? A - B : B - A;
	if (diff < (tol + 1) / 2)
		*out = 0;
	else
		*out = (B > A) ? 1 : -1;
	if (vneg)
		*out = -*out;
	return true;
}

/* d is NUL-terminated at d[len]. */
static bool q_cmp_typed(int op, bool is_glob, u32 type, const u8 *d,
			size_t len, const char *val)
{
	struct q_num a, b;
	unsigned int w;
	bool sgn;
	size_t vl;
	int c;

	w = q_int_width(type, &sgn);
	if (w) {
		u64 raw, sb = 1ULL << (8 * w - 1);

		if (len != w || !q_parse_number(val, &b))
			return false;
		raw = q_ld_le(d, w);
		a.neg = false;
		a.mag = raw;
		if (sgn && (raw & sb)) {
			a.neg = true;
			a.mag = (0 - raw) & (w == 8 ? ~(u64)0
						    : ((1ULL << (8 * w)) - 1));
		}
		return q_op_apply(op, q_num_cmp(&a, &b));
	}
	if (type == Q_T_FLOT || type == Q_T_DBLE) {
		if (!q_float_cmp(type, d, len, val, &c))
			return false;
		return q_op_apply(op, c);
	}

	while (len && d[len - 1] == 0)
		len--;
	vl = strlen(val);
	if (op == Q_OP_EQ || op == Q_OP_NE) {
		bool eq = is_glob ? q_glob_match(val, (const char *)d)
				  : (vl == len && memcmp(d, val, len) == 0);

		return op == Q_OP_EQ ? eq : !eq;
	}
	c = memcmp(d, val, len < vl ? len : vl);
	if (!c)
		c = len < vl ? -1 : len > vl ? 1 : 0;
	return q_op_apply(op, c);
}
/* QCMP-END */


/* Tokenizer / recursive-descent parser
 *
 *   expr     := and_expr ( "||" and_expr )*
 *   and_expr := unary ( "&&" unary )*
 *   unary    := "!" unary | primary
 *   primary  := "(" expr ")" | attr op value
 *   op       := "=" | "==" | "!=" | "<" | ">" | "<=" | ">="
 *   attr, value := quoted-string | bare-token
 *   quoted   := "..." | '...'   (backslash escapes) */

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

/* Unescape [start, end) into a C string. *out_glob is set when the raw
 * text held an unescaped '*', '?' or '['; a glob keeps its escapes for
 * q_glob_match. */
static char *q_unescape_dup(const char *start, const char *end,
			    bool *out_glob)
{
	size_t len = (size_t)(end - start);
	char *out = kmalloc(len + 1, GFP_KERNEL_ACCOUNT);
	size_t i, o = 0;
	bool glob = false;

	if (!out)
		return NULL;
	for (i = 0; i < len; i++) {
		bool escaped = false;

		if (start[i] == '\\' && i + 1 < len) {
			i++;
			escaped = true;
		}
		if (!escaped && (start[i] == '*' || start[i] == '?'
				 || start[i] == '['))
			glob = true;
		out[o++] = start[i];
	}
	out[o] = '\0';
	if (glob) {
		memcpy(out, start, len);
		out[len] = '\0';
	}
	*out_glob = glob;
	return out;
}

static char *q_parse_quoted(struct q_lex *lx, bool *out_glob)
{
	const char *start;
	char *out;
	char q;

	q_skip_ws(lx);
	if (lx->p >= lx->end || (*lx->p != '"' && *lx->p != '\''))
		return ERR_PTR(-EINVAL);
	q = *lx->p++;
	start = lx->p;
	while (lx->p < lx->end && *lx->p != q) {
		if (*lx->p == '\\' && lx->p + 1 < lx->end)
			lx->p++;
		lx->p++;
	}
	if (lx->p >= lx->end)
		return ERR_PTR(-EINVAL);
	out = q_unescape_dup(start, lx->p, out_glob);
	if (!out)
		return ERR_PTR(-ENOMEM);
	lx->p++;
	return out;
}

static char *q_parse_bare(struct q_lex *lx, bool is_attr)
{
	const char *start;
	char *out;

	q_skip_ws(lx);
	start = lx->p;
	while (lx->p < lx->end && !isspace((unsigned char)*lx->p)
	       && *lx->p != '(' && *lx->p != ')'
	       && !(lx->p + 1 < lx->end && lx->p[0] == '=' && lx->p[1] == '=')
	       && !(is_attr && (*lx->p == '=' || *lx->p == '<'
				|| *lx->p == '>'
				|| (lx->p + 1 < lx->end && lx->p[0] == '!'
				    && lx->p[1] == '=')))
	       && !(lx->p + 1 < lx->end && lx->p[0] == '&' && lx->p[1] == '&')
	       && !(lx->p + 1 < lx->end && lx->p[0] == '|' && lx->p[1] == '|'))
		lx->p++;
	if (lx->p == start)
		return ERR_PTR(-EINVAL);
	out = kmemdup_nul(start, lx->p - start, GFP_KERNEL_ACCOUNT);
	if (!out)
		return ERR_PTR(-ENOMEM);
	return out;
}

static char *q_parse_value(struct q_lex *lx, bool *out_glob)
{
	const char *start, *scan;
	char *out;

	q_skip_ws(lx);
	if (lx->p < lx->end && (*lx->p == '"' || *lx->p == '\''))
		return q_parse_quoted(lx, out_glob);

	start = lx->p;
	out = q_parse_bare(lx, false);
	if (IS_ERR(out))
		return out;
	/* Bare tokens carry no escape mechanism: * and ? are wildcards. */
	for (scan = start; scan < lx->p; scan++) {
		if (*scan == '*' || *scan == '?' || *scan == '[') {
			*out_glob = true;
			return out;
		}
	}
	*out_glob = false;
	return out;
}

static struct q_node *q_parse_or(struct q_lex *lx, int depth);

static struct q_node *q_parse_cmp(struct q_lex *lx, int depth)
{
	struct q_node *n;
	char *attr;
	char *value;
	bool is_glob;
	int op;

	if (depth > QUERY_MAX_AST_DEPTH)
		return ERR_PTR(-EINVAL);

	q_skip_ws(lx);
	if (lx->p < lx->end && (*lx->p == '"' || *lx->p == '\''))
		attr = q_parse_quoted(lx, &is_glob);
	else
		attr = q_parse_bare(lx, true);
	if (IS_ERR(attr))
		return ERR_CAST(attr);

	if (q_peek(lx, "==")) {
		op = Q_OP_EQ;
		q_consume(lx, "==");
	} else if (q_peek(lx, "!=")) {
		op = Q_OP_NE;
		q_consume(lx, "!=");
	} else if (q_peek(lx, "<=")) {
		op = Q_OP_LE;
		q_consume(lx, "<=");
	} else if (q_peek(lx, ">=")) {
		op = Q_OP_GE;
		q_consume(lx, ">=");
	} else if (q_peek(lx, "=")) {
		op = Q_OP_EQ;
		q_consume(lx, "=");
	} else if (q_peek(lx, "<")) {
		op = Q_OP_LT;
		q_consume(lx, "<");
	} else if (q_peek(lx, ">")) {
		op = Q_OP_GT;
		q_consume(lx, ">");
	} else {
		kfree(attr);
		return ERR_PTR(-EINVAL);
	}

	value = q_parse_value(lx, &is_glob);
	if (IS_ERR(value)) {
		kfree(attr);
		return ERR_CAST(value);
	}

	n = kzalloc(sizeof(*n), GFP_KERNEL_ACCOUNT);
	if (!n) {
		kfree(attr);
		kfree(value);
		return ERR_PTR(-ENOMEM);
	}
	n->kind = Q_NODE_CMP;
	n->attr = attr;
	n->value = value;
	n->op = op;
	n->is_glob = is_glob;
	return n;
}

static struct q_node *q_parse_unary(struct q_lex *lx, int depth)
{
	struct q_node *child;

	if (depth > QUERY_MAX_AST_DEPTH)
		return ERR_PTR(-EINVAL);

	if (q_peek(lx, "!")) {
		struct q_node *n;

		q_consume(lx, "!");
		child = q_parse_unary(lx, depth + 1);
		if (IS_ERR(child))
			return child;
		n = kzalloc(sizeof(*n), GFP_KERNEL_ACCOUNT);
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
		inner = q_parse_or(lx, depth + 1);
		if (IS_ERR(inner))
			return inner;
		if (!q_peek(lx, ")")) {
			q_free_node(inner);
			return ERR_PTR(-EINVAL);
		}
		q_consume(lx, ")");
		return inner;
	}

	return q_parse_cmp(lx, depth);
}

static struct q_node *q_parse_and(struct q_lex *lx, int depth)
{
	struct q_node *left = q_parse_unary(lx, depth);
	int terms = 1;

	if (IS_ERR(left))
		return left;
	while (q_peek(lx, "&&")) {
		struct q_node *right, *n;

		/* Each term deepens the left-deep tree the evaluator recurses over. */
		if (depth + terms >= QUERY_MAX_AST_DEPTH) {
			q_free_node(left);
			return ERR_PTR(-EINVAL);
		}
		q_consume(lx, "&&");
		right = q_parse_unary(lx, depth + 1);
		if (IS_ERR(right)) {
			q_free_node(left);
			return right;
		}
		n = kzalloc(sizeof(*n), GFP_KERNEL_ACCOUNT);
		if (!n) {
			q_free_node(left);
			q_free_node(right);
			return ERR_PTR(-ENOMEM);
		}
		n->kind = Q_NODE_AND;
		n->left = left;
		n->right = right;
		left = n;
		terms++;
	}
	return left;
}

static struct q_node *q_parse_or(struct q_lex *lx, int depth)
{
	struct q_node *left = q_parse_and(lx, depth);
	int terms = 1;

	if (IS_ERR(left))
		return left;
	while (q_peek(lx, "||")) {
		struct q_node *right, *n;

		if (depth + terms >= QUERY_MAX_AST_DEPTH) {
			q_free_node(left);
			return ERR_PTR(-EINVAL);
		}
		q_consume(lx, "||");
		right = q_parse_and(lx, depth + 1);
		if (IS_ERR(right)) {
			q_free_node(left);
			return right;
		}
		n = kzalloc(sizeof(*n), GFP_KERNEL_ACCOUNT);
		if (!n) {
			q_free_node(left);
			q_free_node(right);
			return ERR_PTR(-ENOMEM);
		}
		n->kind = Q_NODE_OR;
		n->left = left;
		n->right = right;
		left = n;
		terms++;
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

	root = q_parse_or(&lx, 1);
	if (IS_ERR(root))
		return PTR_ERR(root);

	q_skip_ws(&lx);
	if (lx.p != lx.end) {
		q_free_node(root);
		return -EINVAL;
	}

	out->root = root;
	out->predicate = kmemdup_nul(pred, len, GFP_KERNEL_ACCOUNT);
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

/* Glob match (fnmatch-like: * ? [...], '\' escapes, case-sensitive, no
 * paths) */

static bool q_glob_match(const char *pat, const char *str)
{
	const char *p = pat;
	const char *s = str;
	const char *star = NULL;
	const char *ss = NULL;
	unsigned int steps = 0;

	while (*s) {
		if ((++steps & 4095) == 0)
			cond_resched();
		/* Run the star branch before equality, or a '*' pattern against a
		 * literal '*' in the value misses files named "*x". */
		if (*p == '*') {
			star = p++;
			ss = s;
		} else if (*p == '[') {
			/* [abc], [a-z], [!x] or [^x], ']' first is literal. An unterminated
			 * '[' matches itself. */
			const char *c = p + 1;
			bool neg = false, hit = false;

			if (*c == '!' || *c == '^') {
				neg = true;
				c++;
			}
			do {
				if (c[1] == '-' && c[2] && c[2] != ']') {
					if (*s >= c[0] && *s <= c[2])
						hit = true;
					c += 3;
				} else {
					if (*s == *c)
						hit = true;
					c++;
				}
			} while (*c && *c != ']');
			if (*c == ']' && hit != neg) {
				p = c + 1;
				s++;
			} else if (*c != ']' && *s == '[') {
				p++;
				s++;
			} else if (star) {
				p = star + 1;
				s = ++ss;
			} else {
				return false;
			}
		} else if (*p == '\\' && p[1] != '\0') {
			if (p[1] == *s) {
				p += 2;
				s++;
			} else if (star) {
				p = star + 1;
				s = ++ss;
			} else {
				return false;
			}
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

/* Attribute read helper (user.beos.* xattrs, plus "name") */

struct q_live;

static void q_live_unregister(struct q_live *ql);

/* A ref's allowed mode is what an open with no explicit mode gets: read
 * always, write only on a non-directory the opener may write. */
static fmode_t q_vref_mode(struct mnt_idmap *idmap, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);

	if (inode && !S_ISDIR(inode->i_mode)
	    && inode_permission(idmap, inode, MAY_WRITE) == 0)
		return FMODE_READ | FMODE_WRITE;
	return FMODE_READ;
}

#define Q_DIRVREF_HASH_BITS 6

struct q_dir_vref {
	struct hlist_node	node;
	struct dentry		*dentry;
	int32_t			id;
	vref_key		grant_key;
};

struct q_result {
	u64			node_ino;
	int32_t			dir_vref;
	u8			dtype;
	struct dentry		*dentry;	/* seed-time only, see q_live_register */
	char			name[];
};

struct query_ctx {
	struct q_parsed	parsed;
	dev_t		device;
	u64		root_ino;

	struct path	root_path;
	struct mnt_idmap	*idmap;

	/* Opener's credentials, captured at QUERY_OPEN. Live events and
	 * predicate evaluation run as this cred. */
	const struct cred	*cred;

	/* Flat result array: O(1) getdents cursor, no O(n^2) skip. */
	struct q_result	**results;
	size_t		result_count;
	size_t		result_cap;

	/* One vref per distinct parent directory, held until release. */
	struct hlist_head	dir_vrefs[1 << Q_DIRVREF_HASH_BITS];

	bool		is_live;
	port_id		port;
	int32_t		token;
	spinlock_t	lock;
	bool		torn_down;
	struct q_live	*live;

	/* Live sub-walk: matches go to walk_hit instead of the result
	 * list, and the walk stops with -E2BIG after walk_budget entries. */
	int		(*walk_hit)(struct query_ctx *ctx, struct dentry *parent,
				    struct dentry *child);
	int		walk_budget;

	/* Nested-subvolume pass: the walk lists directories only and
	 * collects the roots of other subvolumes instead of descending. */
	bool		walk_subvols;
	bool		nested_collect;	/* collect only, no results */
	struct dentry	**nested;
	unsigned int	nested_n;
	unsigned int	nested_cap;

	/* Subvolume id of the query root, valid when subvol_ok. */
	u64		subvol;
	bool		subvol_ok;
};

#define Q_ATTR_FAST_LEN 128

static int q_read_attr(struct query_ctx *ctx, struct dentry *dentry,
		       const char *attr, const char *name_override,
		       u32 *out_type, char **out_val, size_t *out_len)
{
	char xname[XATTR_NAME_MAX + 1];
	size_t alen;
	ssize_t len;
	char *buf = NULL;
	char sbuf[Q_ATTR_FAST_LEN];
	const char *data;
	int ret;

	if (strcmp(attr, "name") == 0) {
		const char *n = name_override
			? name_override
			: (const char *)dentry->d_name.name;
		size_t nl = strlen(n);

		buf = kmemdup_nul(n, nl, GFP_KERNEL_ACCOUNT);
		if (!buf)
			return -ENOMEM;
		*out_type = Q_T_CSTR;
		*out_val = buf;
		*out_len = nl;
		return 0;
	}

	/* Stat attributes need no xattr read; the LSM getattr hook still applies. */
	if (strcmp(attr, "size") == 0 || strcmp(attr, "last_modified") == 0
	    || strcmp(attr, "created") == 0) {
		struct inode *inode = d_inode(dentry);
		s64 v;

		const struct cred *old;
		struct path gp = { .mnt = ctx->root_path.mnt,
				   .dentry = dentry };
		struct kstat st;
		int gret;

		if (!inode)
			return -ENOENT;
		/* vfs_getattr runs the LSM getattr hook. */
		old = override_creds(ctx->cred);
		gret = vfs_getattr(&gp, &st, STATX_SIZE | STATX_MTIME,
				   AT_STATX_DONT_SYNC);
		revert_creds(old);
		if (gret)
			return gret;
		if (attr[0] == 's')
			v = i_size_read(inode);
		else if (attr[0] == 'l')
			v = inode_get_mtime(inode).tv_sec;
		else
			/* No birth time on the host fs: change time. */
			v = inode_get_ctime(inode).tv_sec;
		buf = kmalloc(9, GFP_KERNEL_ACCOUNT);
		if (!buf)
			return -ENOMEM;
		put_unaligned_le64((u64)v, buf);
		buf[8] = '\0';
		*out_type = Q_T_LLNG;
		*out_val = buf;
		*out_len = 8;
		return 0;
	}

	/* No value oracle: a node the cred cannot read counts as missing. */
	if (d_inode(dentry) == NULL)
		return -ENOENT;
	ret = inode_permission(ctx->idmap, d_inode(dentry), MAY_READ);
	if (ret)
		return ret;

	alen = strlen(attr);
	if (alen == 0 || alen > NEXUS_ATTR_NAME_MAX)
		return -EINVAL;
	if (nexus_xattr_build(attr, alen, xname, sizeof(xname)) != 0)
		return -ENAMETOOLONG;

	/* 4-byte LE type + data (attribute.c); most fit sbuf in one call. */
	len = vfs_getxattr(ctx->idmap, dentry, xname, sbuf, sizeof(sbuf));
	if (len == -ERANGE) {
		len = vfs_getxattr(ctx->idmap, dentry, xname, NULL, 0);
		if (len < 0)
			return (int)len;
		if (len < 4)
			return -ENODATA;
		buf = kvmalloc((size_t)len, GFP_KERNEL_ACCOUNT);
		if (!buf)
			return -ENOMEM;
		len = vfs_getxattr(ctx->idmap, dentry, xname, buf, (size_t)len);
		data = buf;
	} else if (len < 0)
		return (int)len;
	else
		data = sbuf;

	if (len < 4) {
		kvfree(buf);
		return (len < 0) ? (int)len : -ENODATA;
	}

	*out_type = get_unaligned_le32(data);
	*out_len = (size_t)len - 4;
	*out_val = kmemdup_nul(data + 4, *out_len, GFP_KERNEL_ACCOUNT);
	kvfree(buf);
	if (!*out_val)
		return -ENOMEM;
	return 0;
}

static bool q_eval_node(struct query_ctx *ctx, struct q_node *n,
			struct dentry *dentry, const char *name_override)
{
	char *val = NULL;
	size_t vlen = 0;
	u32 type = 0;
	bool result;

	switch (n->kind) {
	case Q_NODE_AND:
		return q_eval_node(ctx, n->left, dentry, name_override)
			&& q_eval_node(ctx, n->right, dentry, name_override);
	case Q_NODE_OR:
		return q_eval_node(ctx, n->left, dentry, name_override)
			|| q_eval_node(ctx, n->right, dentry, name_override);
	case Q_NODE_NOT:
		return !q_eval_node(ctx, n->left, dentry, name_override);
	case Q_NODE_CMP:
		if (q_read_attr(ctx, dentry, n->attr, name_override,
				&type, &val, &vlen) != 0)
			return false;
		result = q_cmp_typed(n->op, n->is_glob, type, (const u8 *)val,
				     vlen, n->value);
		kvfree(val);
		return result;
	default:
		return false;
	}
}

/* Result list and the per-context directory vref cache */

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
	id = nexus_vref_create_from_path(&path,
		q_vref_mode(ctx->idmap, dentry));
	if (id < 0)
		return id;

	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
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
			nexus_vref_drop_granted_slot(e->id, e->grant_key);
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
			nexus_vref_grant_slot_for_id(e->id, team, &e->grant_key);
	}
}

static int q_add_result(struct query_ctx *ctx, struct dentry *parent,
			struct dentry *dentry, u64 node_ino, u8 dtype, const char *name, size_t nlen)
{
	struct q_result *r;
	int32_t dir_vref;

	if (ctx->result_count >= QUERY_RESULT_SOFT_CAP)
		return -ENOSPC;

	dir_vref = q_dir_vref_get(ctx, parent);
	if (dir_vref < 0)
		return dir_vref;

	if (ctx->result_count == ctx->result_cap) {
		size_t newcap = ctx->result_cap ? ctx->result_cap * 2 : 64;
		struct q_result **grown;

		if (newcap > QUERY_RESULT_SOFT_CAP)
			newcap = QUERY_RESULT_SOFT_CAP;
		grown = krealloc(ctx->results, newcap * sizeof(*grown),
				 GFP_KERNEL_ACCOUNT);
		if (!grown)
			return -ENOMEM;
		ctx->results = grown;
		ctx->result_cap = newcap;
	}

	r = kmalloc(sizeof(*r) + nlen + 1, GFP_KERNEL_ACCOUNT);
	if (!r)
		return -ENOMEM;
	r->node_ino = node_ino;
	r->dir_vref = dir_vref;
	r->dtype = dtype;
	/* Only live queries seed membership from result dentries. */
	r->dentry = ctx->is_live ? dget(dentry) : NULL;
	memcpy(r->name, name, nlen);
	r->name[nlen] = '\0';
	ctx->results[ctx->result_count++] = r;
	return 0;
}

static void q_clear_results(struct query_ctx *ctx)
{
	size_t i;

	for (i = 0; i < ctx->result_count; i++) {
		dput(ctx->results[i]->dentry);
		kfree(ctx->results[i]);
	}
	ctx->result_count = 0;
}

/* Opener-cred permission checks: visibility matches the direct APIs. */

/* MAY_READ|MAY_EXEC on a directory: the listener may enumerate it and
 * descend. CAP_DAC_READ_SEARCH skips the path checks. */
static int q_check_dir_readable(struct query_ctx *ctx, struct dentry *dir)
{
	if (dir == NULL || d_inode(dir) == NULL)
		return -ENOENT;
	if (capable(CAP_DAC_READ_SEARCH))
		return 0;
	return inode_permission(ctx->idmap, d_inode(dir),
				MAY_READ | MAY_EXEC);
}

/* Brisk walk: iterative with an explicit frame stack. The readdir actor
 * only collects names, so no lookup runs under the shared i_rwsem and no
 * recursion runs on the kernel stack. */

#define Q_WALK_BATCH 128

struct q_walk_iter {
	struct dir_context	base;
	char			*names[Q_WALK_BATCH];
	int			count;
	int			next;
	int			err;
	bool			dirs_only;
};

struct q_walk_frame {
	struct file		*f;
	struct dentry		*dir;
	struct q_walk_iter	it;
};

static bool q_collect_actor(struct dir_context *dctx, const char *name,
			    int namlen, loff_t offset, u64 ino,
			    unsigned int d_type)
{
	struct q_walk_iter *it = container_of(dctx, struct q_walk_iter, base);

	(void)offset;
	(void)ino;

	if (namlen <= 0 || namlen > NAME_MAX)
		return true;
	if (name[0] == '.' && (namlen == 1 || (namlen == 2 && name[1] == '.')))
		return true;
	if (it->dirs_only && d_type != DT_DIR && d_type != DT_UNKNOWN)
		return true;
	if (it->count == Q_WALK_BATCH)
		return false;

	it->names[it->count] = kmemdup_nul(name, namlen, GFP_KERNEL_ACCOUNT);
	if (it->names[it->count] == NULL) {
		it->err = -ENOMEM;
		return false;
	}
	it->count++;
	return true;
}

#define Q_BTRFS_ROOT_INO	256

static void q_walk_batch_free(struct q_walk_iter *it)
{
	int i;

	for (i = 0; i < it->count; i++)
		kfree(it->names[i]);
	it->count = 0;
	it->next = 0;
}

static int q_walk_open_dir(struct query_ctx *ctx, struct dentry *dir,
	struct file **out)
{
	struct path path;
	struct file *f;

	path.mnt = ctx->root_path.mnt;
	path.dentry = dir;
	path_get(&path);
	f = dentry_open(&path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, ctx->cred);
	path_put(&path);
	if (IS_ERR(f))
		return PTR_ERR(f);
	*out = f;
	return 0;
}

/* Process the top frame's batch until it is consumed or a subdirectory is
 * pushed; the batch resumes once that subtree is done. */
static bool q_dir_chain_listable(struct query_ctx *ctx, struct dentry *dir);

/* The item is in the query root's volume. */
static bool q_same_vol(struct query_ctx *ctx, struct inode *inode)
{
	if (ctx->subvol_ok)
		return nexus_inode_in_subvol(inode, ctx->subvol);
	return nexus_same_volume(inode, d_inode(ctx->root_path.dentry));
}

static int q_nested_add(struct query_ctx *ctx, struct dentry *dir)
{
	if (ctx->nested_n == ctx->nested_cap) {
		unsigned int cap = ctx->nested_cap ? ctx->nested_cap * 2 : 8;
		struct dentry **n;

		n = krealloc_array(ctx->nested, cap, sizeof(*n),
				   GFP_KERNEL_ACCOUNT);
		if (!n)
			return -ENOMEM;
		ctx->nested = n;
		ctx->nested_cap = cap;
	}
	ctx->nested[ctx->nested_n++] = dget(dir);
	return 0;
}

static int q_walk_process_batch(struct query_ctx *ctx,
	struct q_walk_frame *stack, int *sp)
{
	struct q_walk_frame *cur = &stack[*sp - 1];
	struct q_walk_iter *it = &cur->it;
	int i, ret = 0;

	while (it->next < it->count) {
		bool pushed = false;

		i = it->next++;
		struct dentry *child;
		struct inode *inode;
		bool nested = false;

		if (fatal_signal_pending(current))
			return -EINTR;

		/* EACCES and EPERM skip the entry, never the whole query. */
		child = nexus_lookup_one_unlocked(it->names[i], cur->dir);
		if (IS_ERR(child)) {
			int e = PTR_ERR(child);

			if (e == -EACCES || e == -EPERM || e == -ESTALE
			    || e == -ENOENT || e == -ENOTDIR)
				continue;
			return e;
		}

		inode = d_inode(child);
		if (inode == NULL) {
			dput(child);
			continue;
		}

		if (ctx->walk_hit && ctx->walk_budget-- <= 0) {
			dput(child);
			return -E2BIG;
		}

		if (ctx->walk_subvols) {
			if (!S_ISDIR(inode->i_mode)) {
				dput(child);
				continue;
			}
			/* Every subvolume root is inode 256, so only those
			 * need the subvolume lookup. */
			nested = inode->i_ino == Q_BTRFS_ROOT_INO &&
				 !q_same_vol(ctx, inode);
		}

		if ((!ctx->walk_subvols || nested) && !ctx->nested_collect
		    && q_eval_node(ctx, ctx->parsed.root, child, NULL)) {
			if (ctx->walk_hit)
				ret = ctx->walk_hit(ctx, cur->dir, child);
			else
				ret = q_add_result(ctx, cur->dir, child,
					inode->i_ino,
					q_dtype_from_mode(inode->i_mode),
					child->d_name.name, child->d_name.len);
			if (ret) {
				dput(child);
				return ret;
			}
		}

		if (nested) {
			ret = q_nested_add(ctx, child);
			dput(child);
			if (ret)
				return ret;
			continue;
		}

		if (S_ISDIR(inode->i_mode) && *sp < QUERY_MAX_DEPTH
		    && q_check_dir_readable(ctx, child) == 0) {
			struct q_walk_frame *nf = &stack[*sp];
			struct file *f = NULL;

			ret = q_walk_open_dir(ctx, child, &f);
			if (ret == -EACCES || ret == -EPERM || ret == -ESTALE
			    || ret == -ENOENT || ret == -ENOTDIR)
				ret = 0;
			if (ret != 0) {
				dput(child);
				return ret;
			}
			if (f != NULL) {
				memset(&nf->it, 0, sizeof(nf->it));
				nf->it.base.actor = q_collect_actor;
				nf->it.base.pos = 0;
				nf->it.dirs_only = ctx->walk_subvols;
				nf->f = f;
				nf->dir = dget(child);
				(*sp)++;
				pushed = true;
			}
		} else if (S_ISDIR(inode->i_mode) && *sp >= QUERY_MAX_DEPTH)
			pr_warn_ratelimited("nexus: query walk depth cap %d reached\n",
				QUERY_MAX_DEPTH);
		dput(child);
		if (pushed)
			break;
	}
	return 0;
}

static int q_walk_tree(struct query_ctx *ctx, struct dentry *start)
{
	struct q_walk_frame *stack;
	int sp = 0, ret;

	stack = kcalloc(QUERY_MAX_DEPTH, sizeof(*stack), GFP_KERNEL_ACCOUNT);
	if (!stack)
		return -ENOMEM;

	/* An unreadable volume root yields an empty result, hard failures abort. */
	ret = q_check_dir_readable(ctx, start);
	if (ret == -EACCES || ret == -EPERM)
		ret = 0;
	if (ret == 0) {
		struct dentry *root = dget(start);

		ret = q_walk_open_dir(ctx, root, &stack[0].f);
		if (ret == -EACCES || ret == -EPERM || ret == -ESTALE
		    || ret == -ENOENT)
			ret = 0;
		if (ret == 0 && stack[0].f != NULL) {
			stack[0].it.base.actor = q_collect_actor;
			stack[0].it.dirs_only = ctx->walk_subvols;
			stack[0].dir = root;
			sp = 1;
		} else
			dput(root);
	}

	while (ret == 0 && sp > 0) {
		int idx = sp - 1;
		struct q_walk_frame *top = &stack[idx];
		int cret;

		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		cond_resched();

		if (top->it.next < top->it.count) {
			ret = q_walk_process_batch(ctx, stack, &sp);
			if (stack[idx].it.next >= stack[idx].it.count)
				q_walk_batch_free(&stack[idx].it);
			continue;
		}
		q_walk_batch_free(&top->it);

		cret = iterate_dir(top->f, &top->it.base);
		if (top->it.err)
			cret = top->it.err;
		if (cret < 0
		    && (cret == -EACCES || cret == -EPERM || cret == -ESTALE
			|| cret == -ENOENT))
			cret = 0;

		if (cret < 0) {
			ret = cret;
			break;
		}

		if (top->it.count == 0) {
			fput(top->f);
			dput(top->dir);
			sp--;
			continue;
		}

		ret = q_walk_process_batch(ctx, stack, &sp);
		if (stack[idx].it.next >= stack[idx].it.count)
			q_walk_batch_free(&stack[idx].it);
	}

	while (sp > 0) {
		sp--;
		fput(stack[sp].f);
		dput(stack[sp].dir);
		q_walk_batch_free(&stack[sp].it);
	}
	kfree(stack);
	return ret;
}

/* A btrfs query root can hold nested subvolumes that the root subvolume's
 * index does not cover. Their roots are cached per (superblock, subvolume)
 * as paths from the superblock root: no dentry is pinned across an unmount.
 * A directory change that may move a root bumps q_nested_gen and the next
 * query rebuilds the entry. */
struct q_nested_cache {
	struct list_head	list;
	struct super_block	*sb;
	u64			subvol;
	unsigned int		gen;
	unsigned int		n;
	char			**paths;
	refcount_t		ref;
};

static LIST_HEAD(q_nested_list);
static DEFINE_SPINLOCK(q_nested_lock);
static atomic_t q_nested_gen = ATOMIC_INIT(0);

void nexus_query_nested_bump(void)
{
	atomic_inc(&q_nested_gen);
}

static void q_nested_put(struct q_nested_cache *c)
{
	unsigned int i;

	if (!refcount_dec_and_test(&c->ref))
		return;
	for (i = 0; i < c->n; i++)
		kfree(c->paths[i]);
	kfree(c->paths);
	kfree(c);
}

void nexus_query_nested_sb_gone(struct super_block *sb)
{
	struct q_nested_cache *c, *tmp;
	LIST_HEAD(dead);

	spin_lock(&q_nested_lock);
	list_for_each_entry_safe(c, tmp, &q_nested_list, list)
		if (c->sb == sb)
			list_move(&c->list, &dead);
	spin_unlock(&q_nested_lock);
	list_for_each_entry_safe(c, tmp, &dead, list) {
		list_del(&c->list);
		q_nested_put(c);
	}
}

static struct q_nested_cache *q_nested_find(struct super_block *sb, u64 subvol,
					    unsigned int gen)
{
	struct q_nested_cache *c;

	spin_lock(&q_nested_lock);
	list_for_each_entry(c, &q_nested_list, list) {
		if (c->sb == sb && c->subvol == subvol && c->gen == gen) {
			refcount_inc(&c->ref);
			spin_unlock(&q_nested_lock);
			return c;
		}
	}
	spin_unlock(&q_nested_lock);
	return NULL;
}

/* Walks the whole subvolume with directory-search rights of its own: the
 * cache serves every opener and each use checks the opener's rights. */
static struct q_nested_cache *q_nested_build(struct query_ctx *ctx,
					     unsigned int gen)
{
	struct q_nested_cache *c, *old, *tmp;
	const struct cred *saved, *prev;
	struct cred *priv;
	struct dentry *start;
	char *buf;
	unsigned int i;
	u64 subvol;
	int ret;

	c = kzalloc(sizeof(*c), GFP_KERNEL);
	buf = (char *)__get_free_page(GFP_KERNEL);
	priv = prepare_creds();
	start = nexus_volume_root_dentry(d_inode(ctx->root_path.dentry),
					 &subvol);
	if (!c || !buf || !priv || !start) {
		ret = -ENOMEM;
		goto fail;
	}
	cap_raise(priv->cap_effective, CAP_DAC_READ_SEARCH);
	cap_raise(priv->cap_effective, CAP_DAC_OVERRIDE);

	saved = ctx->cred;
	ctx->cred = priv;
	prev = override_creds(priv);
	ctx->walk_subvols = true;
	ctx->nested_collect = true;
	ret = q_walk_tree(ctx, start);
	ctx->nested_collect = false;
	ctx->walk_subvols = false;
	revert_creds(prev);
	ctx->cred = saved;
	if (ret)
		goto fail;

	if (ctx->nested_n) {
		c->paths = kcalloc(ctx->nested_n, sizeof(*c->paths),
				   GFP_KERNEL);
		if (!c->paths) {
			ret = -ENOMEM;
			goto fail;
		}
	}
	for (i = 0; i < ctx->nested_n; i++) {
		char *p = dentry_path_raw(ctx->nested[i], buf, PAGE_SIZE);

		if (IS_ERR(p))
			continue;
		c->paths[c->n] = kstrdup(p, GFP_KERNEL);
		if (!c->paths[c->n]) {
			ret = -ENOMEM;
			goto fail;
		}
		c->n++;
	}

	c->sb = ctx->root_path.dentry->d_sb;
	c->subvol = subvol;
	c->gen = gen;
	refcount_set(&c->ref, 2);
	spin_lock(&q_nested_lock);
	list_for_each_entry_safe(old, tmp, &q_nested_list, list) {
		if (old->sb == c->sb && old->subvol == subvol) {
			list_del(&old->list);
			q_nested_put(old);
		}
	}
	list_add(&c->list, &q_nested_list);
	spin_unlock(&q_nested_lock);
	ret = 0;
	goto out;
fail:
	if (c) {
		for (i = 0; i < c->n; i++)
			kfree(c->paths[i]);
		kfree(c->paths);
		kfree(c);
	}
	c = ERR_PTR(ret);
out:
	for (i = 0; i < ctx->nested_n; i++)
		dput(ctx->nested[i]);
	kfree(ctx->nested);
	ctx->nested = NULL;
	ctx->nested_n = ctx->nested_cap = 0;
	if (start)
		dput(start);
	if (priv)
		put_cred(priv);
	if (buf)
		free_page((unsigned long)buf);
	return c;
}

/* Resolves a cached path from the superblock root as the current task. */
static struct dentry *q_nested_resolve(struct super_block *sb, char *path)
{
	struct dentry *d = dget(sb->s_root);
	char *comp = path;

	while (*comp) {
		struct dentry *next;
		char *end;

		while (*comp == '/')
			comp++;
		if (!*comp)
			break;
		end = strchr(comp, '/');
		if (end)
			*end = '\0';
		next = nexus_lookup_one_unlocked(comp, d);
		if (end)
			*end = '/';
		dput(d);
		if (IS_ERR(next))
			return NULL;
		d = next;
		if (!d_inode(d)) {
			dput(d);
			return NULL;
		}
		if (!end)
			break;
		comp = end;
	}
	return d;
}

static int q_walk_nested(struct query_ctx *ctx)
{
	struct dentry *root = ctx->root_path.dentry;
	struct q_nested_cache *c;
	unsigned int i, gen;
	int ret = 0;

	if (!nexus_inode_is_btrfs(d_inode(root)))
		return 0;
	if (!ctx->subvol_ok)
		return 0;

	gen = atomic_read(&q_nested_gen);
	c = q_nested_find(root->d_sb, ctx->subvol, gen);
	if (!c) {
		c = q_nested_build(ctx, gen);
		if (IS_ERR(c))
			return PTR_ERR(c);
	}

	for (i = 0; i < c->n && !ret; i++) {
		struct dentry *child, *parent;
		struct inode *inode;
		char *path = kstrdup(c->paths[i], GFP_KERNEL);

		if (!path) {
			ret = -ENOMEM;
			break;
		}
		if (fatal_signal_pending(current)) {
			kfree(path);
			ret = -EINTR;
			break;
		}
		child = q_nested_resolve(root->d_sb, path);
		kfree(path);
		if (!child)
			continue;
		inode = d_inode(child);
		if (child == root || !is_subdir(child, root)) {
			dput(child);
			continue;
		}
		parent = dget_parent(child);
		if (!q_dir_chain_listable(ctx, parent)) {
			dput(parent);
			dput(child);
			continue;
		}
		if (ctx->walk_hit && ctx->walk_budget-- <= 0)
			ret = -E2BIG;
		else if (q_eval_node(ctx, ctx->parsed.root, child, NULL)) {
			if (ctx->walk_hit)
				ret = ctx->walk_hit(ctx, parent, child);
			else
				ret = q_add_result(ctx, parent, child,
					inode->i_ino,
					q_dtype_from_mode(inode->i_mode),
					child->d_name.name, child->d_name.len);
		}
		if (!ret)
			ret = q_walk_tree(ctx, child);
		dput(parent);
		dput(child);
	}
	q_nested_put(c);
	return ret;
}

static int q_walk_volume(struct query_ctx *ctx)
{
	return q_walk_tree(ctx, ctx->root_path.dentry);
}

/* Result handle fops */

static int q_iterate(struct file *file, struct dir_context *dctx)
{
	struct query_ctx *ctx = file->private_data;
	size_t pos;

	if (!ctx)
		return 0;

	for (pos = (size_t)dctx->pos; pos < ctx->result_count; pos++) {
		struct q_result *r = ctx->results[pos];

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

	(void)inode;
	if (!ctx)
		return 0;

	spin_lock(&ctx->lock);
	ctx->torn_down = true;
	spin_unlock(&ctx->lock);
	q_live_unregister(ctx->live);
	ctx->live = NULL;

	q_clear_results(ctx);
	kfree(ctx->results);

	q_dir_vrefs_release(ctx);
	path_put(&ctx->root_path);
	if (ctx->cred != NULL)
		put_cred(ctx->cred);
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

/* Live queries */

/* Port-queue overflow policy: nexus_write_port is non-blocking, so a full
 * queue is a silent drop. Never block the worker or retry. */
static void q_send_live(struct query_ctx *ctx, u32 opcode,
			int32_t node_vref, int32_t dir_vref, const char *name)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;
	int32_t op = (int32_t)opcode;
	uint64_t sentinel = nexus_volume_sentinel_dev();
	struct nexus_port_cap_in caps[2] = {
		{ .kind = NEXUS_PORT_CAP_VREF, .vref_id = dir_vref },
		{ .kind = NEXUS_PORT_CAP_VREF, .vref_id = node_vref },
	};

	if (!ctx->is_live || ctx->port < 0)
		return;
	if (node_vref < 0 || dir_vref < 0)
		return;

	kmsg_init(&msg, buf, sizeof(buf), NX_B_QUERY_UPDATE);
	kmsg_add_int32(&msg, "opcode", op);
	kmsg_add_uint64(&msg, "device", sentinel);
	kmsg_add_uint64(&msg, "directory", (uint64_t)dir_vref);
	kmsg_add_uint64(&msg, "node", (uint64_t)node_vref);
	if (name && name[0])
		kmsg_add_string(&msg, "name", name);
	/* Same ref fields as node monitor messages; the kits read these. */
	kmsg_add_noderef(&msg, "virtual:node", sentinel, (int64_t)node_vref);
	kmsg_add_entryref(&msg, "virtual:directory", sentinel,
		(int64_t)dir_vref, name ? name : "");
	kmsg_finalize(&msg, ctx->port, (uint32_t)ctx->token);

	nexus_write_port_with_caps(ctx->port, NX_B_QUERY_UPDATE, msg.buffer,
		msg.size, caps, 2);
}

/* Tell the client its results are stale and it must re-run the query. */
static void q_send_invalidated(struct query_ctx *ctx)
{
	char buf[KMSG_BUFFER_SIZE];
	struct kmsg_builder msg;

	if (!ctx->is_live || ctx->port < 0)
		return;
	kmsg_init(&msg, buf, sizeof(buf), NX_B_QUERY_UPDATE);
	kmsg_add_int32(&msg, "opcode", (int32_t)B_QUERY_INVALIDATED);
	kmsg_finalize(&msg, ctx->port, (uint32_t)ctx->token);
	nexus_write_port_with_caps(ctx->port, NX_B_QUERY_UPDATE, msg.buffer,
		msg.size, NULL, 0);
}

/* Live-query registry: one entry per open live query. The mutex (not a
 * spinlock) guards the table only; sends may sleep. */
/* Membership set: inodes currently in the result, keyed by ino. Touched
 * only under q_live_table_lock. Bounded by Q_MEMBER_MAX: past it members
 * are announced but not tracked, so their REMOVED is lost. Adds are
 * charged to the opener's memcg. */
#define Q_MEMBER_MAX		(1 << 16)
/* Open live queries: per opener uid and overall. */
#define Q_LIVE_PER_UID_MAX	256
#define Q_LIVE_MAX		1024
/* Members examined per directory-attr event by q_recheck_under. */
#define Q_RECHECK_BUDGET	4096
#define Q_MEMBER_HASH_BITS	10

struct q_member {
	struct hlist_node	node;
	u64			ino;
	int32_t			node_vref;	/* kernel ref held; pins the path */
	int32_t			dir_vref;	/* owned by ctx */
	struct dentry		*dentry;	/* ref held; for the lost-access re-check */
};

/* Member vrefs come from the shared vref pool: live queries may hold at
 * most half of it, one user at most Q_MEMBERS_PER_UID. */
#define Q_MEMBERS_TOTAL_MAX	(1 << 17)
#define Q_MEMBERS_PER_UID	(1 << 15)

struct q_acct {
	struct hlist_node	node;
	kuid_t			uid;
	unsigned int		refs;		/* under q_live_table_lock */
	atomic_t		members;
};

static atomic_t q_members_total = ATOMIC_INIT(0);

#define Q_UNLISTED_MAX 64

struct q_live {
	struct hlist_node	node;
	struct q_acct		*acct;
	struct query_ctx	*ctx;
	struct super_block	*sb;	/* held sb watch, or NULL */
	struct hlist_head	members[1 << Q_MEMBER_HASH_BITS];
	u32			member_count;
	kuid_t			uid;	/* opener, for the per-uid cap */
	bool			seeded;	/* worker skips the query until set */
	u64			unlisted[Q_UNLISTED_MAX];	/* recent unlistable dirs */
	u32			unlisted_pos;
	struct mem_cgroup	*memcg;	/* opener's, charged for members */
};

static struct q_member *q_member_find(struct q_live *ql, u64 ino)
{
	struct q_member *m;

	hlist_for_each_entry(m, &ql->members[hash_64(ino,
			Q_MEMBER_HASH_BITS)], node)
		if (m->ino == ino)
			return m;
	return NULL;
}

static bool q_member_room(struct q_live *ql)
{
	return ql->member_count < Q_MEMBER_MAX
		&& atomic_read(&q_members_total) < Q_MEMBERS_TOTAL_MAX
		&& atomic_read(&ql->acct->members) < Q_MEMBERS_PER_UID;
}

static bool q_member_add(struct q_live *ql, u64 ino, int32_t node_vref,
			 int32_t dir_vref, struct dentry *dentry)
{
	struct q_member *m;
	struct mem_cgroup *old_memcg;

	if (!q_member_room(ql))
		return false;
	old_memcg = set_active_memcg(ql->memcg);
	m = kmalloc(sizeof(*m), GFP_KERNEL_ACCOUNT);
	set_active_memcg(old_memcg);
	if (!m)
		return false;
	atomic_inc(&q_members_total);
	atomic_inc(&ql->acct->members);
	m->ino = ino;
	m->node_vref = node_vref;
	m->dir_vref = dir_vref;
	m->dentry = dget(dentry);
	hlist_add_head(&m->node, &ql->members[hash_64(ino,
			Q_MEMBER_HASH_BITS)]);
	ql->member_count++;
	return true;
}

static void q_member_del(struct q_live *ql, struct q_member *m)
{
	hlist_del(&m->node);
	ql->member_count--;
	atomic_dec(&q_members_total);
	atomic_dec(&ql->acct->members);
	if (m->node_vref >= 0)
		nexus_vref_drop_kernel_ref(m->node_vref);
	dput(m->dentry);
	kfree(m);
}
static DEFINE_HASHTABLE(q_live_table, 6);
static DEFINE_HASHTABLE(q_acct_table, 6);	/* under q_live_table_lock */
static DEFINE_MUTEX(q_live_table_lock);
/* Read without the table lock: a stale zero only costs one queue slot. */
static atomic_t q_live_count = ATOMIC_INIT(0);

/* The event's dentry reference keeps the inode alive across the queue
 * hop. */
bool nexus_query_have_live(void)
{
	return atomic_read(&q_live_count) != 0;
}

/* An event is visible when the opener could list every directory from the
 * node's parent up to the query root, the initial walk's rule. No cache,
 * a chmod must take effect on the next event. Called with the opener's
 * cred overridden. */
static bool q_dir_chain_listable(struct query_ctx *ctx, struct dentry *dir)
{
	struct dentry *d;

	if (!is_subdir(dir, ctx->root_path.dentry))
		return false;
	if (capable(CAP_DAC_READ_SEARCH))
		return true;

	d = dget(dir);
	while (d != NULL) {
		struct dentry *next;

		if (q_check_dir_readable(ctx, d) != 0) {
			dput(d);
			return false;
		}
		if (d == ctx->root_path.dentry || d == d->d_parent) {
			dput(d);
			return true;
		}
		next = dget_parent(d);
		dput(d);
		d = next;
	}
	return false;
}

static bool q_event_visible(struct query_ctx *ctx, struct dentry *dentry)
{
	struct dentry *parent = dget_parent(dentry);
	bool ok = q_dir_chain_listable(ctx, parent);

	dput(parent);
	return ok;
}

/* Delete of an inode with no dentry left: only the inode number is used. */
/* REMOVED for a member; an unnamed event (nlink drop, chmod) falls back
 * to the member's own name. */
static void q_send_removed(struct query_ctx *ctx, struct q_member *m,
	const char *name)
{
	struct name_snapshot snap;

	if ((name && name[0]) || !m->dentry) {
		q_send_live(ctx, B_ENTRY_REMOVED, m->node_vref, m->dir_vref,
			    name);
		return;
	}
	take_dentry_name_snapshot(&snap, m->dentry);
	q_send_live(ctx, B_ENTRY_REMOVED, m->node_vref, m->dir_vref,
		    (const char *)snap.name.name);
	release_dentry_name_snapshot(&snap);
}

static void q_remove_gone(struct nexus_query_event *ev)
{
	struct q_live *ql;
	u64 ino = ev->inode->i_ino;
	int bkt;

	mutex_lock(&q_live_table_lock);
	hash_for_each(q_live_table, bkt, ql, node) {
		struct query_ctx *ctx = ql->ctx;
		struct q_member *m;
		bool dead;

		spin_lock(&ctx->lock);
		dead = ctx->torn_down;
		spin_unlock(&ctx->lock);
		if (dead || !ql->seeded || !ctx->is_live
		    || ctx->device != ev->device)
			continue;
		m = q_member_find(ql, ino);
		if (!m)
			continue;
		/* Only the member's own link going away concerns it. */
		if (m->dentry && !d_unlinked(m->dentry))
			continue;
		q_send_removed(ctx, m, NULL);
		q_member_del(ql, m);
	}
	mutex_unlock(&q_live_table_lock);
}

/* A directory's mode changed or it moved: members beneath it that left the
 * root or the opener can no longer see are REMOVED. Called with the
 * opener's cred overridden and q_live_table_lock held. */
static void q_recheck_under(struct q_live *ql, struct dentry *dir, u64 dir_ino,
			    int *budget)
{
	struct query_ctx *ctx = ql->ctx;
	struct dentry *root = ctx->root_path.dentry;
	struct q_member *m;
	struct hlist_node *tmp;
	int b;

	if (!root)
		return;
	for (b = 0; b < (1 << Q_MEMBER_HASH_BITS); b++) {
		hlist_for_each_entry_safe(m, tmp, &ql->members[b], node) {
			struct name_snapshot snap;

			/* Members past the budget keep their state until a later event. */
			if ((*budget)-- <= 0)
				return;
			/* Moved out of the root, or no longer listable. */
			if (m->ino == dir_ino || !is_subdir(m->dentry, dir)
			    || (is_subdir(m->dentry, root)
				&& q_event_visible(ctx, m->dentry)))
				continue;
			take_dentry_name_snapshot(&snap, m->dentry);
			q_send_live(ctx, B_ENTRY_REMOVED, m->node_vref,
				    m->dir_vref, snap.name.name);
			release_dentry_name_snapshot(&snap);
			q_member_del(ql, m);
		}
		cond_resched();
	}
}

/* Announce a node that entered the result set; false when untracked. */
static void q_live_add(struct q_live *ql, struct dentry *dentry,
		       struct dentry *parent, const char *name)
{
	struct query_ctx *ctx = ql->ctx;
	struct path node_path = { .mnt = ctx->root_path.mnt,
				  .dentry = dentry };
	int32_t node_vref, dir_vref;
	u64 ino = d_inode(dentry)->i_ino;

	node_vref = nexus_vref_create_from_path(&node_path,
			q_vref_mode(ctx->idmap, dentry));
	if (node_vref < 0)
		return;
	dir_vref = q_dir_vref_get(ctx, parent);
	if (dir_vref < 0) {
		nexus_vref_drop_kernel_ref(node_vref);
		return;
	}
	q_send_live(ctx, B_ENTRY_CREATED, node_vref, dir_vref, name);
	if (!q_member_add(ql, ino, node_vref, dir_vref, dentry))
		nexus_vref_drop_kernel_ref(node_vref);
}

static int q_subwalk_hit(struct query_ctx *ctx, struct dentry *parent,
			 struct dentry *child)
{
	struct q_live *ql = ctx->live;
	struct inode *inode = d_inode(child);

	if (!inode || q_member_find(ql, inode->i_ino) || !q_member_room(ql))
		return 0;
	q_live_add(ql, child, parent, (const char *)child->d_name.name);
	return 0;
}

/* A directory moved into the root or became listable: its subtree may now
 * hold matches. Bounded; past the budget the rest is not announced. Called
 * with the opener's cred overridden and q_live_table_lock held. */
static void q_live_subwalk(struct q_live *ql, struct dentry *dir, bool moved)
{
	struct query_ctx *ctx = ql->ctx;
	u64 ino = d_inode(dir)->i_ino;
	bool listable, was_unlisted = false;
	int i, ret;

	if (!is_subdir(dir, ctx->root_path.dentry))
		return;
	listable = q_event_visible(ctx, dir)
		   && q_check_dir_readable(ctx, dir) == 0;
	for (i = 0; i < Q_UNLISTED_MAX; i++)
		if (ql->unlisted[i] == ino) {
			ql->unlisted[i] = 0;
			was_unlisted = true;
		}
	if (!listable) {
		ql->unlisted[ql->unlisted_pos++ % Q_UNLISTED_MAX] = ino;
		return;
	}
	/* A chmod walks only on an unlistable to listable transition. */
	if (!moved && !was_unlisted)
		return;
	ctx->walk_hit = q_subwalk_hit;
	ctx->walk_budget = Q_RECHECK_BUDGET;
	ret = q_walk_tree(ctx, dir);
	ctx->walk_hit = NULL;
	if (ret == -E2BIG) {
		pr_warn_ratelimited("nexus: live query sub-walk over budget, re-run the query\n");
		q_send_invalidated(ctx);
	}
}

void nexus_query_process_event(struct nexus_query_event *ev)
{
	struct q_live *ql;
	struct dentry *dentry;
	struct dentry *alias = NULL;
	int recheck_budget = Q_RECHECK_BUDGET;
	int bkt;

	if (!ev)
		return;

	dentry = ev->dentry;
	if (!dentry && ev->inode) {
		alias = d_find_any_alias(ev->inode);
		dentry = alias;
	}
	if (!dentry) {
		/* Unlinked inode: only a leaving member can still be told. */
		if (ev->leaving && ev->inode)
			q_remove_gone(ev);
		goto out_iput;
	}

	mutex_lock(&q_live_table_lock);
	hash_for_each(q_live_table, bkt, ql, node) {
		struct query_ctx *ctx = ql->ctx;
		struct path node_path;
		const struct cred *old_cred;
		int32_t node_vref, dir_vref;
		struct dentry *parent;
		bool dir_attr;
		struct q_member *m;
		bool dead, now = false;
		u64 ino;

		spin_lock(&ctx->lock);
		dead = ctx->torn_down;
		spin_unlock(&ctx->lock);
		if (dead || !ql->seeded || !ctx->is_live)
			continue;
		if (ctx->device != ev->device)
			continue;

		ino = ev->inode ? ev->inode->i_ino : d_inode(dentry)->i_ino;
		m = q_member_find(ql, ino);

		/* Predicate reads and the visibility check run as the opener. */
		old_cred = override_creds(ctx->cred);

		/* A delete or move-away never matches. Otherwise the captured name
		 * wins over d_name, a queued DELETE may have lost it to a rename. */
		if (!ev->leaving && q_event_visible(ctx, dentry))
			now = q_eval_node(ctx, ctx->parsed.root, dentry,
					  ev->name);

		/* Members are keyed by inode, an event on another link does not
		 * concern this member. */
		if (m && m->dentry && m->dentry != dentry
		    && (m->dentry->d_parent != dentry->d_parent
			|| !d_same_name(m->dentry, dentry->d_parent,
					&dentry->d_name)))
			goto next;

		if (m && !now) {
			/* Left the result: REMOVED with the vrefs held since it entered. The
			 * name goes only to a listener that may see it. */
			q_send_removed(ctx, m,
				       q_event_visible(ctx, dentry) ?
				       ev->name : NULL);
			q_member_del(ql, m);
		} else if (!m && now && !q_member_room(ql)
			   && ev->opcode != B_ENTRY_CREATED
			   && ev->opcode != B_ENTRY_MOVED) {
			/* Arrivals still report once; others would repeat. */
			pr_warn_ratelimited("nexus: live query over its member budget\n");
		} else if (!m && now) {
			node_path.mnt = ctx->root_path.mnt;
			node_path.dentry = dentry;
			node_vref = nexus_vref_create_from_path(&node_path,
					q_vref_mode(ctx->idmap, dentry));
			if (node_vref >= 0) {
				parent = dget_parent(dentry);
				dir_vref = q_dir_vref_get(ctx, parent);
				dput(parent);
				if (dir_vref < 0) {
					nexus_vref_drop_kernel_ref(node_vref);
				} else {
					q_send_live(ctx, B_ENTRY_CREATED,
						node_vref, dir_vref, ev->name);
					/* Untracked when full: the set keeps the ref only on success. */
					if (!q_member_add(ql, ino, node_vref,
							  dir_vref, dentry))
						nexus_vref_drop_kernel_ref(
							node_vref);
				}
			}
		}

		/* chmod of a directory can hide members beneath it. */
		dir_attr = !ev->leaving && d_is_dir(dentry)
			   && (ev->opcode == B_STAT_CHANGED
			       || ev->opcode == B_ENTRY_MOVED);
		if (dir_attr && recheck_budget > 0)
			q_recheck_under(ql, dentry, ino, &recheck_budget);
		if (dir_attr)
			q_live_subwalk(ql, dentry,
				       ev->opcode == B_ENTRY_MOVED);
next:
		revert_creds(old_cred);
	}
	mutex_unlock(&q_live_table_lock);

	dput(alias);
out_iput:
	if (ev->inode)
		iput(ev->inode);
}

/* Registers before the walk so no event is lost, the worker skips the
 * query until q_live_seed(). */
static int q_live_register(struct query_ctx *ctx, struct q_live **out)
{
	struct q_live *ql, *it;
	struct q_acct *acct, *a, *fresh;
	struct super_block *sb = ctx->root_path.dentry->d_sb;
	unsigned int per_uid = 0;
	int bkt;

	ql = kzalloc(sizeof(*ql), GFP_KERNEL_ACCOUNT);
	if (!ql)
		return -ENOMEM;
	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh) {
		kfree(ql);
		return -ENOMEM;
	}
	ql->ctx = ctx;
	ql->uid = ctx->cred->euid;
	ql->memcg = get_mem_cgroup_from_mm(current->mm);

	/* The pinned root path keeps the sb alive until unregister. */
	if (!nexus_nm_sb_watch_get(sb)) {
		mem_cgroup_put(ql->memcg);
		kfree(fresh);
		kfree(ql);
		return -ENOMEM;
	}
	ql->sb = sb;

	mutex_lock(&q_live_table_lock);
	hash_for_each(q_live_table, bkt, it, node)
		if (uid_eq(it->uid, ql->uid))
			per_uid++;
	if (per_uid >= Q_LIVE_PER_UID_MAX
	    || atomic_read(&q_live_count) >= Q_LIVE_MAX) {
		mutex_unlock(&q_live_table_lock);
		nexus_nm_sb_watch_put(sb);
		mem_cgroup_put(ql->memcg);
		kfree(fresh);
		kfree(ql);
		return -EMFILE;
	}
	acct = NULL;
	hash_for_each_possible(q_acct_table, a, node, __kuid_val(ql->uid))
		if (uid_eq(a->uid, ql->uid)) {
			acct = a;
			break;
		}
	if (!acct) {
		acct = fresh;
		fresh = NULL;
		acct->uid = ql->uid;
		atomic_set(&acct->members, 0);
		hash_add(q_acct_table, &acct->node, __kuid_val(ql->uid));
	}
	acct->refs++;
	ql->acct = acct;
	hash_add(q_live_table, &ql->node, (unsigned long)ctx);
	atomic_inc(&q_live_count);
	mutex_unlock(&q_live_table_lock);

	kfree(fresh);
	ctx->is_live = true;
	*out = ql;
	return 0;
}

/* Seed from the initial results. Each member holds a kernel-only node vref
 * so a later delete can still be reported. */
static void q_live_seed(struct query_ctx *ctx, struct q_live *ql)
{
	size_t i;

	mutex_lock(&q_live_table_lock);
	for (i = 0; i < ctx->result_count; i++) {
		struct q_result *r = ctx->results[i];
		struct path p = { .mnt = ctx->root_path.mnt,
				  .dentry = r->dentry };
		int32_t v;

		if (!q_member_room(ql))
			break;
		v = nexus_vref_create_from_path(&p,
			q_vref_mode(ctx->idmap, r->dentry));
		if (v < 0)
			continue;
		if (!q_member_add(ql, r->node_ino, v, r->dir_vref, r->dentry))
			nexus_vref_drop_kernel_ref(v);
	}
	ql->seeded = true;
	mutex_unlock(&q_live_table_lock);
	for (i = 0; i < ctx->result_count; i++) {
		dput(ctx->results[i]->dentry);
		ctx->results[i]->dentry = NULL;
	}
}

static void q_live_unregister(struct q_live *ql)
{
	int b;

	if (!ql)
		return;
	mutex_lock(&q_live_table_lock);
	hash_del(&ql->node);
	mutex_unlock(&q_live_table_lock);
	atomic_dec(&q_live_count);
	for (b = 0; b < (1 << Q_MEMBER_HASH_BITS); b++)
		while (!hlist_empty(&ql->members[b]))
			q_member_del(ql, hlist_entry(ql->members[b].first,
					struct q_member, node));
	mutex_lock(&q_live_table_lock);
	if (--ql->acct->refs == 0) {
		hash_del(&ql->acct->node);
		kfree(ql->acct);
	}
	mutex_unlock(&q_live_table_lock);
	if (ql->sb)
		nexus_nm_sb_watch_put(ql->sb);
	mem_cgroup_put(ql->memcg);
	kfree(ql);
}

/* Index path: when a predicate term references an existing index,
 * enumerate its B+tree instead of walking. The smallest index wins, ties
 * by name, and every candidate is re-checked against the parsed AST.
 * B_QUERY_NON_INDEXED or any index-path problem falls back to the walk. */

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
		q_collect_cmp(n->left, cands, n_cands);
		q_collect_cmp(n->right, cands, n_cands);
		return;
	case Q_NODE_OR:
	case Q_NODE_NOT:
		/* An index lists matches of one atom: only a conjunct can
		 * bound the result set. */
		return;
	case Q_NODE_CMP:
		break;
	default:
		return;
	}

	if (!n->attr || !n->value)
		return;
	/* The index answers string equality only, stat attributes are not
	 * xattrs. */
	if (n->op != Q_OP_EQ || strcmp(n->attr, "size") == 0
	    || strcmp(n->attr, "last_modified") == 0
	    || strcmp(n->attr, "created") == 0)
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

	if (fatal_signal_pending(current))
		return -EINTR;
	cond_resched();

	/* A cache miss means the candidate is not provable here: abort the
	 * index path and let the walk cover it. */
	pinode = ilookup(sb, parent_ino);
	if (!pinode)
		return 1;
	/* ilookup() matches by number alone: another subvolume's directory
	 * proves nothing here. */
	if (!q_same_vol(qctx, pinode)) {
		iput(pinode);
		return 1;
	}
	if (!S_ISDIR(pinode->i_mode)) {
		iput(pinode);
		return 0;
	}
	pdent = d_find_any_alias(pinode);
	iput(pinode);
	if (!pdent)
		return 1;

	memset(&ri, 0, sizeof(ri));
	ri.base.actor = q_resolve_actor;
	ri.base.pos = 0;
	ri.want_ino = node_ino;

	/* dentry_open does no DAC check: the opener must be able to
	 * list the parent and every directory above it. */
	if (!is_subdir(pdent, qctx->root_path.dentry)
	    || !q_dir_chain_listable(qctx, pdent)) {
		dput(pdent);
		return 0;
	}

	ppath.mnt = qctx->root_path.mnt;
	ppath.dentry = pdent;
	pf = dentry_open(&ppath, O_RDONLY | O_DIRECTORY | O_CLOEXEC,
			 qctx->cred);
	if (IS_ERR(pf)) {
		int e = PTR_ERR(pf);

		dput(pdent);
		if (e == -EACCES || e == -EPERM)
			return 0;	/* unreadable parent: skip candidate */
		return 1;
	}
	iterate_dir(pf, &ri.base);
	fput(pf);

	if (!ri.found) {
		dput(pdent);
		return 0;
	}

	child = nexus_lookup_one_unlocked(ri.name, pdent);
	if (IS_ERR(child)) {
		dput(pdent);
		return 0;
	}

	/* A nested subvolume root lists under a plain inode number. */
	if (d_inode(child) && !q_same_vol(qctx, d_inode(child))) {
		dput(child);
		dput(pdent);
		return 0;
	}

	if (q_eval_node(qctx, qctx->parsed.root, child, NULL)) {
		struct inode *cinode = d_inode(child);

		ret = q_add_result(qctx, pdent, child,
				   cinode ? cinode->i_ino : node_ino,
				   cinode ? q_dtype_from_mode(cinode->i_mode)
					 : DT_UNKNOWN,
				   child->d_name.name, child->d_name.len);
	}
	dput(child);
	dput(pdent);
	return ret;
}

/* 1 = index path produced the list; 0 = fall back to the walk. */
static int q_index_enumerate_body(struct query_ctx *ctx,
				    struct q_index_cand *cands)
{
	struct inode *root_inode = ctx->root_path.dentry->d_inode;
	u32 n_cands = 0, i;
	int best = -1;

	if (!root_inode)
		return 0;

	if (nexus_volume_policy(root_inode) & NEXUS_VOLUME_POLICY_INDEX_OFF)
		return 0;

	/* Attaches the superblock watch so later changes are queued. */
	nexus_index_vol_register(root_inode);

	/* A foreign mutation may have gone unnoticed: walk until a rebuild. */
	if (nexus_index_is_dirty(root_inode)) {
		nexus_index_query_hint(&ctx->root_path);
		return 0;
	}

	q_collect_cmp(ctx->parsed.root, cands, &n_cands);
	if (n_cands == 0)
		return 0;

	for (i = 0; i < n_cands; i++) {
		u32 type = 0;

		if (nexus_index_probe(root_inode, cands[i].name, &type) != 0)
			continue;
		if (!idxo_key_is_stringy(type))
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

		if (ret != 0) {
			/* Clear first, partial index results plus a walk would duplicate
			 * records. */
			q_clear_results(ctx);
			return 0;
		}
		if (q_walk_nested(ctx)) {
			q_clear_results(ctx);
			return 0;
		}
	}
	return 1;
}

static int q_index_enumerate(struct query_ctx *ctx)
{
	struct q_index_cand *cands;
	int ret;

	cands = kcalloc(Q_INDEX_MAX_ATTRS, sizeof(*cands), GFP_KERNEL);
	if (!cands)
		return 0;
	ret = q_index_enumerate_body(ctx, cands);
	kfree(cands);
	return ret;
}

/* NEXUS_QUERY_OPEN */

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

	/* The volume is the fd's superblock; userspace may name it by the
	 * device stat() reports, which differs per btrfs subvolume. */
	if (req.device != 0
	    && req.device != (uint64_t)new_encode_dev(inode->i_sb->s_dev)) {
		struct kstat st;

		if (vfs_getattr(&target_file->f_path, &st, STATX_BASIC_STATS,
				AT_STATX_SYNC_AS_STAT) != 0
		    || req.device != (uint64_t)new_encode_dev(st.dev)) {
			ret = -ENODEV;
			goto out_fput;
		}
	}

	/* FS_CAP_QUERY-less mounts answer EOPNOTSUPP. */
	{
		uint32_t caps = nexus_caps_for_inode(inode);

		if (!(caps & NX_FS_HAS_QUERY)) {
			ret = -EOPNOTSUPP;
			goto out_fput;
		}
	}

	/* Events and grants go to req.port, which must be the caller's own. */
	if ((req.flags & NX_B_LIVE_QUERY)
	    && (req.port < 0
		|| nexus_port_team_of((uint32_t)req.port) != current->tgid)) {
		ret = -EPERM;
		goto out_fput;
	}

	pred = memdup_user_nul((void __user *)(uintptr_t)req.predicate_addr,
			       req.predicate_len);
	if (IS_ERR(pred)) {
		ret = PTR_ERR(pred);
		pred = NULL;
		goto out_fput;
	}

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL_ACCOUNT);
	if (!ctx) {
		ret = -ENOMEM;
		goto out_free;
	}

	{
		int bkt;

		for (bkt = 0; bkt < (1 << Q_DIRVREF_HASH_BITS); bkt++)
			INIT_HLIST_HEAD(&ctx->dir_vrefs[bkt]);
	}
	spin_lock_init(&ctx->lock);
	ctx->device = inode->i_sb->s_dev;
	ctx->port = req.port;
	ctx->token = req.token;
	ctx->is_live = (req.flags & NX_B_LIVE_QUERY) != 0;
	ctx->cred = get_current_cred();

	ret = q_parse_predicate(pred, req.predicate_len, &ctx->parsed);
	if (ret)
		goto out_free;

	/* Root at the caller's mount root: a bind mount of a subdirectory
	 * sees only that subtree. */
	{
		struct path root;

		root.mnt = target_file->f_path.mnt;
		root.dentry = dget(root.mnt->mnt_root);
		mntget(root.mnt);
		ctx->root_path = root;
		ctx->root_ino = root.dentry->d_inode
			? root.dentry->d_inode->i_ino : 0;
		ctx->idmap = mnt_idmap(root.mnt);
		if (root.dentry->d_inode) {
			ctx->subvol_ok =
				!nexus_inode_is_btrfs(root.dentry->d_inode) ||
				!nexus_inode_subvol(root.dentry->d_inode,
						    &ctx->subvol);
		}
	}

	/* Register before enumerating so no event is missed. */
	if (ctx->is_live) {
		ret = q_live_register(ctx, &live);
		if (ret == -EMFILE) {
			/* Over the live cap: results still, no updates. */
			ctx->is_live = false;
			live = NULL;
		} else if (ret) {
			ctx->is_live = false;
			goto out_free;
		} else {
			ctx->live = live;
		}
	}

	/* Index path first; the brisk walk stays the fallback. */
	if ((req.flags & NX_B_QUERY_NON_INDEXED) == 0
	    && q_index_enumerate(ctx) == 1)
		ret = 0;
	else
		ret = q_walk_volume(ctx);
	if (ret)
		goto out_free;

	if (live)
		q_live_seed(ctx, live);

	/* The opener acquires these vrefs through VRefCache, which
	 * needs a slot owned by this team first. Held until the query
	 * closes; by then each result ref holds its own slot. */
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
		q_clear_results(ctx);
		kfree(ctx->results);
		q_dir_vrefs_release(ctx);
		path_put(&ctx->root_path);
		if (ctx->cred != NULL)
			put_cred(ctx->cred);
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
