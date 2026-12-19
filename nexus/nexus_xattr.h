/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 */

/* One owner for the user.beos. xattr namespace: attributes, query
 * predicates and the index marker files all spell it through here. */

#ifndef _NEXUS_XATTR_H
#define _NEXUS_XATTR_H

#include <linux/string.h>
#include <linux/errno.h>

#define NEXUS_ATTR_PREFIX	"user.beos."
#define NEXUS_ATTR_PREFIX_LEN	(sizeof(NEXUS_ATTR_PREFIX) - 1)

/* The caller validates the name length policy; only the join and the
 * buffer bound live here. */
static inline int nexus_xattr_build(const char *name, size_t alen,
				    char *out, size_t out_size)
{
	if (NEXUS_ATTR_PREFIX_LEN + alen + 1 > out_size)
		return -ENAMETOOLONG;

	memcpy(out, NEXUS_ATTR_PREFIX, NEXUS_ATTR_PREFIX_LEN);
	memcpy(out + NEXUS_ATTR_PREFIX_LEN, name, alen);
	out[NEXUS_ATTR_PREFIX_LEN + alen] = '\0';
	return 0;
}

/* Attribute names may contain a slash (MIME types: BEOS:L:text/plain), but a
 * directory entry may not: getdents64 fails with EIO on the first one and the
 * attribute list stops there. The attribute directory therefore hands out the
 * slash as this byte; libroot turns it back (see _kern_read_dir). */
#define NEXUS_ATTR_SLASH_ESC	((char)0x01)

static inline void nexus_xattr_escape_slash(char *name)
{
	for (; *name; name++)
		if (*name == '/')
			*name = NEXUS_ATTR_SLASH_ESC;
}

static inline bool nexus_xattr_is_prefixed(const char *name)
{
	return strncmp(name, NEXUS_ATTR_PREFIX, NEXUS_ATTR_PREFIX_LEN) == 0;
}

static inline const char *nexus_xattr_strip(const char *name)
{
	return name + NEXUS_ATTR_PREFIX_LEN;
}

/* The userspace-facing name for a notification payload: the stripped
 * form for a prefixed xattr, the name unchanged otherwise. */
static inline const char *nexus_xattr_userspace_name(const char *name)
{
	return nexus_xattr_is_prefixed(name) ? nexus_xattr_strip(name) : name;
}

#endif /* _NEXUS_XATTR_H */
