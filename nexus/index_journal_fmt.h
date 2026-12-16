/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_journal_fmt.h: shared on-disk format and pure logic for the index
 * write-ahead journal (BEJNL001) and the bucket piggyback columns.
 *
 * Included by the kernel code and the userland model (tests/model/), so
 * it has no kernel headers and is endian-explicit.
 */

#ifndef _NEXUS_INDEX_JOURNAL_FMT_H
#define _NEXUS_INDEX_JOURNAL_FMT_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <endian.h>
#include <stdint.h>
#include <string.h>
/* Match linux/types.h widths so sys/stat.h pull-ins never clash. */
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef __u8  __le8;
typedef __u16 __le16;
typedef __u32 __le32;
typedef __u64 __le64;
#ifndef cpu_to_le16
#define cpu_to_le16(x) ((__le16)htole16(x))
#define cpu_to_le32(x) ((__le32)htole32(x))
#define cpu_to_le64(x) ((__le64)htole64(x))
#define le16_to_cpu(x) ((unsigned short)le16toh(x))
#define le32_to_cpu(x) ((unsigned int)le32toh(x))
#define le64_to_cpu(x) ((unsigned long long)le64toh(x))
#endif
#endif

/* .data record store (legacy format plus two piggyback bucket bytes):
 *   struct idx_rec { le64 node_ino, le64 parent_ino, le32 value_len,
 *                    le32 flags (bit0: buckets follow), u8 value[],
 *                    [size_bucket, mtime_bucket], zero pad to 8 }
 * Old records have flags == 0 and parse unchanged. */

#define IDX_REC_HDR         24
#define IDX_REC_F_BUCKETS   0x00000001u
#define IDX_REC_BUCKET_BYTES 2
#define IDX_VALUE_MAX       1024

static inline unsigned int idx_rec_size(__u32 value_len, __u32 flags)
{
	unsigned int payload = value_len;

	if (flags & IDX_REC_F_BUCKETS)
		payload += IDX_REC_BUCKET_BYTES;

	return IDX_REC_HDR + ((payload + 7u) & ~7u);
}

/* Bucket columns: size_bucket is log2 of the size in bytes (0 = empty),
 * mtime_bucket log2 of the age in seconds at index time. Both are 0..63
 * scan-path filters, not sorted indexes. */

static inline __u8 idx_bucket_size(__u64 size)
{
	__u8 b = 0;

	while (size > 1 && b < 63) {
		size >>= 1;
		b++;
	}
	return b;
}

static inline __u8 idx_bucket_mtime_age(__u64 age_secs)
{
	__u8 b = 0;

	while (age_secs > 1 && b < 63) {
		age_secs >>= 1;
		b++;
	}
	return b;
}

/* Journal file "<name>.jnl": a 32-byte header, then entries of a 32-byte
 * fixed header plus the value padded to 8, each self-checksummed. Replay
 * truncates a torn entry, its apply never ran. Other corruption or an
 * over-cap journal marks the index dirty for a background rebuild. */

#define IDX_JNL_MAGIC       "BEJNL001"
#define IDX_JNL_MAGIC_LEN   8
#define IDX_JNL_VERSION     1
#define IDX_JNL_HDR_SIZE    32
#define IDX_JNL_ENT_HDR     32

/* Journal cap, 1-4 MB, default 4 MB. */
#define IDX_JNL_CAP_MIN     (1u << 20)
#define IDX_JNL_CAP_DEFAULT (4u << 20)
#define IDX_JNL_CAP_MAX     (4u << 20)

#define IDX_JNL_OP_PUT     1
#define IDX_JNL_OP_REMOVE  2

struct idx_jnl_hdr {
	__u8   magic[IDX_JNL_MAGIC_LEN]; /* "BEJNL001"           */
	__le32 version;                  /* IDX_JNL_VERSION      */
	__le32 flags;                    /* reserved, 0          */
	__le64 next_seq;                 /* seq of next append   */
	__le32 hdr_crc;                  /* crc32 of bytes 0..27 */
	__le32 pad;                      /* 0, keeps hdr 32 B    */
} __attribute__((packed));

struct idx_jnl_ent {
	__le32 seq;
	__le32 reserved;     /* 0 */
	__u8   op;           /* IDX_JNL_OP_* */
	__u8   rec_flags;    /* idx_rec flags to restore on apply */
	__le16 value_len;    /* PUT: value bytes following; REMOVE: 0 */
	__le64 node_ino;     /* record ref */
	__le64 parent_ino;
	__le32 crc;          /* crc32 of the whole entry with crc = 0 */
} __attribute__((packed));

/* On-disk entry size including value padding to 8. */
static inline unsigned int idx_jnl_ent_size(__u32 value_len)
{
	return IDX_JNL_ENT_HDR + ((value_len + 7u) & ~7u);
}

/* CRC32 (IEEE, poly 0xEDB88320), nibble table, shared with the model so
 * journals are byte-compatible. */

static inline __u32 idx_crc32_update(__u32 crc, const void *data,
				     unsigned int len)
{
	static const __u32 tbl[16] = {
		0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
		0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
		0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
		0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c,
	};
	const __u8 *p = (const __u8 *)data;
	__u32 c = crc ^ 0xffffffffu;

	while (len--) {
		c ^= *p++;
		c = (c >> 4) ^ tbl[c & 0xf];
		c = (c >> 4) ^ tbl[c & 0xf];
	}
	return c ^ 0xffffffffu;
}

static inline __u32 idx_crc32(const void *data, unsigned int len)
{
	return idx_crc32_update(0, data, len);
}

/* hdr_crc covers bytes [0..23] (magic..next_seq). */
#define IDX_JNL_HDR_CRC_LEN 24

static inline __u32 idx_jnl_hdr_crc(const struct idx_jnl_hdr *h)
{
	return idx_crc32(h, IDX_JNL_HDR_CRC_LEN);
}

static inline int idx_jnl_hdr_check(const struct idx_jnl_hdr *h)
{
	if (memcmp(h->magic, IDX_JNL_MAGIC, IDX_JNL_MAGIC_LEN) != 0)
		return 0;
	if (le32_to_cpu(h->version) != IDX_JNL_VERSION)
		return 0;
	return le32_to_cpu(h->hdr_crc) == idx_jnl_hdr_crc(h);
}

/* Entry checksum covers the fixed header with crc zeroed, then the
 * full payload (user value plus the two bucket bytes when present). */
static inline __u32 idx_jnl_ent_crc(const struct idx_jnl_ent *ent,
				    const void *payload,
				    __u32 payload_len)
{
	struct idx_jnl_ent tmp = *ent;
	__u32 crc;

	tmp.crc = 0;
	crc = idx_crc32(&tmp, sizeof(tmp));
	if (payload && payload_len)
		crc = idx_crc32_update(crc, payload, payload_len);
	return crc;
}

static inline int idx_jnl_ent_check(const struct idx_jnl_ent *ent,
				    const void *payload, __u32 payload_len)
{
	return le32_to_cpu(ent->crc) ==
	       idx_jnl_ent_crc(ent, payload, payload_len);
}

static inline int idx_jnl_cap_valid(__u64 cap)
{
	return cap >= IDX_JNL_CAP_MIN && cap <= IDX_JNL_CAP_MAX;
}

#endif /* _NEXUS_INDEX_JOURNAL_FMT_H */
