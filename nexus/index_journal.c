// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Dario Casalinuovo
 *
 * index_journal.c: BEJNL001 write-ahead journal for the nexus index
 * .data store; replay targets the IDXORD01 tree through the apply
 * hook points.
 *
 * Per mutation: append a small fixed entry (op, record ref, checksum,
 * value + bucket bytes) to "<name>.jnl", then apply to the base
 * structure.  On clean drain (idle content lock, module exit) or when
 * the journal reaches the 1-4 MB cap, the journal folds into the base
 * structure: the applies are already in it, so folding fsyncs .data
 * and resets the log.  Replay on first touch per boot is idempotent:
 * PUT re-inserts (the tree dedups memberships), REMOVE re-removes.
 *
 * Failure policy (never blocks the caller):
 *   - incomplete trailing entry bytes  -> torn tail: truncate it away,
 *     the append never completed so the apply never ran;
 *   - complete entry with a bad CRC    -> corruption: -EUCLEAN,
 *     caller marks the index dirty and schedules a background rebuild;
 *   - journal larger than the cap      -> -EUCLEAN, same fallback;
 *   - journal header invalid           -> -EUCLEAN, same fallback.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "index_journal.h"
#include "index_journal_fmt.h"
#include "nexus.h"

#define jnl_err(fmt, ...)  pr_err("nexus_jnl: ERROR: " fmt, ##__VA_ARGS__)
#define jnl_warn(fmt, ...) pr_warn("nexus_jnl: WARN: "  fmt, ##__VA_ARGS__)
#define jnl_info(fmt, ...) pr_info("nexus_jnl: " fmt, ##__VA_ARGS__)

#define IDX_JNL_SUFFIX  ".jnl"
#define IDX_DATA_SUFFIX ".data"

#ifndef IDX_PATH_MAX
#define IDX_PATH_MAX 384
#endif

/* "<name>.data" -> "<name>.jnl" */
static int jnl_sibling_path(const char *data_path, char *buf, size_t bufsz)
{
	size_t base = strlen(data_path);
	size_t dlen = strlen(IDX_DATA_SUFFIX);
	size_t jlen = strlen(IDX_JNL_SUFFIX);

	if (base < dlen || strcmp(data_path + base - dlen, IDX_DATA_SUFFIX))
		return -EINVAL;
	base -= dlen;
	if (base + jlen + 1 > bufsz)
		return -ENAMETOOLONG;
	memcpy(buf, data_path, base);
	memcpy(buf + base, IDX_JNL_SUFFIX, jlen + 1);
	return 0;
}

static void jnl_fill_hdr(struct idx_jnl_hdr *hdr, __u64 next_seq)
{
	memset(hdr, 0, sizeof(*hdr));
	memcpy(hdr->magic, IDX_JNL_MAGIC, IDX_JNL_MAGIC_LEN);
	hdr->version = cpu_to_le32(IDX_JNL_VERSION);
	hdr->flags = 0;
	hdr->next_seq = cpu_to_le64(next_seq);
	hdr->hdr_crc = cpu_to_le32(idx_jnl_hdr_crc(hdr));
	hdr->pad = 0;
}

static int jnl_write_hdr(struct file *jf, __u64 next_seq)
{
	struct idx_jnl_hdr hdr;
	loff_t pos = 0;
	ssize_t nw;

	jnl_fill_hdr(&hdr, next_seq);
	nw = kernel_write(jf, &hdr, sizeof(hdr), &pos);
	return (nw == (ssize_t)sizeof(hdr)) ? 0 :
	       ((nw < 0) ? (int)nw : -EIO);
}

/* Open the journal for the given .data path; -ENOENT when absent. */
static int jnl_open(const char *jnl_path, struct file **filep)
{
	struct path p;
	struct file *f;
	int ret;

	ret = kern_path(jnl_path, 0, &p);
	if (ret)
		return ret;

	f = dentry_open(&p, O_RDWR | O_CLOEXEC, current_cred());
	if (IS_ERR(f)) {
		ret = PTR_ERR(f);
		path_put(&p);
		return ret;
	}
	*filep = f;
	return 0;
}

/* Create "<name>.jnl" next to the uuid dir if missing. */
static int jnl_ensure(const char *jnl_path)
{
	char uuid_dir[IDX_PATH_MAX];
	const char *slash;
	struct path parent_path;
	struct dentry *d;
	int ret;

	slash = strrchr(jnl_path, '/');
	if (!slash || slash == jnl_path)
		return -EINVAL;
	if ((size_t)(slash - jnl_path) >= sizeof(uuid_dir))
		return -ENAMETOOLONG;
	memcpy(uuid_dir, jnl_path, (size_t)(slash - jnl_path));
	uuid_dir[slash - jnl_path] = '\0';

	ret = kern_path(jnl_path, 0, &parent_path);
	if (ret == 0) {
		path_put(&parent_path);
		return 0;
	}
	if (ret != -ENOENT)
		return ret;

	ret = kern_path(uuid_dir, LOOKUP_DIRECTORY, &parent_path);
	if (ret)
		return ret;

	inode_lock(d_inode(parent_path.dentry));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
	{
		struct qstr q = QSTR(slash + 1);

		d = lookup_one(&nop_mnt_idmap, &q, parent_path.dentry);
	}
#else
	d = lookup_one_len(slash + 1, parent_path.dentry, strlen(slash + 1));
#endif
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
	} else if (d_is_positive(d)) {
		dput(d);
		ret = 0;
	} else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
		ret = vfs_create(&nop_mnt_idmap, d_inode(parent_path.dentry),
				 d, 0644, NULL);
#else
		ret = vfs_create(&nop_mnt_idmap, d_inode(parent_path.dentry),
				 d, 0644, false);
#endif
		dput(d);
	}
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

u64 idx_jnl_size(const char *data_path)
{
	char jnl_path[IDX_PATH_MAX];
	struct path p;
	struct file *f;
	u64 bytes = 0;
	int ret;

	ret = jnl_sibling_path(data_path, jnl_path, sizeof(jnl_path));
	if (ret)
		return 0;

	ret = kern_path(jnl_path, 0, &p);
	if (ret)
		return 0;

	f = dentry_open(&p, O_RDONLY | O_CLOEXEC, current_cred());
	if (IS_ERR(f)) {
		path_put(&p);
		return 0;
	}
	bytes = (u64)i_size_read(file_inode(f));
	fput(f);
	path_put(&p);
	return bytes;
}

int idx_jnl_append(const char *data_path, u8 op, u8 rec_flags,
		   u64 node_ino, u64 parent_ino,
		   const void *value, u32 value_len,
		   u8 size_bucket, u8 mtime_bucket)
{
	char jnl_path[IDX_PATH_MAX];
	struct idx_jnl_hdr hdr;
	struct idx_jnl_ent ent;
	char payload[IDX_VALUE_MAX + IDX_REC_BUCKET_BYTES];
	u32 payload_len;
	unsigned int ent_sz;
	struct file *jf = NULL;
	loff_t size, pos;
	ssize_t nw;
	int ret;

	if (op != IDX_JNL_OP_PUT && op != IDX_JNL_OP_REMOVE)
		return -EINVAL;
	if (value_len > IDX_VALUE_MAX)
		return -EINVAL;
	if (op == IDX_JNL_OP_PUT &&
	    (!value || value_len == 0))
		return -EINVAL;

	ret = jnl_sibling_path(data_path, jnl_path, sizeof(jnl_path));
	if (ret)
		return ret;

	/* Entry payload: user value, then the two bucket bytes when the
	 * record carries them (Convention A / idx_jnl_ent payload). */
	payload_len = value_len;
	if (value_len && value)
		memcpy(payload, value, value_len);
	if (rec_flags & IDX_REC_F_BUCKETS) {
		payload[value_len] = (char)size_bucket;
		payload[value_len + 1] = (char)mtime_bucket;
		payload_len = value_len + IDX_REC_BUCKET_BYTES;
	}
	ent_sz = idx_jnl_ent_size(payload_len);

	ret = jnl_ensure(jnl_path);
	if (ret)
		return ret;

	ret = jnl_open(jnl_path, &jf);
	if (ret)
		return ret;

	size = i_size_read(file_inode(jf));

	if (size == 0) {
		ret = jnl_write_hdr(jf, 0);
		if (ret)
			goto out;
		size = IDX_JNL_HDR_SIZE;
	}

	if (size < IDX_JNL_HDR_SIZE) {
		/* Torn header from a previous crash: reset the log. */
		jnl_warn("%s: torn header (%lld), resetting\n",
			 jnl_path, (long long)size);
		ret = jnl_write_hdr(jf, 0);
		if (ret)
			goto out;
		size = IDX_JNL_HDR_SIZE;
	}

	pos = 0;
	nw = kernel_read(jf, &hdr, sizeof(hdr), &pos);
	if (nw != (ssize_t)sizeof(hdr)) {
		ret = (nw < 0) ? (int)nw : -EIO;
		goto out;
	}
	if (!idx_jnl_hdr_check(&hdr)) {
		jnl_warn("%s: header checksum mismatch\n", jnl_path);
		ret = -EUCLEAN;
		goto out;
	}

	/* Cap: fold before appending an entry that would not fit. */
	if ((u64)size + ent_sz > IDX_JNL_CAP_DEFAULT) {
		ret = idx_jnl_drain(data_path);
		if (ret)
			goto out;
		/* Drain rewrote the header through its own fd; re-read
		 * it through ours (same inode). */
		size = IDX_JNL_HDR_SIZE;
		pos = 0;
		nw = kernel_read(jf, &hdr, sizeof(hdr), &pos);
		if (nw != (ssize_t)sizeof(hdr)) {
			ret = (nw < 0) ? (int)nw : -EIO;
			goto out;
		}
		if (!idx_jnl_hdr_check(&hdr)) {
			ret = -EUCLEAN;
			goto out;
		}
	}

	memset(&ent, 0, sizeof(ent));
	/* Ordering token: byte offset of the entry past the header. */
	ent.seq = cpu_to_le32((__u32)(size - IDX_JNL_HDR_SIZE));
	ent.op = op;
	ent.rec_flags = rec_flags;
	ent.value_len = cpu_to_le16((__u16)value_len);
	ent.node_ino = cpu_to_le64(node_ino);
	ent.parent_ino = cpu_to_le64(parent_ino);
	ent.crc = cpu_to_le32(idx_jnl_ent_crc(&ent, payload_len ? payload :
					      NULL, payload_len));

	pos = size;
	nw = kernel_write(jf, &ent, sizeof(ent), &pos);
	if (nw != (ssize_t)sizeof(ent)) {
		ret = (nw < 0) ? (int)nw : -EIO;
		goto out;
	}
	if (payload_len) {
		nw = kernel_write(jf, payload, payload_len, &pos);
		if (nw != (ssize_t)payload_len) {
			ret = (nw < 0) ? (int)nw : -EIO;
			goto out;
		}
	}
	/* Pad to the entry's fixed on-disk size with zeroes so the next
	 * append starts at a record boundary. */
	if (ent_sz > sizeof(ent) + payload_len) {
		char pad[7] = { 0 };
		unsigned int pad_len = ent_sz - sizeof(ent) - payload_len;

		nw = kernel_write(jf, pad, pad_len, &pos);
		if (nw != (ssize_t)pad_len) {
			ret = (nw < 0) ? (int)nw : -EIO;
			goto out;
		}
	}
	ret = 0;

out:
	fput(jf);
	return ret;
}

int idx_jnl_drain(const char *data_path)
{
	char jnl_path[IDX_PATH_MAX];
	struct file *jf = NULL;
	struct file *df = NULL;
	struct path dp;
	int ret;

	ret = jnl_sibling_path(data_path, jnl_path, sizeof(jnl_path));
	if (ret)
		return ret;

	/* Fold: make the base structure durable before dropping the
	 * log that produced it. */
	if (kern_path(data_path, 0, &dp) == 0) {
		df = dentry_open(&dp, O_RDWR | O_CLOEXEC, current_cred());
		if (IS_ERR(df))
			df = NULL;
		else
			vfs_fsync(df, 0);
		path_put(&dp);
	}

	ret = jnl_open(jnl_path, &jf);
	if (ret) {
		ret = (ret == -ENOENT) ? 0 : ret;
		goto out;
	}

	ret = jnl_write_hdr(jf, 0);
	if (ret)
		goto out;
	/* Reset the log past the fresh header. */
	truncate_setsize(file_inode(jf), IDX_JNL_HDR_SIZE);
out:
	if (df)
		fput(df);
	if (jf)
		fput(jf);
	return ret;
}

int idx_jnl_replay(const char *data_path,
		   const struct idx_jnl_apply_ops *ops)
{
	char jnl_path[IDX_PATH_MAX];
	struct file *jf = NULL;
	struct idx_jnl_hdr hdr;
	loff_t size, off;
	u64 applied = 0;
	int ret;

	if (!ops || !ops->put || !ops->remove)
		return -EINVAL;

	ret = jnl_sibling_path(data_path, jnl_path, sizeof(jnl_path));
	if (ret)
		return ret;

	ret = jnl_open(jnl_path, &jf);
	if (ret)
		return (ret == -ENOENT) ? 0 : ret;

	size = i_size_read(file_inode(jf));

	if (size == 0) {
		ret = jnl_write_hdr(jf, 0);
		goto out;
	}
	if (size < IDX_JNL_HDR_SIZE) {
		/* Torn header: nothing recoverable, reset. */
		jnl_info("%s: torn header, resetting\n", jnl_path);
		ret = jnl_write_hdr(jf, 0);
		goto out;
	}

	{
		loff_t pos = 0;
		ssize_t nw = kernel_read(jf, &hdr, sizeof(hdr), &pos);

		if (nw != (ssize_t)sizeof(hdr)) {
			ret = (nw < 0) ? (int)nw : -EIO;
			goto out;
		}
	}
	if (!idx_jnl_hdr_check(&hdr)) {
		jnl_warn("%s: header checksum mismatch\n", jnl_path);
		ret = -EUCLEAN;
		goto out;
	}

	if ((u64)size > IDX_JNL_CAP_DEFAULT) {
		jnl_warn("%s: %lld bytes exceeds cap, rebuild needed\n",
			 jnl_path, (long long)size);
		ret = -EUCLEAN;
		goto out;
	}

	off = IDX_JNL_HDR_SIZE;
	while (off + IDX_JNL_ENT_HDR <= size) {
		struct idx_jnl_ent ent;
		char payload[IDX_VALUE_MAX + IDX_REC_BUCKET_BYTES];
		u32 payload_len;
		unsigned int ent_sz;
		loff_t pos = off;
		ssize_t nw;

		nw = kernel_read(jf, &ent, sizeof(ent), &pos);
		if (nw != (ssize_t)sizeof(ent)) {
			ret = (nw < 0) ? (int)nw : -EIO;
			goto out;
		}

		payload_len = le16_to_cpu(ent.value_len);
		if (payload_len > IDX_VALUE_MAX) {
			ret = -EUCLEAN;
			goto out;
		}
		if (ent.rec_flags & IDX_REC_F_BUCKETS)
			payload_len += IDX_REC_BUCKET_BYTES;
		ent_sz = idx_jnl_ent_size(payload_len);

		if (off + (loff_t)ent_sz > size) {
			/* Torn tail: the append never completed, so the
			 * apply never ran.  Truncate it away; the
			 * common epilogue resets the log. */
			jnl_info("%s: torn tail at %lld, truncating\n",
				 jnl_path, (long long)off);
			truncate_setsize(file_inode(jf), off);
			break;
		}

		if (payload_len) {
			nw = kernel_read(jf, payload, payload_len, &pos);
			if (nw != (ssize_t)payload_len) {
				ret = (nw < 0) ? (int)nw : -EIO;
				goto out;
			}
		}

		if (!idx_jnl_ent_check(&ent, payload_len ? payload : NULL,
				       payload_len)) {
			jnl_warn("%s: entry crc mismatch at %lld\n",
				 jnl_path, (long long)off);
			ret = -EUCLEAN;
			goto out;
		}

		switch (ent.op) {
		case IDX_JNL_OP_PUT: {
			u8 sb = 0, mb = 0;
			u32 vlen = le16_to_cpu(ent.value_len);
			int aret;

			if (ent.rec_flags & IDX_REC_F_BUCKETS) {
				sb = (u8)payload[vlen];
				mb = (u8)payload[vlen + 1];
			}
			aret = ops->put(ops->ctx,
					le64_to_cpu(ent.node_ino),
					le64_to_cpu(ent.parent_ino),
					payload, vlen,
					(__u32)ent.rec_flags, sb, mb);
			if (aret) {
				ret = aret;
				goto out;
			}
			break;
		}
		case IDX_JNL_OP_REMOVE: {
			int aret = ops->remove(ops->ctx,
					le64_to_cpu(ent.node_ino));

			if (aret) {
				ret = aret;
				goto out;
			}
			break;
		}
		default:
			jnl_warn("%s: unknown op %u at %lld\n",
				 jnl_path, ent.op, (long long)off);
			ret = -EUCLEAN;
			goto out;
		}

		applied++;
		off += ent_sz;
	}

	/* Leftover trailing bytes shorter than an entry header. */
	if (off < size) {
		jnl_info("%s: %lld trailing bytes, truncating\n",
			 jnl_path, (long long)(size - off));
		truncate_setsize(file_inode(jf), off);
	}

	/* Full successful replay: reset the log so the applied entries
	 * cannot be replayed again on the next boot. */
	ret = jnl_write_hdr(jf, 0);
	if (ret == 0) {
		truncate_setsize(file_inode(jf), IDX_JNL_HDR_SIZE);
		jnl_info("%s: replayed %llu entries\n", jnl_path,
			 (unsigned long long)applied);
	}

out:
	if (jf)
		fput(jf);
	return ret;
}

int idx_jnl_unlink(const char *data_path)
{
	char jnl_path[IDX_PATH_MAX];
	struct path parent_path;
	struct dentry *d;
	const char *slash;
	int ret;

	ret = jnl_sibling_path(data_path, jnl_path, sizeof(jnl_path));
	if (ret)
		return ret;

	ret = kern_path(jnl_path, LOOKUP_PARENT, &parent_path);
	if (ret)
		return (ret == -ENOENT) ? 0 : ret;

	slash = strrchr(jnl_path, '/');
	inode_lock(d_inode(parent_path.dentry));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
	{
		struct qstr q = QSTR(slash + 1);

		d = lookup_one(&nop_mnt_idmap, &q, parent_path.dentry);
	}
#else
	d = lookup_one_len(slash + 1, parent_path.dentry, strlen(slash + 1));
#endif
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
	} else if (d_is_positive(d)) {
		ret = vfs_unlink(&nop_mnt_idmap, d_inode(parent_path.dentry),
				 d, NULL);
		dput(d);
	} else {
		dput(d);
		ret = 0;
	}
	inode_unlock(d_inode(parent_path.dentry));
	path_put(&parent_path);
	return ret;
}

int nexus_index_journal_init(void)
{
	return 0;
}

void nexus_index_journal_exit(void)
{
}
