/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Copyright (C) 2022-2026 Dario Casalinuovo
 */

#ifndef __VOS_NEXUS
#define __VOS_NEXUS

#include <linux/types.h>

#define PORT_MAX_QUEUE 4096
#define PORT_MAX_MESSAGE_SIZE (1024 *  256)
#define PORT_MAX_MESSAGE_CAPS 4096
/* Per-port budgets for queued messages; each covers one maximal message. */
#define PORT_MAX_QUEUED_BYTES (8 * 1024 * 1024)
#define PORT_MAX_QUEUED_CAPS 16384
#define NEXUS_MAX_PORTS_PER_TEAM 4096
#define NEXUS_MAX_PORTS_PER_USER 16384
#define NEXUS_PORT_MAX_FDS 8

#ifdef __KERNEL__

#include <linux/version.h>
#include <linux/workqueue.h>

/* Unbound default workqueue: system_dfl_wq from 6.17 on. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
#define nexus_wq system_dfl_wq
#else
#define nexus_wq system_unbound_wq
#endif

#define B_OS_NAME_LENGTH 32

typedef int32_t status_t;
typedef int32_t port_id;
typedef int32_t area_id;
typedef int32_t sem_id;
typedef int32_t vref_id;
typedef uint64_t vref_key;
typedef pid_t team_id;
typedef pid_t thread_id;
typedef int64_t bigtime_t;

#endif

#define NEXUS_MAGIC	'n'

#define NEXUS_THREAD_SPAWN			_IO (NEXUS_MAGIC, 1)
#define NEXUS_THREAD_SET_NAME      _IOW (NEXUS_MAGIC, 3,  struct nexus_thread_set_name_req)
#define NEXUS_THREAD_READ          _IOWR(NEXUS_MAGIC, 20, struct nexus_thread_rw)
#define NEXUS_THREAD_WRITE         _IOWR(NEXUS_MAGIC, 21, struct nexus_thread_rw)
#define NEXUS_THREAD_HAS_DATA      _IOWR(NEXUS_MAGIC, 22, struct nexus_thread_rw)
#define NEXUS_THREAD_WAITFOR       _IOWR(NEXUS_MAGIC, 23, struct nexus_thread_waitfor_req)
/* A load_image child, before exec: parks until the creator's resume_thread(). */
#define NEXUS_THREAD_CLONE_EXECUTED	_IO (NEXUS_MAGIC, 5)
#define NEXUS_THREAD_RESUME			_IO (NEXUS_MAGIC, 6)
#define NEXUS_THREAD_SET_RETURN_CODE _IO (NEXUS_MAGIC, 7)
/* Creator-side registration, right after clone(): the thread (a tid in our
 * address space) is known to nexus before its id is handed out, and a
 * resume_thread() issued straight away is kept; for a child process
 * (load_image) its team is pre-created instead. Threads nexus never saw this
 * way are registered on first contact (their own first call, or being
 * waited on, resumed or sent data). Returns the tid, or a negative status. */
#define NEXUS_THREAD_REGISTER		_IO (NEXUS_MAGIC, 2)

#define NEXUS_PORT_CREATE        _IOWR(NEXUS_MAGIC, 10, struct nexus_port_create)
#define NEXUS_PORT_CLOSE         _IOWR(NEXUS_MAGIC, 11, struct nexus_port_id)
#define NEXUS_PORT_DELETE        _IOWR(NEXUS_MAGIC, 30, struct nexus_port_id)
#define NEXUS_PORT_READ          _IOWR(NEXUS_MAGIC, 31, struct nexus_port_read)
#define NEXUS_PORT_WRITE         _IOWR(NEXUS_MAGIC, 32, struct nexus_port_write)
#define NEXUS_PORT_INFO          _IOWR(NEXUS_MAGIC, 33, struct nexus_port_get_info)
#define NEXUS_PORT_MESSAGE_INFO  _IOWR(NEXUS_MAGIC, 34, struct nexus_port_get_message_info)
#define NEXUS_SET_PORT_OWNER     _IOWR(NEXUS_MAGIC, 35, struct nexus_port_set_owner)
#define NEXUS_PORT_WRITE_CAPS    _IOWR(NEXUS_MAGIC, 36, struct nexus_port_write_caps)
#define NEXUS_PORT_READ_CAPS     _IOWR(NEXUS_MAGIC, 37, struct nexus_port_read_caps)
#define NEXUS_PORT_TO_FD         _IOWR(NEXUS_MAGIC, 38, struct nexus_port_to_fd)
#define NEXUS_PORT_WRITE_FDS     _IOWR(NEXUS_MAGIC, 39, struct nexus_port_write_fds)
#define NEXUS_PORT_READ_FDS      _IOWR(NEXUS_MAGIC, 40, struct nexus_port_read_fds)
#define NEXUS_PORT_FIND          _IOWR(NEXUS_MAGIC, 12, struct nexus_port_find_req)
#define NEXUS_GET_NEXT_PORT_FOR_TEAM	_IOWR(NEXUS_MAGIC, 13, struct nexus_get_next_port)
/* Port namespaces form a tree. NEXUS_NS_CREATE mints a keyed namespace as
 * a child of the caller's own (the parent is never taken from userspace;
 * at most 8 deep, per-uid and per-parent quota, B_NS_QUOTA when hit);
 * NEXUS_NS_JOIN moves the calling team into its own namespace or a direct
 * child it holds the key for; both always work. A team sees only the
 * ports of its own namespace, plus ports of an ancestor flagged with
 * NEXUS_PORT_SET_VISIBLE for that many edges (elevation still applies).
 * An older client that never flags a port and joins from the root sees the
 * flat behaviour it had before. A new team inherits
 * its parent's namespace when that is a keyed one, and a team in a keyed
 * namespace resolves port ids only inside it. With the ns_enforce module
 * parameter set, every team otherwise starts in its uid namespace and
 * also resolves ids only inside its own namespace. NEXUS_NS_TEAM_INFO
 * reports a team's kernel-stamped uid, gid, namespace and elevation (id 0
 * is the caller); the key is never exposed. */
#define NEXUS_NS_CREATE        _IOWR(NEXUS_MAGIC, 55, struct nexus_ns_create)
#define NEXUS_NS_JOIN          _IOW (NEXUS_MAGIC, 56, struct nexus_ns_join)
#define NEXUS_NS_TEAM_INFO     _IOWR(NEXUS_MAGIC, 57, struct nexus_ns_team_info)
/* As NS_TEAM_INFO, plus the parent namespace and the nesting depth. */
#define NEXUS_NS_TEAM_INFO2    _IOWR(NEXUS_MAGIC, 58, struct nexus_ns_team_info2)
/* Let descendant namespaces up to `depth` edges below the port's own see
 * it (0 = own namespace only). Only the port's owning team may set it. */
#define NEXUS_PORT_SET_VISIBLE _IOWR(NEXUS_MAGIC, 59, struct nexus_port_set_visible)


#define NEXUS_VREF_MAGIC	'V'

struct nexus_vref_create {
	int			fd;
	/* out */
	vref_id		id;
	vref_key	key;
};

struct nexus_vref_op {
	vref_id		id;
	vref_key	key;
};


/* requested_mode: identity-only open (O_PATH), allowed on gone nodes. */
#define NEXUS_VREF_OPEN_PATH	0x80000000u


struct nexus_vref_open {
	vref_id		id;
	vref_key	key;
	uint32_t	requested_mode;
	/* out */
	int			fd_out;
};

#define NEXUS_VREF_CREATE	_IOWR(NEXUS_VREF_MAGIC, 6, struct nexus_vref_create)
#define NEXUS_VREF_ACQUIRE	_IOWR(NEXUS_VREF_MAGIC, 7, struct nexus_vref_op)
#define NEXUS_VREF_RELEASE	_IOWR(NEXUS_VREF_MAGIC, 8, struct nexus_vref_op)
#define NEXUS_VREF_OPEN		_IOWR(NEXUS_VREF_MAGIC, 9, struct nexus_vref_open)

struct nexus_vref_revoke {
	uint64_t	path;	/* user pointer to the mount point */
};

#define NEXUS_VREF_REVOKE_MOUNT	_IOW(NEXUS_VREF_MAGIC, 10, struct nexus_vref_revoke)

#ifdef __KERNEL__
typedef void (*nexus_team_notify_fn)(pid_t team);
int  nexus_register_team_exit(nexus_team_notify_fn fn);
void nexus_unregister_team_exit(nexus_team_notify_fn fn);
#endif

#define NEXUS_VOLUME_MAGIC 'F'

#define NEXUS_QUERY_VOLUME_FLAGS _IOWR(NEXUS_VOLUME_MAGIC, 3, struct nexus_query_volume_flags)

#define NEXUS_ATTR_DIR_OPEN  _IOWR('F', 10, struct nexus_attr_dir_open)
#define NEXUS_ATTR_READ      _IOWR('F', 11, struct nexus_attr_io)
#define NEXUS_ATTR_WRITE     _IOWR('F', 12, struct nexus_attr_io)
#define NEXUS_ATTR_STAT      _IOWR('F', 13, struct nexus_attr_stat)
#define NEXUS_ATTR_REMOVE    _IOW ('F', 14, struct nexus_attr_remove)
#define NEXUS_ATTR_RENAME    _IOW ('F', 15, struct nexus_attr_rename)

#define NEXUS_AREA_MAGIC 'A'

#define NEXUS_AREA_CREATE			_IOWR(NEXUS_AREA_MAGIC, 1, struct nexus_area_create)
#define NEXUS_AREA_CLONE			_IOWR(NEXUS_AREA_MAGIC, 2, struct nexus_area_clone)
#define NEXUS_AREA_DELETE			_IOWR(NEXUS_AREA_MAGIC, 3, struct nexus_area_delete)
#define NEXUS_AREA_FIND				_IOWR(NEXUS_AREA_MAGIC, 4, struct nexus_area_find)
#define NEXUS_AREA_GET_INFO			_IOWR(NEXUS_AREA_MAGIC, 5, struct nexus_area_get_info)
#define NEXUS_AREA_SET_PROTECTION	_IOWR(NEXUS_AREA_MAGIC, 7, struct nexus_area_set_protection)
#define NEXUS_AREA_TRANSFER			_IOWR(NEXUS_AREA_MAGIC, 8, struct nexus_area_transfer)
/* As NEXUS_PORT_SET_VISIBLE, for an area; only the owning team may set it. */
#define NEXUS_AREA_SET_VISIBLE		_IOWR(NEXUS_AREA_MAGIC, 9, struct nexus_area_set_visible)

/* Thread */

struct nexus_thread_spawn {
	const char*				name;
};

struct nexus_thread_set_name_req {
	const char*	name;
	size_t		size;
};

struct nexus_thread_rw {
	int32_t		sender;
	int32_t		receiver;
	void*		buffer;
	ssize_t		size;
	uint32_t	flags;
	int64_t		timeout;
	int32_t		return_code;
	int32_t		ret;
};

struct nexus_thread_waitfor_req {
	int32_t		receiver;
	uint32_t	flags;
	int64_t		timeout;
	int32_t		return_code;
	int32_t		ret;
};

/* Port */

struct nexus_port_create {
	const char*		name;
	size_t			size;
	int32_t			capacity;
	/* out */
	int32_t			id;
	int32_t			ret;
};

struct nexus_port_id {
	int32_t			id;
	/* out */
	int32_t			ret;
};

struct nexus_port_read {
	int32_t			id;
	int32_t*		code;
	void*			buffer;
	size_t			size;
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	int32_t			ret;
};

struct nexus_port_write {
	int32_t			id;
	int32_t*		code;
	const void*		buffer;
	size_t			size;
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	int32_t			ret;
};

/* Messages may carry real file descriptors: duplicated at write, installed
 * (O_CLOEXEC) in the reader at read. On B_BUFFER_OVERFLOW the message stays
 * queued and fd_count holds the number it carries. */
struct nexus_port_write_fds {
	int32_t			id;
	int32_t*		code;
	const void*		buffer;
	size_t			size;
	const int32_t*	fds;
	size_t			fd_count;
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	int32_t			ret;
};

struct nexus_port_read_fds {
	int32_t			id;
	int32_t*		code;
	void*			buffer;
	size_t			size;
	int32_t*		fds;
	size_t			fd_count;
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	int32_t			ret;
};

/* Cap-bearing port I/O. kind = 1 (VREF) is the only kind defined.
 * buffer_offset is purely receiver-side bookkeeping; the kernel does not
 * interpret the message bytes. */
#define NEXUS_PORT_CAP_VREF 1

struct nexus_port_cap_in {
	uint32_t		kind;
	int32_t			vref_id;
	uint32_t		buffer_offset;
	uint32_t		_pad;
};

struct nexus_port_cap_out {
	uint32_t		kind;
	int32_t			vref_id;
	uint32_t		buffer_offset;
	uint32_t		_pad;
	uint64_t		key;	/* freshly minted slot in receiver team */
};

struct nexus_port_write_caps {
	int32_t			id;
	int32_t*		code;
	const void*		buffer;
	size_t			size;
	const struct nexus_port_cap_in*	caps;
	size_t			caps_count;
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	int32_t			ret;
};

struct nexus_ns_create {
	/* out: kernel-minted session token, unforgeable */
	uint32_t		id;
	/* out: the caller's namespace at creation. Both extra fields sit in
	 * former padding, so size and offsets are unchanged; the kernel never
	 * reads them. */
	uint32_t		parent;
	uint64_t		key;
	int32_t			ret;
	/* out: reserved, 0 */
	uint32_t		flags;
};

struct nexus_ns_join {
	uint32_t		id;
	uint64_t		key;
	/* out */
	int32_t			ret;
};

struct nexus_ns_team_info {
	/* in */
	int32_t			id;
	/* out: kernel-stamped, never the key */
	uint32_t		uid;
	uint32_t		gid;
	uint32_t		ns_id;
	int32_t			elevated;
	int32_t			ret;
};

struct nexus_ns_team_info2 {
	/* in */
	int32_t			id;
	/* out: kernel-stamped, never the key */
	uint32_t		uid;
	uint32_t		gid;
	uint32_t		ns_id;
	int32_t			elevated;
	uint32_t		parent_ns;
	uint32_t		depth;
	int32_t			ret;
	uint64_t		serial;
};

struct nexus_port_set_visible {
	int32_t			id;
	uint32_t		depth;
	/* out */
	int32_t			ret;
};

struct nexus_port_read_caps {
	int32_t			id;
	int32_t*		code;
	void*			buffer;
	size_t			size;		/* in: capacity; out: actual */
	struct nexus_port_cap_out*	caps;
	size_t			caps_count;	/* in: capacity; out: actual */
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	int32_t			ret;
	uint32_t		sender_uid;	/* out: kernel-populated writer uid */
	uint32_t		sender_gid;
	int32_t			sender_team;
	uint64_t		sender_serial;
};

struct nexus_port_get_info {
	int32_t			id;
	/* out */
	struct nexus_port_info* info;
	int32_t			ret;
};

struct nexus_port_get_message_info {
	int32_t			id;
	size_t			size;
	uint32_t		flags;
	int64_t			timeout;
	/* out */
	struct nexus_port_message_info* info;
	int32_t			ret;
};

struct nexus_port_set_owner {
	int32_t			id;
	int32_t			team;
	/* out */
	int32_t			ret;
};

struct nexus_port_to_fd {
	int32_t			id;
	/* out */
	int32_t			fd;
	int32_t			ret;
};

struct nexus_port_find_req {
	const char*		name;
	size_t			size;
	/* out */
	int32_t			id;
	int32_t			ret;
};

struct nexus_port_message_info {
	size_t		size;
	uid_t		sender;
	gid_t		sender_group;
	pid_t		sender_team;
	uint64_t	sender_serial;
};

struct nexus_port_info {
	int32_t		port;

	int32_t		team;
	char		name[B_OS_NAME_LENGTH];
	int32_t		capacity;
	int32_t		queue_count;
	int32_t		total_count;
};

struct nexus_get_next_port {
	pid_t					team;
	int32_t					cookie;
	/* out */
	struct nexus_port_info	info;
	int32_t					ret;
};


/* Areas */


#define NEXUS_AREA_DEFAULT	0
#define NEXUS_AREA_GBM		1

struct nexus_area_create {
	int         fd;
	char        name[B_OS_NAME_LENGTH];
	uint64_t    size;
	uint32_t    lock;
	uint32_t    protection;
	uint32_t    kind;
	/* out */
	area_id     area;
	int32_t     ret;
};

struct nexus_area_set_visible {
	area_id     area;
	uint32_t    depth;
	/* out */
	int32_t     ret;
};

struct nexus_area_clone {
	area_id     source;
	char        name[B_OS_NAME_LENGTH];
	uint32_t    protection;
	/* out */
	area_id     area;
	int         fd;
	uint64_t    size;
	int32_t     ret;
};

struct nexus_area_delete {
	area_id     area;
	/* out */
	int32_t     ret;
};

struct nexus_area_find {
	char        name[B_OS_NAME_LENGTH];
	/* out */
	area_id     area;
	uint64_t    size;
	int32_t     ret;
};

struct nexus_area_get_info {
	area_id     area;
	/* out */
	char        name[B_OS_NAME_LENGTH];
	uint64_t    size;
	uint32_t    lock;
	uint32_t    protection;
	int32_t     team;
	int32_t     ret;
};

struct nexus_area_set_protection {
	area_id     area;
	uint32_t    protection;
	/* out */
	int32_t     ret;
};

struct nexus_area_transfer {
	area_id     area;
	int32_t     target;
	/* out */
	area_id     new_area;
	int         fd;
	int32_t     ret;
};



/* Volume flags query */


struct nexus_query_volume_flags {
	int32_t    target_fd;
	uint32_t   flags;
};


/* Attribute ioctl structs */


struct nexus_attr_dir_open {
	int32_t   target_fd;
	uint32_t  flags;
};

struct nexus_attr_io {
	int32_t   target_fd;
	char      name[256];
	uint32_t  type;
	int64_t   pos;
	uint64_t  buf_addr;
	uint64_t  buf_len;
};

struct nexus_attr_stat {
	int32_t  target_fd;
	char     name[256];
	uint32_t type_out;
	uint64_t size_out;
};

struct nexus_attr_remove {
	int32_t target_fd;
	char  name[256];
};

struct nexus_attr_rename {
	int32_t from_fd;
	char  from_name[256];
	int32_t to_fd;
	char  to_name[256];
};

#define NEXUS_ATTR_NAME_MAX 245

#define NEXUS_QUERY_OPEN  _IOWR('F', 30, struct nexus_query_open)

struct nexus_query_open {
	int32_t  target_fd;
	uint32_t  predicate_len;
	uint64_t  predicate_addr;
	uint32_t  flags;
	int32_t  port;
	int32_t  token;
	/* Volume identity: 0 trusts the fd; otherwise it must match the
	 * superblock behind target_fd. */
	uint64_t  device;
};

#define NEXUS_INDEX_DIR_OPEN  _IOWR('F', 20, struct nexus_index_dir_open)
#define NEXUS_INDEX_CREATE    _IOW ('F', 21, struct nexus_index_create)
#define NEXUS_INDEX_REMOVE    _IOW ('F', 22, struct nexus_index_remove)
#define NEXUS_INDEX_STAT      _IOWR('F', 23, struct nexus_index_stat)
#define NEXUS_INDEX_REBUILD   _IOW ('F', 24, struct nexus_index_rebuild)
#define NEXUS_INDEX_STAT2     _IOWR('F', 25, struct nexus_index_stat2)

/* Per-volume policy: flags can only disable what the filesystem offers. */
#define NEXUS_VOLUME_POLICY_QUERY_OFF	0x1
#define NEXUS_VOLUME_POLICY_INDEX_OFF	0x2

struct nexus_volume_policy {
	int32_t  target_fd;
	uint32_t flags;
};

#define NEXUS_VOLUME_SET_POLICY _IOW ('F', 26, struct nexus_volume_policy)
#define NEXUS_VOLUME_GET_POLICY _IOWR('F', 27, struct nexus_volume_policy)

/* nexus_index_stat2.state */
#define NEXUS_INDEX_UPTODATE	0
#define NEXUS_INDEX_DIRTY	1
#define NEXUS_INDEX_REBUILDING	2

struct nexus_index_dir_open {
	int32_t target_fd;
};

struct nexus_index_create {
	int32_t target_fd;
	char  name[256];
	uint32_t type;
	uint32_t flags;
};

struct nexus_index_remove {
	int32_t target_fd;
	char  name[256];
};

struct nexus_index_stat {
	int32_t target_fd;
	char  name[256];
	uint32_t type;
	uint32_t flags;
	uint64_t size;
	int64_t  modification_time;
	int64_t  creation_time;
	uint32_t uid;
	uint32_t gid;
};

/* An empty name rebuilds every index of the volume. */
struct nexus_index_rebuild {
	int32_t target_fd;
	char  name[256];
};

/* NEXUS_INDEX_STAT with the store figures. The ioctl number encodes the
 * size, so the original struct and its number stay as they were. */
struct nexus_index_stat2 {
	struct nexus_index_stat	base;
	uint64_t entries;	/* distinct keys in the folded store */
	uint64_t store_bytes;	/* .data plus .jnl */
	uint32_t state;		/* NEXUS_INDEX_UPTODATE, _DIRTY, _REBUILDING */
	uint32_t reserved;
};


/* Team references: keyed strong refs on a team, released automatically
 * when the holder team exits. A count of zero with a registered zero
 * watch notifies the target so a refcounted host can exit. */

#define NEXUS_TEAM_CREATE   _IOWR(NEXUS_MAGIC, 50, struct nexus_team_ref_create)
#define NEXUS_TEAM_ACQUIRE  _IOWR(NEXUS_MAGIC, 51, struct nexus_team_ref_op)
#define NEXUS_TEAM_RELEASE  _IOW (NEXUS_MAGIC, 52, struct nexus_team_ref_op)
#define NEXUS_TEAM_WATCH    _IOWR(NEXUS_MAGIC, 53, struct nexus_team_ref_watch)
#define NEXUS_TEAM_COUNT    _IOWR(NEXUS_MAGIC, 54, struct nexus_team_ref_count)

struct nexus_team_ref_create {
	int32_t		team;	/* in: target team, 0 for the caller's own */
	/* out */
	int32_t		ret;
};

struct nexus_team_ref_op {
	int32_t		team;
	uint64_t	key;
	/* out */
	int32_t		ret;
};

#define NEXUS_TEAM_REF_WATCH_DIED	0x1
#define NEXUS_TEAM_REF_WATCH_ZERO	0x2

struct nexus_team_ref_watch {
	int32_t		team;
	int32_t		port;
	uint32_t	token;
	uint32_t	events;	/* NEXUS_TEAM_REF_WATCH_*; 0 removes */
	/* out */
	int32_t		ret;
};

struct nexus_team_ref_count {
	int32_t		team;
	/* out */
	int32_t		count;
	int32_t		ret;
};

/* Port code and kmsg what values of the kernel-built team-ref messages.
 * Fields: "team" int32, "reason" int32 on death, "count" int32 on zero. */
#define B_TEAM_REF_MESSAGE		0x4254524d
#define B_TEAM_REF_DIED			0x42545244
#define B_TEAM_REF_UNREFERENCED	0x42545255


/* User facing API */


#ifndef __KERNEL__

inline int32_t nexus_io(int nexus, unsigned long request, void* msg)
{
	int ret = ioctl(nexus, request, msg);
	if (ret == -1)
		return -errno;

	return ret;
};


#endif


#endif // __VOS_NEXUS
