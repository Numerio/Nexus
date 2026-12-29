// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2022-2026 Dario Casalinuovo
 */

#ifndef __VOS_NEXUS_PRIVATE
#define __VOS_NEXUS_PRIVATE

#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/path.h>
#include <linux/sched.h>


#define B_INFINITE_TIMEOUT	(9223372036854775807LL)
// NOTE: not sure if we want that stuff to be configurable
// just in case better to leave a note here.

enum {
	B_TIMEOUT						= 0x8,
	B_RELATIVE_TIMEOUT				= 0x8,
	B_ABSOLUTE_TIMEOUT				= 0x10,
};

enum {
	B_RELEASE_ALL					= 0x08,
	B_RELEASE_IF_WAITING_ONLY		= 0x10
};

#define B_CAN_INTERRUPT        0x01
#define B_KILL_CAN_INTERRUPT   0x20
#define B_DO_NOT_RESCHEDULE    0x02

/* Parks that must end only with resume_thread() or a kill sleep
 * interruptibly, so both the suspend freezer and the cgroup v2 freezer can
 * stop them, and restart the ioctl after any signal (re-entry is safe). */
#define NEXUS_WAIT_PARK	(TASK_INTERRUPTIBLE)

#define B_NAME_NOT_FOUND (-2147483647 - 1 + 9)

#define B_READ_AREA			0x001
#define B_WRITE_AREA		0x002
#define B_EXECUTE_AREA		0x004
#define B_STACK_AREA		0x008
#define B_CLONEABLE_AREA	0x100


/*
 * Locking
 *
 * Order, outermost first. A lock may only be taken while holding locks
 * listed above it, never the reverse:
 *
 *   1. nexus_main_lock   team lifecycle only: open/release, first-contact
 *                        thread resolution, pre-created child teams, exit
 *                        hash teardown. Protects team->open_count.
 *   2. team->lock        the team's thread and port rb-trees, every
 *                        thread record in them, team->main_thread and
 *                        team->dead. When two are needed they are taken in
 *                        ascending team id (nexus_lock_two_teams()).
 *   3. port->lock        queue, counts, is_open, deleted, and the port's
 *                        team membership. Membership changes also need the
 *                        owning team lock(s).
 *   4. table spinlocks   leaves, never nested and never held across
 *                        anything else: port id table, team table, thread
 *                        index. The exit hash lock is a raw_spinlock_t
 *                        taken from the sched_process_exit probe and from
 *                        nothing that sleeps.
 *
 * Nothing sleeps under a spinlock. Every wait drops its object lock,
 * sleeps on a kref-held object, then retakes the lock and revalidates the
 * object (deleted, closed, exited, retired) before touching it.
 * The exit probe takes only the raw exit hash lock.
 */

struct nexus_thread;

#define NEXUS_TEAM_CONTACTS	16

struct nexus_team {
	struct hlist_node		node;
	team_id					id;
	/* Unique for the boot, unlike id, which the pid space reuses. */
	u64						serial;
	/* open_count: /dev/nexus fds, guarded by nexus_main_lock.
	 * ref_count: lifetime ref, table lookups and thread records; the
	 * object is freed when it hits zero. */
	int						open_count;
	struct kref				ref_count;

	/* See the lock order above. Never taken in atomic context; waits
	 * drop it before sleeping. */
	struct mutex			lock;
	/* Set under lock once teardown started: nothing new may be linked. */
	bool					dead;

	struct rb_root			threads;
	struct rb_root			ports;
	/* Ports in the tree, guarded by lock. */
	int						nports;

	/* Namespace the team's port ids resolve in (port_ns.h); 0 while
	 * enforcement is off. Kernel-stamped cred of the registering
	 * process; uid 0 teams are elevated and their ports inherit it. */
	uint32_t				ns_id;
	uint32_t				uid;
	uint32_t				gid;
	bool					elevated;

	/* The creating team's namespace and elevation, captured when the
	 * team record is made (fork pre-creation) and used at first open, so
	 * a parent that exits or moves in between changes nothing. Guarded
	 * by nexus_main_lock. */
	uint32_t				fork_ns;
	/* Created a keyed namespace it holds until exit. */
	bool					ns_created;
	/* Teams that wrote to this team's ports: their ports stay reachable
	 * for replies across namespaces. A small ring, oldest overwritten. */
	spinlock_t				contact_lock;
	u64						contacts[NEXUS_TEAM_CONTACTS];
	unsigned int			contact_next;
	bool					fork_elevated;
	bool					fork_has_parent;

	struct nexus_thread*	main_thread;
};

struct nexus_thread {
	struct rb_node			node;
	struct kref				ref_count;
	struct rcu_head			rcu;
	struct callback_head	exit_work;

	thread_id				id;

	/* Fixed at creation, valid until the record is freed: the record
	 * holds a ref on it. Lock this team to touch the record. */
	struct nexus_team*		home;

	/* Incarnation stamp from a global counter, so two records that shared a
	 * tid carry different generations. In [1, 2^31-1], never 0 or negative. */
	int32_t					generation;

	char					name[B_OS_NAME_LENGTH];

	bool					thread_resumed;
	/* Spawn/load_image child awaiting resume_thread(); stays false for
	 * running threads so CLONE_EXECUTED never parks them. */
	bool					spawn_pending;
	bool					has_thread_exited;
	bool					has_return_code;

	bool					exit_hook_installed;
	/* Pending-exit table link (guarded by the raw exit hash lock) and the
	 * pid it waits on; see nexus_thread_arm_exit_hook(). */
	struct hlist_node		exit_node;
	pid_t					exit_pid;


	wait_queue_head_t		thread_suspended;
	wait_queue_head_t		thread_exit;

	struct semaphore		sem_read;
	struct semaphore		sem_write;

	wait_queue_head_t		buffer_read;
	int						buffer_ready;

	void*					buffer;
	ssize_t					buffer_size;

	thread_id				sender;

	int32_t					return_code;
	int32_t					unblock_code;
	int32_t					exit_status;


	/* Membership: the team whose tree holds the record, NULL once
	 * retired. Changes under home->lock. */
	struct nexus_team*		team;
};


struct nexus_vref;

struct nexus_port_cap_kref {
	struct nexus_vref*		vref;
	uint32_t				buffer_offset;
};

struct nexus_buffer {
	struct list_head		node;

	int32_t					code;
	void*					buffer;
	size_t					size;

	uid_t					sender;
	gid_t					sender_group;
	team_id					sender_team;
	u64						sender_serial;

	struct nexus_port_cap_kref*	caps;
	int						cap_count;

	struct file**			files;
	int						file_count;
};

struct nexus_port {
	struct rb_node			node;
	struct kref				ref_count;
	struct rcu_head			rcu;

	port_id					id;
	char					name[B_OS_NAME_LENGTH];
	uint32_t				capacity;

	/* Namespace this port's id is visible in, and the creating team's
	 * elevation; both copied at creation. Id ops on an elevated port
	 * of a keyed session namespace are denied to non-elevated teams. */
	uint32_t				ns_id;
	bool					elevated;
	/* Descendant edges that may see this port (NEXUS_PORT_SET_VISIBLE),
	 * guarded by nexus_port_idr_lock. */
	uint32_t				svc_depth;

	bool					is_open;
	/* Unpublished by PORT_DELETE: waiters must give up. */
	bool					deleted;

	struct list_head		queue;
	wait_queue_head_t		buffer_read;
	wait_queue_head_t		buffer_write;
	int32_t					write_count;
	int32_t					read_count;
	/* Bytes and caps of the queued and reserved messages. */
	uint32_t				queued_bytes;
	uint32_t				queued_caps;
	int32_t					total_count;

	/* Guards queue, counts, is_open, deleted and team membership.
	 * Dropped around every wait. */
	struct mutex			lock;

	struct nexus_team*		team;
	/* Owner team id mirrored for atomic readers, -1 when unlinked.
	 * Written under team->lock and lock, read with READ_ONCE. */
	pid_t					team_id;
	/* Owner team's serial, 0 when unlinked; same locking as team_id. */
	u64						team_serial;
	/* May take the port back after lending it out. */
	pid_t					creator;
	/* Creator uid charged for this port; see nexus_port_charge(). */
	uint32_t				charged_uid;
	bool					charged;
};

struct nexus_area {
	area_id					id;

	char					name[B_OS_NAME_LENGTH];
	struct file				*file;
	size_t					size;
	int32_t					lock;
	int32_t		            protection;
	pid_t					team;
	uint32_t				kind;
	/* Namespace of the creating team; ids resolve inside it and in
	 * descendants up to svc_depth edges below. */
	uint32_t				ns_id;
	uint32_t				svc_depth;

	struct kref				ref_count;
	struct hlist_node		node;
};

typedef struct area_info {
	int32_t					area;
	char					name[B_OS_NAME_LENGTH];
	size_t					size;
	int32_t					lock;
	int32_t					protection;
	pid_t					team;
	size_t					ram_size;
	int32_t					copy_count;
	int32_t					in_count;
	int32_t					out_count;
	void*					address;
} area_info;

struct nexus_vref_slot {
	struct list_head		node;
	uint64_t				key;
	pid_t					owner_team;
	u64					owner_start;	/* group leader start_boottime: tgids recycle */
	fmode_t					allowed_mode;
	kuid_t					uid;	/* charged owner */
};

struct nexus_vref {
	struct hlist_node		node;
	struct kref				ref_count;

	int32_t					id;

	struct list_head		slots;
	struct mutex			slots_lock;

	/* Pinned (path_get): the overlay dentry survives d_move and copy-up, so
	 * path.dentry->d_inode is stable. The mount pin makes umount see -EBUSY
	 * until the owning team exits. */
	struct path				path;
	fmode_t					mode;	/* allowed backing mode */
};


/* Team-exit notification callbacks */


/* Returns a referenced team; pair with nexus_team_put(). */
struct nexus_team*		nexus_find_team(int32_t id);
void					nexus_team_put(struct nexus_team *team);
void					nexus_lock_two_teams(struct nexus_team *a, struct nexus_team *b);
void					nexus_unlock_two_teams(struct nexus_team *a, struct nexus_team *b);

/* Returns a referenced port; pair with nexus_port_put(). */
struct nexus_port*		nexus_port_lookup(port_id id);
void					nexus_port_put(struct nexus_port *port);
void					nexus_port_team_teardown(struct nexus_team *team);
long					nexus_port_find(struct nexus_team *team,
							unsigned long arg);
void					nexus_port_ns_attach_team(struct nexus_team *team,
							const struct cred *cred);
void					nexus_port_ns_detach_team(struct nexus_team *team);
void					nexus_port_ns_restamp_team(struct nexus_team *team,
							const struct cred *cred);
bool					nexus_port_ns_enforced(void);
uint32_t				nexus_team_ns_of_tgid(pid_t tgid);
bool					nexus_ns_object_visible(uint32_t team_ns,
							uint32_t obj_ns, uint32_t svc_depth);
long					nexus_ns_create(struct nexus_team *team, unsigned long arg);
long					nexus_ns_team_info2(struct nexus_team *caller,
							unsigned long arg);
long					nexus_port_set_visible(struct nexus_team *team,
							unsigned long arg);
long					nexus_ns_join(struct nexus_team *team, unsigned long arg);
long					nexus_ns_team_info(struct nexus_team *caller,
							unsigned long arg);
long					nexus_port_create(struct nexus_team* team, unsigned long arg);
long					nexus_get_next_port_for_team(unsigned long arg);
long					nexus_port_close(struct nexus_port* port);
void					nexus_port_destroy(struct kref* ref);
long					nexus_set_port_owner(struct nexus_port* port, pid_t target_team);
long					nexus_port_read(struct nexus_port* port, int32_t* code, void* buffer,
							size_t* size, uint32_t flags, int64_t timeout);
long					nexus_port_write(struct nexus_port* port, int32_t* msg_code,
							const void* buffer, size_t size, uint32_t flags, int64_t timeout);
status_t				nexus_write_port(uint32_t id, int32_t code, const void *buffer,
							size_t buffer_size);
status_t				nexus_write_port_with_caps(uint32_t id, int32_t code,
							const void* buffer, size_t size,
							const struct nexus_port_cap_in* caps, size_t cap_count);
long					nexus_port_info(struct nexus_port* port, struct nexus_port_info* info);
long					nexus_port_message_info(struct nexus_port* port,
							struct nexus_port_message_info* info, size_t size,
							uint32_t flags, int64_t timeout);
long					nexus_port_io_close(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_delete(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_read(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_write(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_info(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_message_info(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_set_owner(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_write_caps(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_read_caps(struct nexus_team *team, unsigned long arg);
long					nexus_port_io_to_fd(struct nexus_team *team, unsigned long arg);
long					nexus_port_dispatch(struct nexus_team *team, unsigned int cmd,
							unsigned long arg);
struct nexus_port*		nexus_port_watch_room(uint32_t id,
							struct wait_queue_entry *entry);
void					nexus_port_unwatch_room(struct nexus_port *port,
							struct wait_queue_entry *entry);
pid_t					nexus_port_team_of(uint32_t id);
pid_t					nexus_port_team_of_locked(uint32_t id);
uint64_t				nexus_core_dev(void);
int						nexus_port_proc_init(void);
void					nexus_port_proc_exit(void);

#endif
