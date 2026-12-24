// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 */

#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include "errors.h"
#include "kmsg.h"
#include "nexus.h"
#include "nexus_private.h"
#include "team_ref.h"

#define TEAM_REF_MAX_SLOTS	65536
#define TEAM_REF_MAX_WATCHES	4096

struct team_ref_slot {
	struct list_head	node;
	uint64_t		key;
	pid_t			holder;
};

struct team_ref_watch {
	struct list_head	node;
	pid_t			watcher;
	int32_t			port;
	uint32_t		token;
	uint32_t		events;
};

struct nexus_team_ref {
	struct hlist_node	node;
	team_id			team;

	int32_t			count;
	struct list_head	slots;
	struct list_head	watches;
	struct mutex		lock;
};

struct team_ref_notice {
	struct list_head	node;
	int32_t			port;
	uint32_t		token;
	uint32_t		what;
	team_id			team;
	int32_t			count;
};

static DEFINE_HASHTABLE(team_ref_map, 6);
static DEFINE_MUTEX(team_ref_map_lock);

static LIST_HEAD(team_ref_pending);
static DEFINE_SPINLOCK(team_ref_pending_lock);
static void team_ref_deliver_work(struct work_struct* work);
static DECLARE_WORK(team_ref_deliver, team_ref_deliver_work);


static struct nexus_team_ref*
team_ref_find_locked(team_id team)
{
	struct nexus_team_ref* entry;

	hash_for_each_possible(team_ref_map, entry, node, team) {
		if (entry->team == team)
			return entry;
	}
	return NULL;
}


static struct nexus_team_ref*
team_ref_get_or_create_locked(team_id team)
{
	struct nexus_team_ref* entry = team_ref_find_locked(team);

	if (entry != NULL)
		return entry;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (entry == NULL)
		return NULL;

	entry->team = team;
	entry->count = 0;
	INIT_LIST_HEAD(&entry->slots);
	INIT_LIST_HEAD(&entry->watches);
	mutex_init(&entry->lock);
	hash_add(team_ref_map, &entry->node, team);
	return entry;
}


static void
team_ref_destroy_locked(struct nexus_team_ref* entry)
{
	struct team_ref_slot* slot,* slotTmp;
	struct team_ref_watch* watch,* watchTmp;

	hash_del(&entry->node);

	list_for_each_entry_safe(slot, slotTmp, &entry->slots, node) {
		list_del(&slot->node);
		kfree(slot);
	}

	list_for_each_entry_safe(watch, watchTmp, &entry->watches, node) {
		list_del(&watch->node);
		kfree(watch);
	}

	kfree(entry);
}


static uint64_t
team_ref_mint_key(void)
{
	uint64_t key;

	do {
		key = get_random_u64();
	} while (key == 0);

	return key;
}


static void
team_ref_queue_notice(int32_t port, uint32_t token, uint32_t what,
	team_id team, int32_t count)
{
	struct team_ref_notice* notice;

	if (port < 0)
		return;

	notice = kmalloc(sizeof(*notice), GFP_KERNEL);
	if (notice == NULL)
		return;

	notice->port = port;
	notice->token = token;
	notice->what = what;
	notice->team = team;
	notice->count = count;

	spin_lock(&team_ref_pending_lock);
	list_add_tail(&notice->node, &team_ref_pending);
	spin_unlock(&team_ref_pending_lock);
	queue_work(nexus_wq, &team_ref_deliver);
}


static void
team_ref_notify_zero_locked(struct nexus_team_ref* entry)
{
	struct team_ref_watch* watch;

	list_for_each_entry(watch, &entry->watches, node) {
		if (watch->events & NEXUS_TEAM_REF_WATCH_ZERO)
			team_ref_queue_notice(watch->port, watch->token,
				B_TEAM_REF_UNREFERENCED, entry->team, 0);
	}
}


/* Drops count to zero transition; caller holds entry->lock. */
static void
team_ref_drop_count_locked(struct nexus_team_ref* entry)
{
	entry->count--;
	if (entry->count == 0)
		team_ref_notify_zero_locked(entry);
}


static int
team_ref_add_slot_locked(struct nexus_team_ref* entry, pid_t holder,
	uint64_t* outKey)
{
	struct team_ref_slot* slot;

	if (entry->count >= TEAM_REF_MAX_SLOTS)
		return -EMFILE;

	slot = kzalloc(sizeof(*slot), GFP_KERNEL_ACCOUNT);
	if (slot == NULL)
		return -ENOMEM;

	slot->key = team_ref_mint_key();
	slot->holder = holder;

	list_add(&slot->node, &entry->slots);
	entry->count++;

	*outKey = slot->key;
	return B_OK;
}


static int
team_ref_alive(team_id team)
{
	struct nexus_team *t = nexus_find_team(team);

	if (t == NULL)
		return 0;
	nexus_team_put(t);
	return 1;
}


long
nexus_team_ref_ioctl(unsigned int cmd, unsigned long arg)
{
	long ret = 0;

	switch (cmd) {
		case NEXUS_TEAM_CREATE:
		{
			struct nexus_team_ref_create k;
			struct nexus_team_ref* entry;

			if (copy_from_user(&k, (void*)arg, sizeof(k)))
				return -EFAULT;

			if (k.team == 0)
				k.team = current->tgid;
			else if (!team_ref_alive(k.team))
				return -ESRCH;

			mutex_lock(&team_ref_map_lock);
			entry = team_ref_get_or_create_locked(k.team);
			mutex_unlock(&team_ref_map_lock);

			k.ret = entry != NULL ? B_OK : -ENOMEM;
			if (copy_to_user((void*)arg, &k, sizeof(k)))
				return -EFAULT;
			ret = k.ret;
			break;
		}

		case NEXUS_TEAM_ACQUIRE:
		{
			struct nexus_team_ref_op k;
			struct nexus_team_ref* entry;
			uint64_t key = 0;
			int err;

			if (copy_from_user(&k, (void*)arg, sizeof(k)))
				return -EFAULT;

			if (k.team <= 0 || !team_ref_alive(k.team))
				return -ESRCH;

			mutex_lock(&team_ref_map_lock);
			entry = team_ref_get_or_create_locked(k.team);
			if (entry != NULL) {
				mutex_lock(&entry->lock);
				err = team_ref_add_slot_locked(entry,
					current->tgid, &key);
				mutex_unlock(&entry->lock);
			} else
				err = -ENOMEM;
			mutex_unlock(&team_ref_map_lock);

			if (err != B_OK)
				return err;

			k.key = key;
			k.ret = B_OK;
			if (copy_to_user((void*)arg, &k, sizeof(k)))
				return -EFAULT;
			ret = 0;
			break;
		}

		case NEXUS_TEAM_RELEASE:
		{
			struct nexus_team_ref_op k;
			struct nexus_team_ref* entry;
			struct team_ref_slot* slot,* tmp;
			int err = -EINVAL;

			if (copy_from_user(&k, (void*)arg, sizeof(k)))
				return -EFAULT;

			mutex_lock(&team_ref_map_lock);
			entry = team_ref_find_locked(k.team);
			if (entry != NULL) {
				mutex_lock(&entry->lock);
				list_for_each_entry_safe(slot, tmp,
					&entry->slots, node) {
					if (slot->key != k.key
						|| slot->holder != current->tgid)
						continue;
					list_del(&slot->node);
					kfree(slot);
					team_ref_drop_count_locked(entry);
					err = B_OK;
					break;
				}
				mutex_unlock(&entry->lock);
			}
			mutex_unlock(&team_ref_map_lock);

			k.ret = err;
			if (copy_to_user((void*)arg, &k, sizeof(k)))
				return -EFAULT;
			ret = err;
			break;
		}

		case NEXUS_TEAM_WATCH:
		{
			struct nexus_team_ref_watch k;
			struct nexus_team_ref* entry;
			struct team_ref_watch* watch,* tmp;
			bool removed = false;
			bool added = false;

			if (copy_from_user(&k, (void*)arg, sizeof(k)))
				return -EFAULT;

			if (k.team <= 0 || !team_ref_alive(k.team))
				return -ESRCH;

			if (nexus_port_team_of(k.port) != current->tgid)
				return -EINVAL;

			mutex_lock(&team_ref_map_lock);
			entry = team_ref_get_or_create_locked(k.team);
			if (entry != NULL) {
				mutex_lock(&entry->lock);
				if (k.events == 0) {
					list_for_each_entry_safe(watch, tmp,
						&entry->watches, node) {
						if (watch->watcher
								!= current->tgid
							|| watch->port != k.port
							|| watch->token != k.token)
							continue;
						list_del(&watch->node);
						kfree(watch);
						removed = true;
					}
				} else {
					int watchCount = 0;

					watch = NULL;
					list_for_each_entry(tmp, &entry->watches,
							node) {
						watchCount++;
						if (tmp->watcher == current->tgid
							&& tmp->port == k.port
							&& tmp->token == k.token) {
							tmp->events = k.events;
							added = true;
							break;
						}
					}
					if (!added && watchCount < TEAM_REF_MAX_WATCHES)
						watch = kzalloc(sizeof(*watch),
							GFP_KERNEL_ACCOUNT);
					if (watch != NULL) {
						watch->watcher = current->tgid;
						watch->port = k.port;
						watch->token = k.token;
						watch->events = k.events;
						list_add(&watch->node,
							&entry->watches);
						added = true;
					}
				}
				mutex_unlock(&entry->lock);
			}
			mutex_unlock(&team_ref_map_lock);

			if (k.events == 0)
				k.ret = removed || entry == NULL
					? B_OK : -EINVAL;
			else
				k.ret = added ? B_OK : -ENOMEM;
			if (copy_to_user((void*)arg, &k, sizeof(k)))
				return -EFAULT;
			ret = k.ret;
			break;
		}

		case NEXUS_TEAM_COUNT:
		{
			struct nexus_team_ref_count k;
			struct nexus_team_ref* entry;

			if (copy_from_user(&k, (void*)arg, sizeof(k)))
				return -EFAULT;

			if (k.team <= 0)
				return -EINVAL;

			mutex_lock(&team_ref_map_lock);
			entry = team_ref_find_locked(k.team);
			if (entry != NULL) {
				mutex_lock(&entry->lock);
				k.count = entry->count;
				mutex_unlock(&entry->lock);
			} else
				k.count = 0;
			mutex_unlock(&team_ref_map_lock);

			k.ret = B_OK;
			if (copy_to_user((void*)arg, &k, sizeof(k)))
				return -EFAULT;
			ret = 0;
			break;
		}

		default:
			ret = -ENOTTY;
			break;
	}

	return ret;
}


/* Called from nexus_team_destroy. Slots and watches of the dying team go
 * away here so a crashed holder can never leak references; kmsgs are
 * delivered from a work item so no port lock is taken from the exit
 * path. */
void
nexus_team_ref_team_exit(pid_t team)
{
	struct nexus_team_ref* entry;
	struct hlist_node* tmp;
	int bkt;

	mutex_lock(&team_ref_map_lock);

	hash_for_each_safe(team_ref_map, bkt, tmp, entry, node) {
		struct team_ref_slot* slot,* slotTmp;
		struct team_ref_watch* watch,* watchTmp;
		bool died = entry->team == team;

		mutex_lock(&entry->lock);

		list_for_each_entry_safe(slot, slotTmp, &entry->slots, node) {
			if (slot->holder != team)
				continue;
			list_del(&slot->node);
			kfree(slot);
			team_ref_drop_count_locked(entry);
		}

		list_for_each_entry_safe(watch, watchTmp, &entry->watches, node) {
			if (watch->watcher != team || died)
				continue;
			list_del(&watch->node);
			kfree(watch);
		}

		if (died) {
			list_for_each_entry_safe(watch, watchTmp,
				&entry->watches, node) {
				if (watch->events & NEXUS_TEAM_REF_WATCH_DIED)
					team_ref_queue_notice(watch->port,
						watch->token, B_TEAM_REF_DIED,
						entry->team, entry->count);
				list_del(&watch->node);
				kfree(watch);
			}
			hash_del(&entry->node);
			mutex_unlock(&entry->lock);

			list_for_each_entry_safe(slot, slotTmp,
				&entry->slots, node) {
				list_del(&slot->node);
				kfree(slot);
			}
			kfree(entry);
			continue;
		}

		mutex_unlock(&entry->lock);
	}

	mutex_unlock(&team_ref_map_lock);
}


static void
team_ref_deliver_work(struct work_struct* work)
{
	struct team_ref_notice* notice,* tmp;
	LIST_HEAD(notices);

	spin_lock(&team_ref_pending_lock);
	list_splice_init(&team_ref_pending, &notices);
	spin_unlock(&team_ref_pending_lock);

	list_for_each_entry_safe(notice, tmp, &notices, node) {
		char buf[KMSG_BUFFER_SIZE];
		struct kmsg_builder msg;

		kmsg_init(&msg, buf, sizeof(buf), notice->what);
		kmsg_add_int32(&msg, "team", notice->team);
		if (notice->what == B_TEAM_REF_DIED)
			kmsg_add_int32(&msg, "reason", 0);
		else
			kmsg_add_int32(&msg, "count", notice->count);
		kmsg_finalize(&msg, notice->port, notice->token);

		nexus_write_port(notice->port, B_TEAM_REF_MESSAGE,
			msg.buffer, msg.size);

		list_del(&notice->node);
		kfree(notice);
	}
}


void
nexus_team_ref_exit(void)
{
	struct nexus_team_ref* entry;
	struct hlist_node* tmp;
	int bkt;

	flush_work(&team_ref_deliver);

	mutex_lock(&team_ref_map_lock);
	hash_for_each_safe(team_ref_map, bkt, tmp, entry, node)
		team_ref_destroy_locked(entry);
	mutex_unlock(&team_ref_map_lock);
}
