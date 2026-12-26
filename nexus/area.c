// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026 Dario Casalinuovo
 */

#include <linux/cdev.h>
#include <linux/file.h>
#include <linux/hashtable.h>
#include <linux/dma-buf.h>
#include <linux/idr.h>
#include <linux/shmem_fs.h>
#include <linux/version.h>

#include "errors.h"
#include "nexus.h"
#include "nexus_private.h"
#include "port_ns.h"

#define DEV_NAME "nexus_area"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("DMA_BUF");
#else
MODULE_IMPORT_NS(DMA_BUF);
#endif

static int major = -1;
static struct cdev nexus_cdev;
static struct class *nexus_class = NULL;

static DEFINE_HASHTABLE(area_hashmap, 12);
static DEFINE_MUTEX(area_lock);
static DEFINE_IDA(area_ida);

#define NEXUS_AREA_SLOT_BITS	16
#define NEXUS_AREA_MAX_SLOTS	(1 << NEXUS_AREA_SLOT_BITS)
#define NEXUS_AREA_GEN_BITS	15
#define NEXUS_AREA_GEN_MASK	((1u << NEXUS_AREA_GEN_BITS) - 1)

static uint32_t nexus_area_slot_gen[NEXUS_AREA_MAX_SLOTS];

static int nexus_area_id_alloc(void)
{
	int slot, id;

	slot = ida_alloc_max(&area_ida, NEXUS_AREA_MAX_SLOTS - 1, GFP_KERNEL);
	if (slot < 0)
		return slot;

	if (slot == 0 && nexus_area_slot_gen[0] == 0)
		nexus_area_slot_gen[0] = 1;

	id = (int)((nexus_area_slot_gen[slot] << NEXUS_AREA_SLOT_BITS)
		| (uint32_t)slot);
	return id;
}

static void nexus_area_id_free(int id)
{
	int slot = id & (NEXUS_AREA_MAX_SLOTS - 1);

	nexus_area_slot_gen[slot] = (nexus_area_slot_gen[slot] + 1)
		& NEXUS_AREA_GEN_MASK;
	ida_free(&area_ida, slot);
}

static void nexus_area_destroy(struct kref *kref)
{
	struct nexus_area *area = container_of(kref, struct nexus_area, ref_count);

	pr_debug("nexus_area: destroy area %d '%s'\n", area->id, area->name);

	nexus_area_id_free(area->id);

	if (area->file)
		fput(area->file);

	kfree(area);
}

static struct nexus_area *find_area_by_id(area_id id)
{
	struct nexus_area *area;

	hash_for_each_possible(area_hashmap, area, node, id) {
		if (area->id == id)
			return area;
	}
	return NULL;
}

static struct nexus_area *find_area_by_name(const char *name, uint32_t ns)
{
	struct nexus_area *area;
	int bkt;

	hash_for_each(area_hashmap, bkt, area, node) {
		if (!nexus_ns_object_visible(ns, area->ns_id,
			area->svc_depth))
			continue;
		if (strncmp(area->name, name, B_OS_NAME_LENGTH) == 0)
			return area;
	}
	return NULL;
}


static bool nexus_area_file_valid(struct file *file, int fd, uint32_t kind,
	uint64_t size)
{
	struct dma_buf *buf;
	bool ok;

	switch (kind) {
	case NEXUS_AREA_DEFAULT:
		return shmem_mapping(file->f_mapping)
			&& (uint64_t)i_size_read(file_inode(file)) >= size;
	case NEXUS_AREA_GBM:
		buf = dma_buf_get(fd);
		if (IS_ERR(buf))
			return false;
		ok = buf->size >= size;
		dma_buf_put(buf);
		return ok;
	}
	return false;
}

static long nexus_area_create(struct nexus_area_create __user *arg)
{
	struct nexus_area_create create;
	struct nexus_area *area = NULL;
	struct file *file;
	int id;

	if (copy_from_user(&create, arg, sizeof(create)))
		return -EFAULT;

	file = fget(create.fd);
	if (!file)
		return -EBADF;

	if (!nexus_area_file_valid(file, create.fd, create.kind, create.size)) {
		fput(file);
		create.ret = B_BAD_VALUE;
		goto out_copy;
	}

	area = kzalloc(sizeof(*area), GFP_KERNEL);
	if (!area) {
		fput(file);
		create.ret = B_NO_MEMORY;
		goto out_copy;
	}

	/* Allocate the object and id before taking area_lock so the lock is
	 * not held across sleeping helpers. */
	id = nexus_area_id_alloc();
	if (id < 0) {
		fput(file);
		kfree(area);
		create.ret = B_NO_MEMORY;
		goto out_copy;
	}

	kref_init(&area->ref_count);
	area->id = id;
	strscpy(area->name, create.name, B_OS_NAME_LENGTH);
	area->file = file;
	area->size = create.size;
	area->lock = create.lock;
	area->protection = create.protection;
	area->kind = create.kind;
	area->team = current->tgid;
	area->ns_id = nexus_team_ns_of_tgid(current->tgid);

	mutex_lock(&area_lock);
	hash_add(area_hashmap, &area->node, area->id);
	mutex_unlock(&area_lock);

	pr_debug("nexus_area: created area %d '%s' size=%llu\n",
			 area->id, area->name, (unsigned long long)area->size);

	create.area = area->id;
	create.ret = B_OK;

out_copy:
	if (copy_to_user(arg, &create, sizeof(create))) {
		/* The caller never learns the id: drop the area again. */
		if (create.ret == B_OK) {
			mutex_lock(&area_lock);
			hash_del(&area->node);
			mutex_unlock(&area_lock);
			kref_put(&area->ref_count, nexus_area_destroy);
		}
		return -EFAULT;
	}

	return 0;
}

static long nexus_area_clone(struct nexus_area_clone __user *arg)
{
	struct nexus_area_clone clone;
	struct nexus_area *source, *area;
	struct file *source_file;
	size_t source_size;
	int32_t source_lock;
	uint32_t source_kind;
	int fd;
	int id;
	int source_id;
	uint32_t ns;

	if (copy_from_user(&clone, arg, sizeof(clone)))
		return -EFAULT;

	ns = nexus_team_ns_of_tgid(current->tgid);

	/* Hold area_lock only long enough to pin the source file and copy
	 * its fields. */
	mutex_lock(&area_lock);

	source = find_area_by_id(clone.source);
	if (!source || !nexus_ns_object_visible(ns, source->ns_id,
			source->svc_depth)) {
		mutex_unlock(&area_lock);
		clone.ret = B_BAD_VALUE;
		goto out_copy;
	}

	if (source->team != current->tgid
			&& !(source->protection & B_CLONEABLE_AREA)) {
		mutex_unlock(&area_lock);
		clone.ret = B_NOT_ALLOWED;
		goto out_copy;
	}

	source_file = get_file(source->file);
	source_size = source->size;
	source_lock = source->lock;
	source_kind = source->kind;
	source_id = source->id;
	mutex_unlock(&area_lock);

	area = kzalloc(sizeof(*area), GFP_KERNEL);
	if (!area) {
		fput(source_file);
		clone.ret = B_NO_MEMORY;
		goto out_copy;
	}

	fd = get_unused_fd_flags(O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		kfree(area);
		fput(source_file);
		clone.ret = B_NO_MEMORY;
		goto out_copy;
	}

	id = nexus_area_id_alloc();
	if (id < 0) {
		put_unused_fd(fd);
		kfree(area);
		fput(source_file);
		clone.ret = B_NO_MEMORY;
		goto out_copy;
	}

	kref_init(&area->ref_count);
	area->id = id;
	strscpy(area->name, clone.name, B_OS_NAME_LENGTH);
	area->file = source_file;
	area->size = source_size;
	area->lock = source_lock;
	area->kind = source_kind;
	area->protection = clone.protection;
	area->team = current->tgid;
	area->ns_id = ns;

	pr_debug("nexus_area: cloned area %d from %d\n", area->id, source_id);

	clone.area = area->id;
	clone.fd = fd;
	clone.size = source_size;
	clone.ret = B_OK;

	if (copy_to_user(arg, &clone, sizeof(clone))) {
		put_unused_fd(fd);
		/* Drops the file reference taken for the area. */
		kref_put(&area->ref_count, nexus_area_destroy);
		return -EFAULT;
	}

	mutex_lock(&area_lock);
	hash_add(area_hashmap, &area->node, area->id);
	mutex_unlock(&area_lock);

	fd_install(fd, get_file(source_file));
	return 0;

out_copy:
	if (copy_to_user(arg, &clone, sizeof(clone)))
		return -EFAULT;
	return 0;
}

static long nexus_area_delete(struct nexus_area_delete __user *arg)
{
	struct nexus_area_delete del;
	struct nexus_area *area;

	if (copy_from_user(&del, arg, sizeof(del)))
		return -EFAULT;

	mutex_lock(&area_lock);

	area = find_area_by_id(del.area);
	if (!area) {
		mutex_unlock(&area_lock);
		del.ret = B_BAD_VALUE;
	} else if (area->team != current->tgid) {
		mutex_unlock(&area_lock);
		del.ret = B_NOT_ALLOWED;
	} else {
		hash_del(&area->node);
		kref_put(&area->ref_count, nexus_area_destroy);
		mutex_unlock(&area_lock);
		del.ret = B_OK;
	}

	if (copy_to_user(arg, &del, sizeof(del)))
		return -EFAULT;

	return 0;
}

static long nexus_area_find(struct nexus_area_find __user *arg)
{
	struct nexus_area_find find;
	struct nexus_area *area;
	uint32_t ns;

	if (copy_from_user(&find, arg, sizeof(find)))
		return -EFAULT;

	find.name[B_OS_NAME_LENGTH - 1] = '\0';
	ns = nexus_team_ns_of_tgid(current->tgid);

	mutex_lock(&area_lock);

	area = find_area_by_name(find.name, ns);
	if (!area) {
		find.ret = B_NAME_NOT_FOUND;
	} else {
		find.area = area->id;
		find.size = area->size;
		find.ret = B_OK;
	}

	mutex_unlock(&area_lock);

	if (copy_to_user(arg, &find, sizeof(find)))
		return -EFAULT;

	return 0;
}

static long nexus_area_get_info(struct nexus_area_get_info __user *arg)
{
	struct nexus_area_get_info info;
	struct nexus_area *area;
	uint32_t ns;

	if (copy_from_user(&info, arg, sizeof(info)))
		return -EFAULT;

	ns = nexus_team_ns_of_tgid(current->tgid);
	mutex_lock(&area_lock);

	area = find_area_by_id(info.area);
	if (!area || !nexus_ns_object_visible(ns, area->ns_id,
			area->svc_depth)) {
		info.ret = B_BAD_VALUE;
	} else {
		strscpy(info.name, area->name, B_OS_NAME_LENGTH);
		info.size = area->size;
		info.lock = area->lock;
		info.protection = area->protection;
		info.team = area->team;
		info.ret = B_OK;
	}

	mutex_unlock(&area_lock);

	if (copy_to_user(arg, &info, sizeof(info)))
		return -EFAULT;

	return 0;
}

static long nexus_area_transfer(struct nexus_area_transfer __user *arg)
{
	struct nexus_area_transfer tr;
	struct nexus_area *source, *target_area;
	struct file *file;
	uint32_t ns, target_ns;

	if (copy_from_user(&tr, arg, sizeof(tr)))
		return -EFAULT;

	ns = nexus_team_ns_of_tgid(current->tgid);
	target_ns = nexus_team_ns_of_tgid(tr.target);

	struct pid *target_pid = find_get_pid(tr.target);
	if (!target_pid) {
		tr.ret = B_BAD_TEAM_ID;
		goto out_copy;
	}
	put_pid(target_pid);

	mutex_lock(&area_lock);

	source = find_area_by_id(tr.area);
	if (!source || !nexus_ns_object_visible(ns, source->ns_id,
			source->svc_depth)) {
		mutex_unlock(&area_lock);
		tr.ret = B_BAD_VALUE;
		goto out_copy;
	}

	/* An area moves only inside its namespace; crossing is by fd. */
	if (target_ns != source->ns_id) {
		mutex_unlock(&area_lock);
		tr.ret = B_NOT_ALLOWED;
		goto out_copy;
	}

	if (source->team != current->tgid) {
		mutex_unlock(&area_lock);
		tr.ret = B_NOT_ALLOWED;
		goto out_copy;
	}

	file = get_file(source->file);
	if (!file) {
		mutex_unlock(&area_lock);
		tr.ret = B_ERROR;
		goto out_copy;
	}

	target_area = kzalloc(sizeof(*target_area), GFP_KERNEL);
	if (!target_area) {
		fput(file);
		mutex_unlock(&area_lock);
		tr.ret = B_NO_MEMORY;
		goto out_copy;
	}

	int id = nexus_area_id_alloc();
	if (id < 0) {
		fput(file);
		kfree(target_area);
		mutex_unlock(&area_lock);
		tr.ret = B_NO_MEMORY;
		goto out_copy;
	}

	kref_init(&target_area->ref_count);
	target_area->id = id;
	strscpy(target_area->name, source->name, B_OS_NAME_LENGTH);
	target_area->file = file;
	target_area->size = source->size;
	target_area->lock = source->lock;
	target_area->kind = source->kind;
	target_area->protection = source->protection;
	target_area->team = tr.target;
	target_area->ns_id = target_ns;

	hash_del(&source->node);
	kref_put(&source->ref_count, nexus_area_destroy);

	hash_add(area_hashmap, &target_area->node, target_area->id);

	mutex_unlock(&area_lock);

	pr_debug("nexus_area: transferred area %d -> new area %d for team %d\n",
		tr.area, target_area->id, tr.target);

	tr.new_area = target_area->id;
	tr.ret = B_OK;

out_copy:
	if (copy_to_user(arg, &tr, sizeof(tr)))
		return -EFAULT;

	return 0;
}

static long nexus_area_set_protection(struct nexus_area_set_protection __user *arg)
{
	struct nexus_area_set_protection prot;
	struct nexus_area *area;
	uint32_t ns;

	if (copy_from_user(&prot, arg, sizeof(prot)))
		return -EFAULT;

	ns = nexus_team_ns_of_tgid(current->tgid);
	mutex_lock(&area_lock);

	area = find_area_by_id(prot.area);
	if (!area || !nexus_ns_object_visible(ns, area->ns_id,
			area->svc_depth)) {
		prot.ret = B_BAD_VALUE;
	} else if (area->team != current->tgid) {
		prot.ret = B_NOT_ALLOWED;
	} else {
		area->protection = prot.protection;
		prot.ret = B_OK;
	}

	mutex_unlock(&area_lock);

	if (copy_to_user(arg, &prot, sizeof(prot)))
		return -EFAULT;

	return 0;
}

static long nexus_area_set_visible(struct nexus_area_set_visible __user *arg)
{
	struct nexus_area_set_visible vis;
	struct nexus_area *area;
	uint32_t ns;

	if (copy_from_user(&vis, arg, sizeof(vis)))
		return -EFAULT;

	ns = nexus_team_ns_of_tgid(current->tgid);
	mutex_lock(&area_lock);

	area = find_area_by_id(vis.area);
	if (!area || !nexus_ns_object_visible(ns, area->ns_id,
			area->svc_depth)) {
		vis.ret = B_BAD_VALUE;
	} else if (area->team != current->tgid) {
		vis.ret = B_NOT_ALLOWED;
	} else if (vis.depth > PNS_MAX_DEPTH) {
		vis.ret = B_BAD_VALUE;
	} else {
		area->svc_depth = vis.depth;
		vis.ret = B_OK;
	}

	mutex_unlock(&area_lock);

	if (copy_to_user(arg, &vis, sizeof(vis)))
		return -EFAULT;

	return 0;
}

static long area_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if ((pid_t)(uintptr_t)file->private_data != current->tgid)
		return -EPERM;

	switch (cmd) {
		case NEXUS_AREA_CREATE:
			return nexus_area_create((struct nexus_area_create __user *)arg);
		case NEXUS_AREA_CLONE:
			return nexus_area_clone((struct nexus_area_clone __user *)arg);
		case NEXUS_AREA_DELETE:
			return nexus_area_delete((struct nexus_area_delete __user *)arg);
		case NEXUS_AREA_FIND:
			return nexus_area_find((struct nexus_area_find __user *)arg);
		case NEXUS_AREA_GET_INFO:
			return nexus_area_get_info((struct nexus_area_get_info __user *)arg);
		case NEXUS_AREA_TRANSFER:
			return nexus_area_transfer((struct nexus_area_transfer __user *)arg);
		case NEXUS_AREA_SET_PROTECTION:
			return nexus_area_set_protection((struct nexus_area_set_protection __user *)arg);
		case NEXUS_AREA_SET_VISIBLE:
			return nexus_area_set_visible(
				(struct nexus_area_set_visible __user *)arg);
		default:
			return -EINVAL;
	}
}

static int area_open(struct inode *inode, struct file *file)
{
	file->private_data = (void *)(uintptr_t)current->tgid;
	return 0;
}

static int area_release(struct inode *inode, struct file *file)
{
	pid_t team = (pid_t)(uintptr_t)file->private_data;
	struct nexus_area *area;
	struct hlist_node *tmp;
	int bkt;

	pr_debug("nexus_area: cleanup for team %d\n", team);

	mutex_lock(&area_lock);
	hash_for_each_safe(area_hashmap, bkt, tmp, area, node) {
		if (area->team == team) {
			hash_del(&area->node);
			kref_put(&area->ref_count, nexus_area_destroy);
		}
	}
	mutex_unlock(&area_lock);

	return 0;
}

static const struct file_operations area_fops = {
	.owner = THIS_MODULE,
	.open = area_open,
	.release = area_release,
	.unlocked_ioctl = area_ioctl,
	.compat_ioctl = area_ioctl,
};

static void cleanup_dev(int device_created)
{
	if (device_created) {
		device_destroy(nexus_class, major);
		cdev_del(&nexus_cdev);
	}
	if (nexus_class)
		class_destroy(nexus_class);
	if (major != -1)
		unregister_chrdev_region(major, 1);
}

static int __init area_init(void)
{
	int device_created = 0;

	if (alloc_chrdev_region(&major, 0, 1, DEV_NAME "_proc") < 0)
		goto error;

	nexus_class = class_create(DEV_NAME "_sys");
	if (nexus_class == NULL)
		goto error;

	if (device_create(nexus_class, NULL, major, NULL, DEV_NAME) == NULL)
		goto error;

	device_created = 1;
	cdev_init(&nexus_cdev, &area_fops);
	if (cdev_add(&nexus_cdev, major, 1) == -1)
		goto error;

	pr_info("nexus_area: module loaded\n");
	return 0;

error:
	cleanup_dev(device_created);
	return -1;
}

static void __exit area_exit(void)
{
	struct nexus_area *area;
	struct hlist_node *tmp;
	int bkt;

	mutex_lock(&area_lock);
	hash_for_each_safe(area_hashmap, bkt, tmp, area, node) {
		hash_del(&area->node);
		kref_put(&area->ref_count, nexus_area_destroy);
	}
	mutex_unlock(&area_lock);

	ida_destroy(&area_ida);
	cleanup_dev(1);
	pr_info("nexus_area: module unloaded\n");
}

module_init(area_init);
module_exit(area_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Dario Casalinuovo");
MODULE_DESCRIPTION("Nexus Shared Memory Area");
MODULE_VERSION("1.0");
