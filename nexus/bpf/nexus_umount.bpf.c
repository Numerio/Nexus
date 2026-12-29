/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 * Distributed under the terms of the MIT License.
 */

#define SEC(name) __attribute__((section(name), used))
#define __ksym __attribute__((section(".ksyms")))

typedef unsigned long long u64;

struct vfsmount {
	int unused;
};

extern int nexus_release_mount(struct vfsmount *mnt, unsigned int flags)
	__ksym;

/* Releases nexus pins on the mount before the umount busy check. */
SEC("lsm.s/sb_umount")
int nexus_sb_umount(u64 *ctx)
{
	struct vfsmount *mnt = (struct vfsmount *)ctx[0];
	int flags = (int)ctx[1];

	nexus_release_mount(mnt, flags);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
