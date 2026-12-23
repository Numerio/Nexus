// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 *
 * Live check of nested namespaces against a loaded nexus.ko. Run as a
 * plain user on a machine with /dev/nexus, forks a small tree:
 *   root team --create--> A --create--> B
 * Build: cc -I.. -o ns_ioctl_test ns_ioctl_test.c
 * Exit status 0 and "ns_ioctl: ok" when every check passes.
 */

#include <stddef.h>
#include <stdint.h>
#include <linux/types.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

/* nexus.h takes these from the OS headers in userspace. */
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

#include "nexus.h"

static int fd, failures;

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s\n", __LINE__, #c); \
	failures++; } } while (0)

static int
make_port(const char* name)
{
	struct nexus_port_create pc = { name, strlen(name), 4, 0, 0 };

	ioctl(fd, NEXUS_PORT_CREATE, &pc);
	return pc.ret == 0 ? pc.id : -1;
}

static int
find_port(const char* name)
{
	struct nexus_port_find_req fr;

	memset(&fr, 0, sizeof(fr));
	fr.name = name;
	ioctl(fd, NEXUS_PORT_FIND, &fr);
	return fr.ret == 0 ? fr.id : -1;
}

static struct nexus_ns_create
ns_create(void)
{
	struct nexus_ns_create c;

	memset(&c, 0, sizeof(c));
	ioctl(fd, NEXUS_NS_CREATE, &c);
	return c;
}

static int
ns_join(struct nexus_ns_create c)
{
	struct nexus_ns_join j = { c.id, c.key, 0 };

	ioctl(fd, NEXUS_NS_JOIN, &j);
	return j.ret;
}

static void
child_b(const char* parentPort)
{
	/* B: parent A's port is hidden until A flags it. */
	CHECK(find_port(parentPort) < 0);
}

int
main(void)
{
	struct nexus_ns_create a, b;
	struct nexus_ns_team_info2 ti;
	struct nexus_port_set_visible sv;
	int pid, st, p;

	fd = open("/dev/nexus", O_RDWR);
	if (fd < 0) {
		perror("/dev/nexus");
		return 2;
	}

	a = ns_create();
	CHECK(a.ret == 0 && a.id != 0);
	CHECK(ns_join(a) == 0);

	memset(&ti, 0, sizeof(ti));
	ioctl(fd, NEXUS_NS_TEAM_INFO2, &ti);
	CHECK(ti.ns_id == a.id && ti.parent_ns == a.parent && ti.depth >= 1);

	b = ns_create();
	CHECK(b.ret == 0 && b.parent == a.id);
	p = make_port("nsnest.svc");
	CHECK(p >= 0);

	pid = fork();
	if (pid == 0) {
		/* the fork inherits A; join B (direct child) */
		fd = open("/dev/nexus", O_RDWR);
		CHECK(ns_join(b) == 0);
		child_b("nsnest.svc");
		_exit(failures != 0);
	}
	waitpid(pid, &st, 0);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);

	sv.id = p;
	sv.depth = 1;
	sv.ret = 0;
	ioctl(fd, NEXUS_PORT_SET_VISIBLE, &sv);
	CHECK(sv.ret == 0);

	pid = fork();
	if (pid == 0) {
		fd = open("/dev/nexus", O_RDWR);
		CHECK(ns_join(b) == 0);
		CHECK(find_port("nsnest.svc") >= 0);
		/* a parent is neither own nor a direct child */
		CHECK(ns_join(a) != 0);
		_exit(failures != 0);
	}
	waitpid(pid, &st, 0);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);

	printf(failures ? "ns_ioctl: %d failures\n" : "ns_ioctl: ok\n",
		failures);
	return failures != 0;
}
