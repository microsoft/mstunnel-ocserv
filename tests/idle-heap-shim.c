/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "config.h"

#include <dlfcn.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <unistd.h>

typedef int (*pselect_fn_t)(int, fd_set *, fd_set *, fd_set *,
			    const struct timespec *, const sigset_t *);

static unsigned char *live_anchor;
static FILE *samples;
static long page_size;

static void fail(const char *message)
{
	fprintf(stderr, "FAIL: idle heap fixture: %s\n", message);
	_exit(1);
}

static long private_dirty_kb(void)
{
	char line[256];
	long dirty;
	FILE *file = fopen("/proc/self/smaps_rollup", "r");

	if (file == NULL)
		fail("cannot read own smaps_rollup");
	while (fgets(line, sizeof(line), file) != NULL) {
		if (sscanf(line, "Private_Dirty: %ld kB", &dirty) == 1) {
			fclose(file);
			return dirty;
		}
	}
	fclose(file);
	fail("Private_Dirty is missing");
	return -1;
}

static void prepare_retained_hole(void)
{
	const size_t hole_size = 8U * 1024U * 1024U;
	unsigned char *hole;
	size_t offset;
	const char *path = getenv("OCSERV_HEAP_TEST_LOG");

	if (path == NULL)
		fail("OCSERV_HEAP_TEST_LOG is missing");
	samples = fopen(path, "w");
	if (samples == NULL)
		fail("cannot create samples");
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0)
		fail("invalid page size");

	/* Keep the freed hole in libc until an explicit trim, not mmap/free. */
	if ((!mallopt(M_MMAP_MAX, 0)) || (!mallopt(M_TRIM_THRESHOLD, -1)))
		fail("cannot configure controlled libc retention");
	hole = malloc(hole_size);
	live_anchor = malloc(64U * 1024U);
	if ((hole == NULL) || (live_anchor == NULL))
		fail("cannot allocate controlled heap fixture");
	for (offset = 0; offset < hole_size; offset += (size_t)page_size)
		((volatile unsigned char *)hole)[offset] = 0xa5;
	for (offset = 0; offset < (64U * 1024U); offset += (size_t)page_size)
		live_anchor[offset] = 0x5a;
	free(hole);
	fprintf(samples, "before %ld\n", private_dirty_kb());
	if (fflush(samples) != 0)
		fail("cannot flush initial sample");
}

int pselect(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds,
	    const struct timespec *timeout, const sigset_t *sigmask)
{
	static pselect_fn_t native_pselect;
	char name[16];
	size_t offset;

	if (native_pselect == NULL) {
		native_pselect = (pselect_fn_t)dlsym(RTLD_NEXT, "pselect");
		if (native_pselect == NULL)
			fail("cannot resolve native pselect");
	}
	if (prctl(PR_GET_NAME, name, 0, 0, 0) < 0)
		fail("cannot read process name");
	if (strcmp(name, PACKAGE "-sm") == 0) {
		if (live_anchor == NULL) {
			prepare_retained_hole();
		} else {
			for (offset = 0; offset < (64U * 1024U);
			     offset += (size_t)page_size) {
				if (live_anchor[offset] != 0x5a)
					fail("live allocation was corrupted");
			}
			fprintf(samples, "after %ld\n", private_dirty_kb());
			if (fflush(samples) != 0)
				fail("cannot flush maintenance sample");
		}
	}
	return native_pselect(nfds, readfds, writefds, exceptfds, timeout,
			      sigmask);
}
