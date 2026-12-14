/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>

#ifdef TEST_WITHOUT_MALLOC_TRIM
#undef HAVE_MALLOC_TRIM
#endif /* TEST_WITHOUT_MALLOC_TRIM */

#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>

static unsigned int trim_calls;
static int trim_result = 1;

static int mock_malloc_trim(size_t pad)
{
	if (pad != 0) {
		fprintf(stderr, "FAIL: expected zero trim pad, got %zu\n", pad);
		exit(1);
	}
	trim_calls++;
	return trim_result;
}

#define malloc_trim mock_malloc_trim
#include "sec-mod-heap.h"
#undef malloc_trim

int main(void)
{
	if ((sec_mod_reclaim_idle_heap(1, 0) != 0) || (trim_calls != 0)) {
		fprintf(stderr, "FAIL: trim attempted with a client entry\n");
		return 1;
	}
	if ((sec_mod_reclaim_idle_heap(0, 1) != 0) || (trim_calls != 0)) {
		fprintf(stderr, "FAIL: trim attempted with a TLS entry\n");
		return 1;
	}
	if ((sec_mod_reclaim_idle_heap(1, 1) != 0) || (trim_calls != 0)) {
		fprintf(stderr,
			"FAIL: trim attempted with both databases busy\n");
		return 1;
	}
	if ((sec_mod_reclaim_idle_heap(0, 0) != 1) || (trim_calls != 1)) {
		fprintf(stderr, "FAIL: expected one successful idle trim\n");
		return 1;
	}
	trim_result = 0;
	if ((sec_mod_reclaim_idle_heap(0, 0) != 0) || (trim_calls != 2)) {
		fprintf(stderr, "FAIL: zero-result idle trim was mishandled\n");
		return 1;
	}
	return 0;
}
#else
#include "sec-mod-heap.h"

int main(void)
{
	if ((sec_mod_reclaim_idle_heap(0, 0) != 0) ||
	    (sec_mod_reclaim_idle_heap(1, 1) != 0)) {
		fprintf(stderr,
			"FAIL: unsupported allocator should be a no-op\n");
		return 1;
	}
	return 0;
}
#endif /* HAVE_MALLOC_TRIM */
