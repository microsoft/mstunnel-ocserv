/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef SEC_MOD_HEAP_H
#define SEC_MOD_HEAP_H

#ifdef HAVE_MALLOC_TRIM
#include <malloc.h>

static inline int sec_mod_reclaim_idle_heap(unsigned int client_entries,
					    unsigned int tls_entries)
{
	if ((client_entries != 0) || (tls_entries != 0))
		return 0;
	return malloc_trim(0);
}
#else
static inline int sec_mod_reclaim_idle_heap(unsigned int client_entries,
					    unsigned int tls_entries)
{
	(void)client_entries;
	(void)tls_entries;
	return 0;
}
#endif /* HAVE_MALLOC_TRIM */

#endif /* SEC_MOD_HEAP_H */
