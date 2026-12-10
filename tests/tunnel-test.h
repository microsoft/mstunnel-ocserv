/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 Microsoft Corporation */
#ifndef TUNNEL_TEST_H
#define TUNNEL_TEST_H

#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition, ...)                                              \
	do {                                                               \
		if (!(condition)) {                                        \
			fprintf(stderr, "%s:%d: %s: ", __FILE__, __LINE__, \
				__func__);                                 \
			fprintf(stderr, __VA_ARGS__);                      \
			fputc('\n', stderr);                               \
			exit(EXIT_FAILURE);                                \
		}                                                          \
	} while (0)

#endif /* TUNNEL_TEST_H */
