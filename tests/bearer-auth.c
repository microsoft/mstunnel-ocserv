/*
 * Copyright (C) 2026 Microsoft Corporation
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 */

#include <stdbool.h>
#include <string.h>

#include "../src/http-auth.h"
#include "tunnel-test.h"

int main(void)
{
	const struct {
		const char *authorization;
		bool expected;
	} cases[] = {
		{ NULL, false },
		{ "", false },
		{ "Bearer", false },
		{ "Bearer ", false },
		{ "Basic token", false },
		{ "Negotiate token", false },
		{ "BearerToken", false },
		{ " Bearer token", false },
		{ "Bearer\ttoken", false },
		{ "Bearer token", true },
		{ "bearer token", true },
		{ "BEARER token", true },
		{ "bEaReR opaque+/=token", true },
	};
	const char bounded[] = { 'B', 'e', 'a', 'r', 'e', 'r', ' ', 't' };
	size_t i;

	for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++) {
		const char *header = cases[i].authorization;
		size_t size = header ? strlen(header) : 0;
		bool actual = http_auth_is_bearer(header, size) != 0;

		CHECK(actual == cases[i].expected,
		      "authorization case %zu: expected Bearer=%d, got %d", i,
		      cases[i].expected, actual);
	}
	for (i = 0; i < sizeof(bounded); i++) {
		CHECK(!http_auth_is_bearer(bounded, i),
		      "incomplete authorization of length %zu was accepted", i);
	}
	CHECK(http_auth_is_bearer(bounded, sizeof(bounded)),
	      "valid length-delimited authorization required a NUL terminator");
	CHECK(!http_auth_is_bearer(NULL, sizeof(bounded)),
	      "NULL authorization with nonzero length was accepted");

	return 0;
}
