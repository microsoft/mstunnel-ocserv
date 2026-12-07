/*
 * Copyright (C) 2013 Nikos Mavrogiannopoulos
 *
 * Author: Nikos Mavrogiannopoulos
 *
 * This file is part of ocserv.
 *
 * ocserv is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * as published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>
 */
#ifndef OC_AUTH_PAM_H
#define OC_AUTH_PAM_H

#include "config.h"
#include "sec-mod-auth.h"

#ifdef HAVE_PAM

#include <security/pam_appl.h>
#include "str.h"
#include "pcl.h"
#include "pam-stack.h"

extern const struct auth_mod_st pam_auth_funcs;

struct pam_vhost_ctx {
	const char *service_name;
	bool use_token;
};

struct pam_st {
	char password[MAX_PASSWORD_SIZE];
	char username[MAX_USERNAME_SIZE];
	pam_handle_t *ph;
	struct pam_conv dc;
	coroutine_t cr;
	struct pam_stack_st cr_stack;
	int cr_ret;
	unsigned int changing; /* whether we are entering a new password */
	str_st msg;
	str_st prompt;
	unsigned int sent_msg;
	unsigned aborted; /* signal that the user session was aborted */
	struct pam_response *replies; /* for safety */
	unsigned int state; /* PAM_S_ */
	unsigned int passwd_counter;
	size_t prev_prompt_hash;
	const struct pam_vhost_ctx *config;
};

#endif

#endif
