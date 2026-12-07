/*
 * Copyright (C) 2013 Nikos Mavrogiannopoulos
 *
 * This file is part of ocserv.
 *
 * ocserv is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * ocserv is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vpn.h"
#include "pam.h"
#include "common-config.h"
#include "auth-unix.h"
#include "sec-mod-auth.h"
#include "ccan/hash/hash.h"
#include "log.h"

#ifdef HAVE_PAM

/* A simple PAM authenticator based on coroutines (to achieve
 * asynchronous operation). It does not use pam_open_session()
 * as it is unclear to me whether this can have any benefit in our
 * use cases (and it does not seem to apply to the forking model
 * we use).
 *
 * As it is now it only provides authentication via PAM, but
 * no session management.
 */

#include <security/pam_appl.h>
#include <sys/types.h>
#include <pwd.h>
#include <grp.h>
#include "auth/pam.h"
#include "auth-unix.h"

#define MAX_REPLIES 2

enum {
	PAM_S_INIT,
	PAM_S_WAIT_FOR_PASS,
	PAM_S_COMPLETE,
};

static void pam_clear_credentials(struct pam_st *pctx)
{
	safe_memset(pctx->password, 0, sizeof(pctx->password));
	safe_memset(pctx->username, 0, sizeof(pctx->username));
}

static void pam_vhost_init(void **_vctx, void *pool, void *additional)
{
	struct pam_cfg_st *config = additional;
	struct pam_vhost_ctx *vctx = talloc_zero(pool, struct pam_vhost_ctx);

	/* Defensive check; config is always allocated by pam_get_brackets_string() */
	if (config == NULL) {
		fprintf(stderr, "pam: no configuration passed!\n");
		exit(EXIT_FAILURE);
	}
	if (vctx == NULL) {
		fprintf(stderr, "PAM-auth: memory error\n");
		exit(EXIT_FAILURE);
	}

	vctx->service_name = config->service_name != NULL ?
				     config->service_name :
				     PACKAGE;
	vctx->use_token = config->use_token;
	*_vctx = vctx;
}

static int ocserv_conv(int msg_size, const struct pam_message **msg,
		       struct pam_response **resp, void *uptr)
{
	struct pam_st *pctx = uptr;
	unsigned int i;
	int ret;

	if (msg_size == 0)
		return PAM_SUCCESS;

	str_reset(&pctx->msg);

	pctx->replies = calloc(1, msg_size * sizeof(*pctx->replies));
	if (pctx->replies == NULL)
		return PAM_BUF_ERR;

	for (i = 0; i < msg_size; i++) {
		switch (msg[i]->msg_style) {
		case PAM_ERROR_MSG:
		case PAM_TEXT_INFO:
			oc_syslog(LOG_DEBUG, "PAM-auth conv info: %s",
				  msg[i]->msg);

			// That should never happen, but also not a big deal if we fail to add message here.
			// coverity[check_return : FALSE]
			ret = str_append_str(&pctx->msg, msg[i]->msg);
			if (ret >= 0)
				ret = str_append_data(&pctx->msg, " ", 1);

			if (ret < 0) {
				oc_syslog(LOG_ERR,
					  "Error in memory allocation in PAM");
				return PAM_BUF_ERR;
			}

			pctx->sent_msg = 1;
			break;
		case PAM_PROMPT_ECHO_OFF:
		case PAM_PROMPT_ECHO_ON:
			if (pctx->sent_msg == 0) {
				/* no message, just asking for password */
				str_reset(&pctx->msg);
				pctx->sent_msg = 1;
			}

			if (msg[i]->msg) {
				ret = str_append_str(&pctx->msg, msg[i]->msg);
				if (ret < 0) {
					oc_syslog(
						LOG_ERR,
						"Error in memory allocation in PAM");
					return PAM_BUF_ERR;
				}
			}

			oc_syslog(LOG_DEBUG,
				  "PAM-auth conv: echo-%s, msg: '%s'",
				  (msg[i]->msg_style == PAM_PROMPT_ECHO_ON) ?
					  "on" :
					  "off",
				  msg[i]->msg != NULL ? msg[i]->msg : "");

			pctx->state = PAM_S_WAIT_FOR_PASS;
			pctx->cr_ret = PAM_SUCCESS;

			co_resume();

			/* if meanwhile the remote user aborted, quit immediately */
			if (pctx->aborted) {
				oc_syslog(LOG_ERR,
					  "Error in memory allocation in PAM");
				return PAM_CONV_ERR;
			}

			pctx->state = PAM_S_INIT;

			if (pctx->password[0] != 0) {
				pctx->replies[i].resp = strdup(pctx->password);
				if (pctx->replies[i].resp == NULL) {
					oc_syslog(
						LOG_ERR,
						"Error in memory allocation in PAM");
					return PAM_BUF_ERR;
				}
			}
			pctx->sent_msg = 0;
			break;
		}
	}

	*resp = pctx->replies;
	pctx->replies = NULL;
	return PAM_SUCCESS;
}

static void co_auth_user(void *data)
{
	struct pam_st *pctx = data;
	int pret;

	pctx->state = PAM_S_INIT;

	pret = pam_authenticate(pctx->ph, 0);
	if (pret != PAM_SUCCESS) {
		oc_syslog(LOG_INFO, "PAM authenticate error for '%s': %s",
			  pctx->username, pam_strerror(pctx->ph, pret));
		pctx->cr_ret = pret;
		goto wait;
	}

	pret = pam_acct_mgmt(pctx->ph, 0);
	if (pret == PAM_NEW_AUTHTOK_REQD) {
		/* change password */
		oc_syslog(
			LOG_INFO,
			"Password for user '%s' is expired. Attempting to update...",
			pctx->username);

		pctx->changing = 1;
		pret = pam_chauthtok(pctx->ph, PAM_CHANGE_EXPIRED_AUTHTOK);
	}

	if (pret != PAM_SUCCESS) {
		oc_syslog(LOG_INFO, "PAM acct-mgmt error for '%s': %s",
			  pctx->username, pam_strerror(pctx->ph, pret));
		pctx->cr_ret = pret;
		goto wait;
	}

	pctx->state = PAM_S_COMPLETE;
	pctx->cr_ret = PAM_SUCCESS;

wait:
	/* give control back to the main process */
	while (1) {
		co_resume();
	}
}

static int pam_auth_init(void **ctx, void *pool, void *vctx,
			 const common_auth_init_st *info)
{
	int pret;
	struct pam_st *pctx;

	if (info->username == NULL || info->username[0] == 0) {
		oc_syslog(LOG_NOTICE, "pam-auth: no username present");
		return ERR_AUTH_FAIL;
	}

	pctx = talloc_zero(pool, struct pam_st);
	if (pctx == NULL)
		return -1;

	str_init(&pctx->msg, pctx);

	pctx->dc.conv = ocserv_conv;
	pctx->dc.appdata_ptr = pctx;
	pctx->config = vctx;

	pret = pam_start(pctx->config->service_name, info->username, &pctx->dc,
			 &pctx->ph);
	if (pret != PAM_SUCCESS) {
		oc_syslog(LOG_NOTICE, "PAM-auth init: %s",
			  pam_strerror(pctx->ph, pret));
		goto fail1;
	}

	size_t ssize = pam_stack_size();
	pctx->cr = co_create(co_auth_user, pctx,
			     pam_stack_alloc(&pctx->cr_stack, ssize),
			     (int)ssize);
	if (pctx->cr == NULL) {
		pam_stack_free(&pctx->cr_stack);
		goto fail2;
	}

	if (!pctx->config->use_token) {
		strlcpy(pctx->username, info->username, sizeof(pctx->username));
	}

	if (info->ip != NULL)
		pam_set_item(pctx->ph, PAM_RHOST, info->ip);

	*ctx = pctx;

	if (pctx->config->use_token) {
		co_call(pctx->cr);

		if (pctx->cr_ret != PAM_SUCCESS) {
			oc_syslog(LOG_NOTICE, "PAM-auth pam_auth_msg: %s",
				  pam_strerror(pctx->ph, pctx->cr_ret));
			return ERR_AUTH_FAIL;
		}

		return 0;
	}

	return ERR_AUTH_CONTINUE;

fail2:
	pam_end(pctx->ph, pret);
fail1:
	talloc_free(pctx);
	return -1;
}

static int pam_auth_msg(void *ctx, void *pool, passwd_msg_st *pst)
{
	struct pam_st *pctx = ctx;
	size_t prompt_hash = 0;

	if (pctx->state != PAM_S_INIT && pctx->state != PAM_S_WAIT_FOR_PASS) {
		return 0;
	}

	if (pctx->state == PAM_S_INIT) {
		/* get the prompt */
		pctx->cr_ret = PAM_CONV_ERR;
		co_call(pctx->cr);

		if (pctx->cr_ret != PAM_SUCCESS) {
			oc_syslog(LOG_NOTICE, "PAM-auth pam_auth_msg: %s",
				  pam_strerror(pctx->ph, pctx->cr_ret));
			return ERR_AUTH_FAIL;
		}
	}

	if (pctx->msg.length == 0) {
		if (pctx->changing)
			pst->msg_str = talloc_strdup(
				pool, "Please enter the new password.");
		/* else use the default prompt */
	} else {
		if (str_append_data(&pctx->msg, "\0", 1) < 0)
			return -1;

		prompt_hash = hash_any(pctx->msg.data, pctx->msg.length, 0);

		pst->msg_str = talloc_strdup(pool, (char *)pctx->msg.data);
	}

	pst->counter = pctx->passwd_counter;

	/* differentiate password prompts, if the hash of the prompt
	 * is different.
	 */
	if (pctx->prev_prompt_hash != prompt_hash)
		pctx->passwd_counter++;
	pctx->prev_prompt_hash = prompt_hash;

	return 0;
}

/* Returns 0 if the user is successfully authenticated
 */
static int pam_auth_pass(void *ctx, const char *pass, unsigned int pass_len)
{
	struct pam_st *pctx = ctx;

	if (pass == NULL || pass_len + 1 > sizeof(pctx->password))
		return -1;

	if (pctx->state != PAM_S_WAIT_FOR_PASS) {
		oc_syslog(
			LOG_NOTICE,
			"PAM auth: conversation left in wrong state (%d/expecting %d)",
			pctx->state, PAM_S_WAIT_FOR_PASS);
		return ERR_AUTH_FAIL;
	}

	memcpy(pctx->password, pass, pass_len);
	pctx->password[pass_len] = 0;

	pctx->cr_ret = PAM_CONV_ERR;
	co_call(pctx->cr);
	safe_memset(pctx->password, 0, sizeof(pctx->password));

	if (pctx->cr_ret != PAM_SUCCESS) {
		oc_syslog(LOG_NOTICE, "PAM-auth pam_auth_pass: %s",
			  pam_strerror(pctx->ph, pctx->cr_ret));
		return ERR_AUTH_FAIL;
	}

	if (pctx->state != PAM_S_COMPLETE)
		return ERR_AUTH_CONTINUE;

	return 0;
}

/* Returns 0 if the user is successfully authenticated
 */
static int pam_auth_group(void *ctx, const char *suggested, char *groupname,
			  int groupname_size)
{
	struct pam_st *pctx = ctx;

	return get_user_auth_group(pctx->username, suggested, groupname,
				   groupname_size);
}

static int pam_auth_user(void *ctx, char *username, int username_size)
{
	const char *user = NULL;
	struct pam_st *pctx = ctx;
	int pret;

	username[0] = 0;

	pret = pam_get_item(pctx->ph, PAM_USER, (const void **)&user);
	if (pret != PAM_SUCCESS) {
		/*oc_syslog(LOG_NOTICE, "PAM-auth: pam_get_item(PAM_USER): %s", pam_strerror(pctx->ph, pret));*/
		return -1;
	}

	if (user != NULL) {
		strlcpy(username, user, username_size);

		return 0;
	}

	return -1;
}

static void pam_auth_deinit(void *ctx)
{
	struct pam_st *pctx = ctx;

	/* if deinitializing while PAM is in use, allow it to cleanup */
	if (pctx->cr != NULL && pctx->state == PAM_S_WAIT_FOR_PASS) {
		pctx->aborted = 1;
		co_call(pctx->cr);
	}

	pam_clear_credentials(pctx);
	pam_end(pctx->ph, pctx->cr_ret);
	free(pctx->replies);
	str_clear(&pctx->msg);
	if (pctx->cr != NULL)
		co_delete(pctx->cr);
	pam_stack_free(&pctx->cr_stack);
	talloc_free(pctx);
}

static void pam_group_list(void *pool, void *_additional, char ***groupname,
			   unsigned int *groupname_size)
{
	struct pam_cfg_st *config = _additional;
	gid_t min = 0;

	if (config)
		min = config->gid_min;

	unix_group_list(pool, min, groupname, groupname_size);
}

const struct auth_mod_st pam_auth_funcs = { .type = AUTH_TYPE_PAM |
						    AUTH_TYPE_USERNAME_PASS,
					    .vhost_init = pam_vhost_init,
					    .auth_init = pam_auth_init,
					    .auth_deinit = pam_auth_deinit,
					    .auth_msg = pam_auth_msg,
					    .auth_pass = pam_auth_pass,
					    .auth_group = pam_auth_group,
					    .auth_user = pam_auth_user,
					    .group_list = pam_group_list };

#endif
