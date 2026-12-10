/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 Microsoft Corporation */

#include <config.h>
#include <string.h>
#include "auth/pam.h"
#include "common-config.h"
#include "tunnel-test.h"

static struct mock_pam_st {
	struct pam_conv conversation;
	const char *user;
	char *service;
	char *authorization;
	char *remote_ip;
	int start_result, auth_result, account_result;
	int starts, authentications, accounts, ends;
	bool prompt;
} mock;

int pam_start(const char *service, const char *user,
	      const struct pam_conv *conv, pam_handle_t **handle)
{
	mock.starts++;
	mock.service = talloc_strdup(NULL, service);
	mock.authorization = talloc_strdup(NULL, user);
	CHECK(mock.service != NULL && mock.authorization != NULL,
	      "PAM mock allocation");
	if (mock.start_result != PAM_SUCCESS)
		return mock.start_result;
	mock.user = user;
	mock.conversation = *conv;
	*handle = (pam_handle_t *)&mock;
	return PAM_SUCCESS;
}

int pam_set_item(pam_handle_t *handle, int item, const void *value)
{
	CHECK(handle == (pam_handle_t *)&mock && item == PAM_RHOST,
	      "unexpected PAM item %d", item);
	mock.remote_ip = talloc_strdup(NULL, value);
	CHECK(mock.remote_ip != NULL, "remote IP allocation");
	return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *handle, int item, const void **value)
{
	CHECK(handle == (pam_handle_t *)&mock && item == PAM_USER,
	      "unexpected PAM lookup %d", item);
	*value = mock.user;
	return PAM_SUCCESS;
}

int pam_authenticate(pam_handle_t *handle, int flags)
{
	mock.authentications++;
	if (mock.prompt) {
		struct pam_message prompt = { .msg_style = PAM_PROMPT_ECHO_OFF,
					      .msg = "Password:" };
		const struct pam_message *message = &prompt;
		struct pam_response *reply = NULL;
		int ret = mock.conversation.conv(1, &message, &reply,
						 mock.conversation.appdata_ptr);

		if (ret != PAM_SUCCESS)
			return ret;
		CHECK(reply != NULL && reply[0].resp != NULL &&
			      strcmp(reply[0].resp, "test-password") == 0,
		      "password conversation did not forward the password");
		free(reply[0].resp);
		free(reply);
	}
	if (mock.auth_result == PAM_SUCCESS)
		mock.user = "resolved-mise-user";
	return mock.auth_result;
}

int pam_acct_mgmt(pam_handle_t *handle, int flags)
{
	mock.accounts++;
	return mock.account_result;
}

int pam_chauthtok(pam_handle_t *handle, int flags)
{
	CHECK(0, "unexpected token password-change request");
	return PAM_SYSTEM_ERR;
}

int pam_end(pam_handle_t *handle, int status)
{
	CHECK(handle == (pam_handle_t *)&mock,
	      "PAM cleanup received wrong handle");
	mock.ends++;
	return PAM_SUCCESS;
}

const char *pam_strerror(pam_handle_t *handle, int status)
{
	return "mock PAM error";
}

static void reset_mock(void)
{
	talloc_free(mock.service);
	talloc_free(mock.authorization);
	talloc_free(mock.remote_ip);
	memset(&mock, 0, sizeof(mock));
}

static void check_failure(int start_error, int auth_error, int account_error)
{
	void *pool = talloc_new(NULL), *vctx = NULL, *ctx = NULL;
	pam_cfg_st config = { .use_token = true };
	common_auth_init_st info = { .username = "Bearer rejected-token",
				     .ip = "192.0.2.10" };
	int ret;

	printf("PAM failure: start=%d auth=%d account=%d\n", start_error,
	       auth_error, account_error);
	CHECK(pool != NULL, "test pool allocation");
	reset_mock();
	mock.start_result = start_error;
	mock.auth_result = auth_error;
	mock.account_result = account_error;
	pam_auth_funcs.vhost_init(&vctx, pool, &config);
	ret = pam_auth_funcs.auth_init(&ctx, pool, vctx, &info);
	CHECK(ret < 0 && ret != ERR_AUTH_CONTINUE,
	      "PAM failure returned %d (start=%d auth=%d account=%d)", ret,
	      start_error, auth_error, account_error);
	CHECK(mock.starts == 1, "expected one pam_start, got %d", mock.starts);
	CHECK(mock.authentications == (start_error == PAM_SUCCESS),
	      "authentication ran after failed pam_start");
	CHECK(mock.accounts == ((start_error == PAM_SUCCESS) &&
				(auth_error == PAM_SUCCESS)),
	      "account management ran after failed authentication");
	if (ctx != NULL)
		pam_auth_funcs.auth_deinit(ctx);
	CHECK(mock.ends == (start_error == PAM_SUCCESS),
	      "PAM handle cleanup mismatch: ends=%d", mock.ends);
	talloc_free(pool);
}

static void check_missing_token(const char *token)
{
	void *pool = talloc_new(NULL), *vctx = NULL, *ctx = NULL;
	pam_cfg_st config = { .use_token = true };
	common_auth_init_st info = { .username = token };

	CHECK(pool != NULL, "test pool allocation");
	reset_mock();
	pam_auth_funcs.vhost_init(&vctx, pool, &config);
	CHECK(pam_auth_funcs.auth_init(&ctx, pool, vctx, &info) ==
		      ERR_AUTH_FAIL,
	      "missing token did not fail");
	CHECK(mock.starts == 0 && ctx == NULL, "missing token reached PAM");
	talloc_free(pool);
}

static void check_token(const char *token, const char *options,
			const char *service)
{
	void *pool = talloc_new(NULL), *vctx = NULL, *ctx = NULL;
	struct static_cfg_st static_config = { 0 };
	pam_cfg_st *config;
	common_auth_init_st info = { .username = token, .ip = "192.0.2.10" };
	char user[MAX_USERNAME_SIZE] = { 0 };
	passwd_msg_st message = { 0 };
	int ret;

	printf("PAM token: options=%s length=%zu\n", options, strlen(token));
	CHECK(pool != NULL, "test pool allocation");
	reset_mock();
	config = pam_get_brackets_string(pool, &static_config, options);
	CHECK(config != NULL && config->use_token,
	      "use-token option was not parsed");
	pam_auth_funcs.vhost_init(&vctx, pool, config);
	ret = pam_auth_funcs.auth_init(&ctx, pool, vctx, &info);
	CHECK(ret == 0, "token auth required a password or failed: %d", ret);
	CHECK(strcmp(mock.authorization, token) == 0,
	      "PAM did not receive complete, unchanged authorization (length %zu)",
	      strlen(token));
	CHECK(strcmp(mock.service, service) == 0, "PAM service %s != %s",
	      mock.service, service);
	CHECK(mock.remote_ip != NULL && strcmp(mock.remote_ip, info.ip) == 0,
	      "PAM_RHOST was not propagated");
	CHECK(mock.authentications == 1 && mock.accounts == 1,
	      "token did not complete authenticate/account checks: %d/%d",
	      mock.authentications, mock.accounts);
	CHECK(pam_auth_funcs.auth_user(ctx, user, sizeof(user)) == 0 &&
		      strcmp(user, "resolved-mise-user") == 0,
	      "PAM_USER must be the resolved identity, not the token: %s",
	      user);
	CHECK(pam_auth_funcs.auth_msg(ctx, pool, &message) == 0 &&
		      message.msg_str == NULL,
	      "completed token auth unexpectedly requested a password");
	pam_auth_funcs.auth_deinit(ctx);
	CHECK(mock.ends == 1, "successful PAM handle not cleaned up");
	talloc_free(pool);
}

static void check_password_mode(const char *options)
{
	void *pool = talloc_new(NULL), *vctx = NULL, *ctx = NULL;
	struct static_cfg_st static_config = { 0 };
	pam_cfg_st *config;
	common_auth_init_st info = { .username = "password-user" };
	passwd_msg_st message = { 0 };
	int ret;

	CHECK(pool != NULL, "test pool allocation");
	reset_mock();
	mock.prompt = true;
	config = pam_get_brackets_string(pool, &static_config, options);
	CHECK(config != NULL && !config->use_token,
	      "password-mode configuration enabled token mode: %s", options);
	pam_auth_funcs.vhost_init(&vctx, pool, config);
	ret = pam_auth_funcs.auth_init(&ctx, pool, vctx, &info);
	CHECK(ret == ERR_AUTH_CONTINUE && mock.authentications == 0,
	      "password mode unexpectedly started token authentication: %d",
	      ret);
	CHECK(pam_auth_funcs.auth_msg(ctx, pool, &message) == 0 &&
		      message.msg_str != NULL &&
		      strcmp(message.msg_str, "Password:") == 0,
	      "password mode lost its PAM conversation");
	CHECK(pam_auth_funcs.auth_pass(ctx, "test-password",
				       strlen("test-password")) == 0,
	      "password-mode authentication no longer completes");
	CHECK(mock.authentications == 1 && mock.accounts == 1,
	      "password auth checks were skipped");
	pam_auth_funcs.auth_deinit(ctx);
	CHECK(mock.ends == 1, "password-mode handle not cleaned up");
	talloc_free(pool);
}

int main(void)
{
	char *long_token;

	check_missing_token(NULL);
	check_missing_token("");
	check_failure(PAM_SYSTEM_ERR, PAM_SUCCESS, PAM_SUCCESS);
	check_failure(PAM_SUCCESS, PAM_AUTH_ERR, PAM_SUCCESS);
	check_failure(PAM_SUCCESS, PAM_SUCCESS, PAM_PERM_DENIED);
	check_token("Bearer eyJ.test.signature",
		    "pam[use-token=yes,service=mise]", "mise");
	check_token("bEaReR opaque+/=token", "pam[use-token=true]", PACKAGE);
	long_token = talloc_array(NULL, char, 8192);
	CHECK(long_token != NULL, "long token allocation");
	memset(long_token, 'a', 8191);
	memcpy(long_token, "Bearer ", 7);
	long_token[8191] = 0;
	check_token(long_token, "pam[use-token=yes]", PACKAGE);
	talloc_free(long_token);
	check_password_mode("pam");
	check_password_mode("pam[use-token=no]");
	check_password_mode("pam[use-token=false]");
	reset_mock();
	return 0;
}
