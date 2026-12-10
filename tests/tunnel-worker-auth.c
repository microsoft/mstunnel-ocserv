/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 Microsoft Corporation */

#include <config.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <string.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common-config.h"
#include "worker.h"
#include "tunnel-test.h"

static str_st response;
static str_st messages;
static unsigned int writes, uncorks, exits, alerts;
static unsigned int fail_write;
static int fail_uncork;
static pid_t test_pid, secmod_pid;
static char socket_dir[] = "/tmp/ocserv-tunnel-XXXXXX";
static char socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];

void _oclog(const worker_st *ws, int priority, const char *fmt, ...)
{
	va_list ap;
	char *text;

	va_start(ap, fmt);
	text = talloc_vasprintf(NULL, fmt, ap);
	va_end(ap);
	CHECK(text != NULL, "could not allocate log message");
	CHECK(str_append_str(&messages, text) == 0, "could not capture log");
	talloc_free(text);
}

ssize_t cstp_send(worker_st *ws, const void *data, size_t size)
{
	writes++;
	if (writes == fail_write)
		return -1;
	CHECK(str_append_data(&response, data, size) == 0,
	      "could not capture HTTP response");
	return size;
}

int cstp_printf(worker_st *ws, const char *fmt, ...)
{
	va_list ap;
	char *text;
	int ret;

	va_start(ap, fmt);
	text = talloc_vasprintf(ws, fmt, ap);
	va_end(ap);
	CHECK(text != NULL, "could not allocate HTTP output");
	ret = cstp_send(ws, text, strlen(text));
	talloc_free(text);
	return ret;
}

void cstp_cork(worker_st *ws)
{
}

int cstp_uncork(worker_st *ws)
{
	uncorks++;
	return fail_uncork ? -1 : 0;
}

void cstp_fatal_close(worker_st *ws, gnutls_alert_description_t alert)
{
	CHECK(alert == GNUTLS_A_ACCESS_DENIED, "unexpected TLS alert %d",
	      alert);
	alerts++;
}

void exit_worker(worker_st *ws)
{
	exits++;
}

int add_owasp_headers(worker_st *ws)
{
	return cstp_puts(ws, "X-Content-Type-Options: nosniff\r\n");
}

url_handler_fn http_post_known_service_check(worker_st *ws, const char *url)
{
	CHECK(0, "unexpected group-by-URL lookup for %s", url);
	return NULL;
}

#ifdef SUPPORT_OIDC_AUTH
bool oidc_browser_login_enabled(worker_st *ws)
{
	return false;
}

char *oidc_get_login_url(worker_st *ws, unsigned int external_browser)
{
	CHECK(0, "unexpected browser login during bearer/health test");
	return NULL;
}

bool oidc_value_sec_mod_instance_index(const char *value, unsigned int *index)
{
	CHECK(0, "unexpected browser token during bearer/health test");
	return false;
}
#endif /* SUPPORT_OIDC_AUTH */

static worker_st *new_worker(unsigned int type, bool use_token)
{
	worker_st *ws = talloc_zero(NULL, worker_st);
	pam_cfg_st *pam;

	CHECK(ws != NULL, "could not allocate worker");
	ws->vhost = talloc_zero(ws, vhost_cfg_st);
	CHECK(ws->vhost != NULL, "could not allocate vhost");
	ws->vhost->config = talloc(ws, ReloadableConfig);
	CHECK(ws->vhost->config != NULL, "could not allocate config");
	*ws->vhost->config = (ReloadableConfig)RELOADABLE_CONFIG__INIT;
	ws->selected_auth = &WSSCONFIG(ws)->auth[0];
	ws->selected_auth->enabled = 1;
	ws->selected_auth->type = type;
	WSSCONFIG(ws)->auth_methods = 1;
	pam = talloc_zero(ws, pam_cfg_st);
	CHECK(pam != NULL, "could not allocate PAM config");
	pam->use_token = use_token;
	ws->selected_auth->additional = (char *)pam;
	WSRCONFIG(ws)->auth_timeout = 2;
	strcpy(ws->req.url, "/");
	strcpy(ws->remote_ip_str, "192.0.2.10");
	strcpy(ws->our_ip_str, "192.0.2.1");
	ws->secmod_addr.sun_family = AF_UNIX;
	strlcpy(ws->secmod_addr.sun_path, socket_path,
		sizeof(ws->secmod_addr.sun_path));
	ws->secmod_addr_len = sizeof(ws->secmod_addr);
	str_reset(&response);
	str_reset(&messages);
	writes = uncorks = exits = alerts = fail_write = 0;
	fail_uncork = 0;
	return ws;
}

static const char *response_body(const char *status)
{
	const char *http = (char *)response.data;
	const char *body, *length;
	unsigned int size;

	CHECK(http != NULL, "no HTTP response for %s", status);
	CHECK(strncmp(http, status, strlen(status)) == 0, "expected %s, got %s",
	      status, http);
	body = strstr(http, "\r\n\r\n");
	CHECK(body != NULL, "missing HTTP header terminator: %s", http);
	body += 4;
	length = strstr(http, "\r\nContent-Length: ");
	CHECK(length != NULL && length < body, "missing Content-Length: %s",
	      http);
	CHECK(sscanf(length, "\r\nContent-Length: %u", &size) == 1,
	      "invalid Content-Length: %s", http);
	size_t body_size = response.length - (size_t)(body - http);
	CHECK(size == body_size,
	      "Content-Length %u != captured body length %zu: %s", size,
	      body_size, body);
	return body;
}

static void check_health(void)
{
	const unsigned int types[] = { AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS,
				       AUTH_TYPE_OIDC,
				       AUTH_TYPE_USERNAME_PASS };
	unsigned int i, state, version;

	for (i = 0; i < (sizeof(types) / sizeof(types[0])); i++) {
		for (state = S_AUTH_INACTIVE; state <= S_AUTH_REQ; state++) {
			for (version = 0; version <= 1; version++) {
				worker_st *ws = new_worker(types[i], true);
				const char *body;

				printf("health: auth=%u state=%u HTTP/1.%u\n",
				       types[i], state, version);
				ws->auth_state = state;
				WSRCONFIG(ws)->pre_login_banner = "not-health";
				ws->cert_groups = talloc_array(ws, char *, 1);
				CHECK(ws->cert_groups != NULL,
				      "group allocation");
				ws->cert_groups[0] = "not-a-health-group";
				ws->cert_groups_size = 1;
				CHECK(get_auth_handler(ws, version) == 0,
				      "health handler failed for auth=%u state=%u",
				      types[i], state);
				body = response_body(
					version ? "HTTP/1.1 200 OK\r\n" :
						  "HTTP/1.0 200 OK\r\n");
				CHECK(strcmp(body,
					     "<message>I am still alive!!</message>\n") ==
					      0,
				      "health response must contain only the stable message, got %s",
				      body);
				CHECK(strstr((char *)response.data,
					     "Content-Type: text/xml; charset=utf-8\r\n") !=
					      NULL,
				      "health response lost XML content type");
				CHECK(uncorks == 1 && exits == 0,
				      "health response not completed: uncorks=%u exits=%u",
				      uncorks, exits);
				talloc_free(ws);
			}
		}
	}
}

static void check_login_forms(void)
{
	const unsigned int agents[] = { AGENT_OPENCONNECT, AGENT_OPENCONNECT_V3,
					AGENT_ANYCONNECT };
	unsigned int i, state;

	for (i = 0; i < (sizeof(agents) / sizeof(agents[0])); i++) {
		for (state = S_AUTH_INACTIVE; state <= S_AUTH_REQ; state++) {
			worker_st *ws = new_worker(
				AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
			const char *body;

			printf("login form: agent=%u state=%u\n", agents[i],
			       state);
			ws->req.user_agent_type = agents[i];
			ws->auth_state = state;
			CHECK(get_auth_handler(ws, 1) == 0,
			      "login handler failed");
			body = response_body("HTTP/1.1 200 OK\r\n");
			CHECK(strstr(body, "I am still alive") == NULL,
			      "VPN client received a health message: %s", body);
			CHECK(strstr(body, "<form ") != NULL &&
				      strstr(body, "name=\"password\"") !=
					      NULL &&
				      strstr(body, "</form></auth>") != NULL,
			      "VPN client lost its complete login form: %s",
			      body);
			CHECK((strstr(body, "name=\"username\"") != NULL) ==
				      (state != S_AUTH_REQ),
			      "wrong login stage: %s", body);
			talloc_free(ws);
		}
	}
	{
		worker_st *ws = new_worker(
			AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
		strcpy(ws->req.url, "/auth");
		CHECK(get_auth_handler(ws, 1) == 0, "non-root handler failed");
		CHECK(strstr(response_body("HTTP/1.1 200 OK\r\n"),
			     "name=\"username\"") != NULL,
		      "health-only shortcut must not affect non-root paths");
		talloc_free(ws);
	}
}

static void check_rejected_schemes(int listener)
{
	const char *headers[] = { NULL,
				  "",
				  "Bearer",
				  "Bearer ",
				  "BearerToken",
				  "Basic dXNlcjpwYXNz",
				  "Negotiate token",
				  " Bearer token",
				  "Bearer\ttoken" };
	unsigned int i;

	for (i = 0; i < (sizeof(headers) / sizeof(headers[0])); i++) {
		worker_st *ws = new_worker(
			AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
		struct pollfd pfd = { .fd = listener, .events = POLLIN };

		printf("reject authorization case %u\n", i);
		ws->req.authorization = (char *)headers[i];
		ws->req.authorization_size = headers[i] ? strlen(headers[i]) :
							  0;
		CHECK(post_auth_handler(ws, 1) == 0,
		      "challenge handler failed, case %u", i);
		CHECK(strcmp(response_body("HTTP/1.1 401 Unauthorized\r\n"),
			     "") == 0,
		      "Bearer challenge must have an empty body");
		CHECK(strstr((char *)response.data,
			     "WWW-Authenticate: Bearer\r\n") != NULL,
		      "missing Bearer challenge: %s", response.data);
		CHECK(poll(&pfd, 1, 0) == 0,
		      "invalid scheme reached sec-mod/PAM, case %u", i);
		CHECK(ws->auth_state == S_AUTH_INACTIVE &&
			      ws->cookie_set == 0 && exits == 0,
		      "challenge changed authentication state, case %u", i);
		if (ws->req.authorization_size > (sizeof("Bearer ") - 1)) {
			CHECK(strstr((char *)messages.data, headers[i]) == NULL,
			      "rejected authorization leaked into worker logs, case %u",
			      i);
		}
		talloc_free(ws);
	}
}

static pid_t start_secmod(int listener, const char *expected, unsigned int type,
			  bool success)
{
	pid_t pid;

	CHECK(secmod_pid == 0, "previous sec-mod child was not reaped");
	fflush(stdout);
	pid = fork();
	CHECK(pid >= 0, "fork failed");
	if (pid == 0) {
		SecAuthInitMsg *request = NULL;
		SecAuthReplyMsg reply = SEC_AUTH_REPLY_MSG__INIT;
		uint8_t sid[SID_SIZE] = { 1 };
		uint8_t dtls[GNUTLS_MAX_SESSION_ID] = { 2 };
		int fd;
		PROTOBUF_ALLOCATOR(pa, NULL);

		alarm(5);
		fd = accept(listener, NULL, NULL);
		CHECK(fd >= 0, "sec-mod accept failed");
		CHECK(recv_msg(NULL, fd, CMD_SEC_AUTH_INIT, (void **)&request,
			       (unpack_func)sec_auth_init_msg__unpack, 2) == 0,
		      "could not decode SEC_AUTH_INIT");
		CHECK(request->auth_type == type, "auth type %u != %u",
		      request->auth_type, type);
		CHECK(request->user_name != NULL &&
			      strcmp(request->user_name, expected) == 0,
		      "SEC_AUTH_INIT must preserve the complete authorization value");
		CHECK(request->remote_ip != NULL &&
			      strcmp(request->remote_ip, "192.0.2.10") == 0,
		      "lost remote IP in auth request");
		reply.reply = success ? AUTH__REP__OK : AUTH__REP__FAILED;
		reply.user_name = "mise-user";
		reply.has_sid = 1;
		reply.sid.data = sid;
		reply.sid.len = sizeof(sid);
		reply.has_dtls_session_id = 1;
		reply.dtls_session_id.data = dtls;
		reply.dtls_session_id.len = sizeof(dtls);
		CHECK(send_msg(NULL, fd, CMD_SEC_AUTH_REPLY, &reply,
			       (pack_size_func)
				       sec_auth_reply_msg__get_packed_size,
			       (pack_func)sec_auth_reply_msg__pack) >= 0,
		      "could not send sec-mod auth reply");
		sec_auth_init_msg__free_unpacked(request, &pa);
		close(fd);
		_exit(0);
	}
	secmod_pid = pid;
	return pid;
}

static void wait_secmod(pid_t pid)
{
	int status = 0;
	pid_t result;

	do {
		result = waitpid(pid, &status, 0);
	} while ((result < 0) && (errno == EINTR));
	if (result == pid)
		secmod_pid = 0;
	CHECK(result == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "sec-mod request verification failed: pid=%ld result=%ld status=%d",
	      (long)pid, (long)result, status);
}

static void check_token_forwarding(int listener)
{
	char long_token[4096];
	const char *headers[] = { "Bearer eyJ.test-token.signature",
				  "bEaReR opaque+/=token", long_token };
	unsigned int i, success;

	memset(long_token, 'a', sizeof(long_token) - 1);
	memcpy(long_token, "Bearer ", 7);
	long_token[sizeof(long_token) - 1] = 0;
	for (i = 0; i < (sizeof(headers) / sizeof(headers[0])); i++) {
		for (success = 0; success <= 1; success++) {
			worker_st *ws = new_worker(
				AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
			pid_t pid = start_secmod(listener, headers[i],
						 AUTH_TYPE_PAM, success);

			printf("token forwarding: scheme case=%u success=%u\n",
			       i, success);
			ws->req.authorization = (char *)headers[i];
			ws->req.authorization_size = strlen(headers[i]);
			if (i != 0) {
				ws->req.body = talloc_strdup(
					ws,
					"username=not-the-token&password=not-used");
				ws->req.body_length = strlen(ws->req.body);
			}
			CHECK(post_auth_handler(ws, 1) >= 0,
			      "token handler failed");
			wait_secmod(pid);
			if (success) {
				response_body("HTTP/1.1 200 OK\r\n");
				CHECK(ws->cookie_set &&
					      ws->auth_state == S_AUTH_COOKIE,
				      "successful PAM reply did not grant cookie");
				CHECK(strcmp(ws->username, "mise-user") == 0,
				      "worker did not use resolved PAM identity");
				CHECK(exits == 0,
				      "successful auth closed worker");
			} else {
				response_body(
					"HTTP/1.1 401 Authentication failed\r\n");
				CHECK(!ws->cookie_set && exits == 1 &&
					      alerts == 1,
				      "rejected token granted a cookie or kept auth open");
			}
			CHECK(strstr((char *)response.data,
				     headers[i] + (sizeof("Bearer ") - 1)) ==
					      NULL &&
				      strstr((char *)messages.data,
					     headers[i] + (sizeof("Bearer ") - 1)) ==
					      NULL,
			      "authorization token leaked into HTTP response or worker logs");
			talloc_free(ws);
		}
	}
}

static void check_password_mode(int listener)
{
	worker_st *ws =
		new_worker(AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, false);
	pid_t pid = start_secmod(listener, "password-user",
				 AUTH_TYPE_USERNAME_PASS, true);

	ws->req.authorization = "Basic ignored-in-password-mode";
	ws->req.authorization_size = strlen(ws->req.authorization);
	ws->req.body = talloc_strdup(ws, "username=password-user");
	ws->req.body_length = strlen(ws->req.body);
	CHECK(post_auth_handler(ws, 1) == 0,
	      "username/password mode was gated by Bearer check");
	wait_secmod(pid);
	CHECK(ws->cookie_set,
	      "password mode no longer accepts sec-mod success");
	talloc_free(ws);
}

static void check_write_failures(void)
{
	worker_st *ws =
		new_worker(AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
	unsigned int count, i;

	CHECK(get_auth_handler(ws, 1) == 0, "initial health handler failed");
	count = writes;
	talloc_free(ws);
	for (i = 1; i <= count; i++) {
		ws = new_worker(AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
		fail_write = i;
		CHECK(get_auth_handler(ws, 1) < 0,
		      "health write failure %u reported success", i);
		talloc_free(ws);
	}
	ws = new_worker(AUTH_TYPE_PAM | AUTH_TYPE_USERNAME_PASS, true);
	fail_uncork = 1;
	CHECK(get_auth_handler(ws, 1) < 0,
	      "health uncork failure reported success");
	talloc_free(ws);
}

static void cleanup_socket(void)
{
	pid_t result;

	if (getpid() != test_pid)
		return;
	if (secmod_pid > 0) {
		if ((kill(secmod_pid, SIGKILL) < 0) && (errno != ESRCH))
			perror("could not terminate test sec-mod child");
		do {
			result = waitpid(secmod_pid, NULL, 0);
		} while ((result < 0) && (errno == EINTR));
		if ((result < 0) && (errno != ECHILD))
			perror("could not reap test sec-mod child");
	}
	unlink(socket_path);
	rmdir(socket_dir);
}

int main(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int listener;

	test_pid = getpid();
	str_init(&response, NULL);
	str_init(&messages, NULL);
	CHECK(mkdtemp(socket_dir) != NULL, "could not create socket directory");
	snprintf(socket_path, sizeof(socket_path), "%s/secmod", socket_dir);
	CHECK(atexit(cleanup_socket) == 0, "could not register socket cleanup");
	strlcpy(addr.sun_path, socket_path, sizeof(addr.sun_path));
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(listener >= 0 &&
		      bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ==
			      0 &&
		      listen(listener, 8) == 0,
	      "could not listen on test sec-mod socket");
	check_rejected_schemes(listener);
	check_health();
	check_login_forms();
	check_token_forwarding(listener);
	check_password_mode(listener);
	check_write_failures();
	close(listener);
	str_clear(&response);
	str_clear(&messages);
	return 0;
}
