/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Alexandru Balan
 *
 * authorizationhost: the privileged mechanism host of authd (com.apple.security.authhost, on the Mac Security.framework's authorizationhost, closed).
 * The wire is that of Apple's open authd (upstream/apple-Security/OSX/authd/agent.c, authitems.c, authd_private.h), which is the client.
 * Served, the privileged mechanisms of the "authenticate" rules of authorization.plist:
 *   builtin:authenticate   the user name and password of the context are checked with checkpw() (PAM, opendirectoryd); allow gives the uid back in the context,
 *                          anything else is deny, so authd answers errAuthorizationDenied to a wrong password as the Mac does
 *   builtin:reset-password allows and does nothing: a reset is offered by SecurityAgent's window, which pearOS' SecurityAgent does not do, so none is ever asked for
 * No other mechanism and no plug-in is hosted: their creation is refused.  Nothing is granted here: authd decides with the rule of the right.
 */
typedef void *xpc_object_t;
typedef unsigned long size_t;
struct passwd { char *pw_name, *pw_passwd; unsigned int pw_uid, pw_gid; };	/* only the first fields are read */

extern xpc_object_t xpc_connection_create_mach_service(const char *name, void *q, unsigned long long flags);
extern void xpc_connection_set_event_handler(xpc_object_t c, void (^h)(xpc_object_t));
extern void xpc_connection_resume(xpc_object_t c);
extern void xpc_connection_send_message(xpc_object_t c, xpc_object_t m);
extern unsigned int xpc_connection_get_euid(xpc_object_t c);
extern void *xpc_get_type(xpc_object_t o);
extern xpc_object_t xpc_dictionary_create(const char *const *k, const xpc_object_t *v, size_t n);
extern xpc_object_t xpc_dictionary_create_reply(xpc_object_t m);
extern const char *xpc_dictionary_get_string(xpc_object_t d, const char *k);
extern xpc_object_t xpc_dictionary_get_value(xpc_object_t d, const char *k);
extern const void *xpc_dictionary_get_data(xpc_object_t d, const char *k, size_t *len);
extern void xpc_dictionary_set_string(xpc_object_t d, const char *k, const char *v);
extern void xpc_dictionary_set_uint64(xpc_object_t d, const char *k, unsigned long long v);
extern void xpc_dictionary_set_data(xpc_object_t d, const char *k, const void *p, size_t n);
extern void xpc_dictionary_set_value(xpc_object_t d, const char *k, xpc_object_t v);
extern xpc_object_t xpc_array_create(const xpc_object_t *o, size_t n);
extern size_t xpc_array_get_count(xpc_object_t a);
extern xpc_object_t xpc_array_get_value(xpc_object_t a, size_t i);
extern void xpc_array_append_value(xpc_object_t a, xpc_object_t v);
extern void xpc_release(xpc_object_t o);
extern const struct _xpc_type_s _xpc_type_dictionary, _xpc_type_array;
extern void dispatch_main(void);
extern int checkpw(const char *user, const char *password);	/* Security.framework (libsecurity_checkpw) */
extern struct passwd *getpwnam(const char *name);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size_t);

enum { ALLOW = 0, DENY = 1, UNDEFINED = 2 };	/* AuthorizationResult */
enum { AI_TYPE_UINT = 4 };			/* authd's authitems.h */
enum { AI_FLAG_EXTRACTABLE = 1 };		/* AuthorizationContextFlags */
enum { M_AUTHENTICATE = 1, M_RESET_PASSWORD };

/* the value of the item NAME of an item array, as a string (bounded and terminated); 0 when it is not there */
static int
item_string(xpc_object_t a, const char *name, char *out, size_t n)
{
	size_t i, len = 0, j;

	out[0] = 0;
	if (a == 0 || xpc_get_type(a) != (void *)&_xpc_type_array) return (0);
	for (i = 0; i < xpc_array_get_count(a); i++) {
		xpc_object_t d = xpc_array_get_value(a, i);
		const char *k;
		const unsigned char *p;

		if (xpc_get_type(d) != (void *)&_xpc_type_dictionary || (k = xpc_dictionary_get_string(d, "_item_name")) == 0 || strcmp(k, name)) continue;
		if ((p = xpc_dictionary_get_data(d, "_item_value", &len)) == 0) return (0);
		for (j = 0; j < len && j < n - 1 && p[j]; j++) out[j] = (char)p[j];
		out[j] = 0;
		return (j < n - 1);
	}
	return (0);
}

/* uid and gid are extractable, as the Mac's authorizationhost sets them (_write_credential: setContext:flags:value: with 1): authd keeps only
 * the extractable and volatile items of an evaluation, and looks there for the uid of who authenticated */
static void
set_uint(xpc_object_t out, const char *name, unsigned int v)
{
	xpc_object_t d = xpc_dictionary_create(0, 0, 0);

	xpc_dictionary_set_string(d, "_item_name", name);
	xpc_dictionary_set_data(d, "_item_value", &v, sizeof(v));
	xpc_dictionary_set_uint64(d, "_item_flags", AI_FLAG_EXTRACTABLE);
	xpc_dictionary_set_uint64(d, "_item_type", AI_TYPE_UINT);
	xpc_array_append_value(out, d);
	xpc_release(d);
}

static void
invoke(xpc_object_t m, xpc_object_t r)
{
	xpc_object_t context = xpc_dictionary_get_value(m, "_agent_context"), out = xpc_array_create(0, 0);
	char user[256], pw[1024];
	struct passwd *p;
	unsigned long long result = DENY;
	size_t i;

	if (item_string(context, "username", user, sizeof(user)) && item_string(context, "password", pw, sizeof(pw)) && checkpw(user, pw) == 0 && (p = getpwnam(user)) != 0) {
		set_uint(out, "uid", p->pw_uid);
		set_uint(out, "gid", p->pw_gid);
		result = ALLOW;
	}
	for (i = 0; i < sizeof(pw); i++) ((volatile char *)pw)[i] = 0;
	xpc_dictionary_set_string(r, "_agent_reply_key", "_agent_reply_result");
	xpc_dictionary_set_uint64(r, "_agent_reply_result_value", result);
	xpc_dictionary_set_value(r, "_agent_context", out);
	xpc_release(out);
	out = xpc_array_create(0, 0);
	xpc_dictionary_set_value(r, "_agent_hints", out);
	xpc_release(out);
}

static void
empty_items(xpc_object_t r, const char *key)
{
	xpc_object_t a = xpc_array_create(0, 0);

	xpc_dictionary_set_value(r, key, a);
	xpc_release(a);
}

/* one connection is one agent of authd: create (which mechanism), invoke, deactivate, destroy */
static void
handle(xpc_object_t peer, xpc_object_t m, int *mechanism)
{
	const char *what, *plugin, *mech;
	xpc_object_t r;

	if (xpc_get_type(m) != (void *)&_xpc_type_dictionary) return;
	if (xpc_connection_get_euid(peer) != 0) return;		/* authd runs as root */
	if ((what = xpc_dictionary_get_string(m, "_agent_request_key")) == 0 || (r = xpc_dictionary_create_reply(m)) == 0) return;
	if (!strcmp(what, "_agent_request_create")) {
		plugin = xpc_dictionary_get_string(m, "_agent_plugin");
		mech = xpc_dictionary_get_string(m, "_agent_mechanism");
		*mechanism = 0;
		if (plugin && mech && !strcmp(plugin, "builtin")) {
			if (!strcmp(mech, "authenticate")) *mechanism = M_AUTHENTICATE;
			else if (!strcmp(mech, "reset-password")) *mechanism = M_RESET_PASSWORD;
		}
		xpc_dictionary_set_string(r, "_agent_reply_key", "_agent_reply_create");
		xpc_dictionary_set_uint64(r, "_agent_reply_result_value", *mechanism ? ALLOW : DENY);
	} else if (!strcmp(what, "_agent_request_invoke") && *mechanism == M_AUTHENTICATE) invoke(m, r);
	else if (!strcmp(what, "_agent_request_invoke") && *mechanism == M_RESET_PASSWORD) {
		xpc_dictionary_set_string(r, "_agent_reply_key", "_agent_reply_result");
		xpc_dictionary_set_uint64(r, "_agent_reply_result_value", ALLOW);
		empty_items(r, "_agent_context");
		empty_items(r, "_agent_hints");
	} else if (!strcmp(what, "_agent_request_deactivate")) xpc_dictionary_set_string(r, "_agent_reply_key", "_agent_reply_deactivate");
	else { xpc_release(r); return; }
	xpc_connection_send_message(peer, r);
	xpc_release(r);
}

int
main(void)
{
	xpc_object_t svc = xpc_connection_create_mach_service("com.apple.security.authhost", 0, 1 /* XPC_CONNECTION_MACH_SERVICE_LISTENER */);

	xpc_connection_set_event_handler(svc, ^(xpc_object_t peer) {
		__block int mechanism = 0;

		if (xpc_get_type(peer) == (void *)&_xpc_type_dictionary) return;
		xpc_connection_set_event_handler(peer, ^(xpc_object_t m) { handle(peer, m, &mechanism); });
		xpc_connection_resume(peer);
	});
	xpc_connection_resume(svc);
	dispatch_main();
	return (0);
}
