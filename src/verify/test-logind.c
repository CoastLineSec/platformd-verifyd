/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>

#define sd_session_get_uid test_session_get_uid
#define sd_session_get_class test_session_get_class
#define sd_session_get_state test_session_get_state
#define sd_session_is_active test_session_is_active
#define sd_session_is_remote test_session_is_remote
#define sd_varlink_connect_address test_trust_connect
#define main verifyd_main
#include "verifyd.c"
#undef main

#define TEST_PATH "/org/freedesktop/login1/session/test"
#define SLEEP_SIGNAL "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep"

static bool locked, delayed, accepted;
static const char *result_error;
static const char *session_state = "active";
static sd_bus_message *pending;
static unsigned submissions;

int test_trust_connect(sd_varlink **ret, const char *address) {
        submissions++;
        return -ENOENT;
}

int test_session_get_uid(const char *session, uid_t *uid) {
        *uid = getuid();
        return 0;
}

int test_session_get_class(const char *session, char **class) {
        *class = strdup("user");
        return *class ? 0 : -ENOMEM;
}

int test_session_get_state(const char *session, char **state) {
        if (!session_state)
                return -ENODATA;
        *state = strdup(session_state);
        return *state ? 0 : -ENOMEM;
}

int test_session_is_active(const char *session) {
        return 1;
}

int test_session_is_remote(const char *session) {
        return 0;
}

int __wrap_sd_varlink_reply(sd_varlink *link, sd_json_variant *parameters) {
        accepted = sd_json_variant_boolean(sd_json_variant_by_key(parameters, "verified"));
        return 0;
}

int __wrap_sd_varlink_error(sd_varlink *link, const char *error, sd_json_variant *parameters) {
        result_error = error;
        return 0;
}

int __wrap_sd_journal_send(const char *format, ...) {
        return 0;
}

static int get_property(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        if (!sd_bus_message_is_method_call(message, "org.freedesktop.DBus.Properties", "Get"))
                return 0;
        if (delayed) {
                assert(!pending);
                pending = sd_bus_message_ref(message);
                return 1;
        }
        return sd_bus_reply_method_return(message, "v", "b", locked);
}

static Verification *new_verification(uint64_t timeout) {
        Verification *v = calloc(1, sizeof *v);

        assert(v);
        assert(!g_verifications && g_n_verifications == 0);
        v->user = strdup("test-user");
        v->session = strdup("test");
        v->session_path = strdup(TEST_PATH);
        assert(v->user && v->session && v->session_path);
        v->uid = getuid();
        assert(sd_event_add_time_relative(g_event, &v->timeout, CLOCK_BOOTTIME,
                                         timeout, 0, on_verify_timeout, v) >= 0);
        assert(sd_event_source_get_time(v->timeout, &v->deadline_usec) >= 0);
        assert(prepare_monitor(v) >= 0);
        g_verifications = v;
        g_n_verifications = 1;
        accepted = false;
        result_error = NULL;
        submissions = 0;
        return v;
}

static void start_validation(uint64_t timeout) {
        Verification *v = new_verification(timeout);

        v->worker_finished = true;
        v->result_status = EXIT_SUCCESS;
        assert(verification_validate(v) >= 0);
}

static void await_completion(void) {
        for (unsigned i = 0; g_verifications && i < 500; i++)
                assert(sd_event_run(g_event, 10000) >= 0);
        assert(!g_verifications && g_n_verifications == 0);
}

static void await_request(void) {
        for (unsigned i = 0; !pending && i < 500; i++)
                assert(sd_event_run(g_event, 10000) >= 0);
        assert(pending);
}

static sd_varlink *prompt;

static int on_ask(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata) {
        assert(!prompt);
        prompt = sd_varlink_ref(link);
        return 1;
}

static void on_prompt_disconnect(sd_varlink_server *server, sd_varlink *link, void *userdata) {
        assert(prompt == link);
        prompt = sd_varlink_unref(prompt);
}

static void test_sleep_during_prompt(sd_bus *sender) {
        _cleanup_(sd_varlink_server_unrefp) sd_varlink_server *server = NULL;
        _cleanup_free_ char *address = NULL;
        Verification *v;
        sigset_t mask, saved;

        assert(getenv("XDG_RUNTIME_DIR"));
        assert(asprintf(&address, "%s/prompt", getenv("XDG_RUNTIME_DIR")) >= 0);
        assert(sd_varlink_server_new(&server, 0) >= 0);
        assert(sd_varlink_server_bind_method(server, "io.systemd.AskPassword.Ask", on_ask) >= 0);
        assert(sd_varlink_server_bind_disconnect(server, on_prompt_disconnect) >= 0);
        assert(sd_varlink_server_listen_address(server, address, 0600) >= 0);
        assert(sd_varlink_server_attach_event(server, g_event, 0) >= 0);
        sigemptyset(&mask);
        sigaddset(&mask, SIGCHLD);
        assert(sigprocmask(SIG_BLOCK, &mask, &saved) >= 0);
        v = new_verification(5000000);
        v->pid = verify_worker_fork(-1);
        assert(v->pid >= 0);
        if (v->pid == 0) {
                VerifyConversationContext context = { .address = address, .timeout_usec = 5000000 };
                const struct pam_message ask = { PAM_PROMPT_ECHO_OFF, "Test" };
                const struct pam_message *messages[] = { &ask };
                struct pam_response *response = NULL;

                (void) verify_pam_conversation(1, messages, &response, &context);
                _exit(EXIT_FAILURE);
        }
        assert(sd_event_add_child(g_event, &v->worker, v->pid, WEXITED, on_verify_done, v) >= 0);
        for (unsigned i = 0; !prompt && i < 300; i++)
                assert(sd_event_run(g_event, 10000) >= 0);
        assert(prompt);
        assert(sd_bus_emit_signal(sender, SLEEP_SIGNAL, "b", true) >= 0);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        assert(submissions == 0);
        for (unsigned i = 0; prompt && i < 300; i++)
                assert(sd_event_run(g_event, 10000) >= 0);
        assert(!prompt);
        assert(sigprocmask(SIG_SETMASK, &saved, NULL) >= 0);
}

static void test_sleep_during_completion(sd_bus *sender) {
        _cleanup_(sd_bus_flush_close_unrefp) sd_bus *other = NULL;
        _cleanup_(sd_bus_message_unrefp) sd_bus_message *direct = NULL;
        const char *destination;

        delayed = true;
        start_validation(2000000);
        await_request();
        assert(sd_bus_emit_signal(sender, SLEEP_SIGNAL, "b", true) >= 0);
        assert(sd_bus_reply_method_return(pending, "v", "b", false) >= 0);
        pending = sd_bus_message_unref(pending);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        assert(submissions == 0);

        assert(sd_bus_emit_signal(sender, SLEEP_SIGNAL, "b", false) >= 0);
        start_validation(2000000);
        await_request();
        assert(sd_bus_open_user(&other) >= 0);
        assert(sd_bus_emit_signal(other, SLEEP_SIGNAL, "b", true) >= 0);
        assert(sd_bus_get_unique_name(g_bus, &destination) >= 0);
        assert(sd_bus_message_new_signal(other, &direct, SLEEP_SIGNAL) >= 0);
        assert(sd_bus_message_set_destination(direct, destination) >= 0);
        assert(sd_bus_message_append(direct, "b", true) >= 0);
        assert(sd_bus_send(other, direct, NULL) >= 0);
        assert(sd_bus_get_name_creds(other, "org.freedesktop.login1", 0, NULL) >= 0);
        assert(sd_bus_emit_signal(sender, SLEEP_SIGNAL, "bb", true, true) >= 0);
        assert(sd_bus_emit_signal(sender, SLEEP_SIGNAL, "s", "true") >= 0);
        assert(sd_bus_emit_signal(sender, SLEEP_SIGNAL, "b", false) >= 0);
        assert(sd_bus_reply_method_return(pending, "v", "b", false) >= 0);
        pending = sd_bus_message_unref(pending);
        await_completion();
        assert(accepted && !result_error && submissions == 1);
        delayed = false;
}

int main(void) {
        sd_bus *sender = NULL;

        assert(sd_event_new(&g_event) >= 0);
        assert(sd_bus_open_user(&sender) >= 0);
        assert(sd_bus_attach_event(sender, g_event, 0) >= 0);
        assert(sd_bus_add_object(sender, NULL, TEST_PATH, get_property, NULL) >= 0);
        assert(sd_bus_request_name(sender, "org.freedesktop.login1", 0) >= 0);
        assert(sd_bus_open_user(&g_bus) >= 0);
        assert(sd_bus_attach_event(g_bus, g_event, 0) >= 0);
        assert(watch_logind(g_bus) >= 0);

        test_sleep_during_prompt(sender);
        test_sleep_during_completion(sender);

        start_validation(2000000);
        await_completion();
        assert(accepted && !result_error);

        delayed = true;
        start_validation(2000000);
        await_request();
        session_state = "closing";
        assert(sd_bus_reply_method_return(pending, "v", "b", false) >= 0);
        pending = sd_bus_message_unref(pending);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        session_state = "active";

        start_validation(2000000);
        await_request();
        session_state = NULL;
        assert(sd_bus_reply_method_return(pending, "v", "b", false) >= 0);
        pending = sd_bus_message_unref(pending);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        session_state = "active";
        delayed = false;

        locked = true;
        start_validation(2000000);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));

        delayed = true;
        locked = false;
        start_validation(100000);
        await_request();
        usleep(150000);
        assert(sd_bus_reply_method_return(pending, "v", "b", false) >= 0);
        pending = sd_bus_message_unref(pending);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationTimedOut"));

        start_validation(2000000);
        await_request();
        assert(sd_bus_emit_signal(sender, TEST_PATH, "org.freedesktop.DBus.Properties",
                                  "PropertiesChanged", NULL) >= 0);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        pending = sd_bus_message_unref(pending);

        start_validation(2000000);
        await_request();
        assert(sd_bus_emit_signal(sender, "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                                  "SessionRemoved", "so", "test", TEST_PATH) >= 0);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        pending = sd_bus_message_unref(pending);

        start_validation(2000000);
        await_request();
        assert(sd_bus_release_name(sender, "org.freedesktop.login1") >= 0);
        await_completion();
        assert(!accepted && streq(result_error, "io.platformd.Verify.VerificationCancelled"));
        pending = sd_bus_message_unref(pending);

        start_validation(2000000);
        on_disconnect(NULL, NULL, NULL);
        assert(!g_verifications && g_n_verifications == 0);
        assert(!accepted && !result_error);

        assert(!g_submissions);
        sd_bus_flush_close_unref(sender);
        g_bus = sd_bus_flush_close_unref(g_bus);
        g_event = sd_event_unref(g_event);
        return 0;
}
