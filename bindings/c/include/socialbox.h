/*
 * Socialbox for C, and for every language that can call C.
 *
 * A manager owns clients, and each client is one account. Requests go in and responses come out as JSON:
 *
 *     socialbox_manager *manager = socialbox_manager_new();
 *     uint32_t client = socialbox_client_new(manager);
 *     socialbox_send(manager, client, 1, "{\"@type\":\"setParameters\",\"data_directory\":\"data\","
 *         "\"device_key\":{\"@type\":\"passphrase\",\"passphrase\":\"correct horse\"},"
 *         "\"client_name\":\"example\",\"client_version\":\"1.0\"}");
 *     char *response = socialbox_receive(manager, 1000);
 *     // {"client_id":1,"request_id":0,"object":{"@type":"updateAccountState","state":{"@type":"waitParameters"}}}
 *     socialbox_string_free(response);
 *
 * Requests are the variants of rsocialbox::engine::Request and objects those of rsocialbox::engine::Object: "@type" is the
 * name of the variant in camelCase, beside its fields. Fields keep their names, and bytes are unpadded base64url.
 *
 * Every request gets one response with its request_id. A request that cannot be read or fails gets an object
 * {"@type":"error","code":...,"message":...}. A request_id of 0 marks an update, which can come at any time.
 *
 * Any thread may call any function, except that socialbox_manager_free must be the last call on a manager, once every other
 * call has returned. Do not use a manager in a child process after fork().
 *
 * To link the static library, also link the system libraries that static-libs.txt lists. On Windows, build with /MT.
 */
#ifndef SOCIALBOX_H
#define SOCIALBOX_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct socialbox_manager socialbox_manager;

/* The library's version, such as "1.0.0". Do not free it. */
const char *socialbox_version(void);

/* Makes a manager. One serves every account of an app. Returns NULL when its threads cannot start. */
socialbox_manager *socialbox_manager_new(void);

/*
 * Stops every client and frees the manager, which may be NULL. Nothing is saved: to keep a session, first send its client
 * {"@type":"close"} and receive its "closed" state.
 */
void socialbox_manager_free(socialbox_manager *manager);

/* Makes a client and returns its id, or 0 when manager is NULL. */
uint32_t socialbox_client_new(const socialbox_manager *manager);

/*
 * Sends a request, a NUL-terminated UTF-8 string that is copied. Does not wait for the answer. Returns false, and sends
 * nothing, when manager or request is NULL or request_id is less than 1.
 */
bool socialbox_send(const socialbox_manager *manager, uint32_t client_id, int64_t request_id, const char *request);

/*
 * Waits up to timeout_ms for the next response or update of any client. Returns NULL when none came, else a NUL-terminated
 * UTF-8 string to free with socialbox_string_free.
 */
char *socialbox_receive(const socialbox_manager *manager, uint32_t timeout_ms);

/* Frees a string that socialbox_receive returned. It may be NULL. */
void socialbox_string_free(char *string);

#ifdef __cplusplus
}
#endif

#endif
