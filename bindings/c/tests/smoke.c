#include "socialbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
            exit(1); \
        } \
    } while (0)

/* Receives until a response holds the text. */
static void expect(const socialbox_manager *manager, const char *text) {
    for (;;) {
        char *response = socialbox_receive(manager, 30000);
        if (response == NULL) {
            fprintf(stderr, "never received %s\n", text);
            exit(1);
        }
        bool found = strstr(response, text) != NULL;
        socialbox_string_free(response);
        if (found) {
            return;
        }
    }
}

int main(void) {
    CHECK(strlen(socialbox_version()) > 0);

    socialbox_manager_free(NULL);
    socialbox_string_free(NULL);
    CHECK(socialbox_client_new(NULL) == 0);
    CHECK(socialbox_receive(NULL, 0) == NULL);
    CHECK(!socialbox_send(NULL, 1, 1, "{}"));

    socialbox_manager *manager = socialbox_manager_new();
    CHECK(manager != NULL);
    CHECK(socialbox_receive(manager, 10) == NULL);

    uint32_t client = socialbox_client_new(manager);
    CHECK(client != 0);
    expect(manager, "\"waitParameters\"");
    CHECK(!socialbox_send(manager, client, 1, NULL));
    CHECK(!socialbox_send(manager, client, 0, "{\"@type\":\"listAccounts\"}"));
    CHECK(!socialbox_send(manager, client, -1, "{\"@type\":\"listAccounts\"}"));

    CHECK(socialbox_send(manager, client, 1, "not JSON"));
    expect(manager, "\"request_id\":1,\"object\":{\"@type\":\"error\"");
    CHECK(socialbox_send(manager, client, 2, "\"\xff\""));
    expect(manager, "\"request_id\":2,\"object\":{\"@type\":\"error\"");
    CHECK(socialbox_send(manager, client + 1, INT64_MAX, "{\"@type\":\"listAccounts\"}"));
    expect(manager, "\"request_id\":9223372036854775807,\"object\":{\"@type\":\"error\"");

    CHECK(socialbox_send(manager, client, 3,
        "{\"@type\":\"setParameters\",\"data_directory\":\"data\","
        "\"device_key\":{\"@type\":\"secret\",\"key\":\"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc\"},"
        "\"client_name\":\"smoke\",\"client_version\":\"1\"}"));
    expect(manager, "\"request_id\":3,\"object\":{\"@type\":\"ok\"}");
    expect(manager, "\"waitAccount\"");
    CHECK(socialbox_send(manager, client, 4, "{\"@type\":\"listAccounts\"}"));
    expect(manager, "\"request_id\":4,\"object\":{\"@type\":\"accounts\",\"accounts\":[]}");

    CHECK(socialbox_send(manager, client, 5, "{\"@type\":\"close\"}"));
    expect(manager, "\"closed\"");
    socialbox_manager_free(manager);

    printf("socialbox %s works\n", socialbox_version());
    return 0;
}
