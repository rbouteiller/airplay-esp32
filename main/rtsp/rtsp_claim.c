// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "rtsp_claim.h"

#include <string.h>

#include "plist.h"

// The request line starts with method, a space and path, and the path ends at
// a space or a query.
static bool request_is(const uint8_t *msg, size_t len, const char *method,
                       const char *path) {
  const size_t method_len = strlen(method);
  const size_t path_len = strlen(path);
  const size_t prefix_len = method_len + 1 + path_len;
  if (len <= prefix_len) {
    return false;
  }
  const char *req = (const char *)msg;
  if (memcmp(req, method, method_len) != 0 || req[method_len] != ' ' ||
      memcmp(req + method_len + 1, path, path_len) != 0) {
    return false;
  }
  const char end = req[prefix_len];
  return end == ' ' || end == '?';
}

static bool method_is(const uint8_t *msg, size_t len, const char *method) {
  const size_t method_len = strlen(method);
  return len > method_len && memcmp(msg, method, method_len) == 0 &&
         msg[method_len] == ' ';
}

// The body of a request: what follows the blank line that ends the header.
static const uint8_t *request_body(const uint8_t *msg, size_t len,
                                   size_t *body_len) {
  for (size_t i = 0; i + 4 <= len; i++) {
    if (memcmp(msg + i, "\r\n\r\n", 4) == 0) {
      *body_len = len - (i + 4);
      return msg + i + 4;
    }
  }
  *body_len = 0;
  return NULL;
}

// Requests that query the receiver, pair with it, authenticate or carry
// control traffic. /fp-setup and /auth-setup come before the SETUP that says
// what a connection is for: a MediaRemote controller sends /fp-setup too, and
// claiming there stopped the stream it came to control. The handshake keeps
// no state here, so a sender's SETUP or ANNOUNCE claims just as well.
static const struct {
  const char *method;
  const char *path;
} k_no_claim[] = {
    {"GET", "/info"},       {"POST", "/pair-setup"},  {"POST", "/pair-verify"},
    {"POST", "/pair-add"},  {"POST", "/pair-remove"}, {"POST", "/pair-list"},
    {"POST", "/configure"}, {"POST", "/feedback"},    {"POST", "/command"},
    {"POST", "/fp-setup"},  {"POST", "/auth-setup"},
};

rtsp_claim_t rtsp_request_claim(const uint8_t *msg, size_t len,
                                bool remote_control_only) {
  if (remote_control_only) {
    return RTSP_CLAIM_NONE;
  }
  if (!msg || len == 0) {
    return RTSP_CLAIM_NONE;
  }
  if (method_is(msg, len, "OPTIONS")) {
    return RTSP_CLAIM_NONE;
  }
  for (size_t i = 0; i < sizeof(k_no_claim) / sizeof(k_no_claim[0]); i++) {
    if (request_is(msg, len, k_no_claim[i].method, k_no_claim[i].path)) {
      return RTSP_CLAIM_NONE;
    }
  }
  if (method_is(msg, len, "SETUP")) {
    size_t body_len = 0;
    const uint8_t *body = request_body(msg, len, &body_len);
    bool remote_control = false;
    if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0 &&
        bplist_find_nested_bool(body, body_len, NULL, "isRemoteControlOnly",
                                &remote_control) &&
        remote_control) {
      return RTSP_CLAIM_REMOTE_CONTROL;
    }
  }
  return RTSP_CLAIM_SESSION;
}
