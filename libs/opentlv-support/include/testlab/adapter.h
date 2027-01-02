/* SPDX-FileCopyrightText: 2026 Marek Cingel */
/* SPDX-License-Identifier: MIT */

/* The boundary between a native OpenTLV adapter and the shared Probe session.
 * An adapter describes itself in a testlab_adapter and calls testlab_run from
 * main. The session handles the protocol records. The adapter makes every
 * OpenTLV call and decides every result. Usable from C99 and C++17. */

#ifndef TESTLAB_ADAPTER_H
#define TESTLAB_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct testlab_field {
  size_t width; /* 1 to 8 octets */
  int little_endian;
} testlab_field;

typedef struct testlab_bytes {
  const uint8_t *data; /* May be null when size is 0. */
  size_t size;
} testlab_bytes;

/* A decode request. It is valid until the observer returns. */
typedef struct testlab_request {
  testlab_field tag;
  testlab_field length;
  testlab_bytes octets;
} testlab_request;

typedef struct testlab_result testlab_result;

/* Appends an element. The tag is in wire order, and the session writes it with
 * the most significant octet first. Both views are copied. */
void testlab_add_element(testlab_result *result, testlab_bytes wire_tag, testlab_field tag, testlab_bytes value);

/* An observer calls exactly one of the following functions. Text is copied. */

/* The library accepted the input as the elements added so far. */
void testlab_accept(testlab_result *result);
/* The library rejected the input. Elements added before are not reported. */
void testlab_reject(testlab_result *result, const char *reason);
/* The adapter cannot run the request. limit is the ID of a declared limit, or null. */
void testlab_unsupported(testlab_result *result, const char *cause, const char *limit);
/* An unexpected library error. The process ends with this message on standard error. */
void testlab_fail(testlab_result *result, const char *message);

/* An observer must not throw an exception. */
typedef void (*testlab_observer)(const testlab_request *request, testlab_result *result);

/* Declares one request of the Fixed format for every tag and length configuration. */
typedef struct testlab_support {
  const char *operation; /* The session reads the input of "decode" with the view "sequence" only. */
  const char *strictness;
  const char *view;
  testlab_observer observe;
} testlab_support;

typedef struct testlab_limit {
  const char *id;
  const char *description;
} testlab_limit;

typedef struct testlab_adapter {
  const char *name;
  const char *version;
  const testlab_support *supports;
  size_t support_count;
  const testlab_limit *limits; /* The complete list. May be null when limit_count is 0. */
  size_t limit_count;
} testlab_adapter;

/* Runs one Probe session on standard input and output. Returns the exit status of the process. */
int testlab_run(const testlab_adapter *adapter);

#ifdef __cplusplus
}
#endif

#endif
