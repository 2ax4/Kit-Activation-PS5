#ifndef PERMDEVACT_ICC_TRANSPORT_H
#define PERMDEVACT_ICC_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

enum { ICC_RESPONSE_CAPACITY = 256 };

/* Send one Floyd body through the guarded 2.50 kernel bridge. */
int icc_exchange(const uint8_t *body, size_t body_size,
                 uint8_t response[ICC_RESPONSE_CAPACITY]);

#endif
