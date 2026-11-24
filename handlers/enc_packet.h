#ifndef __ENC_PACKET_H
#define __ENC_PACKET_H

#include <stdio.h>
#include <ctype.h>
#include <linux/types.h>
#include "events/events_net.h"

static void print_hex_dump(const __u8 *buf, __u32 len);

int handle_enc_packet(void *ctx, void *data, size_t size);


#endif // __ENC_PACKET_H