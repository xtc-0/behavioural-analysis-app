#ifndef __UNENC_PACKET_H
#define __UNENC_PACKET_H

#include <stdio.h>
#include <ctype.h>
#include <linux/types.h>
#include "events/events_net.h"


int handle_unenc_packet(void *ctx, void *data, size_t size);

#endif // __UNENC_PACKET_H