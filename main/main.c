#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <bpf/libbpf.h>
#include "loader.h"
// #include "network.skel.h"

static volatile sig_atomic_t exiting = 0;
static void sig_handler(int sig) {
    exiting = 1;
}


int main(int argc, char* argv[]) {

	signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    
	return 0;
}
