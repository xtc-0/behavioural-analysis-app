#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define SSL_RBIO_OFFSET 0x50 // 32 bytes // 0x10
#define BIO_NUM_OFFSET  0x30 // 0x38

#define PRFILEDESC_SECRET_OFFSET 0x08 // offsetof(struct PRFileDesc, secret)
#define PRFILEDESC_LOWER_OFFSET  0x10 // offsetof(struct PRFileDesc, lower)
#define MDFILEDESC_OSFD_OFFSET   0x1c // offsetof(struct _MDFileDesc, osfd)
#define PRFILEPRIVATE_MD_OSFD_OFFSET 0x1c // Offset of md.osfd inside PRFilePrivate


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} rb SEC(".maps");

#define MAX_PAYLOAD_LEN 4096
struct network_data {
    char data[MAX_PAYLOAD_LEN];
    int socket_fd;
    int source; // 0 for SSL_write and 1 for PR_write
    int data_len;
};

char LICENSE[] SEC("license") = "GPL";


static __always_inline int extract_prfdesc_osfd(void *fd) {
    if (!fd) 
        return -1;

    void *current = fd;
    void *lower = NULL;
    int socket_fd = -1;

    #pragma unroll
    for (int i = 0; i < 5; i++) {
        lower = NULL;
        // Read current->lower (pass &lower as dst buffer)
        if (bpf_probe_read_user(&lower, sizeof(lower), current + PRFILEDESC_LOWER_OFFSET) != 0) {
            break;
        }

        // When lower is NULL, 'current' is the bottom OS layer
        if (!lower) {
            void *secret = NULL;
            // Read current->secret
            if (bpf_probe_read_user(&secret, sizeof(secret), current + PRFILEDESC_SECRET_OFFSET) == 0 && secret) {
                // Read secret->md.osfd at offset 0x20
                bpf_probe_read_user(&socket_fd, sizeof(socket_fd), secret + PRFILEPRIVATE_MD_OSFD_OFFSET);
            }
            break;
        }

        // Step down to next layer
        current = lower;
    }

    return socket_fd;
}

SEC("uprobe/PR_Write")
int BPF_UPROBE(uprobe_pr_write_entry, void *fd, const void *buf, int amount) {
    if (amount <= 0 || !buf || !fd) {
        return 0;
    }
    struct network_data *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    e->socket_fd = extract_prfdesc_osfd(fd);
    e->source = 1;

    __u32 copy_len = (__u32)amount;
    if (copy_len > sizeof(e->data)) {
        copy_len = sizeof(e->data);
    }
    e->data_len = copy_len;

    bpf_probe_read_user(e->data, copy_len, buf);
    
    bpf_ringbuf_submit(e, 0);
    return 0;
}