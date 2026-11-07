#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

/*
struct inet_sock {
	struct sock sk;
	struct ipv6_pinfo *pinet6;
	long unsigned int inet_flags;
	__be32 inet_saddr;
	__s16 uc_ttl;
	__be16 inet_sport;
	struct ip_options_rcu *inet_opt;
	atomic_t inet_id;
	__u8 tos;
	__u8 min_ttl;
	__u8 mc_ttl;
	__u8 pmtudisc;
	__u8 rcv_tos;
	__u8 convert_csum;
	int uc_index;
	int mc_index;
	__be32 mc_addr;
	u32 local_port_range;
	struct ip_mc_socklist *mc_list;
	struct inet_cork_full cork;
};

*/



SEC("kprobe/tcp_connect")
int BPF_KPROBE(trace_connect, struct sock *sk) {

    __u64 cookie = bpf_get_socket_cookie(sk);
    struct inet_sock* isk = (struct inet_sock *) sk;
	__u16 family = sk->__sk_common.skc_family;

	__be32 inet_saddr = isk->inet_saddr;
	__u16 inet_sport = bpf_ntohs(isk->inet_sport);

	__be32 inet_daddr = sk->__sk_common.skc_daddr;
	__u16 inet_dport = bpf_ntohs(sk->__sk_common.skc_dport);

	struct in6_addr saddr6 = sk->__sk_common.skc_v6_rcv_saddr;
	struct in6_addr daddr6 = sk->__sk_common.skc_v6_daddr;

	


} 
