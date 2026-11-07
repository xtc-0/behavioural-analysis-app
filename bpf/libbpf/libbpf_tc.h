#ifndef LIBBPF_TC_H__
#define LIBBPF_TC_H__

#include <bpf/libbpf.h>
#include <net/if.h>
#include <stdio.h>
#include <errno.h>
#include <stdbool.h>

#define __ATTACH_TC(skel, prog_name, ifname, direction, err_qdisc, err_attach) \
    do { \
        int _ifindex = if_nametoindex(ifname); \
        if (!_ifindex) { \
            (err_attach) = -errno; \
            break; \
        } \
        DECLARE_LIBBPF_OPTS(bpf_tc_hook, _hook, \
            .ifindex = _ifindex, \
            .attach_point = (direction), \
        ); \
        (err_qdisc) = bpf_tc_hook_create(&_hook); \
        if ((err_qdisc) && (err_qdisc) != -EEXIST) { \
            break; \
        } \
        DECLARE_LIBBPF_OPTS(bpf_tc_opts, _opts, \
            .prog_fd = bpf_program__fd(skel->progs.prog_name), \
        ); \
        (err_attach) = bpf_tc_attach(&_hook, &_opts); \
    } while (false)


#define __CHECK_TC_PROGRAM(err_qdisc, err_attach, prog_name) \
    do { \
        if ((err_qdisc) && (err_qdisc) != -EEXIST) { \
            fprintf(stderr, "Failed to create TC hook for " #prog_name ": %d\n", (err_qdisc)); \
            return (err_qdisc); \
        } \
        if ((err_attach)) { \
            fprintf(stderr, "Failed to attach TC prog " #prog_name ": %d\n", (err_attach)); \
            return (err_attach); \
        } \
    } while (false)


#define __ATTACH_TC_CHECKED(skel, prog_name, ifname, direction) \
    do { \
        int _err_qdisc = 0, _err_attach = 0; \
        __ATTACH_TC(skel, prog_name, ifname, direction, _err_qdisc, _err_attach); \
        __CHECK_TC_PROGRAM(_err_qdisc, _err_attach, prog_name); \
    } while (false)

#define ATTACH_TC(skel, prog_name, ifname, direction) __ATTACH_TC_CHECKED(skel, prog_name, ifname, direction)
#define ATTACH_TC_INGRESS(skel, prog_name, ifname) __ATTACH_TC_CHECKED(skel, prog_name, ifname, BPF_TC_INGRESS)
#define ATTACH_TC_EGRESS(skel, prog_name, ifname) __ATTACH_TC_CHECKED(skel, prog_name, ifname, BPF_TC_EGRESS)

#endif // LIBBPF_TC_H__