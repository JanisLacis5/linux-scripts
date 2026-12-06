#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <getopt.h>
#include <locale.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <xdp/libxdp.h>

#include <net/if.h>
#include <linux/if_link.h>

struct datarec {
    __u64 packet_cnt;
    __u64 byte_cnt;
};

int print_stats(struct bpf_object* bpf_obj, __u32 key)
{
    const char mapname[] = "xdp_stats_map";
    const int cpu_cnt = libbpf_num_possible_cpus();
    struct datarec vals[cpu_cnt];
    __u64 total_packets = 0;
    __u64 total_bytes = 0;
    struct bpf_map* map;
    int map_fd = -1;

    map = bpf_object__find_map_by_name(bpf_obj, mapname);
    if (!map) {
        printf("Failed to find map '%s'\n", mapname);
        return -1;
    }

    map_fd = bpf_map__fd(map);
    if (map_fd < 0) {
        printf("Failed to get map fd\n");
        return -1;
    }

    if (bpf_map_lookup_elem(map_fd, &key, &vals)) {
        printf("failed to lookup element in bpf map for key %d\n", key);
        return -1;
    }

    for (int i = 0; i < cpu_cnt; ++i) {
        total_packets += vals[i].packet_cnt;
        total_bytes += vals[i].byte_cnt;
    }

    printf("%lld\t%lld\n", total_packets, total_bytes);
    return 0;
}

int main()
{
    const char prog_fname[] = "./build/xdp_kern.o";
    const char prog_name[] = "xdp_prog";
    const char iface_name[] = "veth1";
    struct bpf_prog_info info = {};
    __u32 info_len = sizeof(info);
    struct xdp_program* prog;
    char errmsg[512];
    int iface_idx = 0;
    int prog_fd;
    int err = 0;

    iface_idx = if_nametoindex(iface_name);
    if (!iface_idx) {
        perror("if_nametoindex");
        return errno;
    }

    DECLARE_LIBBPF_OPTS(bpf_object_open_opts, bpf_opts);
    DECLARE_LIBXDP_OPTS(xdp_program_opts, xdp_opts, 
            .open_filename = prog_fname,
            .prog_name = prog_name,
            .opts = &bpf_opts);

    prog = xdp_program__create(&xdp_opts);
    err = libxdp_get_error(prog);
    if (err) {
        libxdp_strerror(err, errmsg, sizeof(errmsg));
        printf("couldnt start the program, err: %s\n", errmsg);
        return err;
    }

    err = xdp_program__attach(prog, iface_idx, XDP_MODE_UNSPEC, 0);
    if (err) {
        libxdp_strerror(err, errmsg, sizeof(errmsg));
        printf("couldnt attach the program, err: %s\n", errmsg);
        return err;
    }

    prog_fd = xdp_program__fd(prog);
    err = bpf_obj_get_info_by_fd(prog_fd, &info, &info_len);
    if (err) {
        printf("couldnt get prog info: %s\n", strerror(errno));
        return err;
    }

    printf("success: loaded program %s to iface %s (idx %d)\n", prog_name, iface_name, iface_idx);

    setlocale(LC_NUMERIC, "en_US");
    printf("PACKETS\t|\tBYTES\n");
    while (1) {
        if (print_stats(xdp_program__bpf_obj(prog), XDP_PASS)) {
            printf("print_stats failed \n");
            return -1;
        }
        sleep(1);
    }

    return 0;
}
