#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct datarec {
    __u64 packet_cnt;
    __u64 byte_cnt;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct datarec);
    __uint(max_entries, 5);
} xdp_stats_map SEC(".maps");

SEC("xdp")
int xdp_prog(struct xdp_md* ctx)
{
    __u32 action = XDP_PASS;
    struct datarec* rec;

    rec = bpf_map_lookup_elem(&xdp_stats_map, &action);
    if (!rec)
        return XDP_ABORTED;

    rec->packet_cnt++;
    rec->byte_cnt += ctx->data_end - ctx->data;
    return action;
}

char LICENSE[] SEC("license") = "GPL";
