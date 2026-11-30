//go:build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define IP_FRAG_OFFSET 0x1fff

struct vlanhdr {
    __be16 tci;
    __be16 proto;
};

struct flow_key {
    __u8 src[16];
    __u8 dst[16];
    __u16 sport;
    __u16 dport;
    __u8 proto;
    __u8 family;
    __u8 pad[2];
};

struct flow_val {
    __u64 pkts;
    __u64 bytes;
    __u64 first_ns;
    __u64 last_ns;
    __u8 tcp_flags;
    __u8 pad[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flows SEC(".maps");

// Returns -1 for anything that isn't v4 or v6
static __always_inline int parse(void *data, void *data_end, struct flow_key *key, __u8 *tcp_flags)
{
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    void *l3 = eth + 1;
    __be16 h_proto = eth->h_proto;
    if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
        struct vlanhdr *vlan = l3;
        if ((void *)(vlan + 1) > data_end)
            return -1;
        h_proto = vlan->proto;
        l3 = vlan + 1;
    }

    void *l4;
    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = l3;
        if ((void *)(ip + 1) > data_end || ip->ihl < 5)
            return -1;
        key->family = 4;
        key->proto = ip->protocol;
        __builtin_memcpy(key->src, &ip->saddr, 4);
        __builtin_memcpy(key->dst, &ip->daddr, 4);
        if (ip->frag_off & bpf_htons(IP_FRAG_OFFSET))
            return 0;
        l4 = l3 + ip->ihl * 4;
    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > data_end)
            return -1;
        key->family = 6;
        key->proto = ip6->nexthdr;
        __builtin_memcpy(key->src, &ip6->saddr, 16);
        __builtin_memcpy(key->dst, &ip6->daddr, 16);
        l4 = ip6 + 1;
    } else {
        return -1;
    }

    if (key->proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return 0;
        key->sport = bpf_ntohs(tcp->source);
        key->dport = bpf_ntohs(tcp->dest);
        *tcp_flags = ((__u8 *)tcp)[13]; // CWR..FIN
    } else if (key->proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return 0;
        key->sport = bpf_ntohs(udp->source);
        key->dport = bpf_ntohs(udp->dest);
    }
    return 0;
}

SEC("xdp")
int flow_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct flow_key key;
    __u8 tcp_flags = 0;

    __builtin_memset(&key, 0, sizeof(key));
    if (parse(data, data_end, &key, &tcp_flags) < 0)
        return XDP_PASS;

    __u64 now = bpf_ktime_get_ns();
    __u64 len = data_end - data;

    struct flow_val *val = bpf_map_lookup_elem(&flows, &key);
    if (val) {
        val->pkts++;
        val->bytes += len;
        val->last_ns = now;
        val->tcp_flags |= tcp_flags;
    } else {
        struct flow_val init = {
            .pkts = 1,
            .bytes = len,
            .first_ns = now,
            .last_ns = now,
            .tcp_flags = tcp_flags,
        };
        bpf_map_update_elem(&flows, &key, &init, BPF_NOEXIST);
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
