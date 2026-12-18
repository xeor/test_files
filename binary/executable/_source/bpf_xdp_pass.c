// Minimal XDP program: passes every packet
#define SEC(name) __attribute__((section(name), used))

struct xdp_md;

SEC("xdp")
int xdp_pass(struct xdp_md *ctx) {
    return 2; // XDP_PASS
}

char _license[] SEC("license") = "GPL";
