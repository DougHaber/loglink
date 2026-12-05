// SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-only
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#define CORE __attribute__((preserve_access_index))
struct net { struct { unsigned int inum; } ns; } CORE;
struct sock_common {
    __u16 skc_family, skc_num, skc_dport;
    __u32 skc_daddr, skc_rcv_saddr;
    struct in6_addr skc_v6_daddr, skc_v6_rcv_saddr;
    struct { struct net *net; } skc_net;
} CORE;
struct inode { unsigned long i_ino; } CORE;
struct file { struct inode *f_inode; } CORE;
struct socket { struct file *file; } CORE;
struct sock { struct sock_common __sk_common; struct socket *sk_socket; } CORE;
struct iovec { void *iov_base; unsigned long iov_len; } CORE;
struct iov_iter {
    unsigned char iter_type;
    unsigned long iov_offset, count, nr_segs;
    void *ubuf;
    const struct iovec *__iov, *iov;
} CORE;
enum iter_type { ITER_UBUF, ITER_IOVEC };
struct msghdr { void *msg_name; struct iov_iter msg_iter; } CORE;
#define PAYLOAD_SIZE 4096
struct event {
    __u64 time, socket, process_start;
    __u32 argv_size;
    __u8 argv[512];
    __u32 pid, uid, ns, size, captured;
    __u16 local_port, peer_port, family, kind;
    char comm[16];
    __u8 local[16], peer[16], data[PAYLOAD_SIZE];
};
struct state { struct sock *sk; void *name, *buf; unsigned long avail;
    const struct iovec *iov;
    unsigned long nr_segs, offset;
    __u8 local[16], peer[16];
    __u16 family, local_port, peer_port;
};
// A Fast Open send can enter tcp_v4_connect or tcp_v6_connect before returning.
enum { IO_CALL, CONNECT_CALL };
struct pending_key { __u64 task, operation; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, struct pending_key);
    __type(value, struct state);
} pending SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 24); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2); __type(key,__u32); __type(value,__u64); } drops SEC(".maps");
// A task pointer stays stable when a non-leader exec changes its numeric TID.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __type(key, __u64);
    __type(value, __u8);
} followed SEC(".maps");

struct launcher_id { __u64 dev, ino; __u32 tid, pad; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct launcher_id);
} launcher SEC(".maps");

const volatile __u8 capture_argv = 0;
const volatile __u8 follow_only = 0;

static __always_inline void count_loss(__u32 index) {
    __u64 *count = bpf_map_lookup_elem(&drops, &index);
    if (count) __sync_fetch_and_add(count, 1);
}

struct mm_struct { unsigned long arg_start, arg_end; } CORE;
struct task_struct { struct mm_struct *mm; __u64 start_boottime; int pid; struct task_struct *group_leader; char comm[16]; } CORE;
SEC("raw_tracepoint/sched_process_fork")
int follow_fork(struct bpf_raw_tracepoint_args *args) {
    __u64 parent = bpf_get_current_task();
    if (!bpf_map_lookup_elem(&followed, &parent)) {
        __u32 zero = 0;
        struct launcher_id *id = bpf_map_lookup_elem(&launcher, &zero);
        struct bpf_pidns_info local = {};
        if (!id || !id->tid || bpf_get_ns_current_pid_tgid(id->dev, id->ino, &local, sizeof(local))
            || local.pid != id->tid) return 0;
    }
    {
        __u64 child = args->args[1];
        __u8 yes = 1;
        if (bpf_map_update_elem(&followed, &child, &yes, BPF_ANY)) count_loss(1);
    }
    return 0;
}
SEC("raw_tracepoint/sched_process_exit")
int task_exit(struct bpf_raw_tracepoint_args *args) {
    // Both sched_process_exit and sched_process_free pass the task as argument 0.
    __u64 id = args->args[0];
    // A missed return can leave state behind until the owning task exits.
    struct pending_key key = {id, IO_CALL};
    bpf_map_delete_elem(&pending, &key);
    key.operation = CONNECT_CALL;
    bpf_map_delete_elem(&pending, &key);
    if (follow_only) bpf_map_delete_elem(&followed, &id);
    return 0;
}
static __always_inline int enter(struct sock *sk, struct msghdr *msg, void *name, __u64 operation) {
    __u64 task = bpf_get_current_task();
    if (follow_only && !bpf_map_lookup_elem(&followed, &task)) return 0;
    struct state s = {.sk = sk, .name = name};
    if (msg) {
        s.name = BPF_CORE_READ(msg, msg_name);
        unsigned char type = BPF_CORE_READ(msg, msg_iter.iter_type);
        unsigned long off = BPF_CORE_READ(msg, msg_iter.iov_offset);
        unsigned long count = BPF_CORE_READ(msg, msg_iter.count);
        if (type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
            s.buf = BPF_CORE_READ(msg, msg_iter.ubuf) + off;
            s.avail = count;
        } else if (type == bpf_core_enum_value(enum iter_type, ITER_IOVEC)) {
            const struct iovec *iov;
            if (bpf_core_field_exists(msg->msg_iter.__iov))
                iov = BPF_CORE_READ(msg, msg_iter.__iov);
            else
                iov = BPF_CORE_READ(msg, msg_iter.iov);
            s.iov = iov;
            s.nr_segs = BPF_CORE_READ(msg, msg_iter.nr_segs);
            s.offset = off;
            s.avail = count;
        }
    }
    struct pending_key key = {task, operation};
    if (bpf_map_update_elem(&pending, &key, &s, BPF_ANY)) count_loss(0);
    return 0;
}
// The stored cursor addresses the caller's kernel-owned iovec array, which
// remains live through the socket function's return probe. The iterator in
// msghdr itself may already have advanced by then.
struct payload_scratch {
    // Give the verifier independent bounds for destination offset and length.
    // Only the first PAYLOAD_SIZE bytes are ever returned to userspace.
    __u8 data[2 * PAYLOAD_SIZE];
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct payload_scratch);
} payloads SEC(".maps");

struct gather {
    struct payload_scratch *scratch;
    const struct iovec *iov;
    unsigned long offset;
    __u32 limit, copied;
};

static long gather_segment(__u32 index, void *ctx) {
    struct gather *g = ctx;
    __u32 pos = g->copied;
    if (pos >= PAYLOAD_SIZE || pos >= g->limit) return 1;
    struct iovec v;
    if (bpf_probe_read_kernel(&v, sizeof(v), &g->iov[index])) return 1;
    unsigned long offset = index == 0 ? g->offset : 0;
    if (offset > v.iov_len) return 1;
    unsigned long n = v.iov_len - offset;
    if (n > g->limit - pos) n = g->limit - pos;
    if (n > PAYLOAD_SIZE) return 1;
    if (n && bpf_probe_read_user(g->scratch->data + pos, n, v.iov_base + offset))
        return 1;
    g->copied = pos + n;
    return g->copied == g->limit;
}

static __always_inline void capture_payload(struct event *e, struct state *s, unsigned long n) {
    if (n > s->avail) n = s->avail;
    if (n > PAYLOAD_SIZE) n = PAYLOAD_SIZE;
    if (!n) return;
    if (s->iov && s->nr_segs > 1) {
        __u32 zero = 0;
        struct payload_scratch *scratch = bpf_map_lookup_elem(&payloads, &zero);
        if (!scratch) return;
        struct gather g = {.scratch = scratch, .iov = s->iov, .offset = s->offset, .limit = n};
        // Linux accepts up to UIO_MAXIOV (1024) descriptors per operation.
        __u32 segments = s->nr_segs > 1024 ? 1024 : s->nr_segs;
        bpf_loop(segments, gather_segment, &g, 0);
        __u32 copied = g.copied;
        if (copied <= PAYLOAD_SIZE &&
            !bpf_probe_read_kernel(e->data, copied, scratch->data))
            e->captured = copied;
        return;
    }
    void *buf = s->buf;
    if (s->iov && s->nr_segs == 1) {
        struct iovec v;
        if (bpf_probe_read_kernel(&v, sizeof(v), s->iov) || s->offset >= v.iov_len)
            return;
        if (n > v.iov_len - s->offset) n = v.iov_len - s->offset;
        buf = v.iov_base + s->offset;
    }
    barrier_var(n);
    if (buf && n <= PAYLOAD_SIZE && !bpf_probe_read_user(e->data, n, buf)) e->captured = n;
}
static __always_inline int emit(struct state *s, int kind, long result) {
    struct sock *sk = s->sk;
    if (!sk || (unsigned long)sk >= (unsigned long)-4095 || (kind >= 3 && result < 0)) return 0;
    __u64 task_key = bpf_get_current_task();
    if (follow_only && !bpf_map_lookup_elem(&followed, &task_key)) return 0;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        count_loss(0);
        return 0;
    }
    e->time = bpf_ktime_get_boot_ns();
    e->socket = (__u64)sk;
    if (kind == 3 || kind == 4) {
        // The sockfs inode belongs to the socket lifetime, including across dup/fork.
        unsigned long ino = BPF_CORE_READ(sk, sk_socket, file, f_inode, i_ino);
        // Without a file-backed socket, prefer an extra row to suppressing a new socket.
        e->socket = ino ? ino : (1ULL << 63) | e->time;
    }
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid();
    e->kind = kind;
    e->captured = 0;
    e->size = kind >= 3 ? result : 0;
    e->ns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
    // Pair the process ID with its leader's name even when a worker performs the I/O.
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ_INTO(&e->comm, task, group_leader, comm))
        bpf_get_current_comm(e->comm, sizeof(e->comm));
    e->argv_size = 0;
    e->process_start = 0;
    if (capture_argv) {
        e->process_start = BPF_CORE_READ(task, group_leader, start_boottime);
        struct mm_struct *mm = BPF_CORE_READ(task, mm);
        unsigned long start = BPF_CORE_READ(mm, arg_start);
        unsigned long end = BPF_CORE_READ(mm, arg_end);
        if (start && end > start) {
            unsigned long len = end - start;
            unsigned int n = len > sizeof(e->argv) ? sizeof(e->argv) : len;
            if (!bpf_probe_read_user(e->argv, n, (void *)start))
                e->argv_size = len > n ? n + 1 : n;
        }
    }
    e->local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    e->peer_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    e->family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (e->family == 2) {
        BPF_CORE_READ_INTO((__u32 *)e->local, sk, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO((__u32 *)e->peer, sk, __sk_common.skc_daddr);
    } else {
        BPF_CORE_READ_INTO((struct in6_addr *)e->local, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO((struct in6_addr *)e->peer, sk, __sk_common.skc_v6_daddr);
    }
    if (s->name) {
        struct sockaddr_in6 addr = {};
        bpf_probe_read_kernel(&addr, sizeof(struct sockaddr_in), s->name);
        if (addr.sin6_family == 2) {
            __builtin_memcpy(e->peer, (char *)&addr + 4, 4);
            e->peer_port = bpf_ntohs(addr.sin6_port);
        } else if (addr.sin6_family == 10) {
            bpf_probe_read_kernel(&addr, sizeof(addr), s->name);
            __builtin_memcpy(e->peer, &addr.sin6_addr, 16);
            e->peer_port = bpf_ntohs(addr.sin6_port);
        }
    }
    if (s->family) {
        e->family = s->family;
        __builtin_memcpy(e->local, s->local, 16);
        __builtin_memcpy(e->peer, s->peer, 16);
        e->local_port = s->local_port;
        e->peer_port = s->peer_port;
    }
    if (result > 0 && kind >= 3) capture_payload(e, s, result);
    bpf_ringbuf_submit(e, 0);
    return 0;
}
static __always_inline int leave(int kind, long result) {
    struct pending_key key = {bpf_get_current_task(), kind == 1 ? CONNECT_CALL : IO_CALL};
    struct state *s = bpf_map_lookup_elem(&pending, &key);
    if (s) { emit(s, kind, result); bpf_map_delete_elem(&pending, &key); }
    return 0;
}
// CO-RE register access for x86-64 and arm64.
struct pt_regs___x { unsigned long di, si, ax, cx; } CORE;
struct pt_regs___a { unsigned long regs[31]; } CORE;
#define REG(x,a) (bpf_core_field_exists(((struct pt_regs___x *)ctx)->di) ? \
    BPF_CORE_READ((struct pt_regs___x *)ctx,x) : BPF_CORE_READ((struct pt_regs___a *)ctx,regs[a]))
struct sk_buff { unsigned char *head; __u16 network_header, transport_header; } CORE;
static __always_inline int endpoints(struct sk_buff *skb, int incoming) {
    struct pending_key key = {bpf_get_current_task(), IO_CALL};
    struct state *s = bpf_map_lookup_elem(&pending, &key);
    if (!s || !skb) return 0;
    unsigned char *head = BPF_CORE_READ(skb, head);
    unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
    unsigned char version = 0;
    bpf_probe_read_kernel(&version, 1, ip);
    __u8 *src = incoming ? s->peer : s->local;
    __u8 *dst = incoming ? s->local : s->peer;
    if ((version >> 4) == 4) {
        bpf_probe_read_kernel(src, 4, ip + 12);
        bpf_probe_read_kernel(dst, 4, ip + 16);
        s->family = 2;
    } else if ((version >> 4) == 6) {
        bpf_probe_read_kernel(src, 16, ip + 8);
        bpf_probe_read_kernel(dst, 16, ip + 24);
        s->family = 10;
    } else return 0;
    __u16 ports[2] = {};
    bpf_probe_read_kernel(ports, sizeof(ports), head + BPF_CORE_READ(skb, transport_header));
    s->local_port = bpf_ntohs(ports[incoming ? 1 : 0]);
    s->peer_port = bpf_ntohs(ports[incoming ? 0 : 1]);
    return 0;
}
SEC("kprobe") int udp_in(void *ctx) { return endpoints((void *)REG(si,1), 1); }
SEC("kprobe") int udp_out4(void *ctx) { return endpoints((void *)REG(si,1), 0); }
SEC("kprobe") int udp_out6(void *ctx) { return endpoints((void *)REG(di,0), 0); }
// A mapped IPv6 connect calls tcp_v4_connect inside tcp_v6_connect.
// Keep the outer sockaddr and wait for the IPv6 source address to be finalized.
SEC("kprobe") int connect4_entry(void *ctx) {
    struct sock *sk = (void *)REG(di,0);
    if (BPF_CORE_READ(sk, __sk_common.skc_family) != 2) return 0;
    return enter(sk, 0, (void *)REG(si,1), CONNECT_CALL);
}
SEC("kretprobe") int connected4(void *ctx) {
    struct pending_key key = {bpf_get_current_task(), CONNECT_CALL};
    struct state *s = bpf_map_lookup_elem(&pending, &key);
    if (!s) return 0;
    // Read the map value normally. Only the kernel socket needs relocation.
    struct sock *sk = s->sk;
    if (BPF_CORE_READ(sk, __sk_common.skc_family) == 2) {
        emit(s, 1, (int)REG(ax,0));
        bpf_map_delete_elem(&pending, &key);
    }
    return 0;
}
SEC("kprobe") int connect_entry(void *ctx) { return enter((void *)REG(di,0), 0, (void *)REG(si,1), CONNECT_CALL); }
SEC("kprobe") int io_entry(void *ctx) { return enter((void *)REG(di,0), (void *)REG(si,1), 0, IO_CALL); }
// TCP and UDP recvmsg take their input flags in the fourth argument.
enum { recv_oob = 0x01, recv_peek = 0x02, recv_trunc = 0x20, recv_errqueue = 0x2000 };
SEC("kprobe") int udp_recv_entry(void *ctx) {
    if (REG(cx,3) & (recv_peek | recv_errqueue)) {
        struct pending_key key = {bpf_get_current_task(), IO_CALL};
        bpf_map_delete_elem(&pending, &key);
        return 0;
    }
    // UDP MSG_TRUNC still copies the datagram prefix that fits in the buffer.
    return enter((void *)REG(di,0), (void *)REG(si,1), 0, IO_CALL);
}
SEC("kprobe") int tcp_recv_entry(void *ctx) {
    unsigned int flags = REG(cx,3);
    // These reads do not consume bytes from the normal TCP stream.
    if (flags & (recv_peek | recv_oob | recv_errqueue)) {
        struct pending_key key = {bpf_get_current_task(), IO_CALL};
        bpf_map_delete_elem(&pending, &key);
        return 0;
    }
    // MSG_TRUNC consumes bytes without copying them into the caller's buffer.
    struct msghdr *msg = flags & recv_trunc ? 0 : (void *)REG(si,1);
    return enter((void *)REG(di,0), msg, 0, IO_CALL);
}
SEC("kretprobe") int accepted(void *ctx) { struct state s = {.sk=(void *)REG(ax,0)}; return emit(&s,2,0); }
#define EXIT(fn,kind) SEC("kretprobe") int fn(void *ctx) { return leave(kind,(int)REG(ax,0)); }
EXIT(connected,1)
EXIT(udp_sent,3)
EXIT(udp_received,4)
EXIT(tcp_sent,5)
EXIT(tcp_received,6)
const struct event *unused_event __attribute__((unused));
char LICENSE[] SEC("license") = "Dual BSD/GPL";
