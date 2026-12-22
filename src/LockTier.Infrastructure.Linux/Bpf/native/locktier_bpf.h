// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Shared layout of the LockTier BPF verdict maps and ring-buffer events
 * (docs/LINUX_EBPF.md §2). Included by the BPF program (locktier_connect.bpf.c),
 * the user-space event helper (locktier-bpf-events.c) and mirrored byte for byte
 * by Bpf/BpfLayout.cs on the .NET side, which writes map entries through
 * `bpftool map update … key hex … value hex …`. Every field is explicitly
 * sized and the structs are packed so the hex encoding is identical on both
 * sides; bump LOCKTIER_BPF_ABI when anything here changes.
 */
#ifndef LOCKTIER_BPF_H
#define LOCKTIER_BPF_H

#define LOCKTIER_BPF_ABI 2

/* Pin layout under /sys/fs/bpf/locktier (BpfEnginePaths mirrors these). */
#define LOCKTIER_BPF_PIN_DIR "/sys/fs/bpf/locktier"
#define LOCKTIER_BPF_MAP_DIR "/sys/fs/bpf/locktier/maps"
#define LOCKTIER_BPF_EVENTS_MAP "locktier_events"
#define LOCKTIER_BPF_EXE_MAP "locktier_exe_verdicts"
#define LOCKTIER_BPF_CGROUP_MAP "locktier_cgroup_verdicts"
#define LOCKTIER_BPF_STATS_MAP "locktier_stats"
#define LOCKTIER_BPF_SELFCHECK_MAP "locktier_selfcheck"

/* locktier_verdict.action */
#define LOCKTIER_ACTION_ALLOW 1u
#define LOCKTIER_ACTION_BLOCK 2u

/* locktier_verdict.proto_mask bits (connect() protocol of the socket). */
#define LOCKTIER_PROTO_TCP 1u
#define LOCKTIER_PROTO_UDP 2u
#define LOCKTIER_PROTO_OTHER 4u
#define LOCKTIER_PROTO_ANY (LOCKTIER_PROTO_TCP | LOCKTIER_PROTO_UDP | LOCKTIER_PROTO_OTHER)

/* locktier_event.source: which map produced the verdict. */
#define LOCKTIER_SOURCE_CGROUP 1u
#define LOCKTIER_SOURCE_EXE 2u

/* locktier_stats indices. */
#define LOCKTIER_STAT_LOOKUPS 0
#define LOCKTIER_STAT_BLOCKED 1
#define LOCKTIER_STAT_EVENTS_DROPPED 2
#define LOCKTIER_STAT_ALLOWED_LOOPBACK 3
#define LOCKTIER_STAT_COUNT 4

/* Key of locktier_exe_verdicts (ABI 2): the executable's inode identity.
 * dev_major/minor are the kernel's MAJOR()/MINOR() of inode->i_sb->s_dev (the
 * superblock device: mountinfo field 3, NOT stat's st_dev on btrfs), ino is
 * inode->i_ino, subvol is the btrfs subvolume (root objectid,
 * BTRFS_I(inode)->root->root_key.objectid; statx STATX_SUBVOL in user space) and
 * 0 on every other filesystem. btrfs inode numbers are unique per subvolume
 * only, so without subvol two binaries could share a key. 24 bytes, naturally
 * aligned (packed changes nothing). ABI 1 had no subvol (16 bytes). */
struct locktier_exe_key {
    __u32 dev_major;
    __u32 dev_minor;
    __u64 ino;
    __u64 subvol;
} __attribute__((packed));

/* locktier_selfcheck.flags */
#define LOCKTIER_SELFCHECK_BTRFS_CORE 1u  /* btrfs_inode/btrfs_root relocated (btrfs BTF present at load) */
#define LOCKTIER_SELFCHECK_EXE_BTRFS 2u   /* the recorded exe lives on btrfs (s_magic) */

/* Value of locktier_selfcheck[0] (ARRAY, one entry). The daemon writes its tgid,
 * makes one connect(), reads back the key the program computed for its own
 * exe and compares it with the user-space key; then writes 0 to stop
 * recording. 40 bytes. */
struct locktier_selfcheck {
    __u32 target_tgid;
    __u32 hits;
    struct locktier_exe_key key;
    __u32 flags;
    __u32 reserved;
} __attribute__((packed));

/* Value of both verdict maps. rule_id is the .NET Guid's ToByteArray() order
 * (mixed-endian), carried opaquely so events can name the rule without a
 * second lookup. 24 bytes. */
struct locktier_verdict {
    __u8 action;
    __u8 proto_mask;
    __u16 reserved;
    __u32 rule_generation;
    __u8 rule_id[16];
} __attribute__((packed));

/* Ring-buffer record for every verdict that came from a map entry (blocked, or
 * allowed by an explicit allow entry). Connections without an entry pass
 * through silently: they are not LockTier's to report and cost two hash lookups.
 * 72 bytes. */
struct locktier_event {
    __u64 ts_ns;          /* bpf_ktime_get_ns(), monotonic */
    __u64 cgroup_id;      /* bpf_get_current_cgroup_id() */
    __u64 ino;            /* exe inode, 0 when the task has no mm (kernel thread) */
    __u32 pid;            /* tgid */
    __u32 dev_major;
    __u32 dev_minor;
    __u32 rule_generation;
    __u16 family;         /* AF_INET / AF_INET6 */
    __u16 dport;          /* host order */
    __u8 proto;           /* IPPROTO_* */
    __u8 verdict;         /* LOCKTIER_ACTION_* */
    __u8 source;          /* LOCKTIER_SOURCE_* */
    __u8 hook;            /* 1 connect, 2 sendmsg */
    __u8 daddr[16];       /* network order; IPv4 in the first 4 bytes */
    __u8 rule_id[16];
} __attribute__((packed));

#endif /* LOCKTIER_BPF_H */
