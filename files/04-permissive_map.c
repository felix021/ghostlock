/*
 * 04-permissive_map.c — 用 permissive_map 让所有 SELinux 域放行的最小模块示例。
 *
 * 背景：
 *   有些华为内核把 selinux_state 的 enforcing 指针指向 hypervisor 保护内存，
 *   手动改会深砖。另一种做法是保持 enforcing 字节不动，把策略库复制一份，
 *   把副本里的 permissive_map（按域标记 permissive 的位图）全部置 1，
 *   再把 selinux_state 的 policy 指针换成副本。
 *
 *   这样 initialized 仍是 1，SID/上下文转换、exec 切域、新文件打标都正常，
 *   只是每次权限检查都带 permissive 放行。getenforce 可能仍显示 Enforcing，
 *   验收要用行为探针（mount tmpfs / mknod / tun / chcon）。
 *
 * 适用：
 *   - 5.10 华为内核（V30 Pro fw121 验证过）。
 *   - 其他内核要自己确认 selinux_state 布局、policy 指针偏移、
 *     ebitmap 节点结构、policy 大小。
 *
 * 编译：
 *   这是一个 freestanding 内核模块，不依赖内核头文件。
 *   还需要一个 __this_module 元数据段和 vermagic/CRC 版本段，
 *   形状参考目标内核的 struct module（V30 Pro 用 v30fix_meta.S）。
 *   不同内核的 struct module 偏移不同，不能直接套用。
 *
 * 注意：
 *   - 下面所有地址都是示例，必须换成你自己内核的 direct-map 别名。
 *   - 改之前先用 readk / 反汇编确认地址可读、字段布局正确。
 *   - HKIP 位图填充只对华为 hkip 内核需要；没有 hkip 的内核可以删掉。
 */

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

/* ---- 示例地址：V30 Pro fw121，仅作格式参考 ---------------- */
#define SELINUX_STATE_ALIAS 0xffffff8003e93ae8UL  /* struct selinux_state */
#define SELINUX_AVC_ALIAS   0xffffff8003e922a0UL  /* struct selinux_avc */
#define HKIP_UID_BITS_ALIAS 0xffffff8004330000UL  /* hkip_uid_root_bits */
#define HKIP_GID_BITS_ALIAS 0xffffff8004331000UL  /* hkip_gid_root_bits */

#define PHYS_LO 0xffffff8000000000UL
#define PHYS_HI 0xffffffc000000000UL
#define PMEM_LO 0xfffffffe00000000UL
#define PMEM_HI 0xffffffff00000000UL

#define POLICY_SIZE 632        /* 这台内核的 selinux policy 副本大小 */
#define PERMISSIVE_MAP_OFF 568 /* policy+568 = ebitmap.node */
#define PERMISSIVE_HIGH_OFF 576/* policy+576 = ebitmap.highbit */
#define N_NODES 16             /* 16 * 384 = 6144 个 bit，足够覆盖所有 type */
#define NODE_BITS 384

struct ebn {
    u64 next;
    u64 maps[6];
    u32 startbit;
};

static struct ebn perm_nodes[N_NODES];
static u8 perm_policy[POLICY_SIZE];

static inline int qtrylock(volatile u32 *lock)
{
    u32 val, tmp, fail;
    asm volatile(
        "1: ldaxr %w[val], %[lock]\n"
        "   cbnz  %w[val], 2f\n"
        "   mov   %w[tmp], #1\n"
        "   stxr  %w[fail], %w[tmp], %[lock]\n"
        "   cbnz  %w[fail], 1b\n"
        "   mov   %w[val], #0\n"
        "2:"
        : [val] "=&r"(val), [tmp] "=&r"(tmp), [fail] "=&r"(fail),
          [lock] "+Q"(*lock)
        :
        : "memory", "cc");
    return val == 0;
}

static inline void qunlock(volatile u32 *lock)
{
    asm volatile("stlr wzr, %0" : : "Q"(*lock) : "memory");
}

/* 模块加载器要求这个符号存在，否则 init 不会跑。 */
void __cfi_check(u64 id, void *ptr, void *diag)
{
    (void)id;
    (void)ptr;
    (void)diag;
}

static int in_kernel(u64 a)
{
    return (a >= PHYS_LO && a < PHYS_HI) || (a >= PMEM_LO && a < PMEM_HI);
}

/* HKIP：把 uid/gid 根位图全部填 1。
 * 只对华为 hkip 内核需要；没有 hkip 的内核删掉这段。 */
static void hkip_patch(void)
{
    int i;
    for (i = 0; i < 0x1000; i += 8)
        *(volatile u64 *)(HKIP_UID_BITS_ALIAS + i) = ~0ull;
    for (i = 0; i < 0x1000; i += 8)
        *(volatile u64 *)(HKIP_GID_BITS_ALIAS + i) = ~0ull;
}

int v30fix_init(void)
{
    volatile u64 *ppol = (volatile u64 *)(SELINUX_STATE_ALIAS + 0x50);
    volatile u64 *slots = (volatile u64 *)(SELINUX_AVC_ALIAS + 8);
    volatile u32 *locks = (volatile u32 *)(SELINUX_AVC_ALIAS + 0x1008);
    u64 pol = *ppol;
    int i, j;

    /* 0. 先处理 HKIP，防止后续 setfsuid/setresgid 触发 BUG。 */
    hkip_patch();

    /* 1. 复制策略到自己的可写内存。 */
    if (!in_kernel(pol))
        return -1;
    for (i = 0; i < POLICY_SIZE; i += 8)
        *(volatile u64 *)(perm_policy + i) = *(volatile u64 *)(pol + i);

    /* 2. 构造覆盖所有域的 ebitmap 节点链。
     *    先填 maps/startbit，再单独串 next：
     *    把终止节点处理放在填充循环外，避免编译器把 N_NODES-1
     *    的迭代折叠掉，导致最后一个节点的 maps 没写。 */
    for (i = 0; i < N_NODES; i++) {
        for (j = 0; j < 6; j++)
            perm_nodes[i].maps[j] = ~0ull;
        perm_nodes[i].startbit = (u32)(i * NODE_BITS);
    }
    for (i = 0; i + 1 < N_NODES; i++)
        perm_nodes[i].next = (u64)&perm_nodes[i + 1];
    perm_nodes[N_NODES - 1].next = 0;

    /* 3. 把副本的 permissive_map 指向节点链。 */
    *(u64 *)(perm_policy + PERMISSIVE_MAP_OFF) = (u64)&perm_nodes[0];
    *(u32 *)(perm_policy + PERMISSIVE_HIGH_OFF) = (u32)(N_NODES * NODE_BITS);

    /* 4. 交换 policy 指针；enforcing 字节不动。 */
    *ppol = (u64)perm_policy;

    /* 5. 清掉启动时在 enforcing 下缓存的 AVC 拒绝。
     *    这里的 AVC 槽布局是 V30 Pro 的；换内核要重新确认。 */
    for (i = 0; i < 512; i++) {
        u64 p;
        int n = 0;
        if (!qtrylock(&locks[i]))
            continue;
        p = slots[i];
        while (p && n < 65536) {
            volatile u32 *avd;
            if (p < PHYS_LO || p >= PHYS_HI)
                break;
            avd = (volatile u32 *)(p - 40 + 12);
            avd[0] = 0xffffffffu; /* allowed */
            avd[1] = 0;          /* auditallow */
            p = *(volatile u64 *)p;
            n++;
        }
        qunlock(&locks[i]);
    }
    return 0;
}
