#include <linux/kernel.h>
#include <linux/stddef.h>
#include "../../gpu/msm/kgsl.h"

void dfm_kgsl_off_probe(void)
{
    pr_info("dfm-dbg kgsl414 off: id=%zu memdesc=%zu gpuaddr=%zu flags=%zu size=%zu useraddr=%zu priv=%zu\n",
            offsetof(struct kgsl_mem_entry, id),
            offsetof(struct kgsl_mem_entry, memdesc),
            offsetof(struct kgsl_memdesc, gpuaddr),
            offsetof(struct kgsl_memdesc, flags),
            offsetof(struct kgsl_memdesc, size),
            offsetof(struct kgsl_memdesc, useraddr),
            offsetof(struct kgsl_mem_entry, priv));
}
