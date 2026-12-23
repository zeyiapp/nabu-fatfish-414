// SPDX-License-Identifier: GPL-2.0
/* 4.14.180: kgsl.c relies on the 4.20+ XArray API (xa_node/xa_state) that does
 * not exist in this kernel. Stub the KGSL-only diagnostics as unsupported;
 * the rest of the FATFISH ABI is unaffected. */
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/uaccess.h>

#include "kgsl.h"

long kgsl_syncsource_peek(void __user *arg)
{
    (void)arg;
    return -EOPNOTSUPP;
}

long kgsl_query(void __user *arg)
{
    (void)arg;
    return -EOPNOTSUPP;
}

int kgsl_hide_init(void)
{
    return 0;
}

void kgsl_hide_exit(void)
{
}
