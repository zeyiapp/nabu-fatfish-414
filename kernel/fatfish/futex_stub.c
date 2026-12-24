// SPDX-License-Identifier: GPL-2.0
/* 4.14.180: futex.c uses post-4.14 task/syscall internals (start_boottime,
 * thread.uw, syscall_get_arguments 3-arg form). Stub the futex wait-queue
 * introspection as unsupported and keep the capabilities ioctl working. */
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/uaccess.h>

#include "abi.h"
#include "futex.h"
#include "sf_avc.h"

long dfm_futex_waiters(struct file *owner, void __user *arg)
{
    (void)owner;
    (void)arg;
    return -EOPNOTSUPP;
}

long dfm_futex_validate(struct file *owner, void __user *arg)
{
    (void)owner;
    (void)arg;
    return -EOPNOTSUPP;
}

void dfm_futex_release(struct file *owner)
{
    (void)owner;
}

long dfm_capabilities(void __user *arg)
{
    struct dfm_capabilities_req req;

    if (!arg || copy_from_user(&req, arg, sizeof(req)))
        return -EFAULT;
    if (req.abi_version != DFM_CAPABILITIES_ABI_VERSION ||
        req.reserved[0] || req.reserved[1])
        return -EINVAL;
    req.out_abi_version = DFM_CAPABILITIES_ABI_VERSION;
    req.out_features = DFM_CAP_REQUIRED | DFM_CAP_FILE_OBSERVER;
    if (dfm_sf_avc_ready())
        req.out_features |= DFM_CAP_SF_AVC_BYPASS | DFM_CAP_SF_NETD_SOCKET;
    return copy_to_user(arg, &req, sizeof(req)) ? -EFAULT : 0;
}
