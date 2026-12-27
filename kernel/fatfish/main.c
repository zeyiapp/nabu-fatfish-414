#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/capability.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/jiffies.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/anon_inodes.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/proc_fs.h>
#include <linux/task_work.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "abi.h"
#include "install.h"
#include "kgsl.h"
#include "mem.h"
#include "process_mem.h"
#include "syscall.h"
#include "touch.h"
#include "touch_v2.h"
#include "dfm_hwb.h"
#include "udp_capture.h"
#include "file_io.h"
#include "sf_groups.h"
#include "sf_avc.h"
#include "futex.h"
#include "file_observer.h"
#include "module_sysfs.h"
#include "dfm_compat.h"
#include "dit_compat.h"

/* 4.14: task_work_add(task, work, bool notify) 閳 TWA_RESUME == notify=true */
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("DFM");
MODULE_DESCRIPTION("DFM lab debug module");

static DEFINE_SPINLOCK(g_install_lock);
static bool g_accept_installs;
static unsigned int g_install_users;
static atomic_t g_driver_files = ATOMIC_INIT(0);

static void set_install_admission(bool enabled)
{
    unsigned long flags;

    spin_lock_irqsave(&g_install_lock, flags);
    g_accept_installs = enabled;
    spin_unlock_irqrestore(&g_install_lock, flags);
}

static bool install_try_get(void)
{
    unsigned long flags;
    bool acquired;

    spin_lock_irqsave(&g_install_lock, flags);
    acquired = g_accept_installs &&
               DFM_MODULE_IS_LIVE() &&
               try_module_get(THIS_MODULE);
    if (acquired)
        g_install_users++;
    spin_unlock_irqrestore(&g_install_lock, flags);
    return acquired;
}

static void install_put(void)
{
    unsigned long flags;

    module_put(THIS_MODULE);
    spin_lock_irqsave(&g_install_lock, flags);
    g_install_users--;
    spin_unlock_irqrestore(&g_install_lock, flags);
}

/* ---- ioctl dispatcher ---- */

static int expose_unload_controls(void);

static void dfm_dbg_unknown_0xc0704424(void __user *argp)
{
    static unsigned int calls;
    unsigned char buf[112];
    int i;

    if (++calls > 20)
        return;
    if (copy_from_user(buf, argp, sizeof(buf))) {
        pr_info("dfm-dbg 0xc0704424 copy_from_user failed\n");
        return;
    }
    for (i = 0; i < (int)sizeof(buf); i += 8) {
        u64 v;

        memcpy(&v, buf + i, sizeof(v));
        pr_info("dfm-dbg 0xc0704424 #%u +%d: %016llx\n", calls, i,
                (unsigned long long)v);
    }
    {
        extern u64 dfm_dbg_rc_addr[16];
        extern u64 dfm_dbg_rc_size[16];
        extern u64 dfm_dbg_rc_head[16];
        extern unsigned int dfm_dbg_rc_idx;
        extern unsigned int dfm_dbg_rc_fail;
        unsigned int k;
        pr_info("dfm-dbg rc-ring idx=%u fail=%u\n", dfm_dbg_rc_idx, dfm_dbg_rc_fail);
        for (k = 0; k < 16; k++) {
            unsigned int q = (dfm_dbg_rc_idx - 16u + k) & 15u;
            pr_info("dfm-dbg rc-ring[%u] addr=0x%llx size=%llu head=%016llx\n",
                    q, (unsigned long long)dfm_dbg_rc_addr[q],
                    (unsigned long long)dfm_dbg_rc_size[q],
                    (unsigned long long)dfm_dbg_rc_head[q]);
        }
    }
}

static long drv_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    void __user *argp = (void __user *)arg;

    switch (cmd) {
    case MEM_IOC_CAPABILITIES:
        /* 4.14 built-in init runs before SELinux policy load, so the first
         * dfm_sf_avc_init() fails; retry on demand once userspace is up. */
        if (!dfm_sf_avc_ready())
            (void)dfm_sf_avc_init();
        return dfm_capabilities(argp);
    case DFM_FILE_OBSERVER_IOC_OPEN:
        return dfm_file_observer_open(filp, argp);
    case DFM_MODULE_IOC_EXPOSE_UNLOAD:
        return expose_unload_controls();
    case MEM_IOC_FUTEX_WAITERS:
        return dfm_futex_waiters(filp, argp);
    case MEM_IOC_FUTEX_VALIDATE:
        return dfm_futex_validate(filp, argp);
    case UDP_IOC_BIND_FD:
        return udp_capture_bind_fd(argp);
    case UDP_IOC_READ_V2:
        return udp_capture_read_v2(argp);
    case MEM_IOC_OPEN_PROCESS_MEM:
        return mem_open_process_mem(argp);
    case MEM_IOC_READ:
        return dfm_mem_read(argp);
    case MEM_IOC_READ_CACHE:
        return mem_read_cache(argp);
    case MEM_IOC_GET_PID:
        return mem_get_pid(argp);
    case MEM_IOC_GET_PIDS:
        return mem_get_pids(argp);
    case MEM_IOC_GET_MODULE_BASE:
        return mem_get_module_base(argp);
    case MEM_IOC_GET_MODULE_BASE2:
        return mem_get_module_base2(argp);
    case MEM_IOC_GET_MODULE_PATH:
        return mem_get_module_path(argp);
    case MEM_IOC_QUERY_MAPPING:
        return mem_query_mapping(argp);
    case MEM_IOC_QUERY_ACCESS:
        return mem_query_access(argp);
    case MEM_IOC_QUERY_SIGNAL:
        return mem_query_signal(argp);
    case TOUCH_IOC_INIT:
        return touch_init();
    case TOUCH_IOC_EVENT:
        return touch_event(argp);
    case TOUCH_IOC_INIT_V2:
        return touch_v2_init();
    case TOUCH_IOC_EVENT_V2:
        return touch_v2_event(argp);
    case TOUCH_IOC_GET_STATUS:
        return touch_get_status(argp);
    case MEM_IOC_GET_TLS:
        return mem_get_tls(argp);
    case MEM_IOC_GET_THREAD_TID:
        return mem_get_thread_tid(argp);
    case MEM_IOC_GET_THREAD_TIDS:
        return mem_get_thread_tids(argp);
    case MEM_IOC_GET_THREAD_STACK:
        return mem_get_thread_stack(argp);
    case MEM_IOC_EXECUTE_PACGA:
        return mem_execute_pacga(argp);
    case DFM_IOCTL_HWB_INFO:
        return dfm_hwb_info(argp);
    case DFM_IOCTL_HWB_SLOTS:
        return dfm_hwb_slots(argp);
    case DFM_IOCTL_HWB_SET:
        return dfm_hwb_set(filp, argp);
    case DFM_IOCTL_HWB_READ:
        return dfm_hwb_read(argp);
    case DFM_IOCTL_HWB_CLEAR:
        return dfm_hwb_clear();
    case DFM_IOCTL_KGSL_SYNCSOURCE_PEEK:
        return kgsl_syncsource_peek(argp);
    case DFM_IOCTL_KGSL_QUERY:
        return kgsl_query(argp);
    case UDP_IOC_INIT:
        return udp_capture_init(argp);
    case UDP_IOC_READ:
        return udp_capture_read(argp);
    case UDP_IOC_STOP:
        return udp_capture_stop();
    case DFM_FILE_IOC_READ:
        return dfm_file_read(argp);
    case DFM_FILE_IOC_WRITE:
        return dfm_file_write(argp);
    case DFM_CRED_IOC_ACQUIRE_SF_GROUPS:
        return dfm_sf_groups_acquire(argp);
    case DFM_CPU_CLOCK_IOC_SET_TARGET:
        return syscall_cpu_clock_set_target(argp);
    case 0xc0704424:
        dfm_dbg_unknown_0xc0704424(argp);
        {
            unsigned char b[112];
            if (!copy_from_user(b, argp, sizeof(b)) &&
                *(u32 *)b == 2 && *(u32 *)(b + 4) == 1) {
                /* build40 probe: fake kgsl_flags_arm success out fields */
                *(u32 *)(b + 0x24) = 2;
                *(u32 *)(b + 0x14) = 0x100;
                (void)copy_to_user(argp, b, sizeof(b));
            }
        }
        return 0;
    default:
        return -ENOTTY;
    }
}

static int drv_release(struct inode *inode, struct file *filp)
{
    if (filp->private_data != filp)
        return 0;

    dfm_futex_release(filp);
    dfm_hwb_release_owner(filp);
    udp_capture_stop();
    touch_v2_release_all();
    touch_release_all();
    atomic_dec(&g_driver_files);
    return 0;
}

static const struct file_operations drv_fops = {
    .owner          = THIS_MODULE,
    .unlocked_ioctl = drv_ioctl,
    .compat_ioctl   = drv_ioctl,
    .release        = drv_release,
};

static int g_reboot_kprobe_registered;

/* ---- fd installation ---- */

int install_fd_to_user(int __user *outp)
{
    struct file *filp = NULL;
    int fd;

    if (!outp)
        return -EFAULT;
    if (!install_try_get())
        return -ESHUTDOWN;

    fd = get_unused_fd_flags(O_CLOEXEC);
    if (fd < 0)
        goto copy_result;

    filp = anon_inode_getfile("[dfm]", &drv_fops, NULL,
                              O_RDWR | O_CLOEXEC);
    if (IS_ERR(filp)) {
        put_unused_fd(fd);
        fd = PTR_ERR(filp);
        goto copy_result;
    }

copy_result:
    /* Publish the fd only after delivering its number. A reserved fd cannot
     * be closed and reused by another thread while copying the result. */
    if (copy_to_user(outp, &fd, sizeof(fd))) {
        pr_err("install fd copy_to_user failed\n");
        if (fd >= 0) {
            put_unused_fd(fd);
            fput(filp);
        }
        fd = -EFAULT;
    } else if (fd >= 0) {
        /* Only published files own client resources in drv_release(). */
        filp->private_data = filp;
        atomic_inc(&g_driver_files);
        fd_install(fd, filp);
    }

    install_put();
    return fd < 0 ? fd : 0;
}

/* ---- task_work callback to install fd from process context ---- */

struct install_tw {
    struct callback_head cb;
    int __user *outp;
};

static void install_fd_tw_func(struct callback_head *cb)
{
    struct install_tw *tw =
        container_of(cb, struct install_tw, cb);

    if (!(current->flags & PF_EXITING))
        install_fd_to_user(tw->outp);

    kfree(tw);
    install_put();
}

/* ---- reboot kprobe handler ---- */

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs;
    int magic1, magic2;
    unsigned long arg4;
    struct install_tw *tw;

    /* Apply the same caller restriction as syscall_install_handler(). */
    if (current_uid().val > 1000)
        return 0;

    /* ARM64 syscall wrapper: first arg is pointer to user pt_regs.
     * 4.14 uses generic-ABI sys_call_table entries: args are in regs. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
    real_regs = regs;
#else
    real_regs = (struct pt_regs *)regs->regs[0];
#endif

    magic1 = (int)real_regs->regs[0];
    magic2 = (int)real_regs->regs[1];

    if (magic1 != INSTALL_MAGIC1 || magic2 != INSTALL_MAGIC2)
        return 0;

    arg4 = (unsigned long)real_regs->regs[3];

    if (!arg4 || !install_try_get())
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        install_put();
        return 0;
    }

    tw->outp = (int __user *)arg4;
    tw->cb.func = install_fd_tw_func;

    if (task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        install_put();
        pr_warn("task_work_add failed\n");
    }

    return 0;
}

static struct kprobe kp_reboot = {
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
    .symbol_name = "sys_reboot",
#else
    .symbol_name = "__arm64_sys_reboot",
#endif
    .pre_handler = reboot_handler_pre,
};

#if defined(CONFIG_MODULE_UNLOAD) && defined(CONFIG_SYSFS) && defined(CONFIG_TASKS_RCU)

static DEFINE_MUTEX(g_unload_lock);
static DECLARE_COMPLETION(g_unload_done);
static bool g_unload_work_queued;
static bool g_unload_started;
static bool g_unload_prepared;
static int g_unload_result;

/* The caller explicitly requests an unload and owns its last driver handle.
 * Restore the original sysfs controls, then let userspace close that handle
 * before using prepare_unload. The existing zero-client gate still decides
 * whether hooks can be detached and the lifetime reference can be released. */
static int expose_unload_controls(void)
{
    const int *modules_disabled;
    unsigned long flags;
    bool busy;
    bool was_accepting;
    int ret;

    if (!capable(CAP_SYS_MODULE))
        return -EPERM;
    if (!DFM_MODULE_IS_LIVE())
        return -EBUSY;
    modules_disabled = (const int *)kallsyms_lookup_name("modules_disabled");
    if (modules_disabled && READ_ONCE(*modules_disabled))
        return -EPERM;
    mutex_lock(&g_unload_lock);
    spin_lock_irqsave(&g_install_lock, flags);
    was_accepting = g_accept_installs;
    busy = g_install_users || atomic_read(&g_driver_files) != 1;
    if (!busy)
        g_accept_installs = false;
    spin_unlock_irqrestore(&g_install_lock, flags);
    if (busy || process_mem_in_use() || touch_v2_has_pending_events())
        ret = -EBUSY;
    else
        ret = dfm_module_sysfs_restore_for_unload();
    if (ret && !busy)
        set_install_admission(was_accepting);
    mutex_unlock(&g_unload_lock);
    return ret;
}

static int stop_new_installs(void)
{
    unsigned long flags;
    bool was_accepting;

    spin_lock_irqsave(&g_install_lock, flags);
    if (g_install_users || atomic_read(&g_driver_files)) {
        spin_unlock_irqrestore(&g_install_lock, flags);
        return -EBUSY;
    }
    was_accepting = g_accept_installs;
    g_accept_installs = false;
    spin_unlock_irqrestore(&g_install_lock, flags);

    if (!process_mem_in_use() && !touch_v2_has_pending_events())
        return 0;

    /* An existing session or an input release still needs to finish. */
    set_install_admission(was_accepting);
    return -EBUSY;
}

static void prepare_unload_workfn(struct work_struct *work)
{
    int ret;

    ret = touch_quiesce_read_hook();
    if (ret)
        goto done;
    g_unload_started = true;
    ret = dfm_hwb_clear();
    if (!ret)
        ret = syscall_cpu_clock_exit();
    if (!ret)
        ret = syscall_hook_exit();
    if (!ret && g_reboot_kprobe_registered) {
        unregister_kprobe(&kp_reboot);
        g_reboot_kprobe_registered = 0;
        /* Pending task work pins the module. Drain the return instructions
         * of callbacks that just dropped their references. */
        synchronize_rcu_tasks();
    }
    if (!ret)
        dfm_sf_avc_exit();
done:
    if (ret)
        pr_warn("unload preparation failed: %d\n", ret);
    g_unload_result = ret;
    complete(&g_unload_done);
}

static DECLARE_WORK(g_unload_work, prepare_unload_workfn);

static int prepare_unload_set(const char *value, const struct kernel_param *param)
{
    const int *modules_disabled;
    bool requested;
    long waited;
    int ret;

    if (kstrtobool(value, &requested) || !requested)
        return -EINVAL;
    if (!capable(CAP_SYS_MODULE))
        return -EPERM;
    modules_disabled = (const int *)kallsyms_lookup_name("modules_disabled");
    if (modules_disabled && READ_ONCE(*modules_disabled))
        return -EPERM;
    if (!DFM_MODULE_IS_LIVE())
        return -EBUSY;

    /* sysfs restore publishes this callback while holding g_unload_lock.
     * A failed restore removes that group and drains active callbacks, so
     * waiting here would deadlock its rollback. Concurrent requests retry. */
    if (!mutex_trylock(&g_unload_lock))
        return -EBUSY;
    ret = 0;
    if (g_unload_prepared)
        goto out;
    if (!g_unload_work_queued) {
        ret = stop_new_installs();
        if (ret)
            goto out;
        reinit_completion(&g_unload_done);
        g_unload_work_queued = true;
        queue_work(system_unbound_wq, &g_unload_work);
    }

    /* A sleeping hook can delay a grace period. If that happens, leave the
     * lifetime pin in place and let a later request collect the result. */
    waited = wait_for_completion_killable_timeout(&g_unload_done,
                                                  msecs_to_jiffies(10000));
    if (waited <= 0) {
        ret = waited ? (int)waited : -ETIMEDOUT;
        goto out;
    }
    flush_work(&g_unload_work);
    g_unload_work_queued = false;
    ret = g_unload_result;
    if (!ret) {
        g_unload_prepared = true;
        module_put(THIS_MODULE);
    } else if (!g_unload_started) {
        /* A still-open touch proxy can keep serving existing clients. */
        set_install_admission(true);
    }
out:
    mutex_unlock(&g_unload_lock);
    return ret;
}

static int prepare_unload_get(char *buf, const struct kernel_param *param)
{
    unsigned long flags;
    bool preparing;

    spin_lock_irqsave(&g_install_lock, flags);
    preparing = !g_accept_installs &&
                DFM_MODULE_IS_LIVE();
    spin_unlock_irqrestore(&g_install_lock, flags);
    return sprintf(buf, "%c\n", preparing ? 'Y' : 'N');
}

static int unload_supported_get(char *buf, const struct kernel_param *param)
{
    return sprintf(buf, "Y\n");
}

static const struct kernel_param_ops prepare_unload_ops = {
    .set = prepare_unload_set,
    .get = prepare_unload_get,
};
static const struct kernel_param_ops unload_supported_ops = {
    .get = unload_supported_get,
};

module_param_cb(prepare_unload, &prepare_unload_ops, NULL, 0600);
module_param_cb(unload_supported, &unload_supported_ops, NULL, 0444);

#else
static int expose_unload_controls(void) { return -EOPNOTSUPP; }
#endif

/* ---- module init/exit ---- */

static bool __init proc_entry_exists(const char *name)
{
    struct path path;

    if (kern_path(name, 0, &path))
        return false;
    path_put(&path);
    return true;
}

static void __init remove_inte_proc_entries(void)
{
    /* Best-effort existence checks avoid removing already absent entries.
     * Checking existence only looks up the path; it does not open/read it. */
    if (proc_entry_exists("/proc/inte_ko"))
        remove_proc_entry("inte_ko", NULL);
    if (proc_entry_exists("/proc/inte_systbl"))
        remove_proc_entry("inte_systbl", NULL);
    if (proc_entry_exists("/proc/inte_status"))
        remove_proc_entry("inte_status", NULL);
}

static int __init mod_init(void)
{
    int ret;
    int syscall_ret;
    int reboot_ret;

    ret = mem_core_init();
    if (ret < 0) {
        pr_err("mem_core_init failed: %d\n", ret);
        return ret;
    }

    ret = dfm_file_io_init();
    if (ret < 0) {
        pr_err("dfm_file_io_init failed: %d\n", ret);
        mem_core_exit();
        return ret;
    }

    ret = dfm_sf_avc_init();
    if (ret < 0)
        /* Core clients remain usable; SF startup requires the active-probe
         * capability and reports the normal reboot-required message. */
        pr_warn("SurfaceFlinger AVC capability unavailable: %d\n", ret);

    syscall_ret = syscall_hook_init();
    if (syscall_ret < 0)
        pr_warn("syscall install hook unavailable: %d\n", syscall_ret);

    /* Queued install callbacks must have a Tasks RCU return grace period
     * on kernels that allow module removal. */
    reboot_ret = -EOPNOTSUPP;
    if (!IS_ENABLED(CONFIG_MODULE_UNLOAD) || IS_ENABLED(CONFIG_TASKS_RCU))
        reboot_ret = register_kprobe(&kp_reboot);
    if (reboot_ret < 0) {
        pr_warn("failed to register kprobe on reboot: %d\n", reboot_ret);
    } else {
        g_reboot_kprobe_registered = 1;
    }

    if (syscall_ret < 0 && reboot_ret < 0) {
        pr_err("no fd install entry registered\n");
        dfm_sf_avc_exit();
        dfm_file_io_exit();
        mem_core_exit();
        return reboot_ret;
    }

    ret = syscall_cpu_clock_init();
    if (ret < 0)
        pr_warn("CPU-clock mitigation unavailable: %d\n", ret);

    (void)kgsl_hide_init();

    remove_inte_proc_entries();

    /* Keep the loader-owned objects alive while sysfs is detached. Explicit
     * unload preparation restores them before releasing the lifetime pin.
     * Built-in build: THIS_MODULE is NULL, so skip the module-sysfs dance. */
#ifdef MODULE
    __module_get(THIS_MODULE);
    ret = dfm_module_sysfs_detach();
    if (ret)
        pr_warn("module sysfs detach unavailable: %d\n", ret);
#else
    (void)ret;
#endif
    set_install_admission(true);

    ret = dit_compat_init();
    if (ret)
        pr_warn("DIT compat unavailable: %d\n", ret);

    pr_info("module loaded, syscall_nr=%d reboot_fallback=%d\n",
            syscall_hook_nr(), g_reboot_kprobe_registered);
    return 0;
}

static void __exit mod_exit(void)
{
    /* The preparation pin permits entry only after all detachable hooks
     * that can fail to restore have been drained. */
    dfm_sf_avc_exit();
    kgsl_hide_exit();
    udp_capture_exit();
    dfm_hwb_exit();
    touch_v2_release_all();
    touch_exit();
    touch_v2_exit();
    dfm_file_io_exit();
    mem_core_exit();
    dit_compat_exit();
    pr_info("module unloaded\n");
}

module_init(mod_init);
module_exit(mod_exit);
