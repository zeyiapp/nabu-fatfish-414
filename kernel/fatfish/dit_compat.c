// SPDX-License-Identifier: GPL-2.0
/*
 * dit_compat.c — nabu 4.14.180 内核：DIT（dit s ko 1.2.5）用户态协议兼容层
 *
 * 背景
 * ----
 * 「修改器接入Kernel读写」成套工具里，libKernelGg.so 是 GG 的 LD_PRELOAD 钩子：
 *   它拦截 libc 的 syscall()，把 GG 的 process_vm_readv 改道到 DITDriver
 *   (jni/DITDriver.hpp)。DITDriver 的协议不是标准 ioctl 设备，而是：
 *
 *     1) syscall(18, &u64{1<<30}) == 616          // 握手
 *     2) syscall(18, &u64{616})  -> fd (int)      // 拿匿名 inode fd
 *     3) ioctl(fd, 1|op, ...)                      // op = 下面 DIT_OP_*
 *
 *   dits_ko(1.2.5).sh 里只带了 4.19.157 / 5.10 / 5.15 / 6.1 / 6.6 / 6.12 的 .ko，
 *   没有 4.14.180，所以要在我们自己编译的 fatfish 4.14 内核里补这层协议。
 *
 * 本文件做的就是把上面协议接到 fatfish 现有内存原语上：
 *      DIT_OP_READ       -> mem_dit_read()      -> access_remote_vm_nc(..., 0)
 *      DIT_OP_WRITE      -> mem_dit_write()     -> access_remote_vm_nc(..., 1)
 *      DIT_OP_PROCESSPID -> 按 comm 找 pid
 *      DIT_OP_MODULEBASE -> mem_dit_module_base()
 *      DIT_OP_INITIALIZE -> 记当前 fd 的 pid（DIT 的 CopyMemoryRequest 不带 pid）
 *      DIT_OP_UNINSTALL / HIDEPID / UNHIDEPID -> 返回 0（本内核无对应状态）
 *
 * 只替换 sys_call_table[18]（arm64 = __NR_lookup_dcookie）。原来 18 号是个没人用
 * 的老 syscall，GG 的 .so 直接 syscall(18) 也不经过 libc wrapper。
 *
 * 注意：**不能加 uid<=1000 的限制**。GG 进程是普通 app uid（>1000），
 * 原版 DIT 驱动也没加。fatfish 自己那个 install slot（syscall 42）有 uid 检查，
 * 那是另一条路（我们设备端 dfmctl 用 su 走那条）。
 *
 * 挂接点（由 apply_dit_compat.py 改）：
 *   syscall.c: syscall_patch_nr()/syscall_unpatch_nr()  （复用现有 text-patch 基建）
 *   syscall.h: 上面两个原型
 *   mem.c/mem.h: mem_dit_read / mem_dit_write / mem_dit_module_base
 *   main.c: mod_init 里 dit_compat_init()；mod_exit 里 dit_compat_exit()
 *   Makefile: dfm-y += dit_compat.o
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": dit: " fmt

#include <linux/anon_inodes.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include <asm/unistd.h>

#include "abi.h"
#include "mem.h"
#include "syscall.h"
#include "dit_compat.h"

#ifndef __nocfi
#define __nocfi
#endif

/* ---- DITDriverProtocol（照抄 GGKernelReadMemory/jni/DITDriver.hpp） ---- */
#define DIT_SYSCALL_NR          18
#define DIT_REQUEST_FLAG        (1ULL << 0)
#define DIT_SUCCESS_CHECK_FLAG  (1ULL << 30)
#define DIT_HANDSHAKE_VALUE     616LL

#define DIT_OP_INITIALIZE       (1ULL << 1)
#define DIT_OP_READ             (1ULL << 2)
#define DIT_OP_WRITE            (1ULL << 3)
#define DIT_OP_CPU              (1ULL << 4)
#define DIT_OP_NOCACHE          (1ULL << 5)
#define DIT_OP_READLIST         (1ULL << 6)
#define DIT_OP_READARRAY        (1ULL << 7)
#define DIT_OP_UNINSTALL        (1ULL << 9)
#define DIT_OP_PROCESSPID       (1ULL << 10)
#define DIT_OP_MODULEBASE       (1ULL << 11)
#define DIT_OP_HIDEPID          (1ULL << 12)
#define DIT_OP_UNHIDEPID        (1ULL << 13)
#define DIT_OP_HIDEEVENT        (1ULL << 14)
#define DIT_OP_UNHIDEEVENT      (1ULL << 15)
#define DIT_OP_GETUSERMAPS      (1ULL << 22)
#define DIT_OP_ZEROPAGE         (1ULL << 25)

struct dit_copy_request {
	u64 Address;
	void *Buffer;
	u64 Size;
} __attribute__((aligned(8)));

struct dit_module_base_request {
	s32 Pid;
	const char *Name;
	unsigned long Start;
	unsigned long End;
};

struct dit_file_ctx {
	pid_t pid;
};

static void *dit_orig_syscall;
static bool dit_installed;

static long dit_do_read(struct dit_file_ctx *ctx, unsigned long arg)
{
	struct dit_copy_request req;
	long ret;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (ctx->pid <= 0)
		return -ESRCH;
	ret = mem_dit_read(ctx->pid, req.Address, (void __user *)req.Buffer,
			   (size_t)req.Size);
	return ret;
}

static long dit_do_write(struct dit_file_ctx *ctx, unsigned long arg)
{
	struct dit_copy_request req;
	long ret;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (ctx->pid <= 0)
		return -ESRCH;
	ret = mem_dit_write(ctx->pid, req.Address, (void __user *)req.Buffer,
			    (size_t)req.Size);
	return ret;
}

static long dit_do_process_pid(unsigned long arg)
{
	char name[256];
	struct task_struct *task;
	long pid = -ESRCH;

	if (!arg)
		return -EINVAL;
	memset(name, 0, sizeof(name));
	if (strncpy_from_user(name, (const char __user *)arg, sizeof(name) - 1) < 0)
		return -EFAULT;

	rcu_read_lock();
	for_each_process(task) {
		if (strncmp(task->comm, name, TASK_COMM_LEN) == 0) {
			pid = task->pid;
			break;
		}
	}
	rcu_read_unlock();
	return pid;
}

static long dit_do_module_base(unsigned long arg)
{
	struct dit_module_base_request req;
	char name[256];
	u64 base = 0, size = 0;
	long ret;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (!req.Name)
		return -EINVAL;
	memset(name, 0, sizeof(name));
	if (strncpy_from_user(name, (const char __user *)req.Name, sizeof(name) - 1) < 0)
		return -EFAULT;

	ret = mem_dit_module_base(req.Pid, name, &base, &size);
	if (ret)
		return ret;

	req.Start = (unsigned long)base;
	req.End = (unsigned long)(base + size);
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long dit_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct dit_file_ctx *ctx = file->private_data;
	u64 op;

	if (!(cmd & DIT_REQUEST_FLAG) || !ctx)
		return -EINVAL;
	op = (u64)(cmd & ~(unsigned int)DIT_REQUEST_FLAG);

	switch (op) {
	case DIT_OP_INITIALIZE:
		if ((long)arg <= 0)
			return -EINVAL;
		ctx->pid = (pid_t)arg;
		return 0;
	case DIT_OP_READ:
		return dit_do_read(ctx, arg);
	case DIT_OP_WRITE:
		return dit_do_write(ctx, arg);
	case DIT_OP_PROCESSPID:
		return dit_do_process_pid(arg);
	case DIT_OP_MODULEBASE:
		return dit_do_module_base(arg);
	case DIT_OP_UNINSTALL:
	case DIT_OP_HIDEPID:
	case DIT_OP_UNHIDEPID:
	case DIT_OP_HIDEEVENT:
	case DIT_OP_UNHIDEEVENT:
		return 0;
	case DIT_OP_READLIST:
	case DIT_OP_READARRAY:
	case DIT_OP_CPU:
	case DIT_OP_NOCACHE:
	case DIT_OP_GETUSERMAPS:
	case DIT_OP_ZEROPAGE:
	default:
		return -EOPNOTSUPP;
	}
}

static int dit_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	file->private_data = NULL;
	return 0;
}

static const struct file_operations dit_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = dit_ioctl,
	.compat_ioctl = dit_ioctl,
	.release = dit_release,
};

static int dit_install_fd(void)
{
	struct dit_file_ctx *ctx;
	struct file *file;
	int fd;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	ctx->pid = -1;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		kfree(ctx);
		return fd;
	}
	file = anon_inode_getfile("[dit]", &dit_fops, ctx, O_RDWR | O_CLOEXEC);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		kfree(ctx);
		return PTR_ERR(file);
	}
	fd_install(fd, file);
	return fd;
}

static asmlinkage long __nocfi dit_syscall_dispatch(unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	u64 value;

	if (!a0)
		return -EINVAL;
	if (copy_from_user(&value, (void __user *)a0, sizeof(value)))
		return -EFAULT;
	if (value == DIT_SUCCESS_CHECK_FLAG)
		return DIT_HANDSHAKE_VALUE;
	if (value == (u64)DIT_HANDSHAKE_VALUE)
		return dit_install_fd();
	return -EINVAL;
}

int dit_compat_init(void)
{
	int ret;

	if (dit_installed)
		return 0;
	ret = syscall_patch_nr(DIT_SYSCALL_NR, (void *)dit_syscall_dispatch,
			       &dit_orig_syscall);
	if (ret) {
		pr_warn("patch syscall %d failed: %d\n", DIT_SYSCALL_NR, ret);
		return ret;
	}
	dit_installed = true;
	pr_info("DIT compat installed at syscall %d\n", DIT_SYSCALL_NR);
	return 0;
}

void dit_compat_exit(void)
{
	if (!dit_installed)
		return;
	(void)syscall_unpatch_nr(DIT_SYSCALL_NR, dit_orig_syscall,
				  (void *)dit_syscall_dispatch);
	dit_installed = false;
	dit_orig_syscall = NULL;
	pr_info("DIT compat removed\n");
}
