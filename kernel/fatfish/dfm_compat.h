#ifndef DFM_COMPAT_414_H
#define DFM_COMPAT_414_H

#include <linux/version.h>

/* 4.14.180 compatibility for the source originally written for 5.10+ KMIs. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#ifndef mmap_read_lock
#define mmap_read_lock(mm) down_read(&(mm)->mmap_sem)
#endif
#ifndef mmap_read_unlock
#define mmap_read_unlock(mm) up_read(&(mm)->mmap_sem)
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#ifndef pud_leaf
#define pud_leaf(pud) (pud_sect(pud))
#endif
#ifndef pmd_leaf
#define pmd_leaf(pmd) (pmd_sect(pmd))
#endif
#endif

/* more 4.14 compat: arm64 page-table helpers (same trick as KernelSU's patch_memory.c) */
#ifndef PTE_ADDR_LOW
#define PTE_ADDR_LOW (((_AT(pteval_t, 1) << (48 - PAGE_SHIFT)) - 1) << PAGE_SHIFT)
#endif
#ifndef PTE_ADDR_MASK
#define PTE_ADDR_MASK PTE_ADDR_LOW
#endif
#ifndef __pte_to_phys
#define __pte_to_phys(pte) (pte_val(pte) & PTE_ADDR_MASK)
#endif
#ifndef __pmd_to_phys
#define __pmd_to_phys(pmd) __pte_to_phys(pmd_pte(pmd))
#endif
#ifndef __pud_to_phys
#define __pud_to_phys(pud) __pte_to_phys(pud_pte(pud))
#endif

/* 4.14: probe_kernel_read/write replaced copy_*_kernel_nofault in 5.8 */
#ifndef copy_to_kernel_nofault
#define copy_to_kernel_nofault(dst, src, size) probe_kernel_write((dst), (src), (size))
#endif
#ifndef copy_from_kernel_nofault
#define copy_from_kernel_nofault(dst, src, size) probe_kernel_read((dst), (src), (size))
#endif

/* 4.14 has no module namespace imports (added 5.4) */
#ifndef MODULE_IMPORT_NS
#define MODULE_IMPORT_NS(ns)
#endif


#include <linux/ptrace.h>
#include <linux/build_bug.h>

/* 4.14 has no C11 static_assert macro; BUILD_BUG_ON is the in-tree equivalent. */
#ifndef static_assert
#define static_assert(expr, msg) _Static_assert(expr, msg)
#endif

/* 4.14 arm64 has regs_return_value() but no regs_set_return_value(). */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
static inline void regs_set_return_value(struct pt_regs *regs, unsigned long val)
{
    regs->regs[0] = val;
}
#endif


/* 4.14's BUILD_BUG_ON -> compiletime_assert() emits an external
 * __compiletime_assert_N symbol that clang -O2 does not eliminate in some
 * block-scope uses. Use C11 _Static_assert in later headers. */
#undef compiletime_assert
#define compiletime_assert(condition, msg) _Static_assert((condition), msg)

#undef BUILD_BUG_ON
#define BUILD_BUG_ON(condition) _Static_assert(!(condition), "BUILD_BUG_ON: " #condition)
#undef compiletime_assert
#define compiletime_assert(condition, msg) _Static_assert((condition), msg)

#undef BUILD_BUG_ON_MSG
#define BUILD_BUG_ON_MSG(condition, msg) _Static_assert(!(condition), msg)


/* built-in build: THIS_MODULE is NULL (no struct module), so its state
 * must not be dereferenced.  Keep module builds unchanged. */
#ifdef MODULE
#define DFM_MODULE_IS_LIVE() (READ_ONCE(THIS_MODULE->state) == MODULE_STATE_LIVE)
#else
#define DFM_MODULE_IS_LIVE() (true)
#endif

#endif /* DFM_COMPAT_414_H */
