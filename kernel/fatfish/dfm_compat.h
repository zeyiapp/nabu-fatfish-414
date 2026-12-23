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

#endif /* DFM_COMPAT_414_H */
