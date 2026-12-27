#ifndef KGSL_H
#define KGSL_H

#include <linux/uaccess.h>
#include <linux/fs.h>

long kgsl_syncsource_peek(void __user *arg);
long kgsl_query(void __user *arg);
int  kgsl_hide_init(void);
void kgsl_hide_exit(void);

long kgsl_flags_handle(struct file *filp, void __user *argp);

#endif /* KGSL_H */
