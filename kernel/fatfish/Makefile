# FATFISH / DFM kernel driver ? 4.14.180 port (built-in)
obj-$(CONFIG_FATFISH) += dfm.o

dfm-y := main.o mem.o process_mem.o touch.o touch_v2.o syscall.o kgsl.o kgsl_off_probe.o dfm_hwb.o \
         udp_capture.o file_io.o file_observer.o sf_groups.o sf_avc.o futex_stub.o \
         module_sysfs.o dit_compat.o

ccflags-y += -Wno-unused-function -Wno-declaration-after-statement -Wno-gcc-compat
CFLAGS_sf_avc.o += -I$(srctree)/security/selinux/include -I$(objtree)/security/selinux
