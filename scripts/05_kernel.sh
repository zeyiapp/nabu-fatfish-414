#!/usr/bin/env bash
# shellcheck shell=bash
#
# 05_kernel —— 构建/打包内核（含平板驱动整合）
#
#   scripts/05_kernel.sh [--branch nabu-w-oss-bks] [--localversion -perf]
#                        [--no-perf] [--no-autosleep] [--ksu-version 35171]
#                        [--boot-in <原厂 boot.img>] [--image <已有 Image>]
#                        [--download-llvm] [--jobs N]
#
# 两种用法：
#   * 从源码构建（默认）：clone 上游 → 打补丁 → 合配置 → 编译 → 出 AnyKernel zip；
#   * --image 直接给一个已编好的 Image：跳过编译，只做打包/repack（本地迭代用）。
#
# 这一阶段的目的不是"改内核功能"，而是让内核和移植 ROM 的 vendor 模块对得上：
# 4.14.180 + modversions，vermagic 尾部一致，符号 CRC 由同一 base 保证。
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

SRC_BRANCH="$(cfg kernel/source.toml source.default_branch)"
LOCALVERSION="-perf"
PERF=1
AUTOSLEEP=1
KSU_VERSION=""
BOOT_IN=""
PREBUILT=""
DOWNLOAD_LLVM=0
JOBS="$(nproc 2>/dev/null || echo 4)"

while [ $# -gt 0 ]; do
  case "$1" in
    --branch)        SRC_BRANCH="$2"; shift 2 ;;
    --localversion)  LOCALVERSION="$2"; shift 2 ;;
    --no-perf)       PERF=0; shift ;;
    --no-autosleep)  AUTOSLEEP=0; shift ;;
    --ksu-version)   KSU_VERSION="$2"; shift 2 ;;
    --boot-in)       BOOT_IN="$2"; shift 2 ;;
    --image)         PREBUILT="$2"; shift 2 ;;
    --download-llvm) DOWNLOAD_LLVM=1; shift ;;
    --jobs)          JOBS="$2"; shift 2 ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) die "未知参数 $1" 2 ;;
  esac
done

prepare_dirs
stage_banner "05 kernel"
need_cmd git

SRC_REPO="$(cfg kernel/source.toml source.repo)"
BUILD_SCRIPT="$(cfg kernel/source.toml source.build_script)"
IMAGE_OUT="$(cfg kernel/source.toml source.image_out)"
CONFIG_REF="$(cfg kernel/source.toml source.config_ref)"
CLANG_VER="$(cfg kernel/source.toml toolchain.clang)"
KERNEL_DIR="$WORK_ROOT/kernel"
BUILD_DIR="$WORK_ROOT/kbuild"
mkdir -p "$BUILD_DIR"

# ── 1. Image：外部提供 或 源码构建 ─────────────────────────────────────────
if [ -n "$PREBUILT" ]; then
  need_file "$PREBUILT"
  info "使用外部 Image：$PREBUILT"
  cp -f "$PREBUILT" "$BUILD_DIR/Image"
else
  need_dir_tree() { [ -f "$KERNEL_DIR/$1" ] || die "内核树缺少 $1"; }
  if [ ! -d "$KERNEL_DIR/.git" ]; then
    info "clone $SRC_REPO ($SRC_BRANCH)"
    rm -rf "$KERNEL_DIR"
    git clone --depth 1 -b "$SRC_BRANCH" "$SRC_REPO" "$KERNEL_DIR" \
      || die "clone 失败（检查网络/分支名）"
  else
    info "复用已有内核树，同步到 origin/$SRC_BRANCH"
    git -C "$KERNEL_DIR" fetch --depth 1 origin "$SRC_BRANCH" \
      && git -C "$KERNEL_DIR" checkout -q FETCH_HEAD \
      || warn "fetch 失败，继续用本地 HEAD"
    git -C "$KERNEL_DIR" reset --hard -q || true
    git -C "$KERNEL_DIR" clean -fdq || true
  fi
  KERNEL_SHA="$(git -C "$KERNEL_DIR" rev-parse --short HEAD)"
  log "内核 HEAD: $KERNEL_SHA $(git -C "$KERNEL_DIR" log -1 --pretty=%s)"

  # ── 1.8 SELinux policy-generation 修复（上游 tiann/KernelSU#3964） ─────────
  # KSU 加载/更新 sepolicy 时把 latest_granting 归零并广播 seqno=0，导致应用侧
  # libselinux 看到状态页/审计序号与实际策略加载不一致（Maple 的「SELinux 侧信道」
  # 检测就是抓这个）。这里把 KSU 的 reset_avc_cache 改为带 seqno，并在 4.14 的
  # legacy 路径里递增 selinux_state.ss->latest_granting 后广播。
  KSU_RULES="$KERNEL_DIR/KernelSU/kernel/selinux/rules.c"
  if [ -f "$KSU_RULES" ]; then
    python3 - "$KSU_RULES" <<'PYEOF'
import sys
p=sys.argv[1]
s=open(p,encoding='utf-8').read()
if 'latest_granting++;' in s and 'reset_avc_cache(u32 seqno)' in s:
    print('already patched'); sys.exit(0)
if '#include "ss/services.h"\n' in s and '#include <security.h>' not in s:
    s=s.replace('#include "ss/services.h"\n','#include "ss/services.h"\n#include <security.h>\n',1)
old='''static void reset_avc_cache()
{
#if ((!defined(KSU_COMPAT_USE_SELINUX_STATE)) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
    avc_ss_reset(0);
    selnl_notify_policyload(0);
    selinux_status_update_policyload(0);
#else
    struct selinux_avc *avc = selinux_state.avc;
    avc_ss_reset(avc, 0);
    selnl_notify_policyload(0);
    selinux_status_update_policyload(&selinux_state, 0);
#endif
    selinux_xfrm_notify_policyload();
}'''
new='''static void reset_avc_cache(u32 seqno)
{
#if ((!defined(KSU_COMPAT_USE_SELINUX_STATE)) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
    avc_ss_reset(seqno);
    selnl_notify_policyload(seqno);
    selinux_status_update_policyload(seqno);
#else
    struct selinux_avc *avc = selinux_state.avc;
    avc_ss_reset(avc, seqno);
    selnl_notify_policyload(seqno);
    selinux_status_update_policyload(&selinux_state, seqno);
#endif
    selinux_xfrm_notify_policyload();
}'''
if old in s: s=s.replace(old,new)
old2='''    /* Install the new policydb. */
    ksu_lock_sepolicy_legacy();
    memcpy(policydb_ptr, newpolicydb, sizeof(*policydb_ptr));
    ksu_unlock_sepolicy_legacy();

    reset_avc_cache();'''
new2='''    /* Install the new policydb. */
    ksu_lock_sepolicy_legacy();
    memcpy(policydb_ptr, newpolicydb, sizeof(*policydb_ptr));
    ksu_unlock_sepolicy_legacy();

    selinux_state.ss->latest_granting++;
    reset_avc_cache(selinux_state.ss->latest_granting);'''
s=s.replace(old2,new2)
old3='''    rcu_assign_pointer(selinux_state.policy, pol);
    synchronize_rcu();
    ksu_destroy_sepolicy(old_pol);

    reset_avc_cache();'''
new3='''    pol->latest_granting = old_pol->latest_granting + 1;
    rcu_assign_pointer(selinux_state.policy, pol);
    synchronize_rcu();
    ksu_destroy_sepolicy(old_pol);

    reset_avc_cache(pol->latest_granting);'''
s=s.replace(old3,new3)
open(p,'w',encoding='utf-8').write(s)
print('rules.c patched')
PYEOF
    ok "KernelSU rules.c SELinux 序号修复已应用"
  fi
  # ── 1.9 selinux_hide setxattr 侧信道修复 ──────────────────────────────────
  if [ -f "$KERNEL_DIR/KernelSU/kernel/feature/selinux_hide.c" ]; then
    echo "aW1wb3J0IHN5cywgb3MNCg0Kcm9vdCA9IHN5cy5hcmd2WzFdDQpoID0gb3MucGF0aC5qb2luKHJvb3QsICdLZXJuZWxTVScsICdrZXJuZWwnLCAnZmVhdHVyZScsICdzZWxpbnV4X2hpZGUuaCcpDQpjID0gb3MucGF0aC5qb2luKHJvb3QsICdLZXJuZWxTVScsICdrZXJuZWwnLCAnZmVhdHVyZScsICdzZWxpbnV4X2hpZGUuYycpDQoNCnMgPSBvcGVuKGgsIGVuY29kaW5nPSd1dGYtOCcpLnJlYWQoKQ0KaWYgJyNpbmNsdWRlIDxsaW51eC9mcy5oPicgbm90IGluIHM6DQogICAgcyA9IHMucmVwbGFjZSgnI2luY2x1ZGUgPGxpbnV4L3NjaGVkLmg+JywgJyNpbmNsdWRlIDxsaW51eC9zY2hlZC5oPlxuI2luY2x1ZGUgPGxpbnV4L2ZzLmg+JykNCiAgICBvcGVuKGgsICd3JywgZW5jb2Rpbmc9J3V0Zi04Jykud3JpdGUocykNCmlmICdrc3VfaGFuZGxlX3NlbGludXhfaW5vZGVfc2V0eGF0dHInIG5vdCBpbiBzOg0KICAgIGJsb2NrID0gJycnDQojaWYgTElOVVhfVkVSU0lPTl9DT0RFIDwgS0VSTkVMX1ZFUlNJT04oNSwgMTIsIDApDQp0eXBlZGVmIGludCAoKmlub2RlX3NldHhhdHRyX2ZuKShzdHJ1Y3QgZGVudHJ5ICpkZW50cnksIGNvbnN0IGNoYXIgKm5hbWUsIGNvbnN0IHZvaWQgKnZhbHVlLCBzaXplX3Qgc2l6ZSwgaW50IGZsYWdzKTsNCmludCBrc3VfaGFuZGxlX3NlbGludXhfaW5vZGVfc2V0eGF0dHIoc3RydWN0IGRlbnRyeSAqZGVudHJ5LCBjb25zdCBjaGFyICpuYW1lLCBjb25zdCB2b2lkICp2YWx1ZSwgc2l6ZV90IHNpemUsIGludCBmbGFncyk7DQojZW5kaWYNCicnJw0KICAgIGlkeCA9IHMucmZpbmQoJyNlbmRpZicpDQogICAgcyA9IHNbOmlkeF0gKyBibG9jayArIHNbaWR4Ol0NCiAgICBvcGVuKGgsICd3JywgZW5jb2Rpbmc9J3V0Zi04Jykud3JpdGUocykNCg0KcyA9IG9wZW4oYywgZW5jb2Rpbmc9J3V0Zi04JykucmVhZCgpDQppZiAna3N1X2hhbmRsZV9zZWxpbnV4X2lub2RlX3NldHhhdHRyKHN0cnVjdCBkZW50cnknIG5vdCBpbiBzOg0KICAgIGlmICcjaW5jbHVkZSA8bGludXgveGF0dHIuaD4nIG5vdCBpbiBzOg0KICAgICAgICBzID0gcy5yZXBsYWNlKCcjaW5jbHVkZSA8bGludXgvZnMuaD5cbicsICcjaW5jbHVkZSA8bGludXgvZnMuaD5cbiNpbmNsdWRlIDxsaW51eC94YXR0ci5oPlxuJywgMSkNCiAgICBhbmNob3IgPSAnI2lmbmRlZiBLU1VfQ09NUEFUX0hBU19TVVNGU19GRUFUVVJFX1NFTElOVVhfSElERVxudHlwZWRlZiBpbnQgKCpzZWxfb3Blbl9oJw0KICAgIGlkeCA9IHMuZmluZChhbmNob3IpDQogICAgYmxvY2sgPSByJycnDQojaWYgTElOVVhfVkVSU0lPTl9DT0RFIDwgS0VSTkVMX1ZFUlNJT04oNSwgMTIsIDApICYmICFkZWZpbmVkKEtTVV9DT01QQVRfSEFTX1NVU0ZTX0ZFQVRVUkVfU0VMSU5VWF9ISURFKQ0Kc3RhdGljIGlub2RlX3NldHhhdHRyX2ZuIGtzdV9vcmlnX3NldHhhdHRyOw0Kc3RhdGljIHVpbnRwdHJfdCBzZWxpbnV4X3NldHhhdHRyX2hvb2tfcHRyID0gMDsNCg0KaW50IF9fbm9jZmkga3N1X2hhbmRsZV9zZWxpbnV4X2lub2RlX3NldHhhdHRyKHN0cnVjdCBkZW50cnkgKmRlbnRyeSwgY29uc3QgY2hhciAqbmFtZSwNCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBjb25zdCB2b2lkICp2YWx1ZSwgc2l6ZV90IHNpemUsIGludCBmbGFncykNCnsNCiAgICB1MzIgc2lkOw0KICAgIGludCByYzsNCg0KICAgIGlmIChsaWtlbHkoa3N1X2dldF91aWRfdChjdXJyZW50X3VpZCgpKSA8IDEwMDAwKSB8fCBzdHJjbXAobmFtZSwgWEFUVFJfTkFNRV9TRUxJTlVYKSkNCiAgICAgICAgZ290byBjYWxsX29yaWc7DQoNCiAgICBpZiAoIXZhbHVlIHx8ICFzaXplKQ0KICAgICAgICBnb3RvIGNhbGxfb3JpZzsNCg0KI2lmIExJTlVYX1ZFUlNJT05fQ09ERSA+PSBLRVJORUxfVkVSU0lPTig1LCAxMCwgMCkgfHwgZGVmaW5lZChLU1VfQ09NUEFUX0hBU19TRUxJTlVYX1BPTElDWV9TVFJVQ1QpDQogICAgcmMgPSBzZWN1cml0eV9jb250ZXh0X3RvX3NpZF93aXRoX3BvbGljeShiYWNrdXBfc2Vwb2xpY3ksIHZhbHVlLCBzaXplLCAmc2lkLCBTRUNTSURfTlVMTCwgR0ZQX0tFUk5FTCwgTlVMTCwgTlVMTCk7DQojZWxpZiBkZWZpbmVkKEtTVV9DT01QQVRfVVNFX1NFTElOVVhfU1RBVEUpDQojaWYgTElOVVhfVkVSU0lPTl9DT0RFID49IEtFUk5FTF9WRVJTSU9OKDUsIDAsIDApIHx8IGRlZmluZWQoS1NVX0NPTVBBVF9TSURUQUJfQVNfUkVGRVJFTkNFKQ0KICAgIHJjID0ga3N1X3NlY3VyaXR5X2NvbnRleHRfdG9fc2lkKCZzZWxpbnV4X3N0YXRlLnNzLT5wb2xpY3lkYiwgc2VsaW51eF9zdGF0ZS5zcy0+c2lkdGFiLCBiYWNrdXBfcG9saWN5ZGIsDQogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgYmFja3VwX3NpZHRhYiwgdmFsdWUsIHNpemUsICZzaWQsIFNFQ1NJRF9OVUxMLCBHRlBfS0VSTkVMLCBOVUxMLCBOVUxMKTsNCiNlbHNlDQogICAgcmMgPSBrc3Vfc2VjdXJpdHlfY29udGV4dF90b19zaWQoJnNlbGludXhfc3RhdGUuc3MtPnBvbGljeWRiLCAmc2VsaW51eF9zdGF0ZS5zcy0+c2lkdGFiLCBiYWNrdXBfcG9saWN5ZGIsDQogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgYmFja3VwX3NpZHRhYiwgdmFsdWUsIHNpemUsICZzaWQsIFNFQ1NJRF9OVUxMLCBHRlBfS0VSTkVMLCBOVUxMLCBOVUxMKTsNCiNlbmRpZg0KI2Vsc2UNCiAgICByYyA9IGtzdV9zZWN1cml0eV9jb250ZXh0X3RvX3NpZCgmcG9saWN5ZGIsIHNpZHRhYl9wdHIsIGJhY2t1cF9wb2xpY3lkYiwgYmFja3VwX3NpZHRhYiwgdmFsdWUsIHNpemUsICZzaWQsDQogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgU0VDU0lEX05VTEwsIEdGUF9LRVJORUwsIE5VTEwsIE5VTEwpOw0KI2VuZGlmDQogICAgaWYgKHJjKSB7DQogICAgICAgIHJldHVybiAtRUlOVkFMOw0KICAgIH0NCg0KY2FsbF9vcmlnOg0KICAgIHJldHVybiBrc3Vfb3JpZ19zZXR4YXR0cihkZW50cnksIG5hbWUsIHZhbHVlLCBzaXplLCBmbGFncyk7DQp9DQojZW5kaWYNCg0KJycnDQogICAgcyA9IHNbOmlkeF0gKyBibG9jayArIHNbaWR4Ol0NCg0KICAgIG9sZCA9ICcnJyAgICBzdG9wX21hY2hpbmUoa3N1X3JlZ2lzdGVyX3NldHByb2NhdHRyX2xzbV9ob29rLCBOVUxMLCBOVUxMKTsNCiNlbmRpZiAvLyAjaWYgTElOVVhfVkVSU0lPTl9DT0RFID49IEtFUk5FTF9WRVJTSU9OKDUsIDEwLCAwKQ0KDQojZW5kaWYgLy8gI2lmbmRlZiBLU1VfQ09NUEFUX0hBU19TVVNGU19GRUFUVVJFX1NFTElOVVhfSElERQ0KDQogICAgcmV0dXJuIDA7DQonJycNCiAgICBuZXcgPSAnJycgICAgc3RvcF9tYWNoaW5lKGtzdV9yZWdpc3Rlcl9zZXRwcm9jYXR0cl9sc21faG9vaywgTlVMTCwgTlVMTCk7DQojZW5kaWYgLy8gI2lmIExJTlVYX1ZFUlNJT05fQ09ERSA+PSBLRVJORUxfVkVSU0lPTig1LCAxMCwgMCkNCg0KI2lmIExJTlVYX1ZFUlNJT05fQ09ERSA8IEtFUk5FTF9WRVJTSU9OKDUsIDEyLCAwKQ0KICAgIGlmICgha3N1X29yaWdfc2V0eGF0dHIpIHsNCiAgICAgICAgc3RydWN0IHNlY3VyaXR5X2hvb2tfbGlzdCAqaHAyOw0KI2lmIExJTlVYX1ZFUlNJT05fQ09ERSA+PSBLRVJORUxfVkVSU0lPTig0LCAxNywgMCkgfHwgZGVmaW5lZChLU1VfQ09NUEFUX0hMSVNUX0ZPUl9TRUNVUklUWV9IT09LX0xJU1QpDQogICAgICAgIGhsaXN0X2Zvcl9lYWNoX2VudHJ5KGhwMiwgJnNlY3VyaXR5X2hvb2tfaGVhZHMuaW5vZGVfc2V0eGF0dHIsIGxpc3QpDQojZWxzZQ0KICAgICAgICBsaXN0X2Zvcl9lYWNoX2VudHJ5KGhwMiwgJnNlY3VyaXR5X2hvb2tfaGVhZHMuaW5vZGVfc2V0eGF0dHIsIGxpc3QpDQojZW5kaWYNCiAgICAgICAgew0KI2lmIExJTlVYX1ZFUlNJT05fQ09ERSA+PSBLRVJORUxfVkVSU0lPTig0LCAxMSwgMCkgfHwgZGVmaW5lZChLU1VfQ09NUEFUX1JFUVVJUkVfUFJPVklERV9MU01fTkFNRSkNCiAgICAgICAgICAgIGlmIChzdHJjbXAoInNlbGludXgiLCBocDItPmxzbSkpDQogICAgICAgICAgICAgICAgY29udGludWU7DQojZW5kaWYNCiAgICAgICAgICAgIHNlbGludXhfc2V0eGF0dHJfaG9va19wdHIgPSAodW5zaWduZWQgbG9uZykmaHAyLT5ob29rLmlub2RlX3NldHhhdHRyOw0KICAgICAgICAgICAga3N1X29yaWdfc2V0eGF0dHIgPSBocDItPmhvb2suaW5vZGVfc2V0eGF0dHI7DQogICAgICAgICAgICBpbm9kZV9zZXR4YXR0cl9mbiBteV9zZXR4YXR0ciA9IGtzdV9oYW5kbGVfc2VsaW51eF9pbm9kZV9zZXR4YXR0cjsNCiAgICAgICAgICAgIHJldCA9IGtzdV9wYXRjaF90ZXh0KCZocDItPmhvb2suaW5vZGVfc2V0eGF0dHIsICZteV9zZXR4YXR0ciwgc2l6ZW9mKG15X3NldHhhdHRyKSwNCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIEtTVV9QQVRDSF9URVhUX0ZMVVNIX0RDQUNIRSk7DQogICAgICAgICAgICBpZiAocmV0KSB7DQogICAgICAgICAgICAgICAgcHJfZXJyKCJzZWxpbnV4X2hpZGU6IGluaXQ6IHBhdGNoX3RleHQgc2VsaW51eCBzZXR4YXR0ciBlcnI6ICVkXFxuIiwgcmV0KTsNCiAgICAgICAgICAgICAgICBrc3Vfb3JpZ19zZXR4YXR0ciA9IE5VTEw7DQogICAgICAgICAgICB9DQogICAgICAgICAgICBicmVhazsNCiAgICAgICAgfQ0KICAgIH0NCiNlbmRpZg0KDQojZW5kaWYgLy8gI2lmbmRlZiBLU1VfQ09NUEFUX0hBU19TVVNGU19GRUFUVVJFX1NFTElOVVhfSElERQ0KDQogICAgcmV0dXJuIDA7DQonJycNCiAgICBpZiBvbGQgaW4gczoNCiAgICAgICAgcyA9IHMucmVwbGFjZShvbGQsIG5ldywgMSkNCg0KICAgIG9sZDIgPSAnJycjZWxzZQ0KICAgIHN0b3BfbWFjaGluZShrc3VfdW5yZWdpc3Rlcl9zZXRwcm9jYXR0cl9sc21faG9vaywgTlVMTCwgTlVMTCk7DQojZW5kaWYNCn0nJycNCiAgICBuZXcyID0gJycnI2Vsc2UNCiAgICBzdG9wX21hY2hpbmUoa3N1X3VucmVnaXN0ZXJfc2V0cHJvY2F0dHJfbHNtX2hvb2ssIE5VTEwsIE5VTEwpOw0KI2VuZGlmDQojaWYgTElOVVhfVkVSU0lPTl9DT0RFIDwgS0VSTkVMX1ZFUlNJT04oNSwgMTIsIDApDQogICAgaWYgKGtzdV9vcmlnX3NldHhhdHRyKSB7DQogICAgICAgIHJldCA9IGtzdV9wYXRjaF90ZXh0KCh2b2lkICopc2VsaW51eF9zZXR4YXR0cl9ob29rX3B0ciwgJmtzdV9vcmlnX3NldHhhdHRyLCBzaXplb2Yoa3N1X29yaWdfc2V0eGF0dHIpLA0KICAgICAgICAgICAgICAgICAgICAgICAgICAgICBLU1VfUEFUQ0hfVEVYVF9GTFVTSF9EQ0FDSEUpOw0KICAgICAgICBrc3Vfb3JpZ19zZXR4YXR0ciA9IE5VTEw7DQogICAgICAgIGlmIChyZXQpIHsNCiAgICAgICAgICAgIHByX2Vycigic2VsaW51eF9oaWRlOiBleGl0OiBwYXRjaF90ZXh0IHNldHhhdHRyIGVycjogJWRcXG4iLCByZXQpOw0KICAgICAgICB9DQogICAgfQ0KI2VuZGlmDQp9JycnDQogICAgaWYgb2xkMiBpbiBzOg0KICAgICAgICBzID0gcy5yZXBsYWNlKG9sZDIsIG5ldzIsIDEpDQoNCiAgICBvcGVuKGMsICd3JywgZW5jb2Rpbmc9J3V0Zi04Jykud3JpdGUocykNCg0KcHJpbnQoJ3NlbGludXhfaGlkZSBzZXR4YXR0ciBwYXRjaCBhcHBsaWVkJykNCg==" | base64 -d > "$WORK_ROOT/selhide_setxattr_patch.py"
    python3 "$WORK_ROOT/selhide_setxattr_patch.py" "$KERNEL_DIR" || die "selinux_hide setxattr patch 失败"
    ok "selinux_hide setxattr 钩子补丁已应用"
  fi

  # ── 1.10 selinux_hide context_write 结果缓存（抹平时序侧信道） ───────────
  # Maple 的「SELinux策略上下文时序异常」是 A−B 时序不对称（POSITIVE）：
  # 它反复写 /sys/fs/selinux/context 比较目标上下文与对照组的耗时。这里给
  # my_write_context 加一个「上一次输入→canonical」的小缓存，命中即直接回写，
  # 让热路径耗时回到/低于原厂，不再呈现稳定的正向时延差。
  if [ -f "$KERNEL_DIR/KernelSU/kernel/feature/selinux_hide.c" ]; then
    echo "aW1wb3J0IHN5cywgb3MKCnJvb3QgPSBzeXMuYXJndlsxXQpjID0gb3MucGF0aC5qb2luKHJvb3QsICdLZXJuZWxTVScsICdrZXJuZWwnLCAnZmVhdHVyZScsICdzZWxpbnV4X2hpZGUuYycpCnMgPSBvcGVuKGMsIGVuY29kaW5nPSd1dGYtOCcpLnJlYWQoKQoKaWYgJ2tzdV93Y19jYWNoZV9sb2NrJyBpbiBzOgogICAgcHJpbnQoJ2NhY2hlIHBhdGNoIGFscmVhZHkgYXBwbGllZCcpCiAgICBzeXMuZXhpdCgwKQoKIyAxKSBkZWNsYXJhdGlvbiBibG9jayBiZWZvcmUgbXlfd3JpdGVfY29udGV4dApkZWNsID0gJ19fbWF5YmVfc3RhdGljIHNzaXplX3QgbXlfd3JpdGVfY29udGV4dChzdHJ1Y3QgZmlsZSAqZmlsZSwgY2hhciAqYnVmLCBzaXplX3Qgc2l6ZSknCmlmIGRlY2wgbm90IGluIHM6CiAgICBwcmludCgnbXlfd3JpdGVfY29udGV4dCBub3QgZm91bmQnKTsgc3lzLmV4aXQoMSkKY2FjaGVfZGVjbCA9ICcnJ3N0YXRpYyBERUZJTkVfU1BJTkxPQ0soa3N1X3djX2NhY2hlX2xvY2spOwpzdGF0aWMgY2hhciBrc3Vfd2NfY2FjaGVfaW5bMTYwXTsKc3RhdGljIGludCBrc3Vfd2NfY2FjaGVfaW5sZW47CnN0YXRpYyBjaGFyIGtzdV93Y19jYWNoZV9vdXRbMTYwXTsKc3RhdGljIGludCBrc3Vfd2NfY2FjaGVfb3V0bGVuOwoKJycnCnMgPSBzLnJlcGxhY2UoZGVjbCwgY2FjaGVfZGVjbCArIGRlY2wsIDEpCgojIDIpIGZhc3QgcGF0aCBhZnRlciBhdmMgY2hlY2sgaW4gbXlfd3JpdGVfY29udGV4dAphbmNob3IgPSAnJycgICAgbGVuZ3RoID0KICAgICAgICBrc3VfYXZjX2hhc19wZXJtX2NvbXBhdChjdXJyZW50X3NpZCgpLCBTRUNJTklUU0lEX1NFQ1VSSVRZLCBTRUNDTEFTU19TRUNVUklUWSwgU0VDVVJJVFlfX0NIRUNLX0NPTlRFWFQsIE5VTEwpOwogICAgaWYgKGxlbmd0aCkKICAgICAgICBnb3RvIG91dDsKCiNpZiBMSU5VWF9WRVJTSU9OX0NPREUgPj0gS0VSTkVMX1ZFUlNJT04oNSwgMTAsIDApIHx8IGRlZmluZWQoS1NVX0NPTVBBVF9IQVNfU0VMSU5VWF9QT0xJQ1lfU1RSVUNUKQogICAgbGVuZ3RoID0gc2VjdXJpdHlfY29udGV4dF90b19zaWRfd2l0aF9wb2xpY3koYmFja3VwX3NlcG9saWN5LCBidWYsIHNpemUsICZzaWQsIFNFQ1NJRF9OVUxMLCBHRlBfS0VSTkVMLCBOVUxMLCBOVUxMKTsnJycKZmFzdCA9ICcnJyAgICBsZW5ndGggPQogICAgICAgIGtzdV9hdmNfaGFzX3Blcm1fY29tcGF0KGN1cnJlbnRfc2lkKCksIFNFQ0lOSVRTSURfU0VDVVJJVFksIFNFQ0NMQVNTX1NFQ1VSSVRZLCBTRUNVUklUWV9fQ0hFQ0tfQ09OVEVYVCwgTlVMTCk7CiAgICBpZiAobGVuZ3RoKQogICAgICAgIGdvdG8gb3V0OwoKICAgIGlmIChzaXplID4gMCAmJiBzaXplIDwgc2l6ZW9mKGtzdV93Y19jYWNoZV9pbikpIHsKICAgICAgICB1bnNpZ25lZCBsb25nIF9fZmxhZ3M7CiAgICAgICAgc3Bpbl9sb2NrX2lycXNhdmUoJmtzdV93Y19jYWNoZV9sb2NrLCBfX2ZsYWdzKTsKICAgICAgICBpZiAoKHNpemVfdClrc3Vfd2NfY2FjaGVfaW5sZW4gPT0gc2l6ZSAmJiBtZW1jbXAoYnVmLCBrc3Vfd2NfY2FjaGVfaW4sIHNpemUpID09IDAgJiYKICAgICAgICAgICAga3N1X3djX2NhY2hlX291dGxlbiA+IDAgJiYga3N1X3djX2NhY2hlX291dGxlbiA8IChpbnQpc2l6ZW9mKGtzdV93Y19jYWNoZV9vdXQpKSB7CiAgICAgICAgICAgIHNzaXplX3QgX19sID0ga3N1X3djX2NhY2hlX291dGxlbjsKICAgICAgICAgICAgbWVtY3B5KGJ1Ziwga3N1X3djX2NhY2hlX291dCwgX19sKTsKICAgICAgICAgICAgc3Bpbl91bmxvY2tfaXJxcmVzdG9yZSgma3N1X3djX2NhY2hlX2xvY2ssIF9fZmxhZ3MpOwogICAgICAgICAgICByZXR1cm4gX19sOwogICAgICAgIH0KICAgICAgICBzcGluX3VubG9ja19pcnFyZXN0b3JlKCZrc3Vfd2NfY2FjaGVfbG9jaywgX19mbGFncyk7CiAgICB9CgojaWYgTElOVVhfVkVSU0lPTl9DT0RFID49IEtFUk5FTF9WRVJTSU9OKDUsIDEwLCAwKSB8fCBkZWZpbmVkKEtTVV9DT01QQVRfSEFTX1NFTElOVVhfUE9MSUNZX1NUUlVDVCkKICAgIGxlbmd0aCA9IHNlY3VyaXR5X2NvbnRleHRfdG9fc2lkX3dpdGhfcG9saWN5KGJhY2t1cF9zZXBvbGljeSwgYnVmLCBzaXplLCAmc2lkLCBTRUNTSURfTlVMTCwgR0ZQX0tFUk5FTCwgTlVMTCwgTlVMTCk7JycnCmlmIGFuY2hvciBub3QgaW4gczoKICAgIHByaW50KCdhbmNob3IxIG5vdCBmb3VuZCcpOyBzeXMuZXhpdCgxKQpzID0gcy5yZXBsYWNlKGFuY2hvciwgZmFzdCwgMSkKCiMgMykgc3RvcmUgcmVzdWx0IGJlZm9yZSBtZW1jcHkoYnVmLCBjYW5vbiwgbGVuKQplbmRfYW5jaG9yID0gJycnICAgIG1lbWNweShidWYsIGNhbm9uLCBsZW4pOwogICAgbGVuZ3RoID0gbGVuOwpvdXQ6CiAgICBrZnJlZShjYW5vbik7CiAgICByZXR1cm4gbGVuZ3RoOwp9JycnCmVuZF9uZXcgPSAnJycgICAgaWYgKHNpemUgPiAwICYmIHNpemUgPCBzaXplb2Yoa3N1X3djX2NhY2hlX2luKSAmJiBsZW4gPiAwICYmIGxlbiA8IHNpemVvZihrc3Vfd2NfY2FjaGVfb3V0KSkgewogICAgICAgIHVuc2lnbmVkIGxvbmcgX19mbGFnczsKICAgICAgICBzcGluX2xvY2tfaXJxc2F2ZSgma3N1X3djX2NhY2hlX2xvY2ssIF9fZmxhZ3MpOwogICAgICAgIG1lbWNweShrc3Vfd2NfY2FjaGVfaW4sIGJ1Ziwgc2l6ZSk7CiAgICAgICAga3N1X3djX2NhY2hlX2lubGVuID0gc2l6ZTsKICAgICAgICBtZW1jcHkoa3N1X3djX2NhY2hlX291dCwgY2Fub24sIGxlbik7CiAgICAgICAga3N1X3djX2NhY2hlX291dGxlbiA9IGxlbjsKICAgICAgICBzcGluX3VubG9ja19pcnFyZXN0b3JlKCZrc3Vfd2NfY2FjaGVfbG9jaywgX19mbGFncyk7CiAgICB9CgogICAgbWVtY3B5KGJ1ZiwgY2Fub24sIGxlbik7CiAgICBsZW5ndGggPSBsZW47Cm91dDoKICAgIGtmcmVlKGNhbm9uKTsKICAgIHJldHVybiBsZW5ndGg7Cn0nJycKaWYgZW5kX2FuY2hvciBub3QgaW4gczoKICAgIHByaW50KCdhbmNob3IyIG5vdCBmb3VuZCcpOyBzeXMuZXhpdCgxKQpzID0gcy5yZXBsYWNlKGVuZF9hbmNob3IsIGVuZF9uZXcsIDEpCgpvcGVuKGMsICd3JywgZW5jb2Rpbmc9J3V0Zi04Jykud3JpdGUocykKcHJpbnQoJ3NlbGludXhfaGlkZSBjb250ZXh0IGNhY2hlIHBhdGNoIGFwcGxpZWQnKQo=" | base64 -d > "$WORK_ROOT/selhide_cache_patch.py"
    python3 "$WORK_ROOT/selhide_cache_patch.py" "$KERNEL_DIR" || die "selinux_hide cache patch 失败"
    ok "selinux_hide context_write 缓存已应用"
  fi

  # ── 1.11 selinux_hide setprocattr 快速路径（抹平 attr/current 写入时序） ──
  # Maple 的「SELinux策略上下文时序异常」计时点是 /proc/self/attr/current 写入
  # （ATTR_CURRENT_TIMING）。这里让 app uid 的写入先交给 stock selinux_setprocattr，
  # 成功即原样返回（时序与 stock 一致）；只有 stock 拒绝时才回查备份策略，把
  # 不存在于原厂策略的上下文映射为 -EINVAL（隐藏视图语义）。
  if [ -f "$KERNEL_DIR/KernelSU/kernel/feature/selinux_hide.c" ]; then
    echo "aW1wb3J0IHN5cywgb3MKCnJvb3QgPSBzeXMuYXJndlsxXQpjID0gb3MucGF0aC5qb2luKHJvb3QsICdLZXJuZWxTVScsICdrZXJuZWwnLCAnZmVhdHVyZScsICdzZWxpbnV4X2hpZGUuYycpCnMgPSBvcGVuKGMsIGVuY29kaW5nPSd1dGYtOCcpLnJlYWQoKQoKaWYgJ2tzdV9zZXRwcm9jX2Zhc3RwYXRoJyBpbiBzOgogICAgcHJpbnQoJ3NldHByb2MgZmFzdCBwYXRoIGFscmVhZHkgYXBwbGllZCcpCiAgICBzeXMuZXhpdCgwKQoKYW5jaG9yID0gJycnICAgIGludCBlcnJvciwgZXJyb3IyOwogICAgY2hhciAqc3RyID0gdmFsdWU7CicnJwppZiBhbmNob3Igbm90IGluIHM6CiAgICBwcmludCgnYW5jaG9yIG5vdCBmb3VuZCcpCiAgICBzeXMuZXhpdCgxKQoKZmFzdCA9IHInJycgICAgaW50IGVycm9yLCBlcnJvcjI7CiAgICBjaGFyICpzdHIgPSB2YWx1ZTsKCiNpZiBMSU5VWF9WRVJTSU9OX0NPREUgPCBLRVJORUxfVkVSU0lPTig1LCAxMCwgMCkgJiYgZGVmaW5lZChLU1VfQ09NUEFUX1VTRV9TRUxJTlVYX1NUQVRFKSAmJiBcCiAgICAhZGVmaW5lZChTRUxJTlVYX1BPTElDWV9JTlNURUFEX1NFTElOVVhfU1MpICYmICFkZWZpbmVkKEtTVV9DT01QQVRfSEFTX1NVU0ZTX0ZFQVRVUkVfU0VMSU5VWF9ISURFKQogICAgLyoga3N1X3NldHByb2NfZmFzdHBhdGg6IGxldCB0aGUgc3RvY2sgc2VsaW51eF9zZXRwcm9jYXR0ciBoYW5kbGUgdGhlIHdyaXRlIGZpcnN0LgogICAgICogT24gc3VjY2VzcyByZXR1cm4gaW1tZWRpYXRlbHkgLT4gdGltaW5nIGlkZW50aWNhbCB0byBzdG9jayAobm8gZXh0cmEgcGFyc2luZykuCiAgICAgKiBPbiBwZXJtaXNzaW9uIGZhaWx1cmUgY2hlY2sgdGhlIGJhY2t1cCAob3JpZ2luYWwpIHBvbGljeTogaWYgdGhlIGNvbnRleHQgZG9lcwogICAgICogbm90IGV4aXN0IHRoZXJlLCByZXBvcnQgLUVJTlZBTCBsaWtlIHRoZSBoaWRkZW4gcG9saWN5IHZpZXcgd291bGQuICovCiAgICB7CiAgICAgICAgaW50IF9fc3RvY2tfcmV0ID0ga3N1X29yaWdfc2V0cHJvY2F0dHIobmFtZSwgdmFsdWUsIHNpemUpOwogICAgICAgIGlmIChfX3N0b2NrX3JldCA+PSAwKQogICAgICAgICAgICByZXR1cm4gX19zdG9ja19yZXQ7CiAgICAgICAgaWYgKChfX3N0b2NrX3JldCA9PSAtRUFDQ0VTIHx8IF9fc3RvY2tfcmV0ID09IC1FUEVSTSkgJiYgc2l6ZSAmJiB2YWx1ZSkgewogICAgICAgICAgICBzaXplX3QgX19zeiA9IHNpemU7CiAgICAgICAgICAgIGNoYXIgKl9fdiA9IChjaGFyICopdmFsdWU7CiAgICAgICAgICAgIHdoaWxlIChfX3N6ICYmIChfX3ZbX19zeiAtIDFdID09ICdcbicgfHwgX192W19fc3ogLSAxXSA9PSAnXDAnKSkKICAgICAgICAgICAgICAgIF9fc3otLTsKICAgICAgICAgICAgaWYgKF9fc3opIHsKICAgICAgICAgICAgICAgIHUzMiBfX2JzaWQgPSAwOwogICAgICAgICAgICAgICAgaW50IF9fYnJldDsKI2lmIExJTlVYX1ZFUlNJT05fQ09ERSA+PSBLRVJORUxfVkVSU0lPTig1LCAwLCAwKSB8fCBkZWZpbmVkKEtTVV9DT01QQVRfU0lEVEFCX0FTX1JFRkVSRU5DRSkKICAgICAgICAgICAgICAgIF9fYnJldCA9IGtzdV9zZWN1cml0eV9jb250ZXh0X3RvX3NpZCgmc2VsaW51eF9zdGF0ZS5zcy0+cG9saWN5ZGIsCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHNlbGludXhfc3RhdGUuc3MtPnNpZHRhYiwgYmFja3VwX3BvbGljeWRiLAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBiYWNrdXBfc2lkdGFiLCAoY29uc3QgY2hhciAqKV9fdiwgX19zeiwgJl9fYnNpZCwKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgU0VDU0lEX05VTEwsIEdGUF9LRVJORUwsIE5VTEwsIE5VTEwpOwojZWxzZQogICAgICAgICAgICAgICAgX19icmV0ID0ga3N1X3NlY3VyaXR5X2NvbnRleHRfdG9fc2lkKCZzZWxpbnV4X3N0YXRlLnNzLT5wb2xpY3lkYiwKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgJnNlbGludXhfc3RhdGUuc3MtPnNpZHRhYiwgYmFja3VwX3BvbGljeWRiLAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBiYWNrdXBfc2lkdGFiLCAoY29uc3QgY2hhciAqKV9fdiwgX19zeiwgJl9fYnNpZCwKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgU0VDU0lEX05VTEwsIEdGUF9LRVJORUwsIE5VTEwsIE5VTEwpOwojZW5kaWYKICAgICAgICAgICAgICAgIGlmIChfX2JyZXQpCiAgICAgICAgICAgICAgICAgICAgcmV0dXJuIC1FSU5WQUw7CiAgICAgICAgICAgIH0KICAgICAgICB9CiAgICAgICAgcmV0dXJuIF9fc3RvY2tfcmV0OwogICAgfQojZW5kaWYKJycnCnMgPSBzLnJlcGxhY2UoYW5jaG9yLCBmYXN0LCAxKQpvcGVuKGMsICd3JywgZW5jb2Rpbmc9J3V0Zi04Jykud3JpdGUocykKcHJpbnQoJ3NlbGludXhfaGlkZSBzZXRwcm9jYXR0ciBmYXN0IHBhdGggYXBwbGllZCcpCg==" | base64 -d > "$WORK_ROOT/selhide_setproc_fast_patch.py"
    python3 "$WORK_ROOT/selhide_setproc_fast_patch.py" "$KERNEL_DIR" || die "selinux_hide setproc fast patch 失败"
    ok "selinux_hide setprocattr 快速路径已应用"
  fi

  # ── 1.12 allowlist 每 CPU 缓存（压低 sucompat syscall 钩子开销） ──────────
  if [ -f "$KERNEL_DIR/KernelSU/kernel/policy/allowlist.c" ]; then
    echo "aW1wb3J0IHN5cywgb3MKCnJvb3QgPSBzeXMuYXJndlsxXQpjID0gb3MucGF0aC5qb2luKHJvb3QsICdLZXJuZWxTVScsICdrZXJuZWwnLCAncG9saWN5JywgJ2FsbG93bGlzdC5jJykKcyA9IG9wZW4oYywgZW5jb2Rpbmc9J3V0Zi04JykucmVhZCgpCgppZiAna3N1X2F1X3VpZCcgaW4gczoKICAgIHByaW50KCdhbGxvd2xpc3QgY2FjaGUgYWxyZWFkeSBhcHBsaWVkJykKICAgIHN5cy5leGl0KDApCgpvbGQgPSAnJydib29sIF9fa3N1X2lzX2FsbG93X3VpZCh1aWRfdCB1aWQpCnsKICAgIHN0cnVjdCBwZXJtX2RhdGEgKnA7CgogICAgaWYgKGZvcmJpZF9zeXN0ZW1fdWlkKHVpZCkpIHsKICAgICAgICAvLyBkbyBub3QgYm90aGVyIGdvaW5nIHRocm91Z2ggdGhlIGxpc3QgaWYgaXQncyBzeXN0ZW0KICAgICAgICByZXR1cm4gZmFsc2U7CiAgICB9CgogICAgaWYgKHVubGlrZWx5KGtzdV9pc19tYW5hZ2VyX3VpZCh1aWQpKSkgewogICAgICAgIC8vIG1hbmFnZXIgaXMgYWx3YXlzIGFsbG93ZWQhCiAgICAgICAgcmV0dXJuIHRydWU7CiAgICB9CgogICAgaWYgKHVubGlrZWx5KGFsbG93X3NoZWxsKSAmJiB1aWQgPT0gU0hFTExfVUlEKSB7CiAgICAgICAgcmV0dXJuIHRydWU7CiAgICB9CgogICAgcmN1X3JlYWRfbG9jaygpOwogICAgaGFzaF9mb3JfZWFjaF9wb3NzaWJsZV9yY3UgKGFsbG93X2xpc3QsIHAsIGxpc3QsIHVpZCkgewogICAgICAgIGlmICh1aWQgPT0gcC0+cHJvZmlsZS5jdXJyX3VpZCAmJiBwLT5wcm9maWxlLmFsbG93X3N1KSB7CiAgICAgICAgICAgIHJjdV9yZWFkX3VubG9jaygpOwogICAgICAgICAgICByZXR1cm4gdHJ1ZTsKICAgICAgICB9CiAgICB9CiAgICByY3VfcmVhZF91bmxvY2soKTsKCiAgICByZXR1cm4gZmFsc2U7Cn0nJycKCm5ldyA9ICcnJ3N0YXRpYyBERUZJTkVfUEVSX0NQVSh1MzIsIGtzdV9hdV91aWQpID0gMHhmZmZmZmZmZnU7CnN0YXRpYyBERUZJTkVfUEVSX0NQVSh1MTYsIGtzdV9hdV9nZW4pOwpzdGF0aWMgREVGSU5FX1BFUl9DUFUoYm9vbCwga3N1X2F1X3ZhbCk7Cgpib29sIF9fa3N1X2lzX2FsbG93X3VpZCh1aWRfdCB1aWQpCnsKICAgIHN0cnVjdCBwZXJtX2RhdGEgKnA7CiAgICB1MTYgZ2VuOwogICAgYm9vbCByZXM7CgogICAgZ2VuID0gUkVBRF9PTkNFKGFsbG93X2xpc3RfY291bnQpOwogICAgaWYgKGxpa2VseSh0aGlzX2NwdV9yZWFkKGtzdV9hdV91aWQpID09ICh1MzIpdWlkICYmIHRoaXNfY3B1X3JlYWQoa3N1X2F1X2dlbikgPT0gZ2VuKSkKICAgICAgICByZXR1cm4gdGhpc19jcHVfcmVhZChrc3VfYXVfdmFsKTsKCiAgICBpZiAoZm9yYmlkX3N5c3RlbV91aWQodWlkKSkgewogICAgICAgIC8vIGRvIG5vdCBib3RoZXIgZ29pbmcgdGhyb3VnaCB0aGUgbGlzdCBpZiBpdCdzIHN5c3RlbQogICAgICAgIHJlcyA9IGZhbHNlOwogICAgICAgIGdvdG8gb3V0OwogICAgfQoKICAgIGlmICh1bmxpa2VseShrc3VfaXNfbWFuYWdlcl91aWQodWlkKSkpIHsKICAgICAgICAvLyBtYW5hZ2VyIGlzIGFsd2F5cyBhbGxvd2VkIQogICAgICAgIHJlcyA9IHRydWU7CiAgICAgICAgZ290byBvdXQ7CiAgICB9CgogICAgaWYgKHVubGlrZWx5KGFsbG93X3NoZWxsKSAmJiB1aWQgPT0gU0hFTExfVUlEKSB7CiAgICAgICAgcmVzID0gdHJ1ZTsKICAgICAgICBnb3RvIG91dDsKICAgIH0KCiAgICByZXMgPSBmYWxzZTsKICAgIHJjdV9yZWFkX2xvY2soKTsKICAgIGhhc2hfZm9yX2VhY2hfcG9zc2libGVfcmN1IChhbGxvd19saXN0LCBwLCBsaXN0LCB1aWQpIHsKICAgICAgICBpZiAodWlkID09IHAtPnByb2ZpbGUuY3Vycl91aWQgJiYgcC0+cHJvZmlsZS5hbGxvd19zdSkgewogICAgICAgICAgICByZXMgPSB0cnVlOwogICAgICAgICAgICBicmVhazsKICAgICAgICB9CiAgICB9CiAgICByY3VfcmVhZF91bmxvY2soKTsKCm91dDoKICAgIHRoaXNfY3B1X3dyaXRlKGtzdV9hdV91aWQsICh1MzIpdWlkKTsKICAgIHRoaXNfY3B1X3dyaXRlKGtzdV9hdV9nZW4sIGdlbik7CiAgICB0aGlzX2NwdV93cml0ZShrc3VfYXVfdmFsLCByZXMpOwogICAgcmV0dXJuIHJlczsKfScnJwoKaWYgb2xkIG5vdCBpbiBzOgogICAgcHJpbnQoJ2FuY2hvciBub3QgZm91bmQnKQogICAgc3lzLmV4aXQoMSkKCnMgPSBzLnJlcGxhY2Uob2xkLCBuZXcsIDEpCmlmICcjaW5jbHVkZSA8bGludXgvcGVyY3B1Lmg+JyBub3QgaW4gczoKICAgIHMgPSBzLnJlcGxhY2UoJyNpbmNsdWRlIDxsaW51eC9tb2R1bGUuaD4nLCAnI2luY2x1ZGUgPGxpbnV4L21vZHVsZS5oPlxuI2luY2x1ZGUgPGxpbnV4L3BlcmNwdS5oPicsIDEpCm9wZW4oYywgJ3cnLCBlbmNvZGluZz0ndXRmLTgnKS53cml0ZShzKQpwcmludCgnYWxsb3dsaXN0IHBlci1jcHUgY2FjaGUgYXBwbGllZCcpCg==" | base64 -d > "$WORK_ROOT/allowcache_patch.py"
    python3 "$WORK_ROOT/allowcache_patch.py" "$KERNEL_DIR" || die "allowlist cache patch 失败"
    ok "allowlist per-cpu cache 已应用"
  fi

  # ── 1.13 KernelSU anon inode 名中性化 ────────────────────────────────────
  # 春秋 4.7.2 新增 Ksudetected(4)；/proc/<pid>/fd 里能看到
  # anon_inode:[ksu_driver_su] / [ksu_driver] / [ksu_fdwrapper] 这些明牌名字。
  # 统一改成内核里本来就有的 [eventpoll]，不再暴露 ksu。
  if [ -f "$KERNEL_DIR/KernelSU/kernel/supercall/supercall.c" ]; then
    echo "aW1wb3J0IHN5cywgb3MKCnJvb3QgPSBzeXMuYXJndlsxXQpzYyA9IG9zLnBhdGguam9pbihyb290LCAnS2VybmVsU1UnLCAna2VybmVsJywgJ3N1cGVyY2FsbCcsICdzdXBlcmNhbGwuYycpCmZ3ID0gb3MucGF0aC5qb2luKHJvb3QsICdLZXJuZWxTVScsICdrZXJuZWwnLCAnaW5mcmEnLCAnZmlsZV93cmFwcGVyLmMnKQoKTkVVVFJBTCA9ICciW2V2ZW50cG9sbF0iJwoKcyA9IG9wZW4oc2MsIGVuY29kaW5nPSd1dGYtOCcpLnJlYWQoKQppZiBORVVUUkFMIGluIHM6CiAgICBwcmludCgnc3VwZXJjYWxsIG5hbWVzIGFscmVhZHkgbmV1dHJhbGl6ZWQnKQplbHNlOgogICAgYSA9ICduYW1lID0gcGVybWlzc2lvbnMgJiBLU1VfRFJJVkVSX1BFUk1JU1NJT05fU1VfU0VTU0lPTiA/ICJba3N1X2RyaXZlcl9zdV0iIDogIltrc3VfZHJpdmVyXSI7JwogICAgaWYgYSBub3QgaW4gczoKICAgICAgICBwcmludCgnc3VwZXJjYWxsIGFuY2hvciBub3QgZm91bmQnKQogICAgICAgIHN5cy5leGl0KDEpCiAgICBzID0gcy5yZXBsYWNlKGEsICduYW1lID0gJyArIE5FVVRSQUwgKyAnOycpCiAgICBvcGVuKHNjLCAndycsIGVuY29kaW5nPSd1dGYtOCcpLndyaXRlKHMpCiAgICBwcmludCgnc3VwZXJjYWxsIGRyaXZlciBmZCBuYW1lIG5ldXRyYWxpemVkJykKCnMgPSBvcGVuKGZ3LCBlbmNvZGluZz0ndXRmLTgnKS5yZWFkKCkKaWYgTkVVVFJBTCBpbiBzOgogICAgcHJpbnQoJ2ZpbGVfd3JhcHBlciBuYW1lIGFscmVhZHkgbmV1dHJhbGl6ZWQnKQplbHNlOgogICAgYSA9ICdrc3VfYW5vbl9pbm9kZV9jcmVhdGVfZ2V0ZmlsZV9jb21wYXQoIltrc3VfZmR3cmFwcGVyXSIsICZmaWxlX3dyYXBwZXJfZGF0YS0+b3BzLCBmaWxlX3dyYXBwZXJfZGF0YSwnCiAgICBpZiBhIG5vdCBpbiBzOgogICAgICAgIHByaW50KCdmaWxlX3dyYXBwZXIgYW5jaG9yIG5vdCBmb3VuZCcpCiAgICAgICAgc3lzLmV4aXQoMSkKICAgIHMgPSBzLnJlcGxhY2UoYSwgJ2tzdV9hbm9uX2lub2RlX2NyZWF0ZV9nZXRmaWxlX2NvbXBhdCgnICsgTkVVVFJBTCArICcsICZmaWxlX3dyYXBwZXJfZGF0YS0+b3BzLCBmaWxlX3dyYXBwZXJfZGF0YSwnKQogICAgb3BlbihmdywgJ3cnLCBlbmNvZGluZz0ndXRmLTgnKS53cml0ZShzKQogICAgcHJpbnQoJ2ZpbGVfd3JhcHBlciBmZCBuYW1lIG5ldXRyYWxpemVkJykK" | base64 -d > "$WORK_ROOT/ksu_name_patch.py"
    python3 "$WORK_ROOT/ksu_name_patch.py" "$KERNEL_DIR" || die "ksu anon inode name patch 失败"
    ok "KernelSU anon inode 名已中性化"
  fi

  # ── 1.14 /proc/version 走 SUSFS uname spoof ─────────────────────────────
  # SUSFS SPOOF_UNAME 只替换 newuname() 返回的 utsname，/proc/version 仍显示
  # 真实构建串；让 version_proc_show() 也用同一份伪造 utsname，两边一致。
  if [ -f "$KERNEL_DIR/fs/proc/version.c" ]; then
    echo "aW1wb3J0IHN5cywgb3MKCnJvb3QgPSBzeXMuYXJndlsxXQpwID0gb3MucGF0aC5qb2luKHJvb3QsICdmcycsICdwcm9jJywgJ3ZlcnNpb24uYycpCnMgPSBvcGVuKHAsIGVuY29kaW5nPSd1dGYtOCcpLnJlYWQoKQoKaWYgJ3N1c2ZzX3Nwb29mX3VuYW1lJyBpbiBzOgogICAgcHJpbnQoJ3Byb2MgdmVyc2lvbiBzcG9vZiBhbHJlYWR5IGFwcGxpZWQnKQogICAgc3lzLmV4aXQoMCkKCm9sZCA9ICcnJyNpbmNsdWRlIDxsaW51eC91dHNuYW1lLmg+CgpzdGF0aWMgaW50IHZlcnNpb25fcHJvY19zaG93KHN0cnVjdCBzZXFfZmlsZSAqbSwgdm9pZCAqdikKewoJc2VxX3ByaW50ZihtLCBsaW51eF9wcm9jX2Jhbm5lciwKCQl1dHNuYW1lKCktPnN5c25hbWUsCgkJdXRzbmFtZSgpLT5yZWxlYXNlLAoJCXV0c25hbWUoKS0+dmVyc2lvbik7CglyZXR1cm4gMDsKfScnJwoKbmV3ID0gJycnI2luY2x1ZGUgPGxpbnV4L3V0c25hbWUuaD4KCiNpZmRlZiBDT05GSUdfS1NVX1NVU0ZTX1NQT09GX1VOQU1FCmV4dGVybiBzdHJ1Y3Qgc3RhdGljX2tleV9mYWxzZSBzdXNmc19pc191bmFtZV9zcG9vZl9idWZmZXJfc2V0OwpleHRlcm4gdm9pZCBzdXNmc19zcG9vZl91bmFtZShzdHJ1Y3QgbmV3X3V0c25hbWUgKnRtcCk7CiNlbmRpZgoKc3RhdGljIGludCB2ZXJzaW9uX3Byb2Nfc2hvdyhzdHJ1Y3Qgc2VxX2ZpbGUgKm0sIHZvaWQgKnYpCnsKCXN0cnVjdCBuZXdfdXRzbmFtZSB0bXA7CgoJbWVtY3B5KCZ0bXAsIHV0c25hbWUoKSwgc2l6ZW9mKHRtcCkpOwojaWZkZWYgQ09ORklHX0tTVV9TVVNGU19TUE9PRl9VTkFNRQoJaWYgKHN0YXRpY19icmFuY2hfdW5saWtlbHkoJnN1c2ZzX2lzX3VuYW1lX3Nwb29mX2J1ZmZlcl9zZXQpKQoJCXN1c2ZzX3Nwb29mX3VuYW1lKCZ0bXApOwojZW5kaWYKCXNlcV9wcmludGYobSwgbGludXhfcHJvY19iYW5uZXIsCgkJdG1wLnN5c25hbWUsCgkJdG1wLnJlbGVhc2UsCgkJdG1wLnZlcnNpb24pOwoJcmV0dXJuIDA7Cn0nJycKCmlmIG9sZCBub3QgaW4gczoKICAgIHByaW50KCdhbmNob3Igbm90IGZvdW5kJykKICAgIHN5cy5leGl0KDEpCgpzID0gcy5yZXBsYWNlKG9sZCwgbmV3LCAxKQpvcGVuKHAsICd3JywgZW5jb2Rpbmc9J3V0Zi04Jykud3JpdGUocykKcHJpbnQoJ3Byb2MgdmVyc2lvbiBzcG9vZiBhcHBsaWVkJykK" | base64 -d > "$WORK_ROOT/procver_spoof_patch.py"
    python3 "$WORK_ROOT/procver_spoof_patch.py" "$KERNEL_DIR" || die "/proc/version spoof patch 失败"
    ok "/proc/version spoof 已应用"
  fi
  # ── 2. 补丁 ──────────────────────────────────────────────────────────────
  apply_patch() {
    local p="$1"
    need_file "$p"
    if git -C "$KERNEL_DIR" apply --check "$p" 2>/dev/null; then
      git -C "$KERNEL_DIR" apply --verbose "$p" >/dev/null 2>&1 || die "补丁应用失败：$p"
      ok "patch $(basename "$p")"
    else
      die "补丁无法应用（上游已变或已包含）：$p"
    fi
  }

  if [ "$AUTOSLEEP" = "1" ]; then
    apply_patch "$REPO_ROOT/$(cfg kernel/source.toml patches.autosleep_default)"
    apply_patch "$REPO_ROOT/$(cfg kernel/source.toml patches.autosleep_gate)"
    # 0002 新增 .c 文件；编译项用追加而不是塞进补丁，避免上游重排 Makefile 后失败
    printf '\nobj-$(CONFIG_PM_AUTOSLEEP) += nabu_autosleep_gate.o\n' >> "$KERNEL_DIR/kernel/power/Makefile"
    grep -q 'nabu_autosleep_gate' "$KERNEL_DIR/kernel/power/Makefile" \
      || die "Makefile 追加失败（0002 补丁是否真的生效？）"
  else
    info "跳过 autosleep 补丁（--no-autosleep）"
  fi

  # 工具链版本串：build-recovery.sh 要求 "ClangBuiltLinux clang 20.1.8" 前缀，
  # 而 05_kernel 下载的是 llvm/llvm-project 官方包（无 ClangBuiltLinux 前缀）→ 放宽版本串匹配
  if [ -f "$KERNEL_DIR/$BUILD_SCRIPT" ]; then
    sed -i 's/ClangBuiltLinux clang version 20\.1\.8/clang version 20.1.8/g; s/ClangBuiltLinux LLD 20\.1\.8/LLD 20.1.8/g' "$KERNEL_DIR/$BUILD_SCRIPT"
  fi

  # —— FATFISH 4.14 驱动：把 kernel/fatfish 放进内核树并挂到 Kbuild ——
  if [ -d "$REPO_ROOT/kernel/fatfish" ]; then
    rm -rf "$KERNEL_DIR/drivers/fatfish"
    cp -a "$REPO_ROOT/kernel/fatfish" "$KERNEL_DIR/drivers/fatfish"
    if ! grep -q 'drivers/fatfish/Kconfig' "$KERNEL_DIR/drivers/Kconfig"; then
      sed -i '/^endmenu/i source "drivers/fatfish/Kconfig"' "$KERNEL_DIR/drivers/Kconfig"
    fi
    grep -q 'drivers/fatfish' "$KERNEL_DIR/drivers/Makefile" \
      || printf '\nobj-$(CONFIG_FATFISH) += fatfish/\n' >> "$KERNEL_DIR/drivers/Makefile"
    ok "FATFISH 4.14 驱动已并入内核树（drivers/fatfish）"
  fi

  # /proc/kallsyms 默认 0444，任何 App 都能 grep ksu_* 符号来指纹识别 root
  if grep -q 'proc_create("kallsyms", 0444,' "$KERNEL_DIR/kernel/kallsyms.c"; then
    sed -i 's/proc_create("kallsyms", 0444,/proc_create("kallsyms", 0400,/' "$KERNEL_DIR/kernel/kallsyms.c"
    ok "kallsyms 权限 0444 → 0400"
  fi

  # ── 3. 配置 ──────────────────────────────────────────────────────────────
  CFG="$KERNEL_DIR/$CONFIG_REF"
  need_file "$CFG" "内核树里的基线配置"
  cfg_append() {
    local frag="$REPO_ROOT/$1"
    need_file "$frag"
    printf '\n' >> "$CFG"
    cat "$frag" >> "$CFG"
    ok "config += $(basename "$frag")"
  }
  [ "$PERF" = "1" ] && cfg_append "$(cfg kernel/source.toml configs.perf)"
  [ "$AUTOSLEEP" = "1" ] && cfg_append "$(cfg kernel/source.toml configs.suspend)"
  if [ -d "$REPO_ROOT/kernel/fatfish" ] && ! grep -q '^CONFIG_FATFISH=' "$CFG"; then
    printf '\nCONFIG_FATFISH=y\n' >> "$CFG"
    ok "config += CONFIG_FATFISH=y"
  fi

  if grep -q '^CONFIG_LOCALVERSION=' "$CFG"; then
    sed -i "s|^CONFIG_LOCALVERSION=.*|CONFIG_LOCALVERSION=\"${LOCALVERSION}\"|" "$CFG"
  else
    printf '\nCONFIG_LOCALVERSION="%s"\n' "$LOCALVERSION" >> "$CFG"
  fi
  log "CONFIG_LOCALVERSION=\"$LOCALVERSION\""

  if [ -n "$KSU_VERSION" ]; then
    sed -i "s|^KSU_VERSION := \$(shell expr.*|KSU_VERSION := ${KSU_VERSION}|" \
      "$KERNEL_DIR/KernelSU/kernel/Kbuild"
    grep -n '^KSU_VERSION :=' "$KERNEL_DIR/KernelSU/kernel/Kbuild" \
      || die "KSU_VERSION 固定失败（Kbuild 结构变了？）"
  fi

  # ── 4. 工具链 ────────────────────────────────────────────────────────────
  # 上游 build-recovery.sh 第 8 行是 `: "${LLVM_BIN:?...}"`，然后自己
  # export PATH="$LLVM_BIN:$PATH"。也就是说：**只把 clang 放进 PATH 不够**，
  # 必须显式给它 LLVM_BIN，否则构建在第一个 make 之前就退出（报错信息还只有
  # 一行 "Provide absolute path to ..."，很容易被当成缺 clang）。
  LLVM_DIR="$TOOLS_DIR/llvm"
  if [ -z "${LLVM_BIN:-}" ] || [ ! -x "${LLVM_BIN:-/nonexistent}/clang" ]; then
    if [ -x "$LLVM_DIR/bin/clang" ]; then
      LLVM_BIN="$LLVM_DIR/bin"
    elif [ "$DOWNLOAD_LLVM" = "1" ] || ! have clang; then
      need_cmd curl
      info "下载 LLVM $CLANG_VER"
      url="https://github.com/llvm/llvm-project/releases/download/llvmorg-${CLANG_VER}/LLVM-${CLANG_VER}-Linux-X64.tar.xz"
      tmp="$(mktemp -d)"
      curl -fL --retry 5 --retry-delay 5 -o "$tmp/llvm.tar.xz" "$url" || die "LLVM 下载失败"
      mkdir -p "$LLVM_DIR"
      tar -xJf "$tmp/llvm.tar.xz" -C "$LLVM_DIR" --strip-components=1 || die "LLVM 解压失败"
      rm -rf "$tmp"
      LLVM_BIN="$LLVM_DIR/bin"
    else
      LLVM_BIN="$(dirname "$(command -v clang)")"
    fi
  fi
  [ -x "$LLVM_BIN/clang" ] || die "找不到 clang：用 --download-llvm，或设置 LLVM_BIN 指向 LLVM $CLANG_VER 的 bin 目录"
  export LLVM_BIN
  export PATH="$LLVM_BIN:$PATH"
  ok "LLVM: $(clang --version | head -1)  ($LLVM_BIN)"
  # 上游会硬性检查这几个工具的版本串里带 20.1.8
  ld.lld --version >/dev/null 2>&1 || die "llvm bin 目录里没有 ld.lld（$LLVM_BIN）"

  # ── 5. 编译 ──────────────────────────────────────────────────────────────
  need_file "$KERNEL_DIR/$BUILD_SCRIPT"
  info "编译（JOBS=$JOBS，OUT=$BUILD_DIR）"
  # 上游 4.14 树在 clang 20 下会撞上新增的 -Werror 诊断，失败一次后放宽重试
  if ! ( cd "$WORK_ROOT" && OUT="$BUILD_DIR" JOBS="$JOBS" bash "kernel/$BUILD_SCRIPT" ); then
    warn "首次编译失败，用 KCFLAGS=-Wno-error=unused-but-set-variable 重试"
    ( cd "$WORK_ROOT" && OUT="$BUILD_DIR" JOBS="$JOBS" \
        KCFLAGS="-Wno-error=unused-but-set-variable" bash "kernel/$BUILD_SCRIPT" ) \
      || die "内核编译失败"
  fi

  SRC_IMG="$BUILD_DIR/$IMAGE_OUT"
  need_file "$SRC_IMG" "内核产物"
  # boot 分区要的是未压缩裸 Image；Image.gz-dtb 尾巴上还挂着 dtb（nabu 用不到，DTB 在 vendor_boot）
  info "从 $(basename "$SRC_IMG") 取出裸 Image"
  python3 - "$SRC_IMG" "$BUILD_DIR/Image" <<'PY'
import sys, zlib
src, dst = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()
d = zlib.decompressobj(31)
img = d.decompress(data) + d.flush()
open(dst, "wb").write(img)
print(f"Image: {len(img)} bytes, appended dtb: {len(d.unused_data)} bytes")
assert img[0x38:0x3c] == b"ARMd", "不是合法的 arm64 Image"
PY
fi

# ── 6. 校验 + 把产物收进 out/ ──────────────────────────────────────────────
need_file "$BUILD_DIR/Image"
# 裸 Image 是产物之一（AnyKernel 只装它；boot.img repack 也用它）
cp -f "$BUILD_DIR/Image" "$OUT_ROOT/Image"

banner="$(strings "$BUILD_DIR/Image" | grep -m1 '^Linux version' || true)"
# vermagic 是独立字符串，不在 "Linux version" 那一行里，
# 形如 "4.14.180-perf-perf SMP preempt mod_unload modversions aarch64"
vermagic="$(strings "$BUILD_DIR/Image" | grep -m1 -E '^4\.14\.[0-9]+[^ ]* (SMP|PREEMPT|preempt)' || true)"
CFGFILE="$BUILD_DIR/.config"
[ -f "$CFGFILE" ] || CFGFILE="$KERNEL_DIR/.config"

log "版本串 : ${banner:-未找到}"
log "vermagic: ${vermagic:-未找到}"

prefix="$(cfg kernel/source.toml modules.required_vermagic_prefix)"
MISSING=()
case "$banner" in
  *"$prefix"*) ok "内核版本串包含 $prefix，与 vendor 模块同 base" ;;
  *) warn "内核版本串不含 $prefix —— vendor 模块可能加载失败"; MISSING+=("$prefix") ;;
esac

{
  echo "generated   : $(now_iso)"
  echo "branch      : $SRC_BRANCH"
  echo "commit      : ${KERNEL_SHA:-unknown}"
  echo "localversion: $LOCALVERSION"
  echo "patches     : autosleep=$AUTOSLEEP perf=$PERF"
  echo "banner      : ${banner:-未找到}"
  echo "vermagic    : ${vermagic:-未找到}"
  echo
  echo "--- vermagic 相关配置（$CFGFILE）---"
  if [ -f "$CFGFILE" ]; then
    for s in CONFIG_SMP CONFIG_PREEMPT CONFIG_MODULE_UNLOAD CONFIG_MODVERSIONS \
             CONFIG_LOCALVERSION CONFIG_MODULE_SIG CONFIG_KSU CONFIG_KPROBES; do
      if grep -qE "^${s}=" "$CFGFILE"; then grep -E "^${s}=" "$CFGFILE"
      elif grep -qE "^# ${s} is not set" "$CFGFILE"; then grep -E "^# ${s} is not set" "$CFGFILE"
      else echo "${s} 未出现在配置里"; fi
    done
  else
    echo "找不到 .config"
  fi
} > "$OUT_ROOT/kernel-info.txt"

# modversions 必须看 .config，不能看版本串：vermagic 里带 modversions 才是真的开了
if [ -f "$CFGFILE" ] && grep -qE '^CONFIG_MODVERSIONS=y' "$CFGFILE"; then
  ok "CONFIG_MODVERSIONS=y（vendor 模块的符号 CRC 校验能对上）"
else
  warn "CONFIG_MODVERSIONS 未开启 —— vendor 模块很可能加载失败（见 docs/KERNEL.md 第 1 节）"
fi
if grep -qE '^CONFIG_MODULE_UNLOAD=y' "$CFGFILE" 2>/dev/null; then
  ok "CONFIG_MODULE_UNLOAD=y（vermagic 里的 mod_unload 对齐）"
fi

# ── 7. 打包 ────────────────────────────────────────────────────────────────
KERNEL_SHA="${KERNEL_SHA:-$(git -C "$KERNEL_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
info "打 AnyKernel3 zip"
OUTDIR="$OUT_ROOT" DEVICE=nabu bash "$REPO_ROOT/kernel/scripts/pack-anykernel.sh" \
  "$BUILD_DIR/Image" "$SRC_BRANCH" "$KERNEL_SHA"

if [ -n "$BOOT_IN" ]; then
  need_file "$BOOT_IN" "原厂 boot.img"
  need_cmd node
  info "替换 boot.img 内核段（ramdisk/header 保持不变）"
  node "$REPO_ROOT/tools/repack_boot.js" "$BOOT_IN" "$BUILD_DIR/Image" "$OUT_ROOT/boot-nabu-os4.img" \
    || die "boot.img repack 失败"
fi

( cd "$OUT_ROOT" && sha256sum Image ./*.zip boot-nabu-os4.img 2>/dev/null > SHA256SUMS.kernel ) || true
ok "内核阶段完成：$OUT_ROOT"
ls -lh "$OUT_ROOT" | sed 's/^/    /' >&2 || true
