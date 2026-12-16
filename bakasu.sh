#!/bin/bash
# Pasang BakaSU (manual hook) ke kernel 4.19. Jalankan dari root source kernel.
set -e

git clone https://github.com/Baka-SU/BakaSU KernelSU
ln -s ../KernelSU/kernel drivers/kernelsu
echo 'obj-$(CONFIG_KSU) += kernelsu/' >> drivers/Makefile
sed -i '/^endmenu/i source "drivers/kernelsu/Kconfig"' drivers/Kconfig

D=arch/arm64/configs/vendor/whyred-perf_defconfig
[ -f "$D.txt" ] && mv "$D.txt" "$D"
sed -i '/CONFIG_KSU\|CONFIG_KPM/d' "$D"
printf 'CONFIG_KSU=y\nCONFIG_KSU_MANUAL_HOOK=y\nCONFIG_DEBUG_KERNEL=y\n# CONFIG_FTRACE is not set\n# CONFIG_DEBUG_PREEMPT is not set\n' >> "$D"

python3 - <<'PY'
def patch(path, anchor, new, count=1):
    s = open(path).read()
    n = s.count(anchor)
    if n != count:
        raise SystemExit(f"GAGAL patch {path}: ketemu {n}, harusnya {count}: {anchor!r}")
    open(path, "w").write(s.replace(anchor, new))

def guard(code):
    return "#ifdef CONFIG_KSU_MANUAL_HOOK\n" + code + "#endif\n"

# execve
f = "fs/exec.c"
decl = guard(
    "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n"
    "\t\tvoid *argv, void *envp, int *flags);\n"
    "extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,\n"
    "\t\tvoid *argv, void *envp, int *flags, int *retval);\n")
a = "static int __do_execve_file(int fd, struct filename *filename,"
patch(f, a, decl + a)
a = "\tif (filename)\n\t\tputname(filename);\n"
patch(f, a, guard("\tif (filename)\n\t\tksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);\n") + a, 2)
a = "\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n"
patch(f, a, guard("\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n") + a)

# faccessat
f = "fs/open.c"
a = "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)\n{\n"
patch(f, a, guard("extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n\t\tint *mode, int *flags);\n")
      + a + guard("\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n"))

# stat
f = "fs/stat.c"
decl = guard(
    "extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);\n"
    "extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);\n"
    "#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)\n"
    "extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);\n"
    "#endif\n")
a = "#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)\nSYSCALL_DEFINE4(newfstatat,"
patch(f, a, decl + a)
hook = guard("\tksu_handle_stat(&dfd, &filename, &flag);\n")
for name, st in (("newfstatat", "stat"), ("fstatat64", "stat64")):
    a = (f"SYSCALL_DEFINE4({name}, int, dfd, const char __user *, filename,\n"
         f"\t\tstruct {st} __user *, statbuf, int, flag)\n{{\n"
         "\tstruct kstat stat;\n\tint error;\n\n")
    patch(f, a, a + hook)
for name, st, cp in (("newfstat", "stat", "cp_new_stat"), ("fstat64", "stat64", "cp_new_stat64")):
    fdt = "unsigned int" if name == "newfstat" else "unsigned long"
    a = (f"SYSCALL_DEFINE2({name}, {fdt}, fd, struct {st} __user *, statbuf)\n{{\n"
         "\tstruct kstat stat;\n\tint error = vfs_fstat(fd, &stat);\n\n"
         f"\tif (!error)\n\t\terror = {cp}(&stat, statbuf);\n\n")
    patch(f, a, a + guard(f"\tksu_handle_{name}_ret(&fd, &statbuf);\n"))

# reboot
f = "kernel/reboot.c"
a = "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n"
patch(f, a, guard("extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n\t\tvoid __user **arg);\n") + a)
a = "\t/* We only trust the superuser with rebooting the system. */\n"
patch(f, a, guard("\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n") + a)
print("Hook BakaSU terpasang")
PY
