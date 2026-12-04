/*
 * ============================================================================
 * RUNNER SUBOS - musl POSIX Syscall & Runtime Bridge (arch/runner)
 * ============================================================================
 * Conecta las syscalls POSIX internas de musl (`__syscall0..6`) hacia las
 * bibliotecas de sistema del SubOS (`runner.core.ldl` y `runner.io.ldl`) con
 * I/O zero-copy sobre memoria lineal compartida y `brk`/`mmap` sobre MemGrow.
 * ============================================================================
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include "syscall.h"
#include "libc.h"
#include "pthread_impl.h"

/* ============================================================================
 * Imports nativos hacia runner.core.ldl y runner.io.ldl
 * ============================================================================ */
__attribute__((import_module("Console"), import_name("writeMem")))
extern int64_t rbc_console_write_mem(int64_t ptr, int64_t len);

__attribute__((import_module("Console"), import_name("writeErrMem")))
extern int64_t rbc_console_write_err_mem(int64_t ptr, int64_t len);

__attribute__((import_module("Console"), import_name("readMem")))
extern int64_t rbc_console_read_mem(int64_t ptr, int64_t maxLen);

__attribute__((import_module("Console"), import_name("isTty")))
extern int64_t rbc_console_is_tty(int64_t stream);

__attribute__((import_module("Console"), import_name("flush")))
extern int64_t rbc_console_flush(void);

__attribute__((import_module("System"), import_name("pid")))
extern int64_t rbc_sys_pid(void);

__attribute__((import_module("System"), import_name("ticksNs")))
extern int64_t rbc_sys_ticks_ns(void);

__attribute__((import_module("System"), import_name("unixTimeSec")))
extern int64_t rbc_sys_unix_time_sec(void);

__attribute__((import_module("System"), import_name("sleepMs")))
extern int64_t rbc_sys_sleep_ms(int64_t ms);

__attribute__((import_module("File"), import_name("openMem")))
extern int64_t rbc_file_open_mem(int64_t pathPtr, int64_t pathLen, int64_t mode);

__attribute__((import_module("File"), import_name("readMem")))
extern int64_t rbc_file_read_mem(int64_t handle, int64_t dstPtr, int64_t maxLen);

__attribute__((import_module("File"), import_name("writeMem")))
extern int64_t rbc_file_write_mem(int64_t handle, int64_t srcPtr, int64_t len);

__attribute__((import_module("File"), import_name("seek")))
extern int64_t rbc_file_seek(int64_t handle, int64_t offset, int64_t origin);

__attribute__((import_module("File"), import_name("truncate")))
extern int64_t rbc_file_truncate(int64_t handle, int64_t newSize);

__attribute__((import_module("File"), import_name("flush")))
extern int64_t rbc_file_flush(int64_t handle);

__attribute__((import_module("File"), import_name("close")))
extern int64_t rbc_file_close(int64_t handle);

__attribute__((import_module("File"), import_name("statMem")))
extern int64_t rbc_file_stat_mem(int64_t pathPtr, int64_t pathLen, int64_t outStat40);

__attribute__((import_module("File"), import_name("fstatMem")))
extern int64_t rbc_file_fstat_mem(int64_t handle, int64_t outStat40);

__attribute__((import_module("File"), import_name("unlinkMem")))
extern int64_t rbc_file_unlink_mem(int64_t pathPtr, int64_t pathLen);

__attribute__((import_module("File"), import_name("mkdirMem")))
extern int64_t rbc_file_mkdir_mem(int64_t pathPtr, int64_t pathLen);

__attribute__((import_module("File"), import_name("renameMem")))
extern int64_t rbc_file_rename_mem(int64_t oldPtr, int64_t oldLen, int64_t newPtr, int64_t newLen);

/* ============================================================================
 * Estado de Hilo Principal (TP / errno / locale) y Accesores stdio
 * ============================================================================ */
static struct __pthread g_main_thread;
static int g_runner_libc_initialized = 0;

static void ensure_libc_init(void)
{
	if (g_runner_libc_initialized) return;
	g_runner_libc_initialized = 1;
	libc.page_size = 65536;
	g_main_thread.self = &g_main_thread;
	g_main_thread.tid = 1;
	g_main_thread.locale = &libc.global_locale;
}

__attribute__((constructor))
void __runner_libc_init(void)
{
	ensure_libc_init();
}

uintptr_t __runner_get_tp(void)
{
	ensure_libc_init();
	return (uintptr_t)((char *)&g_main_thread + sizeof(struct __pthread));
}

__attribute__((visibility("default")))
FILE *__runner_stdin(void)
{
	ensure_libc_init();
	return stdin;
}

__attribute__((visibility("default")))
FILE *__runner_stdout(void)
{
	ensure_libc_init();
	return stdout;
}

__attribute__((visibility("default")))
FILE *__runner_stderr(void)
{
	ensure_libc_init();
	return stderr;
}

__attribute__((visibility("default")))
void __runner_fini(void)
{
	__funcs_on_exit();
	fflush(0);
}

int __fe_getround(void) { return 0; }
int __fe_raise_inexact(void) { return 0; }
void _fini(void) {}

/* ============================================================================
 * Tabla de Descriptores POSIX (fd 3..66 -> Runner VFS File Handles)
 * ============================================================================ */
#define RUNNER_MAX_FDS 64
#define RUNNER_FD_BASE 3
static int64_t g_fd_handles[RUNNER_MAX_FDS];
static int     g_fd_flags[RUNNER_MAX_FDS];

static int alloc_fd(int64_t handle, int flags)
{
	for (int i = 0; i < RUNNER_MAX_FDS; ++i) {
		if (g_fd_handles[i] == 0) {
			g_fd_handles[i] = handle;
			g_fd_flags[i]   = flags;
			return RUNNER_FD_BASE + i;
		}
	}
	return -EMFILE;
}

static int64_t lookup_fd(int fd)
{
	if (fd < RUNNER_FD_BASE || fd >= RUNNER_FD_BASE + RUNNER_MAX_FDS) return 0;
	return g_fd_handles[fd - RUNNER_FD_BASE];
}

static size_t cstr_len(const char *s)
{
	if (!s) return 0;
	size_t n = 0;
	while (s[n]) ++n;
	return n;
}

/* ============================================================================
 * Heap lineal compartido: brk() y mmap(MAP_ANONYMOUS) sobre MemGrow (64 KB)
 * ============================================================================ */
static uintptr_t g_brk_cur = 0;

static long sys_brk_impl(uintptr_t req)
{
	if (g_brk_cur == 0) {
		size_t pages = __builtin_wasm_memory_size(0);
		g_brk_cur = (uintptr_t)(pages * 65536u);
	}
	if (req == 0 || req <= g_brk_cur) {
		return (long)g_brk_cur;
	}
	uintptr_t mem_end = (uintptr_t)(__builtin_wasm_memory_size(0) * 65536u);
	if (req > mem_end) {
		uintptr_t diff = req - mem_end;
		size_t add_pages = (size_t)((diff + 65535u) / 65536u);
		if (__builtin_wasm_memory_grow(0, add_pages) == (size_t)-1) {
			return (long)g_brk_cur;
		}
	}
	g_brk_cur = req;
	return (long)g_brk_cur;
}

static long sys_mmap2_impl(uintptr_t addr, size_t len, int prot, int flags, int fd, unsigned long pgoff)
{
	(void)addr;
	(void)prot;
	(void)pgoff;
	if ((flags & MAP_ANONYMOUS) == 0 || fd != -1 || len == 0) {
		return -ENOSYS;
	}
	size_t pages = (len + 65535u) / 65536u;
	size_t old_pages = __builtin_wasm_memory_grow(0, pages);
	if (old_pages == (size_t)-1) {
		return -ENOMEM;
	}
	uintptr_t base = (uintptr_t)(old_pages * 65536u);
	uintptr_t new_end = (uintptr_t)((old_pages + pages) * 65536u);
	if (g_brk_cur != 0 && new_end > g_brk_cur) {
		/* Mantener brk por encima para evitar solapamiento con mmap */
		g_brk_cur = new_end;
	}
	return (long)base;
}

/* ============================================================================
 * Helpers de I/O y Stat (statx)
 * ============================================================================ */
struct runner_statx {
	uint32_t stx_mask;
	uint32_t stx_blksize;
	uint64_t stx_attributes;
	uint32_t stx_nlink;
	uint32_t stx_uid;
	uint32_t stx_gid;
	uint16_t stx_mode;
	uint16_t pad1;
	uint64_t stx_ino;
	uint64_t stx_size;
	uint64_t stx_blocks;
	uint64_t stx_attributes_mask;
	struct {
		int64_t  tv_sec;
		uint32_t tv_nsec;
		int32_t  pad;
	} stx_atime, stx_btime, stx_ctime, stx_mtime;
	uint32_t stx_rdev_major;
	uint32_t stx_rdev_minor;
	uint32_t stx_dev_major;
	uint32_t stx_dev_minor;
	uint64_t spare[14];
};

static void fill_statx_from_runner40(struct runner_statx *out, const uint8_t raw[40])
{
	int64_t  sz = 0, mt = 0, ct = 0, at = 0;
	uint32_t ftype = 0, attrs = 0;
	memcpy(&sz,    raw + 0,  8);
	memcpy(&mt,    raw + 8,  8);
	memcpy(&ct,    raw + 16, 8);
	memcpy(&at,    raw + 24, 8);
	memcpy(&ftype, raw + 32, 4);
	memcpy(&attrs, raw + 36, 4);
	(void)attrs;

	memset(out, 0, sizeof(*out));
	out->stx_mask    = 0x7ffu;
	out->stx_blksize = 4096u;
	out->stx_nlink   = 1u;
	out->stx_mode    = (ftype == 2u) ? (S_IFDIR | 0755u) : (S_IFREG | 0644u);
	out->stx_size    = (sz >= 0) ? (uint64_t)sz : 0ull;
	out->stx_blocks  = (out->stx_size + 511ull) / 512ull;
	out->stx_mtime.tv_sec  = mt / 1000000000LL;
	out->stx_mtime.tv_nsec = (uint32_t)(mt % 1000000000LL);
	out->stx_ctime.tv_sec  = ct / 1000000000LL;
	out->stx_ctime.tv_nsec = (uint32_t)(ct % 1000000000LL);
	out->stx_atime.tv_sec  = at / 1000000000LL;
	out->stx_atime.tv_nsec = (uint32_t)(at % 1000000000LL);
}

static long do_write_one(int fd, const void *buf, size_t len)
{
	if (len == 0) return 0;
	if (fd == 1) {
		int64_t w = rbc_console_write_mem((int64_t)(uintptr_t)buf, (int64_t)len);
		return (w < 0) ? -EIO : (long)w;
	}
	if (fd == 2) {
		int64_t w = rbc_console_write_err_mem((int64_t)(uintptr_t)buf, (int64_t)len);
		return (w < 0) ? -EIO : (long)w;
	}
	int64_t h = lookup_fd(fd);
	if (h <= 0) return -EBADF;
	int64_t w = rbc_file_write_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len);
	return (w < 0) ? -EIO : (long)w;
}

static long do_read_one(int fd, void *buf, size_t len)
{
	if (len == 0) return 0;
	if (fd == 0) {
		int64_t r = rbc_console_read_mem((int64_t)(uintptr_t)buf, (int64_t)len);
		return (r < 0) ? -EIO : (long)r;
	}
	int64_t h = lookup_fd(fd);
	if (h <= 0) return -EBADF;
	int64_t r = rbc_file_read_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len);
	return (r < 0) ? -EIO : (long)r;
}

static int64_t posix_flags_to_runner_mode(int flags)
{
	int acc = flags & O_ACCMODE;
	if (flags & O_APPEND) return 3; /* Append */
	if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) return 4; /* CreateNew */
	if (acc == O_RDONLY) return 0; /* Read */
	if (acc == O_WRONLY) return (flags & (O_CREAT | O_TRUNC)) ? 1 : 2; /* Write (CreateAlways) or ReadWrite */
	/* O_RDWR */
	if (flags & O_TRUNC) return 1;
	return 2; /* ReadWrite (OpenOrCreate) */
}

/* ============================================================================
 * Despachador Central __runner_syscall(n, a1..a6)
 * ============================================================================ */
long __runner_syscall(long n, long a1, long a2, long a3, long a4, long a5, long a6)
{
	ensure_libc_init();

	switch (n) {
		case SYS_write:
			return do_write_one((int)a1, (const void *)(uintptr_t)a2, (size_t)a3);

		case SYS_writev: {
			int fd = (int)a1;
			const struct iovec *iov = (const struct iovec *)(uintptr_t)a2;
			int iovcnt = (int)a3;
			long total = 0;
			for (int i = 0; i < iovcnt; ++i) {
				if (iov[i].iov_len == 0) continue;
				long w = do_write_one(fd, iov[i].iov_base, iov[i].iov_len);
				if (w < 0) return (total > 0) ? total : w;
				total += w;
			}
			return total;
		}

		case SYS_read:
			return do_read_one((int)a1, (void *)(uintptr_t)a2, (size_t)a3);

		case SYS_readv: {
			int fd = (int)a1;
			const struct iovec *iov = (const struct iovec *)(uintptr_t)a2;
			int iovcnt = (int)a3;
			long total = 0;
			for (int i = 0; i < iovcnt; ++i) {
				if (iov[i].iov_len == 0) continue;
				long r = do_read_one(fd, iov[i].iov_base, iov[i].iov_len);
				if (r < 0) return (total > 0) ? total : r;
				total += r;
				if ((size_t)r < iov[i].iov_len) break;
			}
			return total;
		}

		case SYS_openat: {
			(void)a1; /* dirfd (AT_FDCWD) */
			const char *path = (const char *)(uintptr_t)a2;
			int flags = (int)a3;
			size_t plen = cstr_len(path);
			if (plen == 0) return -EINVAL;
			int64_t rmode = posix_flags_to_runner_mode(flags);
			int64_t h = rbc_file_open_mem((int64_t)(uintptr_t)path, (int64_t)plen, rmode);
			if (h <= 0) return -ENOENT;
			int fd = alloc_fd(h, flags);
			if (fd < 0) {
				rbc_file_close(h);
				return fd;
			}
			return fd;
		}

		case SYS_close: {
			int fd = (int)a1;
			if (fd >= 0 && fd < RUNNER_FD_BASE) return 0;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			g_fd_handles[fd - RUNNER_FD_BASE] = 0;
			g_fd_flags[fd - RUNNER_FD_BASE]   = 0;
			rbc_file_close(h);
			return 0;
		}

		case SYS__llseek: {
			int fd = (int)a1;
			int64_t off = ((int64_t)(uint32_t)a2 << 32) | (int64_t)(uint32_t)a3;
			int64_t *resPtr = (int64_t *)(uintptr_t)a4;
			int whence = (int)a5;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int64_t pos = rbc_file_seek(h, off, (int64_t)whence);
			if (pos < 0) return -EINVAL;
			if (resPtr) *resPtr = pos;
			return 0;
		}

		case SYS_ftruncate64: {
			int fd = (int)a1;
			int64_t len = (int64_t)((uint64_t)(uint32_t)a2 | ((uint64_t)(uint32_t)a3 << 32));
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			return rbc_file_truncate(h, len) ? 0 : -EIO;
		}

		case SYS_fsync:
		case SYS_fdatasync: {
			int fd = (int)a1;
			if (fd == 1 || fd == 2) {
				rbc_console_flush();
				return 0;
			}
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			return rbc_file_flush(h) ? 0 : -EIO;
		}

		case SYS_statx: {
			int dirfd = (int)a1;
			const char *path = (const char *)(uintptr_t)a2;
			int flags = (int)a3;
			struct runner_statx *stx = (struct runner_statx *)(uintptr_t)a5;
			if (!stx) return -EINVAL;
			uint8_t raw[40];
			if ((flags & AT_EMPTY_PATH) != 0 && (!path || path[0] == '\0')) {
				if (dirfd >= 0 && dirfd < RUNNER_FD_BASE) {
					memset(stx, 0, sizeof(*stx));
					stx->stx_mask    = 0x7ffu;
					stx->stx_blksize = 1024u;
					stx->stx_mode    = S_IFCHR | 0666u;
					return 0;
				}
				int64_t h = lookup_fd(dirfd);
				if (h <= 0) return -EBADF;
				if (rbc_file_fstat_mem(h, (int64_t)(uintptr_t)raw) < 0) return -EIO;
				fill_statx_from_runner40(stx, raw);
				return 0;
			}
			size_t plen = cstr_len(path);
			if (plen == 0) return -ENOENT;
			if (rbc_file_stat_mem((int64_t)(uintptr_t)path, (int64_t)plen, (int64_t)(uintptr_t)raw) < 0) {
				return -ENOENT;
			}
			fill_statx_from_runner40(stx, raw);
			return 0;
		}

		case SYS_unlinkat: {
			const char *path = (const char *)(uintptr_t)a2;
			size_t plen = cstr_len(path);
			if (plen == 0) return -ENOENT;
			return (rbc_file_unlink_mem((int64_t)(uintptr_t)path, (int64_t)plen) == 0) ? 0 : -ENOENT;
		}

		case SYS_mkdirat: {
			const char *path = (const char *)(uintptr_t)a2;
			size_t plen = cstr_len(path);
			if (plen == 0) return -EINVAL;
			return (rbc_file_mkdir_mem((int64_t)(uintptr_t)path, (int64_t)plen) == 0) ? 0 : -EIO;
		}

		case SYS_renameat2: {
			const char *oldp = (const char *)(uintptr_t)a2;
			const char *newp = (const char *)(uintptr_t)a4;
			size_t ol = cstr_len(oldp), nl = cstr_len(newp);
			if (ol == 0 || nl == 0) return -EINVAL;
			return (rbc_file_rename_mem((int64_t)(uintptr_t)oldp, (int64_t)ol,
			                            (int64_t)(uintptr_t)newp, (int64_t)nl) == 0) ? 0 : -ENOENT;
		}

		case SYS_ioctl: {
			int fd = (int)a1;
			unsigned long req = (unsigned long)a2;
			if (fd >= 0 && fd < RUNNER_FD_BASE && (req == TIOCGWINSZ || req == TCGETS)) {
				return rbc_console_is_tty(fd) ? 0 : -ENOTTY;
			}
			return -ENOTTY;
		}

		case SYS_fcntl64: {
			int fd = (int)a1;
			int cmd = (int)a2;
			if (cmd == F_GETFD || cmd == F_SETFD) return 0;
			if (cmd == F_GETFL) {
				if (fd >= RUNNER_FD_BASE && fd < RUNNER_FD_BASE + RUNNER_MAX_FDS) {
					return g_fd_flags[fd - RUNNER_FD_BASE];
				}
				return (fd == 0) ? O_RDONLY : O_WRONLY;
			}
			return 0;
		}

		case SYS_brk:
			return sys_brk_impl((uintptr_t)a1);

		case SYS_mmap2:
			return sys_mmap2_impl((uintptr_t)a1, (size_t)a2, (int)a3, (int)a4, (int)a5, (unsigned long)a6);

		case SYS_munmap:
		case SYS_madvise:
		case SYS_mprotect:
			return 0;

		case SYS_clock_gettime64: {
			int clkid = (int)a1;
			struct { int64_t tv_sec; int64_t tv_nsec; } *ts64 = (void *)(uintptr_t)a2;
			if (!ts64) return -EINVAL;
			if (clkid == CLOCK_REALTIME) {
				ts64->tv_sec  = rbc_sys_unix_time_sec();
				ts64->tv_nsec = rbc_sys_ticks_ns() % 1000000000LL;
			} else {
				int64_t ns = rbc_sys_ticks_ns();
				ts64->tv_sec  = ns / 1000000000LL;
				ts64->tv_nsec = ns % 1000000000LL;
			}
			return 0;
		}

		case SYS_clock_nanosleep_time64: {
			const struct { int64_t tv_sec; int64_t tv_nsec; } *req = (const void *)(uintptr_t)a3;
			if (req) {
				int64_t ms = req->tv_sec * 1000LL + (req->tv_nsec + 999999LL) / 1000000LL;
				if (ms > 0) rbc_sys_sleep_ms(ms);
			}
			return 0;
		}

		case SYS_getpid:
			return (long)rbc_sys_pid();

		case SYS_gettid:
		case SYS_set_tid_address:
			return 1;

		case SYS_futex_time64:
		case SYS_rt_sigprocmask:
		case SYS_rt_sigaction:
			return 0;

		case SYS_exit:
		case SYS_exit_group:
			__builtin_trap();
			return 0;

		default:
			return -ENOSYS;
	}
}
