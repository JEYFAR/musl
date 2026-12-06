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
#include <sys/statfs.h>
#include <dirent.h>
#include <time.h>
#include "syscall.h"
#include "libc.h"
#include "pthread_impl.h"

/* Native RBC64 linear memory intrinsics lowered by rbc-ld (OP_MemSize / OP_MemGrow) */
extern size_t __rbc_memory_size(void);
extern size_t __rbc_memory_grow(size_t pages);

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

__attribute__((import_module("System"), import_name("cpuCount")))
extern int64_t rbc_sys_cpu_count(void);

__attribute__((import_module("System"), import_name("exit")))
extern int64_t rbc_sys_exit(int64_t code);

__attribute__((import_module("Thread"), import_name("currentId")))
extern int64_t rbc_thread_current_id(void);

__attribute__((import_module("Thread"), import_name("yield")))
extern int64_t rbc_thread_yield(void);

__attribute__((import_module("Thread"), import_name("spawnLinear")))
extern int64_t rbc_thread_spawn_linear(int64_t tableSlot, int64_t arg, int64_t stackTop, int64_t tlsPtr, int64_t tlsDataBase);

__attribute__((import_module("Thread"), import_name("tlsDataSize")))
extern int64_t rbc_thread_tls_data_size(void);

__attribute__((import_module("Thread"), import_name("initTlsData")))
extern int64_t rbc_thread_init_tls_data(int64_t dstPtr);

__attribute__((import_module("Thread"), import_name("joinLinear")))
extern int64_t rbc_thread_join_linear(int64_t handle);

__attribute__((import_module("Thread"), import_name("getTlsPtr")))
extern int64_t rbc_thread_get_tls_ptr(void);

__attribute__((import_module("Thread"), import_name("setTlsPtr")))
extern int64_t rbc_thread_set_tls_ptr(int64_t tlsPtr);

__attribute__((import_module("Thread"), import_name("futexWait")))
extern int64_t rbc_thread_futex_wait(int64_t addr, int64_t expected, int64_t timeoutNs);

__attribute__((import_module("Thread"), import_name("futexWake")))
extern int64_t rbc_thread_futex_wake(int64_t addr, int64_t count);

__attribute__((import_module("Crypto"), import_name("randomInt64")))
extern int64_t rbc_crypto_random_i64(void);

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

__attribute__((import_module("Dir"), import_name("openMem")))
extern int64_t rbc_dir_open_mem(int64_t pathPtr, int64_t pathLen);

__attribute__((import_module("Dir"), import_name("count")))
extern int64_t rbc_dir_count(int64_t handle);

__attribute__((import_module("Dir"), import_name("entryNameMem")))
extern int64_t rbc_dir_entry_name_mem(int64_t handle, int64_t index, int64_t dstPtr, int64_t maxLen);

__attribute__((import_module("Dir"), import_name("entryType")))
extern int64_t rbc_dir_entry_type(int64_t handle, int64_t index);

__attribute__((import_module("Dir"), import_name("close")))
extern int64_t rbc_dir_close(int64_t handle);

/* ============================================================================
 * Estado de Hilo Principal (TP / errno / locale / TSD) y Pthreads sobre Runner
 * ============================================================================ */
static struct __pthread g_main_thread;
static void *g_main_tsd[PTHREAD_KEYS_MAX];
unsigned __default_stacksize = 131072u;
unsigned __default_guardsize = 4096u;
static volatile int g_runner_libc_initialized = 0;
static volatile int g_next_tid = 2;
static volatile uint32_t g_runner_thread_trampoline_slot = 0;
static volatile int g_mem_lock = 0;
static volatile int g_fd_lock = 0;

static void runner_spin_lock(volatile int *lk)
{
	while (a_cas(lk, 0, 1) != 0) {}
}

static void runner_spin_unlock(volatile int *lk)
{
	a_store(lk, 0);
}

static void ensure_libc_init(void)
{
	if (g_runner_libc_initialized) return;
	g_runner_libc_initialized = 1;
	libc.page_size = 65536;
	libc.can_do_threads = 1;
	g_main_thread.self = &g_main_thread;
	g_main_thread.prev = &g_main_thread;
	g_main_thread.next = &g_main_thread;
	g_main_thread.tid = 1;
	g_main_thread.detach_state = DT_JOINABLE;
	g_main_thread.locale = &libc.global_locale;
	g_main_thread.robust_list.head = &g_main_thread.robust_list.head;
	g_main_thread.tsd = g_main_tsd;
}

__attribute__((constructor))
void __runner_libc_init(void)
{
	ensure_libc_init();
}

uintptr_t __runner_get_tp(void)
{
	ensure_libc_init();
	uintptr_t tls = (uintptr_t)rbc_thread_get_tls_ptr();
	if (tls != 0) return tls;
	return (uintptr_t)((char *)&g_main_thread + sizeof(struct __pthread));
}

__attribute__((visibility("default")))
void **__runner_get_tsd(void)
{
	ensure_libc_init();
	struct __pthread *self = __pthread_self();
	return self ? self->tsd : g_main_tsd;
}

__attribute__((visibility("default")))
void __runner_register_thread_entry(uint32_t table_slot)
{
	g_runner_thread_trampoline_slot = table_slot;
}

__attribute__((visibility("default")))
int __runner_futex_wait(volatile int *addr, int expected)
{
	return (int)rbc_thread_futex_wait((int64_t)(uintptr_t)addr, (int64_t)(uint32_t)expected, -1LL);
}

__attribute__((visibility("default")))
int __runner_futex_wake(volatile int *addr, int count)
{
	return (int)rbc_thread_futex_wake((int64_t)(uintptr_t)addr, (int64_t)count);
}

struct runner_thread_meta {
	uint64_t  fn_slot;
	uintptr_t arg;
	int64_t   vm_handle;
	int64_t   pad;
};

int __pthread_create(pthread_t *restrict res, const pthread_attr_t *restrict attr, void *(*entry)(void *), void *restrict arg)
{
	if (!res || !entry) return EINVAL;
	ensure_libc_init();

	/* Activar candados de musl (malloc, stdio, locale) antes de lanzar el 1er worker */
	libc.threaded = 1;
	libc.need_locks = 1;
	a_inc(&libc.threads_minus_1);

	size_t stack_sz = 131072u; /* 128 KB por hilo */
	if (attr && attr->_a_stacksize > stack_sz) {
		stack_sz = (attr->_a_stacksize + 15u) & ~(size_t)15u;
	}
	size_t meta_sz     = (sizeof(struct runner_thread_meta) + 15u) & ~(size_t)15u;
	size_t td_sz       = (sizeof(struct __pthread) + 15u) & ~(size_t)15u;
	size_t tsd_sz      = (sizeof(void *) * PTHREAD_KEYS_MAX + 15u) & ~(size_t)15u;
	int64_t raw_tls_sz = rbc_thread_tls_data_size();
	size_t tls_data_sz = (raw_tls_sz > 0) ? (((size_t)raw_tls_sz + 15u) & ~(size_t)15u) : 0u;
	size_t total       = stack_sz + meta_sz + td_sz + tsd_sz + tls_data_sz + 32u;

	unsigned char *raw = (unsigned char *)calloc(1u, total);
	if (!raw) {
		a_dec(&libc.threads_minus_1);
		return EAGAIN;
	}

	uintptr_t aligned_base = ((uintptr_t)raw + 15u) & ~(uintptr_t)15u;
	uintptr_t stack_top    = aligned_base + stack_sz;
	struct runner_thread_meta *meta = (struct runner_thread_meta *)stack_top;
	struct __pthread *td            = (struct __pthread *)(stack_top + meta_sz);
	void **tsd                      = (void **)(stack_top + meta_sz + td_sz);
	uintptr_t tls_data_base         = (tls_data_sz > 0u) ? (stack_top + meta_sz + td_sz + tsd_sz) : 0u;

	if (tls_data_base != 0u) {
		rbc_thread_init_tls_data((int64_t)tls_data_base);
	}

	td->self         = td;
	td->prev         = td;
	td->next         = td;
	td->tid          = a_fetch_add(&g_next_tid, 1);
	td->locale       = &libc.global_locale;
	td->robust_list.head = &td->robust_list.head;
	td->tsd          = tsd;
	td->map_base     = raw;
	td->map_size     = total;
	td->stack        = (void *)stack_top;
	td->stack_size   = stack_sz;
	td->detach_state = (attr && attr->_a_detach) ? DT_DETACHED : DT_JOINABLE;
	td->cancelbuf    = (struct __ptcb *)meta;

	meta->fn_slot   = (uint32_t)(uintptr_t)entry;
	meta->arg       = (uintptr_t)arg;
	meta->vm_handle = 0;

	uintptr_t tp = (uintptr_t)((char *)td + sizeof(struct __pthread));
	uint32_t tramp = g_runner_thread_trampoline_slot;
	int64_t vm_h = 0;
	if (tramp != 0) {
		vm_h = rbc_thread_spawn_linear((int64_t)tramp, (int64_t)(uintptr_t)meta, (int64_t)stack_top, (int64_t)tp, (int64_t)tls_data_base);
	} else {
		vm_h = rbc_thread_spawn_linear((int64_t)meta->fn_slot, (int64_t)meta->arg, (int64_t)stack_top, (int64_t)tp, (int64_t)tls_data_base);
	}
	if (vm_h <= 0) {
		free(raw);
		a_dec(&libc.threads_minus_1);
		return EAGAIN;
	}
	meta->vm_handle = vm_h;
	*res = td;
	return 0;
}
weak_alias(__pthread_create, pthread_create);

int __pthread_join(pthread_t t, void **res)
{
	if (!t || t == &g_main_thread) return EINVAL;
	struct runner_thread_meta *meta = (struct runner_thread_meta *)t->cancelbuf;
	if (!meta || meta->vm_handle <= 0) return EINVAL;
	int64_t retVal = rbc_thread_join_linear(meta->vm_handle);
	if (res) *res = (void *)(uintptr_t)retVal;
	a_dec(&libc.threads_minus_1);
	free(t->map_base);
	return 0;
}
weak_alias(__pthread_join, pthread_join);

int __pthread_detach(pthread_t t)
{
	if (!t) return EINVAL;
	t->detach_state = DT_DETACHED;
	return 0;
}
weak_alias(__pthread_detach, pthread_detach);

_Noreturn void __pthread_exit(void *result)
{
	(void)result;
	__builtin_trap();
}
weak_alias(__pthread_exit, pthread_exit);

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

__attribute__((visibility("default")))
int faccessat(int fd, const char *filename, int amode, int flag)
{
	(void)amode;
	(void)flag;
	return (int)__syscall_ret(__runner_syscall(SYS_faccessat, fd, (long)(uintptr_t)filename, amode, flag, 0, 0));
}

/* ============================================================================
 * Tabla de Descriptores POSIX (fd 3..66 -> Runner VFS File & Dir Handles)
 * ============================================================================ */
#define RUNNER_MAX_FDS 64
#define RUNNER_FD_BASE 3
static int64_t g_fd_handles[RUNNER_MAX_FDS];
static int     g_fd_flags[RUNNER_MAX_FDS];
static int     g_fd_is_dir[RUNNER_MAX_FDS];
static int64_t g_fd_dir_pos[RUNNER_MAX_FDS];
static char    g_fd_paths[RUNNER_MAX_FDS][512];

/* Virtual pipe fds [2000..2255] for in-process pipe() / cmUVProcessChain */
#define RUNNER_PIPE_FD_BASE 2000
#define RUNNER_MAX_PIPES    128
static uint8_t  g_pipe_used[RUNNER_MAX_PIPES];
static uint32_t g_umask_val = 0022u;
static char    g_cwd[1024] = "/tmp";

static int alloc_fd_ex(int64_t handle, int flags, int is_dir, const char *path)
{
	runner_spin_lock(&g_fd_lock);
	for (int i = 0; i < RUNNER_MAX_FDS; ++i) {
		if (g_fd_handles[i] == 0) {
			g_fd_handles[i] = handle;
			g_fd_flags[i]   = flags;
			g_fd_is_dir[i]  = is_dir;
			g_fd_dir_pos[i] = 0;
			g_fd_paths[i][0] = '\0';
			if (path) {
				size_t n = 0;
				while (path[n] && n < 511) { g_fd_paths[i][n] = path[n]; ++n; }
				g_fd_paths[i][n] = '\0';
			}
			runner_spin_unlock(&g_fd_lock);
			return RUNNER_FD_BASE + i;
		}
	}
	runner_spin_unlock(&g_fd_lock);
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

static size_t resolve_vfs_path(int dirfd, const char *path, char *out, size_t outCap)
{
	if (!path || !out || outCap < 2) return 0;
	if (path[0] == '/') {
		size_t n = cstr_len(path);
		if (n >= outCap) n = outCap - 1;
		memcpy(out, path, n);
		out[n] = '\0';
		return n;
	}
	const char *base = g_cwd;
	if (dirfd != AT_FDCWD && dirfd >= RUNNER_FD_BASE && dirfd < RUNNER_FD_BASE + RUNNER_MAX_FDS) {
		if (g_fd_paths[dirfd - RUNNER_FD_BASE][0] != '\0') {
			base = g_fd_paths[dirfd - RUNNER_FD_BASE];
		}
	}
	size_t bl = cstr_len(base);
	size_t pl = cstr_len(path);
	if (bl + pl + 2 >= outCap) return 0;
	memcpy(out, base, bl);
	size_t pos = bl;
	if (pos == 0 || out[pos - 1] != '/') out[pos++] = '/';
	memcpy(out + pos, path, pl);
	pos += pl;
	out[pos] = '\0';
	return pos;
}

/* ============================================================================
 * Heap lineal compartido: brk() y mmap(MAP_ANONYMOUS) sobre MemGrow (64 KB)
 * ============================================================================ */
static uintptr_t g_brk_cur = 0;

static long sys_brk_impl(uintptr_t req)
{
	runner_spin_lock(&g_mem_lock);
	if (g_brk_cur == 0) {
		size_t pages = __rbc_memory_size();
		g_brk_cur = (uintptr_t)(pages * 65536u);
	}
	if (req == 0 || req <= g_brk_cur) {
		long cur = (long)g_brk_cur;
		runner_spin_unlock(&g_mem_lock);
		return cur;
	}
	uintptr_t mem_end = (uintptr_t)(__rbc_memory_size() * 65536u);
	if (req > mem_end) {
		uintptr_t diff = req - mem_end;
		size_t add_pages = (size_t)((diff + 65535u) / 65536u);
		if (__rbc_memory_grow(add_pages) == (size_t)-1) {
			long cur = (long)g_brk_cur;
			runner_spin_unlock(&g_mem_lock);
			return cur;
		}
	}
	g_brk_cur = req;
	long ret = (long)g_brk_cur;
	runner_spin_unlock(&g_mem_lock);
	return ret;
}

static long sys_mmap2_impl(uintptr_t addr, size_t len, int prot, int flags, int fd, unsigned long pgoff)
{
	(void)addr;
	(void)prot;
	(void)pgoff;
	if ((flags & MAP_ANONYMOUS) == 0 || fd != -1 || len == 0) {
		return -ENOSYS;
	}
	runner_spin_lock(&g_mem_lock);
	size_t pages = (len + 65535u) / 65536u;
	size_t old_pages = __rbc_memory_grow(pages);
	if (old_pages == (size_t)-1) {
		runner_spin_unlock(&g_mem_lock);
		return -ENOMEM;
	}
	uintptr_t base = (uintptr_t)(old_pages * 65536u);
	uintptr_t new_end = (uintptr_t)((old_pages + pages) * 65536u);
	if (g_brk_cur != 0 && new_end > g_brk_cur) {
		/* Mantener brk por encima para evitar solapamiento con mmap */
		g_brk_cur = new_end;
	}
	runner_spin_unlock(&g_mem_lock);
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

static uint64_t hash_vfs_path_ino(const char *path)
{
	if (!path || !path[0]) return 1ull;
	size_t len = 0;
	while (path[len]) len++;
	while (len > 1 && (path[len - 1] == '/' || path[len - 1] == '\\')) len--;
	uint64_t h = 14695981039346656037ull;
	for (size_t i = 0; i < len; ++i) {
		unsigned char c = (unsigned char)path[i];
		if (c == '\\') c = '/';
		h ^= (uint64_t)c;
		h *= 1099511628211ull;
	}
	return h ? h : 1ull;
}

static void fill_statx_from_runner40(struct runner_statx *out, const uint8_t raw[40], const char *path)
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
	out->stx_mask      = 0x7ffu;
	out->stx_blksize   = 4096u;
	out->stx_nlink     = 1u;
	out->stx_dev_minor = 1u;
	out->stx_ino       = hash_vfs_path_ino(path);
	out->stx_mode      = (ftype == 2u) ? (S_IFDIR | 0755u) : (S_IFREG | 0644u);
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
			int dirfd = (int)a1;
			const char *rawPath = (const char *)(uintptr_t)a2;
			int flags = (int)a3;
			char resolved[1024];
			size_t plen = resolve_vfs_path(dirfd, rawPath, resolved, sizeof(resolved));
			if (plen == 0) return -EINVAL;

			int wantDir = (flags & O_DIRECTORY) != 0;
			if (!wantDir && ((flags & O_ACCMODE) == O_RDONLY) && ((flags & O_CREAT) == 0)) {
				uint8_t stRaw[40];
				if (rbc_file_stat_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, (int64_t)(uintptr_t)stRaw) == 0) {
					uint32_t ftype = 0;
					memcpy(&ftype, stRaw + 32, 4);
					if (ftype == 2u) wantDir = 1;
				}
			}

			if (wantDir) {
				uint8_t stRaw[40];
				if (rbc_file_stat_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, (int64_t)(uintptr_t)stRaw) < 0) {
					return -ENOENT;
				}
				uint32_t ftype = 0;
				memcpy(&ftype, stRaw + 32, 4);
				if (ftype != 2u) return -ENOTDIR;
				int64_t dh = rbc_dir_open_mem((int64_t)(uintptr_t)resolved, (int64_t)plen);
				if (dh <= 0) return -EACCES;
				int fd = alloc_fd_ex(dh, flags, 1, resolved);
				if (fd < 0) { rbc_dir_close(dh); return fd; }
				return fd;
			}

			int64_t rmode = posix_flags_to_runner_mode(flags);
			int64_t h = rbc_file_open_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, rmode);
			if (h <= 0) return -ENOENT;
			int fd = alloc_fd_ex(h, flags, 0, resolved);
			if (fd < 0) {
				rbc_file_close(h);
				return fd;
			}
			return fd;
		}

		case SYS_close: {
			int fd = (int)a1;
			if (fd >= RUNNER_PIPE_FD_BASE && fd < RUNNER_PIPE_FD_BASE + RUNNER_MAX_PIPES * 2) {
				int idx = (fd - RUNNER_PIPE_FD_BASE) / 2;
				int endBit = ((fd - RUNNER_PIPE_FD_BASE) & 1) ? 2 : 1;
				g_pipe_used[idx] &= (uint8_t)~endBit;
				return 0;
			}
			if (fd >= 0 && fd < RUNNER_FD_BASE) return 0;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int slot = fd - RUNNER_FD_BASE;
			int isDir = g_fd_is_dir[slot];
			g_fd_handles[slot] = 0;
			g_fd_flags[slot]   = 0;
			g_fd_is_dir[slot]  = 0;
			g_fd_dir_pos[slot] = 0;
			g_fd_paths[slot][0] = '\0';
			if (isDir) rbc_dir_close(h);
			else       rbc_file_close(h);
			return 0;
		}

		case SYS_getdents64: {
			int fd = (int)a1;
			uint8_t *buf = (uint8_t *)(uintptr_t)a2;
			size_t cap = (size_t)a3;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int slot = fd - RUNNER_FD_BASE;
			if (!g_fd_is_dir[slot]) return -ENOTDIR;

			int64_t total = rbc_dir_count(h);
			size_t written = 0;
			while (g_fd_dir_pos[slot] < total) {
				int64_t idx = g_fd_dir_pos[slot];
				char nameBuf[256];
				int64_t nlen = rbc_dir_entry_name_mem(h, idx, (int64_t)(uintptr_t)nameBuf, sizeof(nameBuf));
				if (nlen <= 0) { g_fd_dir_pos[slot]++; continue; }
				size_t reclen = (19u + (size_t)nlen + 1u + 7u) & ~7u;
				if (written + reclen > cap) {
					if (written == 0) return -EINVAL;
					break;
				}
				uint64_t ino = (uint64_t)(idx + 2);
				int64_t  off = idx + 1;
				uint16_t rl  = (uint16_t)reclen;
				int64_t  et  = rbc_dir_entry_type(h, idx);
				uint8_t  dt  = (et == 2) ? DT_DIR : DT_REG;
				memset(buf + written, 0, reclen);
				memcpy(buf + written + 0,  &ino, 8);
				memcpy(buf + written + 8,  &off, 8);
				memcpy(buf + written + 16, &rl,  2);
				buf[written + 18] = dt;
				memcpy(buf + written + 19, nameBuf, (size_t)nlen);
				buf[written + 19 + (size_t)nlen] = '\0';
				written += reclen;
				g_fd_dir_pos[slot]++;
			}
			return (long)written;
		}

		case SYS_getcwd: {
			char *buf = (char *)(uintptr_t)a1;
			size_t cap = (size_t)a2;
			size_t len = cstr_len(g_cwd);
			if (!buf || cap < len + 1) return -ERANGE;
			memcpy(buf, g_cwd, len + 1);
			return (long)(len + 1);
		}

		case SYS_chdir: {
			const char *rawPath = (const char *)(uintptr_t)a1;
			char resolved[1024];
			size_t plen = resolve_vfs_path(AT_FDCWD, rawPath, resolved, sizeof(resolved));
			if (plen == 0) return -ENOENT;
			uint8_t stRaw[40];
			if (rbc_file_stat_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, (int64_t)(uintptr_t)stRaw) < 0) {
				return -ENOENT;
			}
			uint32_t ftype = 0;
			memcpy(&ftype, stRaw + 32, 4);
			if (ftype != 2u) return -ENOTDIR;
			memcpy(g_cwd, resolved, plen + 1);
			return 0;
		}

		case SYS_faccessat: {
			int dirfd = (int)a1;
			const char *rawPath = (const char *)(uintptr_t)a2;
			char resolved[1024];
			size_t plen = resolve_vfs_path(dirfd, rawPath, resolved, sizeof(resolved));
			if (plen == 0) return -ENOENT;
			uint8_t stRaw[40];
			return (rbc_file_stat_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, (int64_t)(uintptr_t)stRaw) == 0) ? 0 : -ENOENT;
		}

		case SYS_statfs:
		case SYS_fstatfs: {
			struct statfs *sf = (struct statfs *)(uintptr_t)a2;
			if (!sf) return -EINVAL;
			memset(sf, 0, sizeof(*sf));
			sf->f_bsize   = 4096;
			sf->f_frsize  = 4096;
			sf->f_blocks  = 262144; /* 1 GB nominal VFS */
			sf->f_bfree   = 131072;
			sf->f_bavail  = 131072;
			sf->f_namelen = 255;
			return 0;
		}

		case SYS_readlinkat:
			return -EINVAL;

		case SYS_fchmod:
		case SYS_fchmodat:
		case SYS_utimensat:
			return 0;

		case SYS_truncate: {
			const char *rawPath = (const char *)(uintptr_t)a1;
			int64_t len = (int64_t)a2;
			char resolved[1024];
			size_t plen = resolve_vfs_path(AT_FDCWD, rawPath, resolved, sizeof(resolved));
			if (plen == 0) return -ENOENT;
			int64_t h = rbc_file_open_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, 2);
			if (h <= 0) return -ENOENT;
			int ok = (int)rbc_file_truncate(h, len);
			rbc_file_close(h);
			return ok ? 0 : -EIO;
		}

		case SYS_lseek: {
			int fd = (int)a1;
			int64_t off = (int64_t)a2;
			int whence = (int)a3;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int64_t pos = rbc_file_seek(h, off, (int64_t)whence);
			if (pos < 0) return -EINVAL;
			return (long)pos;
		}

		case SYS_ftruncate: {
			int fd = (int)a1;
			int64_t len = (int64_t)a2;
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
				int slot = dirfd - RUNNER_FD_BASE;
				if (g_fd_is_dir[slot]) {
					size_t pl = cstr_len(g_fd_paths[slot]);
					if (pl == 0 || rbc_file_stat_mem((int64_t)(uintptr_t)g_fd_paths[slot], (int64_t)pl, (int64_t)(uintptr_t)raw) < 0) {
						return -EIO;
					}
					fill_statx_from_runner40(stx, raw, g_fd_paths[slot]);
					return 0;
				}
				if (rbc_file_fstat_mem(h, (int64_t)(uintptr_t)raw) < 0) return -EIO;
				fill_statx_from_runner40(stx, raw, g_fd_paths[slot]);
				return 0;
			}
			char resolved[1024];
			size_t plen = resolve_vfs_path(dirfd, path, resolved, sizeof(resolved));
			if (plen == 0) return -ENOENT;
			if (rbc_file_stat_mem((int64_t)(uintptr_t)resolved, (int64_t)plen, (int64_t)(uintptr_t)raw) < 0) {
				return -ENOENT;
			}
			fill_statx_from_runner40(stx, raw, resolved);
			return 0;
		}

		case SYS_unlinkat: {
			int dirfd = (int)a1;
			const char *path = (const char *)(uintptr_t)a2;
			char resolved[1024];
			size_t plen = resolve_vfs_path(dirfd, path, resolved, sizeof(resolved));
			if (plen == 0) return -ENOENT;
			return (rbc_file_unlink_mem((int64_t)(uintptr_t)resolved, (int64_t)plen) == 0) ? 0 : -ENOENT;
		}

		case SYS_mkdirat: {
			int dirfd = (int)a1;
			const char *path = (const char *)(uintptr_t)a2;
			char resolved[1024];
			size_t plen = resolve_vfs_path(dirfd, path, resolved, sizeof(resolved));
			if (plen == 0) return -EINVAL;
			return (rbc_file_mkdir_mem((int64_t)(uintptr_t)resolved, (int64_t)plen) == 0) ? 0 : -EIO;
		}

		case SYS_renameat2: {
			int oldfd = (int)a1;
			const char *oldp = (const char *)(uintptr_t)a2;
			int newfd = (int)a3;
			const char *newp = (const char *)(uintptr_t)a4;
			char rOld[1024], rNew[1024];
			size_t ol = resolve_vfs_path(oldfd, oldp, rOld, sizeof(rOld));
			size_t nl = resolve_vfs_path(newfd, newp, rNew, sizeof(rNew));
			if (ol == 0 || nl == 0) return -EINVAL;
			return (rbc_file_rename_mem((int64_t)(uintptr_t)rOld, (int64_t)ol,
			                            (int64_t)(uintptr_t)rNew, (int64_t)nl) == 0) ? 0 : -ENOENT;
		}

		case SYS_ioctl: {
			int fd = (int)a1;
			unsigned long req = (unsigned long)a2;
			if (fd >= 0 && fd < RUNNER_FD_BASE && (req == TIOCGWINSZ || req == TCGETS)) {
				return rbc_console_is_tty(fd) ? 0 : -ENOTTY;
			}
			return -ENOTTY;
		}

		case SYS_fcntl: {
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

		case SYS_mmap:
			return sys_mmap2_impl((uintptr_t)a1, (size_t)a2, (int)a3, (int)a4, (int)a5, (unsigned long)a6);

		case SYS_munmap:
		case SYS_madvise:
		case SYS_mprotect:
			return 0;

		case SYS_clock_gettime: {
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

		case SYS_clock_nanosleep: {
			const struct { int64_t tv_sec; int64_t tv_nsec; } *req = (const void *)(uintptr_t)a3;
			if (req) {
				int64_t ms = req->tv_sec * 1000LL + (req->tv_nsec + 999999LL) / 1000000LL;
				if (ms > 0) rbc_sys_sleep_ms(ms);
			}
			return 0;
		}

		case SYS_getpid:
			return (long)rbc_sys_pid();

		case SYS_getrandom: {
			uint8_t *dst = (uint8_t *)(uintptr_t)a1;
			size_t len = (size_t)a2;
			if (!dst && len > 0) return -EFAULT;
			size_t off = 0;
			while (off < len) {
				uint64_t rnd = (uint64_t)rbc_crypto_random_i64();
				size_t chunk = (len - off >= 8u) ? 8u : (len - off);
				memcpy(dst + off, &rnd, chunk);
				off += chunk;
			}
			return (long)len;
		}

		case SYS_gettid:
			return (long)rbc_thread_current_id();

		case SYS_set_tid_address:
			return (long)rbc_thread_current_id();

		case SYS_sched_yield:
			rbc_thread_yield();
			return 0;

		case SYS_sched_getaffinity: {
			size_t cpusetsize = (size_t)a2;
			unsigned char *mask = (unsigned char *)(uintptr_t)a3;
			if (!mask || cpusetsize == 0) return -EINVAL;
			memset(mask, 0, cpusetsize);
			int64_t cpus = rbc_sys_cpu_count();
			if (cpus < 1) cpus = 1;
			size_t maxBits = cpusetsize * 8u;
			if ((size_t)cpus > maxBits) cpus = (int64_t)maxBits;
			for (int64_t c = 0; c < cpus; ++c) {
				mask[c >> 3] |= (unsigned char)(1u << (c & 7));
			}
			return (long)cpusetsize;
		}

		case SYS_nanosleep: {
			const struct { int64_t tv_sec; int64_t tv_nsec; } *req = (const void *)(uintptr_t)a1;
			if (req) {
				int64_t ms = req->tv_sec * 1000LL + (req->tv_nsec + 999999LL) / 1000000LL;
				if (ms > 0) rbc_sys_sleep_ms(ms);
			}
			return 0;
		}

		case SYS_futex: {
			uintptr_t addr = (uintptr_t)a1;
			int cmd = (int)a2 & 127;
			uint32_t val = (uint32_t)a3;
			if (cmd == FUTEX_WAIT || cmd == 9 /* FUTEX_WAIT_BITSET */) {
				int64_t timeoutNs = -1LL;
				if (a4) {
					const int64_t *ts64 = (const int64_t *)(uintptr_t)a4;
					timeoutNs = ts64[0] * 1000000000LL + ts64[1];
					if (timeoutNs < 0) timeoutNs = 0;
				}
				return (long)rbc_thread_futex_wait((int64_t)addr, (int64_t)val, timeoutNs);
			}
			if (cmd == FUTEX_WAKE || cmd == 10 /* FUTEX_WAKE_BITSET */) {
				return (long)rbc_thread_futex_wake((int64_t)addr, (int64_t)(int32_t)val);
			}
			return 0;
		}

		case SYS_pipe2: {
			int *fds = (int *)(uintptr_t)a1;
			if (!fds) return -EFAULT;
			for (int i = 0; i < RUNNER_MAX_PIPES; ++i) {
				if (g_pipe_used[i] == 0) {
					g_pipe_used[i] = 3;
					fds[0] = RUNNER_PIPE_FD_BASE + i * 2;
					fds[1] = RUNNER_PIPE_FD_BASE + i * 2 + 1;
					return 0;
				}
			}
			return -EMFILE;
		}

		case SYS_uname: {
			struct {
				char sysname[65];
				char nodename[65];
				char release[65];
				char version[65];
				char machine[65];
				char domainname[65];
			} *u = (void *)(uintptr_t)a1;
			if (!u) return -EFAULT;
			memset(u, 0, sizeof(*u));
			memcpy(u->sysname, "Linux", 6);
			memcpy(u->nodename, "runner", 7);
			memcpy(u->release, "6.0.0-runner", 13);
			memcpy(u->version, "Runner SubOS", 13);
			memcpy(u->machine, "x86_64", 7);
			return 0;
		}

		case SYS_umask: {
			uint32_t old = g_umask_val;
			g_umask_val = (uint32_t)a1 & 0777u;
			return (long)old;
		}

		case SYS_dup:
			return (long)a1;

		case SYS_dup3:
			return (long)a2;

		case SYS_fchown:
		case SYS_fchownat:
		case SYS_prlimit64:
			return 0;

		case SYS_getrusage: {
			void *ru = (void *)(uintptr_t)a2;
			if (ru) memset(ru, 0, 144); /* sizeof(struct rusage) on LP64 */
			return 0;
		}

		case SYS_pread64: {
			int fd = (int)a1;
			uint8_t *buf = (uint8_t *)(uintptr_t)a2;
			size_t len = (size_t)a3;
			int64_t off = (int64_t)a4;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int64_t saved = rbc_file_seek(h, 0, SEEK_CUR);
			if (rbc_file_seek(h, off, SEEK_SET) < 0) return -EINVAL;
			int64_t got = rbc_file_read_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len);
			if (saved >= 0) rbc_file_seek(h, saved, SEEK_SET);
			return (got < 0) ? -EIO : (long)got;
		}

		case SYS_getppid:
			return 1;

		case SYS_rt_sigprocmask:
		case SYS_rt_sigaction:
			return 0;

		case SYS_exit:
		case SYS_exit_group:
			rbc_sys_exit((int64_t)a1);
			return 0;

		default:
			return -ENOSYS;
	}
}

struct passwd;
struct passwd *getpwnam(const char *name)
{
	(void)name;
	return NULL;
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buf, size_t buflen, struct passwd **result)
{
	(void)name; (void)pwd; (void)buf; (void)buflen;
	if (result) *result = NULL;
	return 0;
}

int getpwuid_r(uid_t uid, struct passwd *pwd, char *buf, size_t buflen, struct passwd **result)
{
	(void)uid; (void)pwd; (void)buf; (void)buflen;
	if (result) *result = NULL;
	return 0;
}

int setjmp(void *env)
{
	(void)env;
	return 0;
}

void longjmp(void *env, int val)
{
	(void)env; (void)val;
	__builtin_trap();
}

pid_t getsid(pid_t pid)
{
	return (pid == 0) ? (pid_t)rbc_sys_pid() : pid;
}

int gethostname(char *name, size_t len)
{
	static const char host[] = "runner-subos";
	if (!name || len == 0) return -1;
	size_t n = sizeof(host) - 1;
	if (n >= len) n = len - 1;
	memcpy(name, host, n);
	name[n] = '\0';
	return 0;
}
