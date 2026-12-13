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
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <sys/epoll.h>
#include <termios.h>
#include <spawn.h>
#include <sys/wait.h>
#include <dlfcn.h>
#include <setjmp.h>
#include <dirent.h>
#include <stdlib.h>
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

__attribute__((import_module("Console"), import_name("setRawMode")))
extern int64_t rbc_console_set_raw_mode(int64_t enabled);

__attribute__((import_module("Console"), import_name("isRawMode")))
extern int64_t rbc_console_is_raw_mode(void);

__attribute__((import_module("Console"), import_name("setEcho")))
extern int64_t rbc_console_set_echo(int64_t enabled);

__attribute__((import_module("Console"), import_name("width")))
extern int64_t rbc_console_width(void);

__attribute__((import_module("Console"), import_name("height")))
extern int64_t rbc_console_height(void);

__attribute__((import_module("Dl"), import_name("openMem")))
extern int64_t rbc_dl_open_mem(int64_t pathPtr, int64_t pathLen, int64_t flags);

__attribute__((import_module("Dl"), import_name("symMem")))
extern int64_t rbc_dl_sym_mem(int64_t handle, int64_t symPtr, int64_t symLen);

__attribute__((import_module("Dl"), import_name("close")))
extern int64_t rbc_dl_close(int64_t handle);

__attribute__((import_module("Vty"), import_name("vtyCreate")))
extern int64_t rbc_vty_create(int64_t cols, int64_t rows);

__attribute__((import_module("Vty"), import_name("vtyClose")))
extern int64_t rbc_vty_close(int64_t handle);

__attribute__((import_module("Vty"), import_name("vtyWriteIn")))
extern int64_t rbc_vty_write_in(int64_t handle, int64_t ptr, int64_t len);

__attribute__((import_module("Vty"), import_name("vtyReadOut")))
extern int64_t rbc_vty_read_out(int64_t handle, int64_t ptr, int64_t cap);

__attribute__((import_module("Vty"), import_name("vtyCloseInput")))
extern int64_t rbc_vty_close_input(int64_t handle);

__attribute__((import_module("Vty"), import_name("vtySpawnRan")))
extern int64_t rbc_vty_spawn_ran(int64_t vtyHandle, int64_t pathPtr, int64_t pathLen, int64_t argsPtr, int64_t argsLen, int64_t cwdPtr, int64_t cwdLen);

__attribute__((import_module("Vty"), import_name("vtyProcPoll")))
extern int64_t rbc_vty_proc_poll(int64_t procHandle);

__attribute__((import_module("Vty"), import_name("vtyProcWait")))
extern int64_t rbc_vty_proc_wait(int64_t procHandle, int64_t timeoutMs);

__attribute__((import_module("Vty"), import_name("vtyProcKill")))
extern int64_t rbc_vty_proc_kill(int64_t procHandle);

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

__attribute__((import_module("System"), import_name("longjmp")))
extern int64_t rbc_sys_longjmp(int64_t envPtr, int64_t val);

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

__attribute__((import_module("Net"), import_name("sockCreate")))
extern int64_t rbc_net_sock_create(int64_t family, int64_t sockType);

__attribute__((import_module("Net"), import_name("sockBindMem")))
extern int64_t rbc_net_sock_bind_mem(int64_t handle, int64_t addrPtr20);

__attribute__((import_module("Net"), import_name("sockListen")))
extern int64_t rbc_net_sock_listen(int64_t handle, int64_t backlog);

__attribute__((import_module("Net"), import_name("sockAcceptMem")))
extern int64_t rbc_net_sock_accept_mem(int64_t handle, int64_t outPeerPtr20);

__attribute__((import_module("Net"), import_name("sockConnectMem")))
extern int64_t rbc_net_sock_connect_mem(int64_t handle, int64_t addrPtr20);

__attribute__((import_module("Net"), import_name("sockSendToMem")))
extern int64_t rbc_net_sock_sendto_mem(int64_t handle, int64_t bufPtr, int64_t len, int64_t dstAddrPtr20);

__attribute__((import_module("Net"), import_name("sockRecvFromMem")))
extern int64_t rbc_net_sock_recvfrom_mem(int64_t handle, int64_t bufPtr, int64_t maxLen, int64_t outSrcPtr20);

__attribute__((import_module("Net"), import_name("sockAddrMem")))
extern int64_t rbc_net_sock_addr_mem(int64_t handle, int64_t isPeer, int64_t outAddrPtr20);

__attribute__((import_module("Net"), import_name("sockOpt")))
extern int64_t rbc_net_sock_opt(int64_t handle, int64_t optId, int64_t val);

__attribute__((import_module("Net"), import_name("sockPollMem")))
extern int64_t rbc_net_sock_poll_mem(int64_t entriesPtr, int64_t count, int64_t timeoutMs);

__attribute__((import_module("Net"), import_name("dnsResolveMem")))
extern int64_t rbc_net_dns_resolve_mem(int64_t hostPtr, int64_t hostLen, int64_t family, int64_t outAddrsPtr, int64_t maxAddrs);

__attribute__((import_module("Net"), import_name("shutdown")))
extern int64_t rbc_net_shutdown(int64_t handle, int64_t mode);

__attribute__((import_module("Net"), import_name("close")))
extern int64_t rbc_net_close(int64_t handle);

__attribute__((import_module("Net"), import_name("interfacesMem")))
extern int64_t rbc_net_interfaces_mem(int64_t outPtr, int64_t maxEntries);

__attribute__((import_module("Net"), import_name("udpMulticastMem")))
extern int64_t rbc_net_udp_multicast_mem(int64_t handle, int64_t isJoin, int64_t groupPtr20, int64_t ifacePtr20);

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
 * Tabla de Descriptores POSIX (fd 3..258 -> Runner VFS File, Dir & Socket)
 * ============================================================================ */
#define RUNNER_MAX_FDS 256
#define RUNNER_FD_BASE 3
#define RUNNER_FD_FILE     0
#define RUNNER_FD_DIR      1
#define RUNNER_FD_SOCK     2
#define RUNNER_FD_EPOLL    3
#define RUNNER_FD_VTY_PIPE 4

#define RUNNER_MAX_EPOLLS    16
#define RUNNER_MAX_EP_ITEMS  128
#define RUNNER_MAX_VTY_PIPES 32
#define RUNNER_MAX_CHILDREN  32

struct runner_epoll_item {
	int      used;
	int      fd;
	uint32_t events;
	epoll_data_t data;
};

struct runner_epoll_instance {
	int used;
	struct runner_epoll_item items[RUNNER_MAX_EP_ITEMS];
};

static struct runner_epoll_instance g_epolls[RUNNER_MAX_EPOLLS];
static int64_t g_fd_handles[RUNNER_MAX_FDS];
static int     g_fd_flags[RUNNER_MAX_FDS];
static int     g_fd_is_dir[RUNNER_MAX_FDS];
static int     g_fd_kind[RUNNER_MAX_FDS];
static int     g_fd_sock_family[RUNNER_MAX_FDS];
static int     g_fd_sock_type[RUNNER_MAX_FDS];
static int     g_fd_sock_reuse[RUNNER_MAX_FDS];
static int     g_fd_sock_keepalive[RUNNER_MAX_FDS];
static int64_t g_fd_dir_pos[RUNNER_MAX_FDS];
static char    g_fd_paths[RUNNER_MAX_FDS][512];

/* Virtual pipe fds [2000..2255] with in-memory ring buffer */
#define RUNNER_PIPE_FD_BASE 2000
#define RUNNER_MAX_PIPES    128

struct runner_pipe_buf {
	uint8_t  used_mask;
	uint8_t *data;
	size_t   len;
	size_t   cap;
	size_t   pos;
};

struct runner_vty_pipe {
	int     used;
	int64_t vtyHandle;
	int64_t procHandle;
	int     isWrite;
	int     reaped;
	int     exitCode;
};

struct runner_child_proc {
	int     used;
	pid_t   pid;
	int64_t procHandle;
	int64_t vtyHandle;
	int     outTargetFd;
	int     openedOutFd;
};

static struct runner_pipe_buf   g_pipes[RUNNER_MAX_PIPES];
static struct runner_vty_pipe   g_vty_pipes[RUNNER_MAX_VTY_PIPES];
static struct runner_child_proc g_children[RUNNER_MAX_CHILDREN];
static struct termios           g_termios_state;
static int                      g_termios_init = 0;
static struct winsize           g_winsize_override;
static uint32_t g_umask_val = 0022u;
static char     g_cwd[1024] = "/tmp";

static void ensure_termios_init(void)
{
	if (g_termios_init) return;
	g_termios_init = 1;
	memset(&g_termios_state, 0, sizeof(g_termios_state));
	g_termios_state.c_iflag = ICRNL | IXON;
	g_termios_state.c_oflag = OPOST | ONLCR;
	g_termios_state.c_cflag = CS8 | CREAD | B38400;
	g_termios_state.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN;
	g_termios_state.c_cc[VINTR]  = 3;
	g_termios_state.c_cc[VQUIT]  = 28;
	g_termios_state.c_cc[VERASE] = 127;
	g_termios_state.c_cc[VKILL]  = 21;
	g_termios_state.c_cc[VEOF]   = 4;
	g_termios_state.c_cc[VMIN]   = 1;
	g_termios_state.c_cc[VTIME]  = 0;
	g_termios_state.__c_ispeed = B38400;
	g_termios_state.__c_ospeed = B38400;
}

static long runner_pipe_write_slot(int idx, const void *buf, size_t len, int allowIfReadOpen)
{
	if (idx < 0 || idx >= RUNNER_MAX_PIPES) return -EBADF;
	struct runner_pipe_buf *p = &g_pipes[idx];
	if ((p->used_mask & 1u) == 0u) return -EPIPE;
	if (!allowIfReadOpen && (p->used_mask & 2u) == 0u) return -EBADF;
	if (len == 0) return 0;

	size_t unread = (p->len > p->pos) ? (p->len - p->pos) : 0u;
	if (p->pos > 0 && unread > 0) {
		memmove(p->data, p->data + p->pos, unread);
	}
	p->pos = 0;
	p->len = unread;

	if (p->len + len > p->cap) {
		size_t newCap = p->cap ? p->cap * 2u : 4096u;
		while (newCap < p->len + len) newCap *= 2u;
		uint8_t *nd = (uint8_t *)realloc(p->data, newCap);
		if (!nd) return -ENOMEM;
		p->data = nd;
		p->cap  = newCap;
	}
	memcpy(p->data + p->len, buf, len);
	p->len += len;
	return (long)len;
}

static long runner_pipe_read_slot(int idx, void *buf, size_t len)
{
	if (idx < 0 || idx >= RUNNER_MAX_PIPES) return -EBADF;
	struct runner_pipe_buf *p = &g_pipes[idx];
	if ((p->used_mask & 1u) == 0u) return -EBADF;
	size_t avail = (p->len > p->pos) ? (p->len - p->pos) : 0u;
	if (avail == 0) {
		return ((p->used_mask & 2u) == 0u) ? 0 : -EAGAIN;
	}
	size_t take = (len < avail) ? len : avail;
	memcpy(buf, p->data + p->pos, take);
	p->pos += take;
	if (p->pos >= p->len) {
		p->pos = 0;
		p->len = 0;
	}
	return (long)take;
}

static int alloc_fd_kind(int64_t handle, int flags, int kind, const char *path)
{
	runner_spin_lock(&g_fd_lock);
	for (int i = 0; i < RUNNER_MAX_FDS; ++i) {
		if (g_fd_handles[i] == 0) {
			g_fd_handles[i] = handle;
			g_fd_flags[i]   = flags;
			g_fd_is_dir[i]  = (kind == RUNNER_FD_DIR) ? 1 : 0;
			g_fd_kind[i]    = kind;
			g_fd_sock_family[i]    = 0;
			g_fd_sock_type[i]      = 0;
			g_fd_sock_reuse[i]     = 0;
			g_fd_sock_keepalive[i] = 0;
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

static int alloc_fd_ex(int64_t handle, int flags, int is_dir, const char *path)
{
	return alloc_fd_kind(handle, flags, is_dir ? RUNNER_FD_DIR : RUNNER_FD_FILE, path);
}

static uint16_t net_be16(uint16_t v)
{
	return (uint16_t)(((v & 0x00FFu) << 8) | ((v & 0xFF00u) >> 8));
}

static int sockaddr_posix_to_bin20(const struct sockaddr *sa, socklen_t len, uint8_t bin[20])
{
	if (!sa || !bin) return -EINVAL;
	memset(bin, 0, 20);
	if (sa->sa_family == AF_INET) {
		if (len < (socklen_t)sizeof(struct sockaddr_in)) return -EINVAL;
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
		uint16_t fam = 1u;
		uint16_t port = net_be16(sin->sin_port);
		memcpy(bin + 0, &fam, 2);
		memcpy(bin + 2, &port, 2);
		memcpy(bin + 4, &sin->sin_addr, 4);
		return 0;
	}
	if (sa->sa_family == AF_INET6) {
		if (len < (socklen_t)sizeof(struct sockaddr_in6)) return -EINVAL;
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
		uint16_t fam = 2u;
		uint16_t port = net_be16(sin6->sin6_port);
		memcpy(bin + 0, &fam, 2);
		memcpy(bin + 2, &port, 2);
		memcpy(bin + 4, &sin6->sin6_addr, 16);
		return 0;
	}
	return -EAFNOSUPPORT;
}

static void sockaddr_bin20_to_posix(const uint8_t bin[20], struct sockaddr *sa, socklen_t *plen)
{
	if (!sa || !plen) return;
	uint16_t fam = 0, port = 0;
	memcpy(&fam,  bin + 0, 2);
	memcpy(&port, bin + 2, 2);
	if (fam == 1u) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port   = net_be16(port);
		memcpy(&sin.sin_addr, bin + 4, 4);
		socklen_t cp = (*plen < (socklen_t)sizeof(sin)) ? *plen : (socklen_t)sizeof(sin);
		if (cp > 0) memcpy(sa, &sin, (size_t)cp);
		*plen = (socklen_t)sizeof(sin);
	} else if (fam == 2u) {
		struct sockaddr_in6 sin6;
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_family = AF_INET6;
		sin6.sin6_port   = net_be16(port);
		memcpy(&sin6.sin6_addr, bin + 4, 16);
		socklen_t cp = (*plen < (socklen_t)sizeof(sin6)) ? *plen : (socklen_t)sizeof(sin6);
		if (cp > 0) memcpy(sa, &sin6, (size_t)cp);
		*plen = (socklen_t)sizeof(sin6);
	}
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
	if (fd >= RUNNER_PIPE_FD_BASE && fd < RUNNER_PIPE_FD_BASE + RUNNER_MAX_PIPES * 2) {
		int off = fd - RUNNER_PIPE_FD_BASE;
		if ((off & 1) == 0) return -EBADF;
		return runner_pipe_write_slot(off / 2, buf, len, 0);
	}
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
	int kind = g_fd_kind[fd - RUNNER_FD_BASE];
	if (kind == RUNNER_FD_SOCK) {
		return (long)rbc_net_sock_sendto_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len, 0);
	}
	if (kind == RUNNER_FD_VTY_PIPE) {
		if (h < 1 || h > RUNNER_MAX_VTY_PIPES || !g_vty_pipes[h - 1].used || !g_vty_pipes[h - 1].isWrite) {
			return -EBADF;
		}
		int64_t w = rbc_vty_write_in(g_vty_pipes[h - 1].vtyHandle, (int64_t)(uintptr_t)buf, (int64_t)len);
		return (w < 0) ? -EIO : (long)w;
	}
	int64_t w = rbc_file_write_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len);
	return (w < 0) ? -EIO : (long)w;
}

static long do_read_one(int fd, void *buf, size_t len)
{
	if (len == 0) return 0;
	if (fd >= RUNNER_PIPE_FD_BASE && fd < RUNNER_PIPE_FD_BASE + RUNNER_MAX_PIPES * 2) {
		int off = fd - RUNNER_PIPE_FD_BASE;
		if ((off & 1) != 0) return -EBADF;
		return runner_pipe_read_slot(off / 2, buf, len);
	}
	if (fd == 0) {
		int64_t r = rbc_console_read_mem((int64_t)(uintptr_t)buf, (int64_t)len);
		return (r < 0) ? -EIO : (long)r;
	}
	int64_t h = lookup_fd(fd);
	if (h <= 0) return -EBADF;
	int kind = g_fd_kind[fd - RUNNER_FD_BASE];
	if (kind == RUNNER_FD_SOCK) {
		return (long)rbc_net_sock_recvfrom_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len, 0);
	}
	if (kind == RUNNER_FD_VTY_PIPE) {
		if (h < 1 || h > RUNNER_MAX_VTY_PIPES || !g_vty_pipes[h - 1].used || g_vty_pipes[h - 1].isWrite) {
			return -EBADF;
		}
		struct runner_vty_pipe *vp = &g_vty_pipes[h - 1];
		for (;;) {
			int64_t r = rbc_vty_read_out(vp->vtyHandle, (int64_t)(uintptr_t)buf, (int64_t)len);
			if (r > 0) return (long)r;
			if (r < 0) return -EIO;
			if (vp->reaped || vp->procHandle <= 0) {
				return 0;
			}
			int64_t p = rbc_vty_proc_poll(vp->procHandle);
			if (p != 0x100000000LL) {
				vp->reaped   = 1;
				vp->exitCode = (int)p;
				int64_t r2 = rbc_vty_read_out(vp->vtyHandle, (int64_t)(uintptr_t)buf, (int64_t)len);
				return (r2 > 0) ? (long)r2 : 0;
			}
			rbc_sys_sleep_ms(5);
		}
	}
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

static long runner_exec_impl(const char *path, char *const argv[], char *const envp[], int searchPath);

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
				uint8_t endBit = ((fd - RUNNER_PIPE_FD_BASE) & 1) ? 2u : 1u;
				g_pipes[idx].used_mask &= (uint8_t)~endBit;
				if (g_pipes[idx].used_mask == 0u) {
					free(g_pipes[idx].data);
					g_pipes[idx].data = NULL;
					g_pipes[idx].cap  = 0;
					g_pipes[idx].len  = 0;
					g_pipes[idx].pos  = 0;
				}
				return 0;
			}
			if (fd >= 0 && fd < RUNNER_FD_BASE) return 0;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int slot = fd - RUNNER_FD_BASE;
			int kind = g_fd_kind[slot];
			g_fd_handles[slot] = 0;
			g_fd_flags[slot]   = 0;
			g_fd_is_dir[slot]  = 0;
			g_fd_kind[slot]    = 0;
			g_fd_sock_family[slot]    = 0;
			g_fd_sock_type[slot]      = 0;
			g_fd_sock_reuse[slot]     = 0;
			g_fd_sock_keepalive[slot] = 0;
			g_fd_dir_pos[slot] = 0;
			g_fd_paths[slot][0] = '\0';
			if (kind == RUNNER_FD_SOCK)       rbc_net_close(h);
			else if (kind == RUNNER_FD_EPOLL) {
				if (h >= 1 && h <= RUNNER_MAX_EPOLLS) g_epolls[h - 1].used = 0;
			}
			else if (kind == RUNNER_FD_VTY_PIPE) {
				if (h >= 1 && h <= RUNNER_MAX_VTY_PIPES && g_vty_pipes[h - 1].used) {
					struct runner_vty_pipe *vp = &g_vty_pipes[h - 1];
					if (vp->isWrite && vp->vtyHandle > 0) rbc_vty_close_input(vp->vtyHandle);
					if (vp->procHandle > 0 && !vp->reaped) rbc_vty_proc_wait(vp->procHandle, -1);
					if (vp->vtyHandle > 0) rbc_vty_close(vp->vtyHandle);
					memset(vp, 0, sizeof(*vp));
				}
			}
			else if (kind == RUNNER_FD_DIR)   rbc_dir_close(h);
			else                              rbc_file_close(h);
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
				if (g_fd_kind[slot] == RUNNER_FD_SOCK) {
					memset(stx, 0, sizeof(*stx));
					stx->stx_mask    = 0x7ffu;
					stx->stx_blksize = 4096u;
					stx->stx_mode    = S_IFSOCK | 0666u;
					return 0;
				}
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
			if (fd >= 0 && fd < RUNNER_FD_BASE) {
				switch (req) {
					case TCGETS: {
						if (!rbc_console_is_tty(fd)) return -ENOTTY;
						struct termios *tio = (struct termios *)(uintptr_t)a3;
						if (!tio) return -EFAULT;
						ensure_termios_init();
						if (rbc_console_is_raw_mode()) g_termios_state.c_lflag &= (tcflag_t)~ICANON;
						else                           g_termios_state.c_lflag |= (tcflag_t)ICANON;
						memcpy(tio, &g_termios_state, sizeof(*tio));
						return 0;
					}
					case TCSETS:
					case TCSETSW:
					case TCSETSF: {
						if (!rbc_console_is_tty(fd)) return -ENOTTY;
						const struct termios *tio = (const struct termios *)(uintptr_t)a3;
						if (!tio) return -EFAULT;
						ensure_termios_init();
						memcpy(&g_termios_state, tio, sizeof(*tio));
						rbc_console_set_raw_mode((g_termios_state.c_lflag & ICANON) == 0 ? 1 : 0);
						rbc_console_set_echo((g_termios_state.c_lflag & ECHO) != 0 ? 1 : 0);
						return 0;
					}
					case TIOCGWINSZ: {
						if (!rbc_console_is_tty(fd)) return -ENOTTY;
						struct winsize *wsz = (struct winsize *)(uintptr_t)a3;
						if (!wsz) return -EFAULT;
						if (g_winsize_override.ws_col > 0 && g_winsize_override.ws_row > 0) {
							*wsz = g_winsize_override;
						} else {
							int64_t cols = rbc_console_width();
							int64_t rows = rbc_console_height();
							wsz->ws_col    = (unsigned short)(cols > 0 ? cols : 80);
							wsz->ws_row    = (unsigned short)(rows > 0 ? rows : 24);
							wsz->ws_xpixel = 0;
							wsz->ws_ypixel = 0;
						}
						return 0;
					}
					case TIOCSWINSZ: {
						if (!rbc_console_is_tty(fd)) return -ENOTTY;
						const struct winsize *wsz = (const struct winsize *)(uintptr_t)a3;
						if (!wsz) return -EFAULT;
						g_winsize_override = *wsz;
						return 0;
					}
					case TCFLSH:
					case TCSBRK:
					case TCXONC:
					case TIOCSPGRP:
						return rbc_console_is_tty(fd) ? 0 : -ENOTTY;
					case TIOCGPGRP:
					case TIOCGSID: {
						if (!rbc_console_is_tty(fd)) return -ENOTTY;
						pid_t *pp = (pid_t *)(uintptr_t)a3;
						if (!pp) return -EFAULT;
						*pp = (pid_t)rbc_sys_pid();
						return 0;
					}
					default:
						return -ENOTTY;
				}
			}
			if (req == FIONBIO && fd >= RUNNER_FD_BASE && fd < RUNNER_FD_BASE + RUNNER_MAX_FDS) {
				int slot = fd - RUNNER_FD_BASE;
				if (g_fd_handles[slot] > 0 && g_fd_kind[slot] == RUNNER_FD_SOCK) {
					const int *pval = (const int *)(uintptr_t)a3;
					int en = (pval && *pval != 0) ? 1 : 0;
					int64_t rc = rbc_net_sock_opt(g_fd_handles[slot], 1, en);
					if (rc == 0) {
						if (en) g_fd_flags[slot] |= O_NONBLOCK;
						else    g_fd_flags[slot] &= ~O_NONBLOCK;
					}
					return (long)rc;
				}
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
			if (cmd == F_SETFL && fd >= RUNNER_FD_BASE && fd < RUNNER_FD_BASE + RUNNER_MAX_FDS) {
				int slot = fd - RUNNER_FD_BASE;
				int next = (int)a3;
				if (g_fd_handles[slot] > 0 && g_fd_kind[slot] == RUNNER_FD_SOCK) {
					int64_t rc = rbc_net_sock_opt(g_fd_handles[slot], 1, (next & O_NONBLOCK) ? 1 : 0);
					if (rc < 0) return (long)rc;
				}
				g_fd_flags[slot] = next;
				return 0;
			}
			return 0;
		}

		case SYS_socket: {
			int domain = (int)a1;
			int type   = (int)a2;
			int baseType = type & 0xFF;
			int64_t rFam = (domain == AF_INET) ? 1 : ((domain == AF_INET6) ? 2 : 0);
			int64_t rTyp = (baseType == SOCK_STREAM) ? 1 : ((baseType == SOCK_DGRAM) ? 2 : 0);
			if (rFam == 0) return -EAFNOSUPPORT;
			if (rTyp == 0) return -ESOCKTNOSUPPORT;
			int64_t sh = rbc_net_sock_create(rFam, rTyp);
			if (sh < 0) return (long)sh;
			int flags = O_RDWR | ((type & SOCK_NONBLOCK) ? O_NONBLOCK : 0);
			if (type & SOCK_NONBLOCK) {
				int64_t nbRc = rbc_net_sock_opt(sh, 1, 1);
				if (nbRc < 0) { rbc_net_close(sh); return (long)nbRc; }
			}
			int fd = alloc_fd_kind(sh, flags, RUNNER_FD_SOCK, NULL);
			if (fd < 0) { rbc_net_close(sh); return fd; }
			int slot = fd - RUNNER_FD_BASE;
			g_fd_sock_family[slot] = domain;
			g_fd_sock_type[slot]   = baseType;
			return fd;
		}

		case SYS_bind: {
			int fd = (int)a1;
			const struct sockaddr *sa = (const struct sockaddr *)(uintptr_t)a2;
			socklen_t len = (socklen_t)a3;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			int conv = sockaddr_posix_to_bin20(sa, len, bin);
			if (conv < 0) return conv;
			return (long)rbc_net_sock_bind_mem(h, (int64_t)(uintptr_t)bin);
		}

		case SYS_listen: {
			int fd = (int)a1;
			int backlog = (int)a2;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			return (long)rbc_net_sock_listen(h, (int64_t)backlog);
		}

		case SYS_accept:
		case SYS_accept4: {
			int fd = (int)a1;
			struct sockaddr *sa = (struct sockaddr *)(uintptr_t)a2;
			socklen_t *plen = (socklen_t *)(uintptr_t)a3;
			int a4flags = (n == SYS_accept4) ? (int)a4 : 0;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int slot = fd - RUNNER_FD_BASE;
			if (g_fd_kind[slot] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t peerBin[20];
			memset(peerBin, 0, sizeof(peerBin));
			int64_t ch = rbc_net_sock_accept_mem(h, (sa && plen) ? (int64_t)(uintptr_t)peerBin : 0);
			if (ch < 0) return (long)ch;
			if (sa && plen) sockaddr_bin20_to_posix(peerBin, sa, plen);
			int cflags = O_RDWR | ((a4flags & SOCK_NONBLOCK) ? O_NONBLOCK : 0);
			if (a4flags & SOCK_NONBLOCK) (void)rbc_net_sock_opt(ch, 1, 1);
			int cfd = alloc_fd_kind(ch, cflags, RUNNER_FD_SOCK, NULL);
			if (cfd < 0) { rbc_net_close(ch); return cfd; }
			int cslot = cfd - RUNNER_FD_BASE;
			g_fd_sock_family[cslot] = g_fd_sock_family[slot];
			g_fd_sock_type[cslot]   = g_fd_sock_type[slot];
			return cfd;
		}

		case SYS_connect: {
			int fd = (int)a1;
			const struct sockaddr *sa = (const struct sockaddr *)(uintptr_t)a2;
			socklen_t len = (socklen_t)a3;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			int conv = sockaddr_posix_to_bin20(sa, len, bin);
			if (conv < 0) return conv;
			return (long)rbc_net_sock_connect_mem(h, (int64_t)(uintptr_t)bin);
		}

		case SYS_getsockname:
		case SYS_getpeername: {
			int fd = (int)a1;
			struct sockaddr *sa = (struct sockaddr *)(uintptr_t)a2;
			socklen_t *plen = (socklen_t *)(uintptr_t)a3;
			if (!sa || !plen) return -EFAULT;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			memset(bin, 0, sizeof(bin));
			int64_t rc = rbc_net_sock_addr_mem(h, (n == SYS_getpeername) ? 1 : 0, (int64_t)(uintptr_t)bin);
			if (rc < 0) return (long)rc;
			sockaddr_bin20_to_posix(bin, sa, plen);
			return 0;
		}

		case SYS_sendto: {
			int fd = (int)a1;
			const void *buf = (const void *)(uintptr_t)a2;
			size_t len = (size_t)a3;
			const struct sockaddr *dst = (const struct sockaddr *)(uintptr_t)a5;
			socklen_t dlen = (socklen_t)a6;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			int64_t dstPtr = 0;
			if (dst && dlen > 0) {
				int conv = sockaddr_posix_to_bin20(dst, dlen, bin);
				if (conv < 0) return conv;
				dstPtr = (int64_t)(uintptr_t)bin;
			}
			return (long)rbc_net_sock_sendto_mem(h, (int64_t)(uintptr_t)buf, (int64_t)len, dstPtr);
		}

		case SYS_recvfrom: {
			int fd = (int)a1;
			void *buf = (void *)(uintptr_t)a2;
			size_t len = (size_t)a3;
			struct sockaddr *src = (struct sockaddr *)(uintptr_t)a5;
			socklen_t *slen = (socklen_t *)(uintptr_t)a6;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			memset(bin, 0, sizeof(bin));
			int64_t got = rbc_net_sock_recvfrom_mem(
				h, (int64_t)(uintptr_t)buf, (int64_t)len,
				(src && slen) ? (int64_t)(uintptr_t)bin : 0);
			if (got >= 0 && src && slen) {
				sockaddr_bin20_to_posix(bin, src, slen);
			}
			return (long)got;
		}

		case SYS_sendmsg: {
			int fd = (int)a1;
			const struct msghdr *msg = (const struct msghdr *)(uintptr_t)a2;
			if (!msg) return -EFAULT;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			int64_t dstPtr = 0;
			if (msg->msg_name && msg->msg_namelen > 0) {
				int conv = sockaddr_posix_to_bin20((const struct sockaddr *)msg->msg_name, msg->msg_namelen, bin);
				if (conv < 0) return conv;
				dstPtr = (int64_t)(uintptr_t)bin;
			}
			long total = 0;
			for (size_t i = 0; i < (size_t)msg->msg_iovlen; ++i) {
				if (msg->msg_iov[i].iov_len == 0) continue;
				int64_t s = rbc_net_sock_sendto_mem(h, (int64_t)(uintptr_t)msg->msg_iov[i].iov_base,
				                                    (int64_t)msg->msg_iov[i].iov_len, dstPtr);
				if (s < 0) return (total > 0) ? total : (long)s;
				total += (long)s;
				if ((size_t)s < msg->msg_iov[i].iov_len) break;
			}
			return total;
		}

		case SYS_recvmsg: {
			int fd = (int)a1;
			struct msghdr *msg = (struct msghdr *)(uintptr_t)a2;
			if (!msg) return -EFAULT;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			uint8_t bin[20];
			memset(bin, 0, sizeof(bin));
			msg->msg_flags = 0;
			long total = 0;
			for (size_t i = 0; i < (size_t)msg->msg_iovlen; ++i) {
				if (msg->msg_iov[i].iov_len == 0) continue;
				int64_t srcPtr = (i == 0 && msg->msg_name && msg->msg_namelen > 0) ? (int64_t)(uintptr_t)bin : 0;
				int64_t r = rbc_net_sock_recvfrom_mem(h, (int64_t)(uintptr_t)msg->msg_iov[i].iov_base,
				                                      (int64_t)msg->msg_iov[i].iov_len, srcPtr);
				if (r < 0) return (total > 0) ? total : (long)r;
				if (srcPtr != 0) {
					sockaddr_bin20_to_posix(bin, (struct sockaddr *)msg->msg_name, &msg->msg_namelen);
				}
				total += (long)r;
				if ((size_t)r < msg->msg_iov[i].iov_len) break;
			}
			return total;
		}

		case SYS_shutdown: {
			int fd = (int)a1;
			int how = (int)a2;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			if (g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_SOCK) return -ENOTSOCK;
			return rbc_net_shutdown(h, (int64_t)how) ? 0 : -ENOTCONN;
		}

		case SYS_setsockopt: {
			int fd = (int)a1;
			int level = (int)a2;
			int optname = (int)a3;
			const void *optval = (const void *)(uintptr_t)a4;
			socklen_t optlen = (socklen_t)a5;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int slot = fd - RUNNER_FD_BASE;
			if (g_fd_kind[slot] != RUNNER_FD_SOCK) return -ENOTSOCK;
			if (level == SOL_SOCKET) {
				if (optname == SO_REUSEADDR || optname == SO_REUSEPORT) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					int64_t rc = rbc_net_sock_opt(h, 2, v ? 1 : 0);
					if (rc == 0) g_fd_sock_reuse[slot] = v ? 1 : 0;
					return (long)rc;
				}
				if (optname == SO_BROADCAST) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					return (long)rbc_net_sock_opt(h, 8, v ? 1 : 0);
				}
				if (optname == SO_KEEPALIVE) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					int64_t rc = rbc_net_sock_opt(h, 4, v ? 1 : 0);
					if (rc == 0) g_fd_sock_keepalive[slot] = v ? 1 : 0;
					return (long)rc;
				}
				if (optname == 20 /* SO_RCVTIMEO_OLD */ || optname == 66 /* SO_RCVTIMEO_NEW */ ||
				    optname == 21 /* SO_SNDTIMEO_OLD */ || optname == 67 /* SO_SNDTIMEO_NEW */) {
					if (!optval || optlen < (socklen_t)sizeof(struct timeval)) return -EINVAL;
					const struct timeval *tv = (const struct timeval *)optval;
					int64_t ms = (int64_t)tv->tv_sec * 1000LL + (int64_t)(tv->tv_usec + 999LL) / 1000LL;
					if (ms < 0) ms = 0;
					int optId = (optname == 20 || optname == 66) ? 5 : 6;
					return (long)rbc_net_sock_opt(h, optId, ms);
				}
				if (optname == SO_SNDBUF || optname == SO_RCVBUF || optname == SO_LINGER) {
					return 0;
				}
				return -ENOPROTOOPT;
			}
			if (level == IPPROTO_IP) {
				if (optname == IP_MULTICAST_TTL) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					return (long)rbc_net_sock_opt(h, 9, v);
				}
				if (optname == IP_MULTICAST_LOOP) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					return (long)rbc_net_sock_opt(h, 10, v ? 1 : 0);
				}
				if (optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP) {
					if (!optval || optlen < (socklen_t)sizeof(struct ip_mreq)) return -EINVAL;
					const struct ip_mreq *m = (const struct ip_mreq *)optval;
					uint8_t grpBin[20], ifBin[20];
					memset(grpBin, 0, sizeof(grpBin));
					memset(ifBin,  0, sizeof(ifBin));
					uint16_t fam = 1u;
					memcpy(grpBin, &fam, 2);
					memcpy(grpBin + 4, &m->imr_multiaddr, 4);
					memcpy(ifBin, &fam, 2);
					memcpy(ifBin + 4, &m->imr_interface, 4);
					return (long)rbc_net_udp_multicast_mem(
						h, (optname == IP_ADD_MEMBERSHIP) ? 1 : 0,
						(int64_t)(uintptr_t)grpBin, (int64_t)(uintptr_t)ifBin);
				}
			}
			if (level == IPPROTO_TCP && optname == TCP_NODELAY) {
				int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
				return (long)rbc_net_sock_opt(h, 3, v ? 1 : 0);
			}
			if (level == IPPROTO_IPV6) {
				if (optname == IPV6_MULTICAST_HOPS) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					return (long)rbc_net_sock_opt(h, 9, v);
				}
				if (optname == IPV6_MULTICAST_LOOP) {
					int v = (optval && optlen >= (socklen_t)sizeof(int)) ? *(const int *)optval : 1;
					return (long)rbc_net_sock_opt(h, 10, v ? 1 : 0);
				}
				if (optname == IPV6_JOIN_GROUP || optname == IPV6_LEAVE_GROUP) {
					if (!optval || optlen < (socklen_t)sizeof(struct ipv6_mreq)) return -EINVAL;
					const struct ipv6_mreq *m6 = (const struct ipv6_mreq *)optval;
					uint8_t grpBin[20];
					memset(grpBin, 0, sizeof(grpBin));
					uint16_t fam = 2u;
					memcpy(grpBin, &fam, 2);
					memcpy(grpBin + 4, &m6->ipv6mr_multiaddr, 16);
					return (long)rbc_net_udp_multicast_mem(
						h, (optname == IPV6_JOIN_GROUP) ? 1 : 0,
						(int64_t)(uintptr_t)grpBin, 0);
				}
				return 0;
			}
			return -ENOPROTOOPT;
		}

		case SYS_socketpair: {
			int domain = (int)a1;
			int type   = (int)a2;
			int *sv    = (int *)(uintptr_t)a4;
			int baseType = type & 0xFF;
			if (!sv) return -EFAULT;
			if (domain != AF_UNIX && domain != AF_INET) return -EAFNOSUPPORT;
			if (baseType != SOCK_STREAM) return -EOPNOTSUPP;

			int64_t srvH = rbc_net_sock_create(1, 1);
			if (srvH < 0) return (long)srvH;

			uint8_t loBin[20];
			memset(loBin, 0, sizeof(loBin));
			uint16_t fam = 1u;
			memcpy(loBin, &fam, 2);
			loBin[4] = 127; loBin[7] = 1;

			int64_t rc = rbc_net_sock_bind_mem(srvH, (int64_t)(uintptr_t)loBin);
			if (rc == 0) rc = rbc_net_sock_listen(srvH, 1);
			uint8_t boundBin[20];
			memset(boundBin, 0, sizeof(boundBin));
			if (rc == 0) rc = rbc_net_sock_addr_mem(srvH, 0, (int64_t)(uintptr_t)boundBin);
			if (rc < 0) { rbc_net_close(srvH); return (long)rc; }

			int64_t cliH = rbc_net_sock_create(1, 1);
			if (cliH < 0) { rbc_net_close(srvH); return (long)cliH; }
			rc = rbc_net_sock_connect_mem(cliH, (int64_t)(uintptr_t)boundBin);
			if (rc < 0) { rbc_net_close(cliH); rbc_net_close(srvH); return (long)rc; }

			int64_t accH = rbc_net_sock_accept_mem(srvH, 0);
			rbc_net_close(srvH);
			if (accH < 0) { rbc_net_close(cliH); return (long)accH; }

			int fl = O_RDWR | ((type & SOCK_NONBLOCK) ? O_NONBLOCK : 0);
			if (type & SOCK_NONBLOCK) {
				(void)rbc_net_sock_opt(cliH, 1, 1);
				(void)rbc_net_sock_opt(accH, 1, 1);
			}
			int fd0 = alloc_fd_kind(cliH, fl, RUNNER_FD_SOCK, NULL);
			int fd1 = (fd0 >= 0) ? alloc_fd_kind(accH, fl, RUNNER_FD_SOCK, NULL) : -EMFILE;
			if (fd0 < 0 || fd1 < 0) {
				if (fd0 >= 0) __runner_syscall(SYS_close, fd0, 0, 0, 0, 0, 0);
				else rbc_net_close(cliH);
				rbc_net_close(accH);
				return -EMFILE;
			}
			g_fd_sock_family[fd0 - RUNNER_FD_BASE] = AF_INET;
			g_fd_sock_type[fd0 - RUNNER_FD_BASE]   = SOCK_STREAM;
			g_fd_sock_family[fd1 - RUNNER_FD_BASE] = AF_INET;
			g_fd_sock_type[fd1 - RUNNER_FD_BASE]   = SOCK_STREAM;
			sv[0] = fd0;
			sv[1] = fd1;
			return 0;
		}

		case SYS_epoll_create1: {
			int epIdx = -1;
			for (int i = 0; i < RUNNER_MAX_EPOLLS; ++i) {
				if (!g_epolls[i].used) { epIdx = i; break; }
			}
			if (epIdx < 0) return -EMFILE;
			memset(&g_epolls[epIdx], 0, sizeof(g_epolls[epIdx]));
			g_epolls[epIdx].used = 1;
			int epfd = alloc_fd_kind((int64_t)(epIdx + 1), O_RDWR, RUNNER_FD_EPOLL, NULL);
			if (epfd < 0) { g_epolls[epIdx].used = 0; return epfd; }
			return epfd;
		}

		case SYS_epoll_ctl: {
			int epfd = (int)a1;
			int op   = (int)a2;
			int fd   = (int)a3;
			const struct epoll_event *ev = (const struct epoll_event *)(uintptr_t)a4;
			int64_t h = lookup_fd(epfd);
			if (h <= 0 || g_fd_kind[epfd - RUNNER_FD_BASE] != RUNNER_FD_EPOLL) return -EBADF;
			if (fd == epfd || fd < 0) return -EINVAL;
			struct runner_epoll_instance *ep = &g_epolls[h - 1];
			int found = -1, freeSlot = -1;
			for (int i = 0; i < RUNNER_MAX_EP_ITEMS; ++i) {
				if (ep->items[i].used && ep->items[i].fd == fd) { found = i; break; }
				if (!ep->items[i].used && freeSlot < 0) freeSlot = i;
			}
			if (op == EPOLL_CTL_ADD) {
				if (!ev) return -EFAULT;
				if (found >= 0) return -EEXIST;
				if (freeSlot < 0) return -ENOMEM;
				ep->items[freeSlot].used   = 1;
				ep->items[freeSlot].fd     = fd;
				ep->items[freeSlot].events = ev->events;
				ep->items[freeSlot].data   = ev->data;
				return 0;
			}
			if (op == EPOLL_CTL_MOD) {
				if (!ev) return -EFAULT;
				if (found < 0) return -ENOENT;
				ep->items[found].events = ev->events;
				ep->items[found].data   = ev->data;
				return 0;
			}
			if (op == EPOLL_CTL_DEL) {
				if (found < 0) return -ENOENT;
				ep->items[found].used = 0;
				return 0;
			}
			return -EINVAL;
		}

		case SYS_epoll_pwait: {
			int epfd = (int)a1;
			struct epoll_event *outEv = (struct epoll_event *)(uintptr_t)a2;
			int maxevents = (int)a3;
			int timeoutMs = (int)a4;
			int64_t h = lookup_fd(epfd);
			if (h <= 0 || g_fd_kind[epfd - RUNNER_FD_BASE] != RUNNER_FD_EPOLL) return -EBADF;
			if (maxevents <= 0 || !outEv) return -EINVAL;
			struct runner_epoll_instance *ep = &g_epolls[h - 1];

			struct pollfd pfds[RUNNER_MAX_EP_ITEMS];
			int idxMap[RUNNER_MAX_EP_ITEMS];
			int pcnt = 0;
			for (int i = 0; i < RUNNER_MAX_EP_ITEMS; ++i) {
				if (!ep->items[i].used) continue;
				short pev = 0;
				if (ep->items[i].events & (EPOLLIN | EPOLLRDNORM))  pev |= POLLIN;
				if (ep->items[i].events & (EPOLLOUT | EPOLLWRNORM)) pev |= POLLOUT;
				pfds[pcnt].fd      = ep->items[i].fd;
				pfds[pcnt].events  = pev;
				pfds[pcnt].revents = 0;
				idxMap[pcnt]       = i;
				++pcnt;
			}
			if (pcnt == 0) {
				if (timeoutMs > 0) rbc_sys_sleep_ms(timeoutMs);
				return 0;
			}
			struct { int64_t tv_sec; int64_t tv_nsec; } ts;
			int hasTmo = (timeoutMs >= 0);
			if (hasTmo) {
				ts.tv_sec  = timeoutMs / 1000;
				ts.tv_nsec = (int64_t)(timeoutMs % 1000) * 1000000LL;
			}
			long rc = __runner_syscall(SYS_ppoll, (long)(uintptr_t)pfds, (long)pcnt,
			                           hasTmo ? (long)(uintptr_t)&ts : 0, 0, 0, 0);
			if (rc < 0) return rc;
			int readyOut = 0;
			for (int i = 0; i < pcnt && readyOut < maxevents; ++i) {
				short r = pfds[i].revents;
				if (r == 0 || (r & POLLNVAL)) continue;
				uint32_t eev = 0;
				if (r & POLLIN)  eev |= EPOLLIN;
				if (r & POLLOUT) eev |= EPOLLOUT;
				if (r & POLLERR) eev |= EPOLLERR;
				if (r & POLLHUP) eev |= EPOLLHUP;
				outEv[readyOut].events = eev;
				outEv[readyOut].data   = ep->items[idxMap[i]].data;
				++readyOut;
			}
			return readyOut;
		}

		case SYS_getsockopt: {
			int fd = (int)a1;
			int level = (int)a2;
			int optname = (int)a3;
			void *optval = (void *)(uintptr_t)a4;
			socklen_t *optlen = (socklen_t *)(uintptr_t)a5;
			if (!optval || !optlen || *optlen < (socklen_t)sizeof(int)) return -EINVAL;
			int64_t h = lookup_fd(fd);
			if (h <= 0) return -EBADF;
			int slot = fd - RUNNER_FD_BASE;
			if (g_fd_kind[slot] != RUNNER_FD_SOCK) return -ENOTSOCK;
			if (level == SOL_SOCKET) {
				int outVal = 0;
				if (optname == SO_ERROR) {
					int64_t rc = rbc_net_sock_opt(h, 7, 0);
					if (rc < 0) return (long)rc;
					outVal = (int)rc;
				} else if (optname == SO_TYPE) {
					outVal = g_fd_sock_type[slot];
				} else if (optname == SO_DOMAIN) {
					outVal = g_fd_sock_family[slot];
				} else if (optname == SO_REUSEADDR || optname == SO_REUSEPORT) {
					outVal = g_fd_sock_reuse[slot];
				} else if (optname == SO_KEEPALIVE) {
					outVal = g_fd_sock_keepalive[slot];
				} else {
					return -ENOPROTOOPT;
				}
				memcpy(optval, &outVal, sizeof(int));
				*optlen = (socklen_t)sizeof(int);
				return 0;
			}
			return -ENOPROTOOPT;
		}

		case SYS_ppoll: {
			struct pollfd *fds = (struct pollfd *)(uintptr_t)a1;
			nfds_t nfds = (nfds_t)a2;
			const struct { int64_t tv_sec; int64_t tv_nsec; } *tmo = (const void *)(uintptr_t)a3;
			if (nfds > 4096u) return -EINVAL;
			if (nfds > 0 && !fds) return -EFAULT;
			int64_t timeoutMs = -1LL;
			if (tmo) {
				timeoutMs = tmo->tv_sec * 1000LL + (tmo->tv_nsec + 999999LL) / 1000000LL;
				if (timeoutMs < 0) timeoutMs = 0;
			}
			if (nfds == 0) {
				if (timeoutMs > 0) rbc_sys_sleep_ms(timeoutMs);
				return 0;
			}
			struct rbc_poll_entry_bin {
				int64_t  handle;
				uint16_t events;
				uint16_t revents;
				uint32_t pad;
			};
			struct rbc_poll_entry_bin stackEnt[64];
			int stackMap[64];
			struct rbc_poll_entry_bin *ents = stackEnt;
			int *idxMap = stackMap;
			if (nfds > 64u) {
				ents = (struct rbc_poll_entry_bin *)calloc(nfds, sizeof(*ents));
				idxMap = (int *)calloc(nfds, sizeof(int));
				if (!ents || !idxMap) { free(ents); free(idxMap); return -ENOMEM; }
			}
			nfds_t sockCount = 0;
			long nonSockReady = 0;
			for (nfds_t i = 0; i < nfds; ++i) {
				fds[i].revents = 0;
				if (fds[i].fd < 0) continue;
				if (fds[i].fd < RUNNER_FD_BASE ||
				    (fds[i].fd >= RUNNER_PIPE_FD_BASE && fds[i].fd < RUNNER_PIPE_FD_BASE + RUNNER_MAX_PIPES * 2)) {
					short rev = fds[i].events & (POLLIN | POLLOUT);
					fds[i].revents = rev;
					if (rev) ++nonSockReady;
					continue;
				}
				int64_t h = lookup_fd(fds[i].fd);
				if (h <= 0) {
					fds[i].revents = POLLNVAL;
					++nonSockReady;
					continue;
				}
				int slot = fds[i].fd - RUNNER_FD_BASE;
				if (g_fd_kind[slot] != RUNNER_FD_SOCK) {
					short rev = fds[i].events & (POLLIN | POLLOUT);
					fds[i].revents = rev;
					if (rev) ++nonSockReady;
					continue;
				}
				uint16_t rEv = 0;
				if (fds[i].events & (POLLIN | POLLRDNORM))  rEv |= 0x0001u;
				if (fds[i].events & (POLLOUT | POLLWRNORM)) rEv |= 0x0002u;
				ents[sockCount].handle  = h;
				ents[sockCount].events  = rEv;
				ents[sockCount].revents = 0;
				ents[sockCount].pad     = 0;
				idxMap[sockCount]       = (int)i;
				++sockCount;
			}
			long ready = nonSockReady;
			if (sockCount > 0) {
				int64_t effectiveTmo = (nonSockReady > 0) ? 0 : timeoutMs;
				int64_t rc = rbc_net_sock_poll_mem((int64_t)(uintptr_t)ents, (int64_t)sockCount, effectiveTmo);
				if (rc < 0) {
					if (nfds > 64u) { free(ents); free(idxMap); }
					return (long)rc;
				}
				for (nfds_t k = 0; k < sockCount; ++k) {
					short rev = 0;
					uint16_t rr = ents[k].revents;
					if (rr & 0x0001u) rev |= POLLIN;
					if (rr & 0x0002u) rev |= POLLOUT;
					if (rr & 0x0004u) rev |= POLLERR;
					if (rr & 0x0008u) rev |= POLLHUP;
					fds[idxMap[k]].revents = rev;
					if (rev) ++ready;
				}
			} else if (nonSockReady == 0 && timeoutMs > 0) {
				rbc_sys_sleep_ms(timeoutMs);
			}
			if (nfds > 64u) { free(ents); free(idxMap); }
			return ready;
		}

		case SYS_pselect6: {
			int nfds = (int)a1;
			fd_set *rfds = (fd_set *)(uintptr_t)a2;
			fd_set *wfds = (fd_set *)(uintptr_t)a3;
			fd_set *efds = (fd_set *)(uintptr_t)a4;
			const struct { int64_t tv_sec; int64_t tv_nsec; } *tmo = (const void *)(uintptr_t)a5;
			if (nfds < 0 || nfds > FD_SETSIZE) return -EINVAL;

			int64_t timeoutMs = -1LL;
			if (tmo) {
				timeoutMs = tmo->tv_sec * 1000LL + (tmo->tv_nsec + 999999LL) / 1000000LL;
				if (timeoutMs < 0) timeoutMs = 0;
			}
			struct pollfd stackPfds[128];
			struct pollfd *pfds = stackPfds;
			int maxCnt = (nfds > 0) ? nfds : 1;
			if (maxCnt > 128) {
				pfds = (struct pollfd *)calloc((size_t)maxCnt, sizeof(struct pollfd));
				if (!pfds) return -ENOMEM;
			}
			int pcnt = 0;
			for (int fd = 0; fd < nfds; ++fd) {
				short ev = 0;
				if (rfds && FD_ISSET(fd, rfds)) ev |= POLLIN;
				if (wfds && FD_ISSET(fd, wfds)) ev |= POLLOUT;
				if (efds && FD_ISSET(fd, efds)) ev |= POLLPRI;
				if (ev != 0) {
					pfds[pcnt].fd = fd;
					pfds[pcnt].events = ev;
					pfds[pcnt].revents = 0;
					++pcnt;
				}
			}
			if (rfds) FD_ZERO(rfds);
			if (wfds) FD_ZERO(wfds);
			if (efds) FD_ZERO(efds);
			if (pcnt == 0) {
				if (maxCnt > 128) free(pfds);
				if (timeoutMs > 0) rbc_sys_sleep_ms(timeoutMs);
				return 0;
			}
			struct { int64_t tv_sec; int64_t tv_nsec; } ts;
			if (tmo) { ts.tv_sec = tmo->tv_sec; ts.tv_nsec = tmo->tv_nsec; }
			long rc = __runner_syscall(SYS_ppoll, (long)(uintptr_t)pfds, (long)pcnt,
			                           tmo ? (long)(uintptr_t)&ts : 0, 0, 0, 0);
			if (rc < 0) {
				if (maxCnt > 128) free(pfds);
				return rc;
			}
			int totalBits = 0;
			for (int i = 0; i < pcnt; ++i) {
				int fd = pfds[i].fd;
				short rev = pfds[i].revents;
				if (rev & POLLNVAL) {
					if (maxCnt > 128) free(pfds);
					return -EBADF;
				}
				if (rfds && (rev & (POLLIN | POLLERR | POLLHUP))) { FD_SET(fd, rfds); ++totalBits; }
				if (wfds && (rev & (POLLOUT | POLLERR | POLLHUP))) { FD_SET(fd, wfds); ++totalBits; }
				if (efds && (rev & (POLLERR | POLLPRI))) { FD_SET(fd, efds); ++totalBits; }
			}
			if (maxCnt > 128) free(pfds);
			return totalBits;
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
				if (g_pipes[i].used_mask == 0u) {
					g_pipes[i].used_mask = 3u;
					g_pipes[i].data      = NULL;
					g_pipes[i].cap       = 0;
					g_pipes[i].len       = 0;
					g_pipes[i].pos       = 0;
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

		case SYS_execve:
			return runner_exec_impl(
				(const char *)(uintptr_t)a1,
				(char *const *)(uintptr_t)a2,
				(char *const *)(uintptr_t)a3,
				0);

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

__attribute__((visibility("default")))
int (setjmp)(jmp_buf env)
{
	(void)env;
	return 0;
}

__attribute__((visibility("default")))
int _setjmp(jmp_buf env)
{
	(void)env;
	return 0;
}

__attribute__((visibility("default")))
int sigsetjmp(sigjmp_buf env, int savemask)
{
	(void)env; (void)savemask;
	return 0;
}

__attribute__((visibility("default")))
_Noreturn void longjmp(jmp_buf env, int val)
{
	rbc_sys_longjmp((int64_t)(uintptr_t)env, (int64_t)val);
	__builtin_trap();
}

__attribute__((visibility("default")))
_Noreturn void _longjmp(jmp_buf env, int val)
{
	rbc_sys_longjmp((int64_t)(uintptr_t)env, (int64_t)val);
	__builtin_trap();
}

__attribute__((visibility("default")))
_Noreturn void siglongjmp(sigjmp_buf env, int val)
{
	rbc_sys_longjmp((int64_t)(uintptr_t)env, (int64_t)val);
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

static int parse_service_port(const char *serv, int flags, uint16_t *outPort)
{
	if (!serv || !*serv) { *outPort = 0; return 0; }
	int allDigits = 1;
	unsigned long pval = 0;
	for (const char *p = serv; *p; ++p) {
		if (*p < '0' || *p > '9') { allDigits = 0; break; }
		pval = pval * 10ul + (unsigned long)(*p - '0');
		if (pval > 65535ul) return EAI_SERVICE;
	}
	if (allDigits) { *outPort = (uint16_t)pval; return 0; }
	if (flags & AI_NUMERICSERV) return EAI_NONAME;
	if (strcmp(serv, "http") == 0)        { *outPort = 80;  return 0; }
	if (strcmp(serv, "https") == 0)       { *outPort = 443; return 0; }
	if (strcmp(serv, "ftp") == 0)         { *outPort = 21;  return 0; }
	if (strcmp(serv, "ssh") == 0)         { *outPort = 22;  return 0; }
	if (strcmp(serv, "telnet") == 0)      { *outPort = 23;  return 0; }
	if (strcmp(serv, "smtp") == 0)        { *outPort = 25;  return 0; }
	if (strcmp(serv, "domain") == 0)      { *outPort = 53;  return 0; }
	if (strcmp(serv, "pop3") == 0)        { *outPort = 110; return 0; }
	if (strcmp(serv, "imap") == 0)        { *outPort = 143; return 0; }
	if (strcmp(serv, "ldap") == 0)        { *outPort = 389; return 0; }
	return EAI_SERVICE;
}

static struct addrinfo *alloc_ai_node(
	const uint8_t bin20[20],
	uint16_t port,
	int socktype,
	int protocol,
	const char *canonName)
{
	uint16_t fam = 0;
	memcpy(&fam, bin20, 2);
	int af = (fam == 2u) ? AF_INET6 : AF_INET;
	socklen_t addrLen = (af == AF_INET6) ? (socklen_t)sizeof(struct sockaddr_in6) : (socklen_t)sizeof(struct sockaddr_in);

	struct addrinfo *ai = (struct addrinfo *)calloc(1, sizeof(struct addrinfo));
	struct sockaddr *sa = (struct sockaddr *)calloc(1, (size_t)addrLen);
	if (!ai || !sa) { free(ai); free(sa); return NULL; }

	uint8_t tmp[20];
	memcpy(tmp, bin20, 20);
	memcpy(tmp + 2, &port, 2);
	socklen_t outLen = addrLen;
	sockaddr_bin20_to_posix(tmp, sa, &outLen);

	ai->ai_family   = af;
	ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
	ai->ai_protocol = protocol ? protocol : ((ai->ai_socktype == SOCK_DGRAM) ? IPPROTO_UDP : IPPROTO_TCP);
	ai->ai_addrlen  = addrLen;
	ai->ai_addr     = sa;
	if (canonName && *canonName) {
		size_t clen = cstr_len(canonName);
		ai->ai_canonname = (char *)malloc(clen + 1);
		if (ai->ai_canonname) memcpy(ai->ai_canonname, canonName, clen + 1);
	}
	return ai;
}

__attribute__((visibility("default")))
void freeaddrinfo(struct addrinfo *res)
{
	while (res) {
		struct addrinfo *next = res->ai_next;
		free(res->ai_addr);
		free(res->ai_canonname);
		free(res);
		res = next;
	}
}

__attribute__((visibility("default")))
int getaddrinfo(const char *restrict node, const char *restrict serv, const struct addrinfo *restrict hints, struct addrinfo **restrict res)
{
	if (!res) return EAI_FAIL;
	*res = NULL;
	if (!node && !serv) return EAI_NONAME;

	int flags    = hints ? hints->ai_flags    : 0;
	int family   = hints ? hints->ai_family   : AF_UNSPEC;
	int socktype = hints ? hints->ai_socktype : 0;
	int protocol = hints ? hints->ai_protocol : 0;

	if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6) return EAI_FAMILY;
	if (socktype != 0 && socktype != SOCK_STREAM && socktype != SOCK_DGRAM) return EAI_SOCKTYPE;

	uint16_t port = 0;
	int svcErr = parse_service_port(serv, flags, &port);
	if (svcErr != 0) return svcErr;

	uint8_t bins[32 * 20];
	int count = 0;

	if (!node || !*node) {
		int passive = (flags & AI_PASSIVE) != 0;
		if (family == AF_UNSPEC || family == AF_INET) {
			uint8_t *b = bins + (size_t)count * 20u;
			memset(b, 0, 20);
			uint16_t f = 1u;
			memcpy(b, &f, 2);
			if (!passive) { b[4] = 127; b[5] = 0; b[6] = 0; b[7] = 1; }
			++count;
		}
		if (family == AF_UNSPEC || family == AF_INET6) {
			uint8_t *b = bins + (size_t)count * 20u;
			memset(b, 0, 20);
			uint16_t f = 2u;
			memcpy(b, &f, 2);
			if (!passive) b[19] = 1;
			++count;
		}
	} else {
		struct in_addr a4;
		struct in6_addr a6;
		if (inet_pton(AF_INET, node, &a4) == 1) {
			if (family == AF_INET6) return EAI_NONAME;
			memset(bins, 0, 20);
			uint16_t f = 1u;
			memcpy(bins, &f, 2);
			memcpy(bins + 4, &a4, 4);
			count = 1;
		} else if (inet_pton(AF_INET6, node, &a6) == 1) {
			if (family == AF_INET) return EAI_NONAME;
			memset(bins, 0, 20);
			uint16_t f = 2u;
			memcpy(bins, &f, 2);
			memcpy(bins + 4, &a6, 16);
			count = 1;
		} else {
			if (flags & AI_NUMERICHOST) return EAI_NONAME;
			int64_t rFam = (family == AF_INET) ? 1 : ((family == AF_INET6) ? 2 : 0);
			int64_t rc = rbc_net_dns_resolve_mem(
				(int64_t)(uintptr_t)node, (int64_t)cstr_len(node),
				rFam, (int64_t)(uintptr_t)bins, 32);
			if (rc < 0) {
				errno = (int)(-rc);
				return (rc == -EACCES) ? EAI_SYSTEM : EAI_NONAME;
			}
			if (rc == 0) return EAI_NONAME;
			count = (int)rc;
		}
	}

	struct addrinfo *head = NULL, *tail = NULL;
	for (int i = 0; i < count; ++i) {
		const char *canon = (i == 0 && (flags & AI_CANONNAME) && node) ? node : NULL;
		struct addrinfo *nNode = alloc_ai_node(bins + (size_t)i * 20u, port, socktype, protocol, canon);
		if (!nNode) { freeaddrinfo(head); return EAI_MEMORY; }
		if (!head) head = nNode;
		else       tail->ai_next = nNode;
		tail = nNode;
	}
	*res = head;
	return 0;
}

__attribute__((visibility("default")))
int getnameinfo(
	const struct sockaddr *restrict sa, socklen_t salen,
	char *restrict host, socklen_t hostlen,
	char *restrict serv, socklen_t servlen,
	int flags)
{
	(void)flags;
	if (!sa) return EAI_FAIL;
	uint16_t port = 0;
	if (sa->sa_family == AF_INET) {
		if (salen < (socklen_t)sizeof(struct sockaddr_in)) return EAI_FAMILY;
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
		port = net_be16(sin->sin_port);
		if (host && hostlen > 0) {
			if (!inet_ntop(AF_INET, &sin->sin_addr, host, hostlen)) return EAI_OVERFLOW;
		}
	} else if (sa->sa_family == AF_INET6) {
		if (salen < (socklen_t)sizeof(struct sockaddr_in6)) return EAI_FAMILY;
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
		port = net_be16(sin6->sin6_port);
		if (host && hostlen > 0) {
			if (!inet_ntop(AF_INET6, &sin6->sin6_addr, host, hostlen)) return EAI_OVERFLOW;
		}
	} else {
		return EAI_FAMILY;
	}
	if (serv && servlen > 0) {
		int w = snprintf(serv, (size_t)servlen, "%u", (unsigned)port);
		if (w < 0 || (socklen_t)w >= servlen) return EAI_OVERFLOW;
	}
	return 0;
}

__attribute__((visibility("default")))
struct hostent *gethostbyname(const char *name)
{
	static struct hostent he;
	static char nameBuf[256];
	static uint8_t addrBuf[4];
	static char *addrList[2] = { (char *)addrBuf, NULL };
	static char *aliasList[1] = { NULL };
	if (!name || !*name) { h_errno = HOST_NOT_FOUND; return NULL; }
	uint8_t bin[20];
	int64_t rc = rbc_net_dns_resolve_mem((int64_t)(uintptr_t)name, (int64_t)cstr_len(name), 1, (int64_t)(uintptr_t)bin, 1);
	if (rc <= 0) { h_errno = HOST_NOT_FOUND; return NULL; }
	size_t n = cstr_len(name);
	if (n >= sizeof(nameBuf)) n = sizeof(nameBuf) - 1;
	memcpy(nameBuf, name, n);
	nameBuf[n] = '\0';
	memcpy(addrBuf, bin + 4, 4);
	he.h_name      = nameBuf;
	he.h_aliases   = aliasList;
	he.h_addrtype  = AF_INET;
	he.h_length    = 4;
	he.h_addr_list = addrList;
	return &he;
}

__attribute__((visibility("default")))
void freeifaddrs(struct ifaddrs *ifa)
{
	while (ifa) {
		struct ifaddrs *next = ifa->ifa_next;
		free(ifa->ifa_name);
		free(ifa->ifa_addr);
		free(ifa->ifa_netmask);
		free(ifa->ifa_broadaddr);
		free(ifa);
		ifa = next;
	}
}

__attribute__((visibility("default")))
int getifaddrs(struct ifaddrs **ifap)
{
	if (!ifap) { errno = EFAULT; return -1; }
	*ifap = NULL;

	uint8_t rawBuf[64 * 64];
	int64_t count = rbc_net_interfaces_mem((int64_t)(uintptr_t)rawBuf, 64);
	if (count < 0) {
		errno = (int)(-count);
		return -1;
	}

	struct ifaddrs *head = NULL, *tail = NULL;
	for (int64_t i = 0; i < count; ++i) {
		const uint8_t *rec = rawBuf + (size_t)i * 64u;
		uint16_t fam = 0;
		uint32_t rflags = 0;
		uint8_t prefix = rec[34];
		memcpy(&fam, rec + 32, 2);
		memcpy(&rflags, rec + 36, 4);
		if (fam != 1u && fam != 2u) continue;

		struct ifaddrs *node = (struct ifaddrs *)calloc(1, sizeof(struct ifaddrs));
		if (!node) { freeifaddrs(head); errno = ENOMEM; return -1; }

		size_t nlen = cstr_len((const char *)rec);
		node->ifa_name = (char *)malloc(nlen + 1u);
		if (!node->ifa_name) { free(node); freeifaddrs(head); errno = ENOMEM; return -1; }
		memcpy(node->ifa_name, rec, nlen);
		node->ifa_name[nlen] = '\0';

		unsigned pflags = 0;
		if (rflags & 0x01u) pflags |= IFF_UP | IFF_RUNNING;
		if (rflags & 0x02u) pflags |= IFF_LOOPBACK;
		if (rflags & 0x04u) pflags |= IFF_BROADCAST;
		if (rflags & 0x08u) pflags |= IFF_MULTICAST;
		node->ifa_flags = pflags;

		if (fam == 1u) {
			struct sockaddr_in *sa  = (struct sockaddr_in *)calloc(1, sizeof(*sa));
			struct sockaddr_in *nm  = (struct sockaddr_in *)calloc(1, sizeof(*nm));
			if (!sa || !nm) { free(sa); free(nm); free(node->ifa_name); free(node); freeifaddrs(head); errno = ENOMEM; return -1; }
			sa->sin_family = AF_INET;
			memcpy(&sa->sin_addr, rec + 40, 4);
			nm->sin_family = AF_INET;
			uint32_t maskH = (prefix == 0u) ? 0u : ((prefix >= 32u) ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32u - prefix)));
			nm->sin_addr.s_addr = htonl(maskH);
			node->ifa_addr    = (struct sockaddr *)sa;
			node->ifa_netmask = (struct sockaddr *)nm;
			if (pflags & IFF_BROADCAST) {
				struct sockaddr_in *br = (struct sockaddr_in *)calloc(1, sizeof(*br));
				if (br) {
					br->sin_family = AF_INET;
					br->sin_addr.s_addr = sa->sin_addr.s_addr | ~nm->sin_addr.s_addr;
					node->ifa_broadaddr = (struct sockaddr *)br;
				}
			}
		} else {
			struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)calloc(1, sizeof(*sa6));
			struct sockaddr_in6 *nm6 = (struct sockaddr_in6 *)calloc(1, sizeof(*nm6));
			if (!sa6 || !nm6) { free(sa6); free(nm6); free(node->ifa_name); free(node); freeifaddrs(head); errno = ENOMEM; return -1; }
			sa6->sin6_family = AF_INET6;
			memcpy(&sa6->sin6_addr, rec + 40, 16);
			nm6->sin6_family = AF_INET6;
			uint8_t rem = (prefix > 128u) ? 128u : prefix;
			for (int b = 0; b < 16 && rem > 0; ++b) {
				uint8_t take = (rem >= 8u) ? 8u : rem;
				nm6->sin6_addr.s6_addr[b] = (uint8_t)(0xFFu << (8u - take));
				rem -= take;
			}
			node->ifa_addr    = (struct sockaddr *)sa6;
			node->ifa_netmask = (struct sockaddr *)nm6;
		}

		if (!head) head = node;
		else       tail->ifa_next = node;
		tail = node;
	}
	*ifap = head;
	return 0;
}

/* ============================================================================
 * Capa POSIX Moderna: Process Spawn / Wait / Popen / System & Dlopen/Dlsym
 * ============================================================================ */
#define RUNNER_FDOP_CLOSE  1
#define RUNNER_FDOP_DUP2   2
#define RUNNER_FDOP_OPEN   3
#define RUNNER_FDOP_CHDIR  4
#define RUNNER_FDOP_FCHDIR 5

struct runner_fdop {
	struct runner_fdop *next, *prev;
	int cmd, fd, srcfd, oflag;
	mode_t mode;
	char path[];
};

static int runner_vfs_file_exists(const char *vp)
{
	if (!vp || !vp[0]) return 0;
	uint8_t st[40];
	size_t n = cstr_len(vp);
	if (rbc_file_stat_mem((int64_t)(uintptr_t)vp, (int64_t)n, (int64_t)(uintptr_t)st) != 0) {
		return 0;
	}
	uint32_t ftype = 0;
	memcpy(&ftype, st + 32, 4);
	return ftype == 1u;
}

static int runner_has_ran_suffix(const char *s)
{
	size_t n = cstr_len(s);
	return (n >= 4u && strcmp(s + n - 4u, ".ran") == 0);
}

static int runner_resolve_ran_path(const char *file, int searchPath, char *out, size_t cap)
{
	if (!file || !file[0] || !out || cap < 16) return 0;
	int hasSlash = (strchr(file, '/') != NULL);

	if (hasSlash || !searchPath) {
		char base[1024];
		size_t n = resolve_vfs_path(AT_FDCWD, file, base, sizeof(base));
		if (n == 0 || n + 5 >= cap) return 0;
		if (runner_vfs_file_exists(base)) {
			memcpy(out, base, n + 1);
			return 1;
		}
		if (!runner_has_ran_suffix(base)) {
			memcpy(out, base, n);
			memcpy(out + n, ".ran", 5);
			if (runner_vfs_file_exists(out)) return 1;
		}
		return 0;
	}

	static const char *const kDirs[] = { "/system/bin/", "/apps/", NULL };
	for (int i = 0; kDirs[i] != NULL; ++i) {
		size_t dl = cstr_len(kDirs[i]);
		size_t fl = cstr_len(file);
		if (dl + fl + 5 >= cap) continue;
		memcpy(out, kDirs[i], dl);
		memcpy(out + dl, file, fl + 1);
		if (runner_vfs_file_exists(out)) return 1;
		if (!runner_has_ran_suffix(out)) {
			memcpy(out + dl + fl, ".ran", 5);
			if (runner_vfs_file_exists(out)) return 1;
		}
	}

	char cwdCand[1024];
	size_t cn = resolve_vfs_path(AT_FDCWD, file, cwdCand, sizeof(cwdCand));
	if (cn > 0 && cn + 5 < cap) {
		if (runner_vfs_file_exists(cwdCand)) {
			memcpy(out, cwdCand, cn + 1);
			return 1;
		}
		if (!runner_has_ran_suffix(cwdCand)) {
			memcpy(out, cwdCand, cn);
			memcpy(out + cn, ".ran", 5);
			if (runner_vfs_file_exists(out)) return 1;
		}
	}
	return 0;
}

static void runner_write_to_fd_or_pipe(int fd, const void *buf, size_t len)
{
	if (fd < 0 || !buf || len == 0) return;
	if (fd >= RUNNER_PIPE_FD_BASE && fd < RUNNER_PIPE_FD_BASE + RUNNER_MAX_PIPES * 2) {
		int off = fd - RUNNER_PIPE_FD_BASE;
		if ((off & 1) != 0) (void)runner_pipe_write_slot(off / 2, buf, len, 1);
		return;
	}
	(void)do_write_one(fd, buf, len);
}

static void runner_drain_and_finish_child(struct runner_child_proc *ch, int exitCode)
{
	if (!ch) return;
	if (ch->vtyHandle > 0) {
		uint8_t tmp[4096];
		for (;;) {
			int64_t got = rbc_vty_read_out(ch->vtyHandle, (int64_t)(uintptr_t)tmp, (int64_t)sizeof(tmp));
			if (got <= 0) break;
			if (ch->outTargetFd >= 0) {
				runner_write_to_fd_or_pipe(ch->outTargetFd, tmp, (size_t)got);
			}
		}
		rbc_vty_close(ch->vtyHandle);
		ch->vtyHandle = 0;
	}
	if (ch->openedOutFd >= RUNNER_FD_BASE) {
		close(ch->openedOutFd);
		ch->openedOutFd = -1;
	}
	(void)exitCode;
	memset(ch, 0, sizeof(*ch));
}

static int runner_spawn_impl(
	pid_t *pidp,
	const char *path,
	int searchPath,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *attrp,
	char *const argv[],
	char *const envp[])
{
	(void)attrp;
	(void)envp;
	if (!path || !path[0]) return EINVAL;

	char resolved[1024];
	if (!runner_resolve_ran_path(path, searchPath, resolved, sizeof(resolved))) {
		return ENOENT;
	}

	char childCwd[1024];
	size_t cwdLen = cstr_len(g_cwd);
	if (cwdLen >= sizeof(childCwd)) cwdLen = sizeof(childCwd) - 1u;
	memcpy(childCwd, g_cwd, cwdLen);
	childCwd[cwdLen] = '\0';

	int outTargetFd = -1;
	int openedOutFd = -1;
	int mapFd[8][2];
	int mapCount = 0;

	if (fa && fa->__actions) {
		struct runner_fdop *tail = (struct runner_fdop *)fa->__actions;
		while (tail->next) tail = tail->next;
		for (struct runner_fdop *op = tail; op != NULL; op = op->prev) {
			if (op->cmd == RUNNER_FDOP_CHDIR) {
				char nc[1024];
				size_t nl = resolve_vfs_path(AT_FDCWD, op->path, nc, sizeof(nc));
				if (nl > 0 && nl < sizeof(childCwd)) {
					memcpy(childCwd, nc, nl + 1);
					cwdLen = nl;
				}
			} else if (op->cmd == RUNNER_FDOP_FCHDIR) {
				if (op->fd >= RUNNER_FD_BASE && op->fd < RUNNER_FD_BASE + RUNNER_MAX_FDS &&
				    g_fd_paths[op->fd - RUNNER_FD_BASE][0] != '\0') {
					size_t nl = cstr_len(g_fd_paths[op->fd - RUNNER_FD_BASE]);
					if (nl < sizeof(childCwd)) {
						memcpy(childCwd, g_fd_paths[op->fd - RUNNER_FD_BASE], nl + 1);
						cwdLen = nl;
					}
				}
			} else if (op->cmd == RUNNER_FDOP_OPEN) {
				int fdNew = open(op->path, op->oflag, op->mode);
				if (fdNew >= 0) {
					if (openedOutFd >= RUNNER_FD_BASE) close(openedOutFd);
					openedOutFd = fdNew;
					if (mapCount < 8) {
						mapFd[mapCount][0] = op->fd;
						mapFd[mapCount][1] = fdNew;
						++mapCount;
					}
				}
			} else if (op->cmd == RUNNER_FDOP_DUP2) {
				if (op->fd == 1 || op->fd == 2) {
					int actualSrc = op->srcfd;
					for (int k = mapCount - 1; k >= 0; --k) {
						if (mapFd[k][0] == op->srcfd) { actualSrc = mapFd[k][1]; break; }
					}
					if ((op->srcfd == 1 || op->srcfd == 2) && outTargetFd >= 0) {
						actualSrc = outTargetFd;
					}
					outTargetFd = actualSrc;
				}
			}
		}
	}

	/* Empaquetar argv[1..] como NUL-separado */
	char *argBuf = NULL;
	size_t argBytes = 0;
	if (argv && argv[0]) {
		for (size_t i = 1; argv[i] != NULL; ++i) {
			argBytes += cstr_len(argv[i]) + 1u;
		}
		if (argBytes > 0) {
			argBuf = (char *)malloc(argBytes);
			if (!argBuf) {
				if (openedOutFd >= RUNNER_FD_BASE) close(openedOutFd);
				return ENOMEM;
			}
			size_t pos = 0;
			for (size_t i = 1; argv[i] != NULL; ++i) {
				size_t al = cstr_len(argv[i]);
				memcpy(argBuf + pos, argv[i], al);
				argBuf[pos + al] = '\0';
				pos += al + 1u;
			}
		}
	}

	int64_t vtyH = 0;
	if (outTargetFd >= 0) {
		vtyH = rbc_vty_create(120, 36);
		if (vtyH <= 0) {
			free(argBuf);
			if (openedOutFd >= RUNNER_FD_BASE) close(openedOutFd);
			return EAGAIN;
		}
	}

	int64_t procH = rbc_vty_spawn_ran(
		vtyH,
		(int64_t)(uintptr_t)resolved,
		(int64_t)cstr_len(resolved),
		(int64_t)(uintptr_t)(argBuf ? argBuf : ""),
		(int64_t)argBytes,
		(int64_t)(uintptr_t)childCwd,
		(int64_t)cwdLen);
	free(argBuf);

	if (procH <= 0) {
		if (vtyH > 0) rbc_vty_close(vtyH);
		if (openedOutFd >= RUNNER_FD_BASE) close(openedOutFd);
		return EPERM;
	}

	int cslot = -1;
	for (int i = 0; i < RUNNER_MAX_CHILDREN; ++i) {
		if (!g_children[i].used) { cslot = i; break; }
	}
	if (cslot < 0) {
		rbc_vty_proc_kill(procH);
		if (vtyH > 0) rbc_vty_close(vtyH);
		if (openedOutFd >= RUNNER_FD_BASE) close(openedOutFd);
		return EAGAIN;
	}

	g_children[cslot].used        = 1;
	g_children[cslot].pid         = (pid_t)(1000 + cslot);
	g_children[cslot].procHandle  = procH;
	g_children[cslot].vtyHandle   = vtyH;
	g_children[cslot].outTargetFd = outTargetFd;
	g_children[cslot].openedOutFd = openedOutFd;

	if (pidp) *pidp = g_children[cslot].pid;
	return 0;
}

__attribute__((visibility("default")))
int posix_spawn(
	pid_t *restrict pid,
	const char *restrict path,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *restrict attrp,
	char *const argv[restrict],
	char *const envp[restrict])
{
	return runner_spawn_impl(pid, path, 0, fa, attrp, argv, envp);
}

__attribute__((visibility("default")))
int posix_spawnp(
	pid_t *restrict pid,
	const char *restrict file,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *restrict attrp,
	char *const argv[restrict],
	char *const envp[restrict])
{
	return runner_spawn_impl(pid, file, 1, fa, attrp, argv, envp);
}

__attribute__((visibility("default")))
pid_t waitpid(pid_t pid, int *status, int options)
{
	int foundIdx = -1;
	for (int i = 0; i < RUNNER_MAX_CHILDREN; ++i) {
		if (!g_children[i].used) continue;
		if (pid <= 0 || g_children[i].pid == pid) {
			foundIdx = i;
			break;
		}
	}
	if (foundIdx < 0) {
		errno = ECHILD;
		return -1;
	}

	struct runner_child_proc *ch = &g_children[foundIdx];
	pid_t retPid = ch->pid;
	int64_t rc = 0;

	if (options & WNOHANG) {
		int64_t p = rbc_vty_proc_poll(ch->procHandle);
		if (p == 0x100000000LL) return 0;
		rc = p;
	} else {
		for (;;) {
			int64_t p = rbc_vty_proc_poll(ch->procHandle);
			if (p != 0x100000000LL) {
				rc = p;
				break;
			}
			/* Drenar progresivamente mientras el hijo corre para no saturar buffer SHM */
			if (ch->vtyHandle > 0 && ch->outTargetFd >= 0) {
				uint8_t tmp[4096];
				int64_t got = rbc_vty_read_out(ch->vtyHandle, (int64_t)(uintptr_t)tmp, (int64_t)sizeof(tmp));
				if (got > 0) runner_write_to_fd_or_pipe(ch->outTargetFd, tmp, (size_t)got);
			}
			rbc_sys_sleep_ms(5);
		}
	}

	if (status) *status = ((int)rc & 0xFF) << 8;
	runner_drain_and_finish_child(ch, (int)rc);
	return retPid;
}

__attribute__((visibility("default")))
pid_t wait(int *status)
{
	return waitpid(-1, status, 0);
}

__attribute__((visibility("default")))
FILE *popen(const char *cmd, const char *mode)
{
	if (!cmd || !mode) { errno = EINVAL; return NULL; }
	int isWrite = (mode[0] == 'w');
	int isRead  = (mode[0] == 'r');
	if (!isWrite && !isRead) { errno = EINVAL; return NULL; }

	int pslot = -1;
	for (int i = 0; i < RUNNER_MAX_VTY_PIPES; ++i) {
		if (!g_vty_pipes[i].used) { pslot = i; break; }
	}
	if (pslot < 0) { errno = EMFILE; return NULL; }

	int64_t vtyH = rbc_vty_create(120, 36);
	if (vtyH <= 0) { errno = EAGAIN; return NULL; }

	size_t cmdLen = cstr_len(cmd);
	size_t argLen = 3u + cmdLen + 1u;
	char *argBuf = (char *)malloc(argLen);
	if (!argBuf) { rbc_vty_close(vtyH); errno = ENOMEM; return NULL; }
	argBuf[0] = '-';
	argBuf[1] = 'c';
	argBuf[2] = '\0';
	memcpy(argBuf + 3, cmd, cmdLen + 1u);

	const char *rshPath = "/system/bin/rsh.ran";
	int64_t procH = rbc_vty_spawn_ran(
		vtyH,
		(int64_t)(uintptr_t)rshPath,
		(int64_t)cstr_len(rshPath),
		(int64_t)(uintptr_t)argBuf,
		(int64_t)argLen,
		(int64_t)(uintptr_t)g_cwd,
		(int64_t)cstr_len(g_cwd));
	free(argBuf);

	if (procH <= 0) {
		rbc_vty_close(vtyH);
		errno = ENOENT;
		return NULL;
	}

	g_vty_pipes[pslot].used       = 1;
	g_vty_pipes[pslot].vtyHandle  = vtyH;
	g_vty_pipes[pslot].procHandle = procH;
	g_vty_pipes[pslot].isWrite    = isWrite;
	g_vty_pipes[pslot].reaped     = 0;
	g_vty_pipes[pslot].exitCode   = 0;

	int fd = alloc_fd_kind((int64_t)(pslot + 1), isWrite ? O_WRONLY : O_RDONLY, RUNNER_FD_VTY_PIPE, rshPath);
	if (fd < 0) {
		rbc_vty_proc_kill(procH);
		rbc_vty_close(vtyH);
		memset(&g_vty_pipes[pslot], 0, sizeof(g_vty_pipes[pslot]));
		errno = -fd;
		return NULL;
	}

	FILE *fp = fdopen(fd, isWrite ? "w" : "r");
	if (!fp) {
		close(fd);
		errno = ENOMEM;
		return NULL;
	}
	return fp;
}

__attribute__((visibility("default")))
int pclose(FILE *fp)
{
	if (!fp) { errno = EINVAL; return -1; }
	int fd = fileno(fp);
	if (fd < RUNNER_FD_BASE || fd >= RUNNER_FD_BASE + RUNNER_MAX_FDS ||
	    g_fd_kind[fd - RUNNER_FD_BASE] != RUNNER_FD_VTY_PIPE) {
		errno = EBADF;
		return -1;
	}

	int slot = fd - RUNNER_FD_BASE;
	int64_t pIdx = g_fd_handles[slot];
	/* Evitar que fclose()->close(fd) destruya la entrada antes de recoger el exitCode */
	g_fd_handles[slot] = 0;
	g_fd_kind[slot]    = 0;
	fclose(fp);

	if (pIdx < 1 || pIdx > RUNNER_MAX_VTY_PIPES || !g_vty_pipes[pIdx - 1].used) {
		return -1;
	}
	struct runner_vty_pipe *vp = &g_vty_pipes[pIdx - 1];
	if (vp->isWrite && vp->vtyHandle > 0) {
		rbc_vty_close_input(vp->vtyHandle);
	}
	int exitCode = vp->exitCode;
	if (!vp->reaped && vp->procHandle > 0) {
		int64_t rc = rbc_vty_proc_wait(vp->procHandle, -1);
		exitCode = (int)rc;
	}
	if (vp->vtyHandle > 0) {
		uint8_t sink[1024];
		while (rbc_vty_read_out(vp->vtyHandle, (int64_t)(uintptr_t)sink, (int64_t)sizeof(sink)) > 0) {}
		rbc_vty_close(vp->vtyHandle);
	}
	memset(vp, 0, sizeof(*vp));
	return (exitCode & 0xFF) << 8;
}

__attribute__((visibility("default")))
int system(const char *cmd)
{
	if (!cmd) return 1;
	pid_t pid = -1;
	char *argv_sh[4];
	argv_sh[0] = (char *)"rsh";
	argv_sh[1] = (char *)"-c";
	argv_sh[2] = (char *)cmd;
	argv_sh[3] = NULL;
	int err = runner_spawn_impl(&pid, "/system/bin/rsh.ran", 0, NULL, NULL, argv_sh, NULL);
	if (err != 0) {
		errno = err;
		return -1;
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0) return -1;
	return status;
}

/* ============================================================================
 * Dynamic Library Loader (dlopen / dlsym / dlclose / dlerror)
 * ============================================================================ */
static char g_dl_err[256];
static int  g_dl_has_err = 0;

static void set_dl_err(const char *msg)
{
	size_t n = cstr_len(msg);
	if (n >= sizeof(g_dl_err)) n = sizeof(g_dl_err) - 1u;
	memcpy(g_dl_err, msg, n);
	g_dl_err[n] = '\0';
	g_dl_has_err = 1;
}

__attribute__((visibility("default")))
void *dlopen(const char *filename, int flags)
{
	if (!filename) {
		g_dl_has_err = 0;
		return RTLD_DEFAULT;
	}
	int64_t h = rbc_dl_open_mem((int64_t)(uintptr_t)filename, (int64_t)cstr_len(filename), (int64_t)flags);
	if (h <= 0) {
		if (h == -13)      set_dl_err("dlopen: signature verification failed (unsigned .ldl rejected)");
		else if (h == -8)  set_dl_err("dlopen: invalid or corrupt .ldl binary");
		else               set_dl_err("dlopen: shared library not found");
		return NULL;
	}
	g_dl_has_err = 0;
	return (void *)(uintptr_t)h;
}

__attribute__((visibility("default")))
void *dlsym(void *restrict handle, const char *restrict symbol)
{
	if (!symbol || !symbol[0]) {
		set_dl_err("dlsym: empty symbol name");
		return NULL;
	}
	int64_t h = (int64_t)(uintptr_t)handle;
	int64_t symSlot = rbc_dl_sym_mem(h, (int64_t)(uintptr_t)symbol, (int64_t)cstr_len(symbol));
	if (symSlot == 0) {
		set_dl_err("dlsym: undefined symbol");
		return NULL;
	}
	g_dl_has_err = 0;
	return (void *)(uintptr_t)symSlot;
}

__attribute__((visibility("default")))
int dlclose(void *handle)
{
	if (!handle) return 0;
	int64_t rc = rbc_dl_close((int64_t)(uintptr_t)handle);
	if (rc < 0) {
		set_dl_err("dlclose: invalid library handle");
		return -1;
	}
	g_dl_has_err = 0;
	return 0;
}

__attribute__((visibility("default")))
char *dlerror(void)
{
	if (!g_dl_has_err) return NULL;
	g_dl_has_err = 0;
	return g_dl_err;
}

static int runner_resolve_exec_path(const char *file, int searchPath, char *out, size_t cap)
{
	if (!file || !file[0] || !out || cap < 16) return 0;
	if (searchPath && strchr(file, '/') == NULL) {
		const char *pathEnv = getenv("PATH");
		if (pathEnv && pathEnv[0]) {
			const char *p = pathEnv;
			size_t fl = cstr_len(file);
			while (*p) {
				const char *sep = strchr(p, ':');
				size_t dl = sep ? (size_t)(sep - p) : cstr_len(p);
				if (dl > 0 && dl + fl + 7 < cap) {
					char cand[1024];
					memcpy(cand, p, dl);
					size_t pos = dl;
					if (cand[pos - 1] != '/') cand[pos++] = '/';
					memcpy(cand + pos, file, fl + 1);
					if (runner_vfs_file_exists(cand)) {
						memcpy(out, cand, pos + fl + 1);
						return 1;
					}
					if (!runner_has_ran_suffix(cand)) {
						memcpy(cand + pos + fl, ".ran", 5);
						if (runner_vfs_file_exists(cand)) {
							memcpy(out, cand, pos + fl + 5);
							return 1;
						}
					}
				}
				if (!sep) break;
				p = sep + 1;
			}
		}
	}
	return runner_resolve_ran_path(file, searchPath, out, cap);
}

static long runner_exec_impl(const char *path, char *const argv[], char *const envp[], int searchPath)
{
	if (!path || !path[0]) return -ENOENT;
	char resolved[1024];
	if (!runner_resolve_exec_path(path, searchPath, resolved, sizeof(resolved))) {
		return -ENOENT;
	}
	fflush(NULL);
	pid_t pid = -1;
	int err = runner_spawn_impl(&pid, resolved, 0, NULL, NULL, argv, envp);
	if (err != 0) return -(long)err;
	int st = 0;
	if (waitpid(pid, &st, 0) < 0) {
		_Exit(1);
	}
	_Exit(WIFEXITED(st) ? WEXITSTATUS(st) : 1);
}

__attribute__((visibility("default")))
int execvpe(const char *file, char *const argv[], char *const envp[])
{
	long rc = runner_exec_impl(file, argv, envp, 1);
	errno = (int)(-rc);
	return -1;
}

extern char **__environ;

__attribute__((visibility("default")))
int execvp(const char *file, char *const argv[])
{
	return execvpe(file, argv, __environ);
}
