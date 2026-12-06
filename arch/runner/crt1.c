/*
 * ============================================================================
 * RUNNER SUBOS - C / C++ Runtime Startup (crt1.c -> crt1.o)
 * ============================================================================
 * Punto de entrada `_start()` para ejecutables `.ran` compilados con `rbc-cc`:
 *   1. Ejecuta constructores globales C++ (`__wasm_call_ctors`).
 *   2. Construye `argc` / `argv` reales desde `runner.core.ldl` (`System.argc`,
 *      `System.argvCopyMem`).
 *   3. Invoca `main(argc, argv)`.
 *   4. Invoca `__runner_fini()` en `libc.ldl` (`atexit` + `fflush(NULL)`).
 *   5. Retorna el codigo de salida de `main()` limpiamente a `runner.exe`.
 *
 * Incluye stubs debiles (`weak`) para `operator new` / `delete` de C++
 * enrutados a `malloc` / `free` de `libc.ldl`.
 * ============================================================================
 */

#include <stdint.h>
#include <stddef.h>

__attribute__((import_module("System"), import_name("argc")))
extern int64_t rbc_sys_argc(void);

__attribute__((import_module("System"), import_name("argvCopyMem")))
extern int64_t rbc_sys_argv_copy_mem(int64_t index, int64_t dstPtr, int64_t maxLen);

extern int  main(int argc, char **argv);
extern int  chdir(const char *path);
extern void __runner_fini(void);
extern void *malloc(size_t size);
extern void free(void *ptr);
extern void **__runner_get_tsd(void);
extern void __runner_register_thread_entry(uint32_t table_slot);
extern int  __runner_futex_wait(volatile int *addr, int expected);
extern int  __runner_futex_wake(volatile int *addr, int count);

#define RUNNER_CRT_MAX_ARGS   64
#define RUNNER_CRT_MAX_ARGLEN 512
#define RUNNER_CRT_MAX_ATEXIT 64
#define RUNNER_PTHREAD_KEYS_MAX 128
#define RUNNER_TLS_DTOR_SLOT    (RUNNER_PTHREAD_KEYS_MAX - 1u)

typedef struct runner_tls_dtor_node {
	void (*dtor)(void *);
	void *obj;
	struct runner_tls_dtor_node *next;
} runner_tls_dtor_node_t;

__attribute__((visibility("default")))
int __cxa_thread_atexit(void (*dtor)(void *), void *obj, void *dso)
{
	(void)dso;
	if (!dtor) return 0;
	void **tsd = __runner_get_tsd();
	if (!tsd) return -1;
	runner_tls_dtor_node_t *node = (runner_tls_dtor_node_t *)malloc(sizeof(runner_tls_dtor_node_t));
	if (!node) return -1;
	node->dtor = dtor;
	node->obj  = obj;
	node->next = (runner_tls_dtor_node_t *)tsd[RUNNER_TLS_DTOR_SLOT];
	tsd[RUNNER_TLS_DTOR_SLOT] = (void *)node;
	return 0;
}

static void __runner_run_tls_dtors(void)
{
	void **tsd = __runner_get_tsd();
	if (!tsd) return;
	for (;;) {
		runner_tls_dtor_node_t *head = (runner_tls_dtor_node_t *)tsd[RUNNER_TLS_DTOR_SLOT];
		if (!head) break;
		tsd[RUNNER_TLS_DTOR_SLOT] = (void *)head->next;
		void (*fn)(void *) = head->dtor;
		void *obj = head->obj;
		free(head);
		if (fn) fn(obj);
	}
}

static char  g_crt_arg_storage[RUNNER_CRT_MAX_ARGS][RUNNER_CRT_MAX_ARGLEN];
static char *g_crt_argv[RUNNER_CRT_MAX_ARGS + 2];
static char  g_crt_progname[RUNNER_CRT_MAX_ARGLEN] = "app.ran";

typedef struct {
	void (*fn_cxa)(void *);
	void (*fn_atexit)(void);
	void  *arg;
} runner_atexit_entry_t;

static runner_atexit_entry_t g_crt_atexit[RUNNER_CRT_MAX_ATEXIT];
static int g_crt_atexit_count = 0;
static volatile int g_crt_atexit_lock = 0;

static void crt_spin_lock(volatile int *lk)
{
	while (__atomic_exchange_n(lk, 1, __ATOMIC_ACQUIRE) != 0) {}
}
static void crt_spin_unlock(volatile int *lk)
{
	__atomic_store_n(lk, 0, __ATOMIC_RELEASE);
}

void *__dso_handle = (void *)0;

/* ============================================================================
 * Per-module pthread_once, pthread_key_* (TSD) y trampoline de hilo en .ran
 * (Viven en crt1.o para invocar punteros a funcion sobre la tabla del .ran!)
 * ============================================================================ */
static void (*g_tsd_dtors[RUNNER_PTHREAD_KEYS_MAX])(void *);
static unsigned char g_tsd_used[RUNNER_PTHREAD_KEYS_MAX];
static volatile int g_tsd_lock = 0;

__attribute__((visibility("default")))
int pthread_once(int *control, void (*init)(void))
{
	if (!control || !init) return 22; /* EINVAL */
	if (__atomic_load_n(control, __ATOMIC_ACQUIRE) == 2) return 0;
	for (;;) {
		int state = 0;
		if (__atomic_compare_exchange_n(control, &state, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			init();
			__atomic_store_n(control, 2, __ATOMIC_RELEASE);
			__runner_futex_wake(control, 0x7fffffff);
			return 0;
		}
		if (state == 2) return 0;
		__runner_futex_wait(control, 1);
	}
}

__attribute__((visibility("default")))
int pthread_key_create(unsigned *key, void (*dtor)(void *))
{
	if (!key) return 22;
	crt_spin_lock(&g_tsd_lock);
	for (unsigned i = 0; i < RUNNER_TLS_DTOR_SLOT; ++i) {
		if (!g_tsd_used[i]) {
			g_tsd_used[i]  = 1;
			g_tsd_dtors[i] = dtor;
			*key = i;
			crt_spin_unlock(&g_tsd_lock);
			return 0;
		}
	}
	crt_spin_unlock(&g_tsd_lock);
	return 11; /* EAGAIN */
}

__attribute__((visibility("default")))
int pthread_key_delete(unsigned key)
{
	if (key >= RUNNER_PTHREAD_KEYS_MAX) return 22;
	crt_spin_lock(&g_tsd_lock);
	g_tsd_used[key]  = 0;
	g_tsd_dtors[key] = (void (*)(void *))0;
	crt_spin_unlock(&g_tsd_lock);
	return 0;
}

__attribute__((visibility("default")))
void *pthread_getspecific(unsigned key)
{
	if (key >= RUNNER_PTHREAD_KEYS_MAX) return (void *)0;
	void **tsd = __runner_get_tsd();
	return tsd ? tsd[key] : (void *)0;
}

__attribute__((visibility("default")))
int pthread_setspecific(unsigned key, const void *val)
{
	if (key >= RUNNER_PTHREAD_KEYS_MAX) return 22;
	void **tsd = __runner_get_tsd();
	if (!tsd) return 12; /* ENOMEM */
	tsd[key] = (void *)val;
	return 0;
}

static void __runner_run_tsd_dtors(void)
{
	void **tsd = __runner_get_tsd();
	if (!tsd) return;
	for (int iter = 0; iter < 4; ++iter) {
		int any = 0;
		for (unsigned i = 0; i < RUNNER_PTHREAD_KEYS_MAX; ++i) {
			void *v = tsd[i];
			if (!v) continue;
			void (*dtor)(void *) = g_tsd_dtors[i];
			if (dtor) {
				tsd[i] = (void *)0;
				dtor(v);
				any = 1;
			}
		}
		if (!any) break;
	}
}

typedef struct {
	void *(*fn)(void *);
	void  *arg;
} runner_thread_start_t;

static void *__runner_thread_trampoline(void *p)
{
	runner_thread_start_t *s = (runner_thread_start_t *)p;
	void *(*fn)(void *) = s->fn;
	void *arg = s->arg;
	void *ret = fn(arg);
	__runner_run_tls_dtors();
	__runner_run_tsd_dtors();
	return ret;
}

__attribute__((visibility("default")))
int atexit(void (*fn)(void))
{
	if (!fn) return -1;
	crt_spin_lock(&g_crt_atexit_lock);
	if (g_crt_atexit_count >= RUNNER_CRT_MAX_ATEXIT) {
		crt_spin_unlock(&g_crt_atexit_lock);
		return -1;
	}
	g_crt_atexit[g_crt_atexit_count].fn_cxa    = (void (*)(void *))0;
	g_crt_atexit[g_crt_atexit_count].fn_atexit = fn;
	g_crt_atexit[g_crt_atexit_count].arg       = (void *)0;
	g_crt_atexit_count++;
	crt_spin_unlock(&g_crt_atexit_lock);
	return 0;
}

__attribute__((visibility("default")))
int __cxa_atexit(void (*fn)(void *), void *arg, void *dso)
{
	(void)dso;
	if (!fn) return -1;
	crt_spin_lock(&g_crt_atexit_lock);
	if (g_crt_atexit_count >= RUNNER_CRT_MAX_ATEXIT) {
		crt_spin_unlock(&g_crt_atexit_lock);
		return -1;
	}
	g_crt_atexit[g_crt_atexit_count].fn_cxa    = fn;
	g_crt_atexit[g_crt_atexit_count].fn_atexit = (void (*)(void))0;
	g_crt_atexit[g_crt_atexit_count].arg       = arg;
	g_crt_atexit_count++;
	crt_spin_unlock(&g_crt_atexit_lock);
	return 0;
}

__attribute__((visibility("default")))
int _start(void)
{
	__runner_register_thread_entry((uint32_t)(uintptr_t)&__runner_thread_trampoline);

	char init_cwd[512];
	if (rbc_sys_argv_copy_mem(-1, (int64_t)(uintptr_t)init_cwd, (int64_t)sizeof(init_cwd)) > 0) {
		chdir(init_cwd);
	}
	rbc_sys_argv_copy_mem(-2, (int64_t)(uintptr_t)g_crt_progname, (int64_t)sizeof(g_crt_progname));

	int64_t raw_argc = rbc_sys_argc();
	if (raw_argc < 0) raw_argc = 0;
	if (raw_argc > RUNNER_CRT_MAX_ARGS) raw_argc = RUNNER_CRT_MAX_ARGS;

	int argc = 0;
	g_crt_argv[argc++] = g_crt_progname;

	for (int64_t i = 0; i < raw_argc; ++i) {
		int64_t copied = rbc_sys_argv_copy_mem(
			i,
			(int64_t)(uintptr_t)g_crt_arg_storage[i],
			(int64_t)RUNNER_CRT_MAX_ARGLEN);
		if (copied >= 0) {
			g_crt_argv[argc++] = g_crt_arg_storage[i];
		}
	}
	g_crt_argv[argc] = (char *)0;
	int rc = main(argc, g_crt_argv);

	__runner_run_tls_dtors();

	while (g_crt_atexit_count > 0) {
		runner_atexit_entry_t e = g_crt_atexit[--g_crt_atexit_count];
		if (e.fn_cxa)         e.fn_cxa(e.arg);
		else if (e.fn_atexit) e.fn_atexit();
	}

	__runner_fini();
	return rc;
}

/* Operadores C++ operator new / delete debiles (sobreescribibles por el usuario) */
__attribute__((weak))
void *_Znwm(unsigned long sz)
{
	return malloc(sz ? (size_t)sz : 1u);
}

__attribute__((weak))
void *_Znam(unsigned long sz)
{
	return malloc(sz ? (size_t)sz : 1u);
}

__attribute__((weak))
void _ZdlPv(void *p)
{
	free(p);
}

__attribute__((weak))
void _ZdaPv(void *p)
{
	free(p);
}

__attribute__((weak))
void _ZdlPvm(void *p, unsigned long sz)
{
	(void)sz;
	free(p);
}

__attribute__((weak))
void _ZdaPvm(void *p, unsigned long sz)
{
	(void)sz;
	free(p);
}
