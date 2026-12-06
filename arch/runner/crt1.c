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

#define RUNNER_CRT_MAX_ARGLEN 4096
#define RUNNER_CRT_MAX_ATEXIT 256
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

static char  g_crt_progname[RUNNER_CRT_MAX_ARGLEN] = "app.ran";

/* ============================================================================
 * Per-module qsort / qsort_r / bsearch (viven en crt1.o para invocar
 * comparadores sobre la tabla de funciones del propio .ran!)
 * ============================================================================ */
static void crt_swap_bytes(unsigned char *a, unsigned char *b, size_t n)
{
	while (n >= 8u) {
		uint64_t t;
		__builtin_memcpy(&t, a, 8u);
		__builtin_memcpy(a, b, 8u);
		__builtin_memcpy(b, &t, 8u);
		a += 8u; b += 8u; n -= 8u;
	}
	while (n--) {
		unsigned char t = *a;
		*a++ = *b;
		*b++ = t;
	}
}

static void crt_sift_down(unsigned char *base, size_t start, size_t end, size_t size,
                          int (*cmp)(const void *, const void *, void *), void *arg)
{
	size_t root = start;
	for (;;) {
		size_t child = root * 2u + 1u;
		if (child >= end) break;
		if (child + 1u < end &&
		    cmp(base + child * size, base + (child + 1u) * size, arg) < 0)
			child++;
		if (cmp(base + root * size, base + child * size, arg) < 0) {
			crt_swap_bytes(base + root * size, base + child * size, size);
			root = child;
		} else {
			break;
		}
	}
}

__attribute__((visibility("default")))
void qsort_r(void *base, size_t nmemb, size_t size,
             int (*cmp)(const void *, const void *, void *), void *arg)
{
	if (!base || nmemb < 2u || size == 0u || !cmp) return;
	unsigned char *b = (unsigned char *)base;
	for (size_t i = nmemb / 2u; i > 0u; --i)
		crt_sift_down(b, i - 1u, nmemb, size, cmp, arg);
	for (size_t end = nmemb; end > 1u; --end) {
		crt_swap_bytes(b, b + (end - 1u) * size, size);
		crt_sift_down(b, 0u, end - 1u, size, cmp, arg);
	}
}

static int crt_qsort_tramp(const void *a, const void *b, void *ctx)
{
	int (*cmp)(const void *, const void *) = (int (*)(const void *, const void *))ctx;
	return cmp(a, b);
}

__attribute__((visibility("default")))
void qsort(void *base, size_t nmemb, size_t size,
           int (*cmp)(const void *, const void *))
{
	if (!base || nmemb < 2u || size == 0u || !cmp) return;
	qsort_r(base, nmemb, size, crt_qsort_tramp, (void *)cmp);
}

__attribute__((visibility("default")))
void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*cmp)(const void *, const void *))
{
	if (!base || !cmp || size == 0u) return (void *)0;
	const unsigned char *b = (const unsigned char *)base;
	size_t lo = 0u, hi = nmemb;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		const void *elem = b + mid * size;
		int c = cmp(key, elem);
		if (c < 0) hi = mid;
		else if (c > 0) lo = mid + 1u;
		else return (void *)elem;
	}
	return (void *)0;
}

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

	char **argv_vec = (char **)malloc((size_t)(raw_argc + 2) * sizeof(char *));
	int argc = 0;
	if (argv_vec) {
		argv_vec[argc++] = g_crt_progname;
		char *scratch = (char *)malloc(RUNNER_CRT_MAX_ARGLEN);
		if (scratch) {
			for (int64_t i = 0; i < raw_argc; ++i) {
				int64_t copied = rbc_sys_argv_copy_mem(
					i, (int64_t)(uintptr_t)scratch, (int64_t)RUNNER_CRT_MAX_ARGLEN);
				if (copied >= 0) {
					size_t len = (size_t)copied;
					char *arg_copy = (char *)malloc(len + 1u);
					if (arg_copy) {
						__builtin_memcpy(arg_copy, scratch, len);
						arg_copy[len] = '\0';
						argv_vec[argc++] = arg_copy;
					}
				}
			}
			free(scratch);
		}
		argv_vec[argc] = (char *)0;
	}
	static char *fallback_argv[2];
	fallback_argv[0] = g_crt_progname;
	fallback_argv[1] = (char *)0;
	int rc = main(argc ? argc : 1, argv_vec ? argv_vec : fallback_argv);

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
