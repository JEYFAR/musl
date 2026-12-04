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

extern void __wasm_call_ctors(void);
extern int  __main_argc_argv(int argc, char **argv) __attribute__((weak));
extern int  __main_void(void) __attribute__((weak));
extern void __runner_fini(void);
extern void *malloc(size_t size);
extern void free(void *ptr);

#define RUNNER_CRT_MAX_ARGS   64
#define RUNNER_CRT_MAX_ARGLEN 512
#define RUNNER_CRT_MAX_ATEXIT 64

static char  g_crt_arg_storage[RUNNER_CRT_MAX_ARGS][RUNNER_CRT_MAX_ARGLEN];
static char *g_crt_argv[RUNNER_CRT_MAX_ARGS + 2];
static char  g_crt_progname[] = "app.ran";

typedef struct {
	void (*fn_cxa)(void *);
	void (*fn_atexit)(void);
	void  *arg;
} runner_atexit_entry_t;

static runner_atexit_entry_t g_crt_atexit[RUNNER_CRT_MAX_ATEXIT];
static int g_crt_atexit_count = 0;

void *__dso_handle = (void *)0;

__attribute__((visibility("default")))
int atexit(void (*fn)(void))
{
	if (!fn || g_crt_atexit_count >= RUNNER_CRT_MAX_ATEXIT) return -1;
	g_crt_atexit[g_crt_atexit_count].fn_cxa    = (void (*)(void *))0;
	g_crt_atexit[g_crt_atexit_count].fn_atexit = fn;
	g_crt_atexit[g_crt_atexit_count].arg       = (void *)0;
	g_crt_atexit_count++;
	return 0;
}

__attribute__((visibility("default")))
int __cxa_atexit(void (*fn)(void *), void *arg, void *dso)
{
	(void)dso;
	if (!fn || g_crt_atexit_count >= RUNNER_CRT_MAX_ATEXIT) return -1;
	g_crt_atexit[g_crt_atexit_count].fn_cxa    = fn;
	g_crt_atexit[g_crt_atexit_count].fn_atexit = (void (*)(void))0;
	g_crt_atexit[g_crt_atexit_count].arg       = arg;
	g_crt_atexit_count++;
	return 0;
}

__attribute__((visibility("default")))
int _start(void)
{
	__wasm_call_ctors();

	int rc = 0;
	if (__main_argc_argv) {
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
		rc = __main_argc_argv(argc, g_crt_argv);
	} else if (__main_void) {
		rc = __main_void();
	}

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
