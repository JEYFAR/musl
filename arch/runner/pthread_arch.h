extern uintptr_t __runner_get_tp(void);

static inline uintptr_t __get_tp(void)
{
	return __runner_get_tp();
}

#define TLS_ABOVE_TP
#define GAP_ABOVE_TP 0
#define DTP_OFFSET 0

#define MC_PC __gregs[0]
