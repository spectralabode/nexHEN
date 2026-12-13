/*
 * Experimental PS4 9.00 registry/net-flag probe.
 *
 * This runs inside SceShellUI via ps4debug-NG RPC. It is self-contained:
 * no imports, no libc, and no dependency on the host socket after this
 * function starts.
 *
 * 0x14190600 is documented as NET_COMMON_net_flag, but its exact relationship
 * to Settings > Network > Connect to the Internet is not established yet.
 * Safety policy: only test an ON-looking value (1 -> 0 -> 1). If the current
 * value is 0, do not write 1 or risk unexpectedly enabling Internet access.
 */

#include <stdint.h>

#define REGMGR_SYSCALL 532
#define SYS_NANOSLEEP 240
#define NET_FLAG_KEY 0x14190600u
#define REPORT_MAGIC 0x4e465052u
#define REPORT_DONE  0x444f4e45u
#define SENTINEL ((int32_t)0x7f7f7f7f)

struct probe_report {
  uint32_t magic;
  int32_t get_sys;
  int32_t get_api;
  int32_t original_value;
  int32_t target_value;
  int32_t set_sys;
  int32_t set_api;
  int32_t readback_sys;
  int32_t readback_api;
  int32_t observed_value;
  int32_t sleep_sys;
  int32_t restore_attempts;
  int32_t restore_set_sys;
  int32_t restore_set_api;
  int32_t final_read_sys;
  int32_t final_read_api;
  int32_t final_value;
  uint32_t done;
};

static int regmgr_call(uint32_t operation, uint32_t key, int32_t *api_result,
                       uint32_t *value) {
  long result = 0;
  unsigned char error = 0;
  register long r10 asm("r10") = (long)value;
  register long r8 asm("r8") = sizeof(uint32_t);

  /* PS4 syscall 532: sys_regmgr_call(op, id, result, value, len). */
  asm volatile("syscall"
               : "=a"(result), "=@ccc"(error), "+r"(r10), "+r"(r8)
               : "a"((long)REGMGR_SYSCALL), "D"((long)operation),
                 "S"((long)key), "d"((long)api_result)
               : "rcx", "r11", "memory");

  return error ? (int)-result : (int)result;
}

static int sleep_milliseconds(uint32_t milliseconds) {
  struct timespec_local {
    int64_t seconds;
    int64_t nanoseconds;
  } request;

  request.seconds = milliseconds / 1000;
  request.nanoseconds = (int64_t)(milliseconds % 1000) * 1000000;

  long result = SYS_NANOSLEEP;
  unsigned char error = 0;

  asm volatile("syscall"
               : "+a"(result), "=@ccc"(error)
               : "D"(&request), "S"((void *)0)
               : "rcx", "r11", "memory");

  return error ? (int)-result : (int)result;
}

static int read_int(uint32_t key, int32_t *sys_result, int32_t *api_result,
                    int32_t *value) {
  *api_result = SENTINEL;
  *value = SENTINEL;
  *sys_result = regmgr_call(2, key, api_result, (uint32_t *)(void *)value);
  return (*sys_result == 0 && *api_result == 0);
}

static void write_int(uint32_t key, int32_t value, int32_t *sys_result,
                      int32_t *api_result) {
  uint32_t input = (uint32_t)value;
  *api_result = SENTINEL;
  *sys_result =
      regmgr_call(1, key, api_result, (uint32_t *)(void *)&input);
}

__attribute__((visibility("default"), used, noinline))
uint64_t netflag_probe(uint64_t key_arg, uint64_t duration_arg,
                       uint64_t report_arg, uint64_t reserved) {
  (void)reserved;

  if ((uint32_t)key_arg != NET_FLAG_KEY || !report_arg)
    return 10;

  volatile struct probe_report *report =
      (volatile struct probe_report *)(uintptr_t)report_arg;

  report->magic = REPORT_MAGIC;
  report->get_sys = SENTINEL;
  report->get_api = SENTINEL;
  report->original_value = SENTINEL;
  report->target_value = -1;
  report->set_sys = SENTINEL;
  report->set_api = SENTINEL;
  report->readback_sys = SENTINEL;
  report->readback_api = SENTINEL;
  report->observed_value = SENTINEL;
  report->sleep_sys = SENTINEL;
  report->restore_attempts = 0;
  report->restore_set_sys = SENTINEL;
  report->restore_set_api = SENTINEL;
  report->final_read_sys = SENTINEL;
  report->final_read_api = SENTINEL;
  report->final_value = SENTINEL;
  report->done = 0;

  const uint32_t key = NET_FLAG_KEY;
  int32_t original = SENTINEL;
  int32_t get_sys = SENTINEL;
  int32_t get_api = SENTINEL;

  if (!read_int(key, &get_sys, &get_api, &original)) {
    report->get_sys = get_sys;
    report->get_api = get_api;
    report->done = REPORT_DONE;
    return 1;
  }

  report->get_sys = get_sys;
  report->get_api = get_api;
  report->original_value = original;

  /* Never guess at a bitfield encoding or mutate unexpected data. */
  if (original != 0 && original != 1) {
    report->done = REPORT_DONE;
    return 2;
  }

  /*
   * Do not turn the network on during this test. If the candidate flag is
   * already 0, finish without changing anything.
   */
  if (original == 0) {
    report->done = REPORT_DONE;
    return 3;
  }

  const int32_t target = 0;
  report->target_value = target;

  /*
   * From this point onward, every path attempts to restore original == 1.
   * The write, delay, and restoration happen on the PS4, not in Python.
   */
  int32_t set_sys = SENTINEL;
  int32_t set_api = SENTINEL;
  write_int(key, target, &set_sys, &set_api);
  report->set_sys = set_sys;
  report->set_api = set_api;

  int32_t observed = SENTINEL;
  int32_t readback_sys = SENTINEL;
  int32_t readback_api = SENTINEL;
  const int readback_ok =
      read_int(key, &readback_sys, &readback_api, &observed);

  report->readback_sys = readback_sys;
  report->readback_api = readback_api;
  report->observed_value = observed;

  if (readback_ok && observed == target) {
    uint32_t hold_ms = (uint32_t)duration_arg;
    if (hold_ms < 250)
      hold_ms = 250;
    if (hold_ms > 5000)
      hold_ms = 5000;
    report->sleep_sys = sleep_milliseconds(hold_ms);
  }

  int restored = 0;
  for (int attempt = 1; attempt <= 5; ++attempt) {
    int32_t restore_sys = SENTINEL;
    int32_t restore_api = SENTINEL;
    report->restore_attempts = attempt;
    write_int(key, original, &restore_sys, &restore_api);
    report->restore_set_sys = restore_sys;
    report->restore_set_api = restore_api;

    int32_t read_value = SENTINEL;
    int32_t final_read_sys = SENTINEL;
    int32_t final_read_api = SENTINEL;
    const int final_read_ok =
        read_int(key, &final_read_sys, &final_read_api, &read_value);

    report->final_read_sys = final_read_sys;
    report->final_read_api = final_read_api;
    report->final_value = read_value;

    if (final_read_ok && read_value == original) {
      restored = 1;
      break;
    }

    sleep_milliseconds(100);
  }

  report->done = REPORT_DONE;
  return restored ? 0 : 5;
}
