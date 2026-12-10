// Test shim: makes getrandom(2) fail with EIO once the file named by PQE_FAIL_FLAG exists.
// Preloaded into a child process by tests/rng_failure.rs.
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

ssize_t getrandom(void *buf, size_t len, unsigned int flags) {
    const char *flag = getenv("PQE_FAIL_FLAG");
    if (len > 0 && flag && access(flag, F_OK) == 0) {
        errno = EIO;
        return -1;
    }
    return syscall(SYS_getrandom, buf, len, flags);
}
