#include <errno.h>

/* Test-only: fail the final file sync in a disposable Linux child process. */
int fsync(int fd) {
    (void)fd;
    errno = EIO;
    return -1;
}
