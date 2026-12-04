/* Fail fsync on one selected directory in the CLI test's disposable fixture. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int fsync(int fd) {
    int (*real_fsync)(int) = dlsym(RTLD_NEXT, "fsync");
    const char *parent = getenv("VAELCRYPT_TEST_SYNC_PARENT");
    const char *phase = getenv("VAELCRYPT_TEST_SYNC_PHASE");
    struct stat st;
    if (parent && phase && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        char proc[64], path[4096];
        snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
        ssize_t count = readlink(proc, path, sizeof path - 1);
        if (count >= 0) {
            path[count] = '\0';
            size_t len = strlen(parent);
            const char *stage = "/.vaelcrypt-stage-";
            int under_stage = strncmp(path, parent, len) == 0 &&
                              strncmp(path + len, stage, strlen(stage)) == 0;
            const char *suffix = under_stage ? strchr(path + len + 1, '/') : NULL;
            if ((strcmp(phase, "parent") == 0 && strcmp(path, parent) == 0) ||
                (strcmp(phase, "root") == 0 && under_stage && !suffix) ||
                (strcmp(phase, "descendant") == 0 && suffix &&
                 strcmp(suffix, "/tree/nested") == 0)) {
                errno = EIO;
                return -1;
            }
        }
    }
    return real_fsync(fd);
}
