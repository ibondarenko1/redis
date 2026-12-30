/* landlock.c - Restrict the access of the server to files with Landlock.
 *
 * Copyright (c) 2026-Present, Redis Ltd.
 * All rights reserved.
 *
 * Licensed under your choice of (a) the Redis Source Available License 2.0
 * (RSALv2); or (b) the Server Side Public License v1 (SSPLv1); or (c) the
 * GNU Affero General Public License v3 (AGPLv3).
 */

#include "server.h"

#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/landlock.h>)
#define HAVE_LANDLOCK 1
#endif
#endif

#ifdef HAVE_LANDLOCK

#include <fcntl.h>
#include <libgen.h>
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

/* The numbers are the same on all architectures. */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif

/* Not in the headers of the first kernels with Landlock. */
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

#define FS_READ (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)

#define FS_MODIFY (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE)

/* Rewrite a file: create a temporary file and rename it. */
#define FS_REWRITE (FS_READ | FS_MODIFY | LANDLOCK_ACCESS_FS_MAKE_REG | \
                    LANDLOCK_ACCESS_FS_REMOVE_FILE)

#define FS_WRITE (FS_REWRITE | LANDLOCK_ACCESS_FS_MAKE_DIR | \
                  LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REFER)

/* Everything that Landlock can restrict. No rule allows to execute programs, or
 * to create devices, FIFOs and symbolic links. */
#define FS_ALL (FS_WRITE | LANDLOCK_ACCESS_FS_EXECUTE | \
                LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
                LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_SOCK | \
                LANDLOCK_ACCESS_FS_MAKE_SYM)

/* The rights that a rule for a single file can have. */
#define FS_FILE (LANDLOCK_ACCESS_FS_READ_FILE | FS_MODIFY)

/* Allow 'access' for 'path' and everything below it. Returns C_ERR and sets
 * errno if this isn't possible. */
static int landlockAllow(int ruleset, uint64_t handled, const char *path, uint64_t access) {
    struct landlock_path_beneath_attr attr = {0};
    struct stat st;
    int ret = C_ERR;

    int fd = open(path, O_PATH|O_CLOEXEC);
    if (fd == -1) return C_ERR;
    if (fstat(fd, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) access &= FS_FILE;
        attr.parent_fd = fd;
        attr.allowed_access = access & handled;
        if (syscall(__NR_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &attr, 0) == 0)
            ret = C_OK;
    }
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return ret;
}

/* Allow 'access' for the directory of a file from the configuration. Files are
 * replaced (log rotation, rewrite, renewal of certificates), so a rule for the
 * file itself would soon be useless. The exception are files in the root
 * directory, where the rule would allow everything. */
static void landlockAllowDirOf(int ruleset, uint64_t handled, const char *file, uint64_t access) {
    if (file == NULL || file[0] == '\0') return;

    char *copy = zstrdup(file);
    const char *path = dirname(copy);
    if (!strcmp(path, "/")) path = file;
    if (landlockAllow(ruleset, handled, path, access) == C_ERR && errno != ENOENT)
        serverLog(LL_WARNING, "Landlock: can't allow access to %s: %s", path, strerror(errno));
    zfree(copy);
}

/* The same for a file that is only read. It can be a symbolic link. */
static void landlockAllowRead(int ruleset, uint64_t handled, const char *file) {
    if (file == NULL || file[0] == '\0') return;

    landlockAllowDirOf(ruleset, handled, file, FS_READ);
    char target[PATH_MAX];
    if (realpath(file, target) != NULL)
        landlockAllowDirOf(ruleset, handled, target, FS_READ);
}

/* Restrict the access of the server to files. This must be called before the
 * first thread is created, because it is only valid for the calling thread and
 * the threads and processes which it creates later. */
void landlockInit(void) {
    if (!server.landlock_enabled) return;

    int abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) {
        serverLog(LL_WARNING, "WARNING landlock-enabled has no effect, the kernel doesn't support Landlock: %s",
            strerror(errno));
        return;
    }

    struct landlock_ruleset_attr attr = {0};
    attr.handled_access_fs = FS_ALL;
    if (abi < 2) attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_REFER;
    if (abi < 3) attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_TRUNCATE;
    uint64_t handled = attr.handled_access_fs;

    int ruleset = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset == -1) {
        serverLog(LL_WARNING, "Can't create the Landlock ruleset: %s", strerror(errno));
        exit(1);
    }

    /* The data. The working directory is the one of the "dir" option. */
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) != NULL && !strcmp(cwd, "/"))
        serverLog(LL_WARNING, "WARNING landlock-enabled doesn't protect any files, because \"dir\" is \"/\"");
    if (landlockAllow(ruleset, handled, ".", FS_WRITE) == C_ERR) {
        serverLog(LL_WARNING, "Landlock: can't allow access to the working directory: %s", strerror(errno));
        exit(1);
    }

    /* Other files that the server writes. */
    landlockAllowDirOf(ruleset, handled, server.configfile, FS_REWRITE);
    landlockAllowDirOf(ruleset, handled, server.acl_filename, FS_REWRITE);
    if (server.cluster_enabled)
        landlockAllowDirOf(ruleset, handled, server.cluster_configfile, FS_REWRITE);
    landlockAllowDirOf(ruleset, handled, server.logfile, FS_MODIFY|LANDLOCK_ACCESS_FS_MAKE_REG);
#ifdef LOG_REQ_RES
    landlockAllowDirOf(ruleset, handled, server.req_res_logfile, FS_MODIFY|LANDLOCK_ACCESS_FS_MAKE_REG);
#endif
    landlockAllowDirOf(ruleset, handled, server.pidfile, LANDLOCK_ACCESS_FS_REMOVE_FILE);
    landlockAllowDirOf(ruleset, handled, server.unixsocket,
        LANDLOCK_ACCESS_FS_MAKE_SOCK|LANDLOCK_ACCESS_FS_REMOVE_FILE);

    /* Files that the server only reads. */
    if (server.preload_file) {
        char *path = strchr(server.preload_file, ':');
        if (path) landlockAllowRead(ruleset, handled, path+1);
    }
    landlockAllowRead(ruleset, handled, server.tls_ctx_config.cert_file);
    landlockAllowRead(ruleset, handled, server.tls_ctx_config.key_file);
    landlockAllowRead(ruleset, handled, server.tls_ctx_config.client_cert_file);
    landlockAllowRead(ruleset, handled, server.tls_ctx_config.client_key_file);
    landlockAllowRead(ruleset, handled, server.tls_ctx_config.dh_params_file);
    landlockAllowRead(ruleset, handled, server.tls_ctx_config.ca_cert_file);
    if (server.tls_ctx_config.ca_cert_dir)
        landlockAllow(ruleset, handled, server.tls_ctx_config.ca_cert_dir, FS_READ);

    listIter li;
    listNode *ln;
    listRewind(server.loadmodule_queue, &li);
    while ((ln = listNext(&li)) != NULL) {
        struct moduleLoadQueueEntry *loadmod = ln->value;
        landlockAllowRead(ruleset, handled, loadmod->path);
    }

    /* Shared libraries, name resolution, time zones, and the information about
     * the system and the process. */
    const char *system_paths[] = {"/usr", "/lib", "/lib32", "/lib64", "/etc", "/sys", NULL};
    for (int j = 0; system_paths[j]; j++)
        landlockAllow(ruleset, handled, system_paths[j], FS_READ);
    landlockAllowRead(ruleset, handled, "/etc/resolv.conf");
    landlockAllow(ruleset, handled, "/proc", FS_READ|LANDLOCK_ACCESS_FS_WRITE_FILE);
    landlockAllow(ruleset, handled, "/dev", FS_READ|LANDLOCK_ACCESS_FS_WRITE_FILE);

    /* What the user wants to allow in addition. */
    for (int write = 0; write <= 1; write++) {
        int count = write ? server.landlock_write_paths_count : server.landlock_read_paths_count;
        sds *paths = write ? server.landlock_write_paths : server.landlock_read_paths;
        for (int j = 0; j < count; j++) {
            if (landlockAllow(ruleset, handled, paths[j], write ? FS_WRITE : FS_READ) == C_ERR) {
                serverLog(LL_WARNING, "Can't open the path '%s' of landlock-%s-paths: %s",
                    paths[j], write ? "write" : "read", strerror(errno));
                exit(1);
            }
        }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 ||
        syscall(__NR_landlock_restrict_self, ruleset, 0) == -1)
    {
        serverLog(LL_WARNING, "Can't enable the Landlock ruleset: %s", strerror(errno));
        exit(1);
    }
    close(ruleset);
    server.landlock_abi = abi;
    serverLog(LL_NOTICE, "Access to files is restricted with Landlock (ABI %d)", abi);
}

#else

void landlockInit(void) {
    if (server.landlock_enabled)
        serverLog(LL_WARNING, "WARNING landlock-enabled has no effect, Redis was built without Landlock support");
}

#endif
