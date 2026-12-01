#define _GNU_SOURCE
#include "main.h"
#include <spawn.h>
#include <poll.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <errno.h>
#include <stdint.h>

extern char **environ;

#define TOOL_TIMEOUT_MS 30000
#define TOOL_ARG_LIMIT 64
#define TOOL_ARG_BYTES 16384

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* No shell interpretation. The existing positional CLI contract is preserved. */
bool execute_tool_argv(const char *engine, const char *name, char *const args[],
                       char *output, size_t capacity)
{
    if (!engine || !*engine || !name || !*name || !output || capacity < 2)
        return false;
    output[0] = '\0';
    if (strpbrk(engine, " \t\r\n") || engine[0] == '-' || name[0] == '-')
        return false;
    char *argv[TOOL_ARG_LIMIT + 3] = {(char *)engine, (char *)name};
    size_t count = 0, bytes = 0;
    while (args && args[count]) {
        if (count >= TOOL_ARG_LIMIT) return false;
        size_t len = strlen(args[count]) + 1;
        if (len > TOOL_ARG_BYTES - bytes) return false;
        bytes += len;
        argv[count + 2] = args[count];
        count++;
    }
    int fd[2];
    if (pipe2(fd, O_CLOEXEC) != 0) return false;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(fd[0]); close(fd[1]); return false;
    }
    if (posix_spawnattr_init(&attr) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(fd[0]); close(fd[1]); return false;
    }
    int err = posix_spawn_file_actions_adddup2(&actions, fd[1], STDOUT_FILENO);
    if (!err) err = posix_spawn_file_actions_adddup2(&actions, fd[1], STDERR_FILENO);
    if (!err) err = posix_spawn_file_actions_addclose(&actions, fd[0]);
    if (!err) err = posix_spawn_file_actions_addclose(&actions, fd[1]);
    if (!err) err = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (!err) err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    if (!err) err = posix_spawnattr_setpgroup(&attr, 0);
    pid_t pid;
    if (!err) err = posix_spawnp(&pid, engine, &actions, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    close(fd[1]);
    if (err) { close(fd[0]); return false; }
    int flags = fcntl(fd[0], F_GETFL);
    bool ok = flags >= 0 && fcntl(fd[0], F_SETFL, flags | O_NONBLOCK) == 0;
    bool eof = false, exited = false;
    int status = 0;
    size_t used = 0;
    int64_t end = monotonic_ms() + TOOL_TIMEOUT_MS;
    while (ok && !(eof && exited)) {
        int64_t remaining = end - monotonic_ms();
        if (remaining <= 0) { ok = false; break; }
        if (!exited) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) exited = true;
            else if (w < 0 && errno != EINTR) { ok = false; break; }
        }
        if (eof) { if (!exited) usleep(10000); continue; }
        struct pollfd p = {.fd = fd[0], .events = POLLIN | POLLHUP};
        int r = poll(&p, 1, remaining > 100 ? 100 : (int)remaining);
        if (r < 0) { if (errno == EINTR) continue; ok = false; break; }
        if (!r) continue;
        char buf[4096];
        ssize_t n = read(fd[0], buf, sizeof(buf));
        if (n == 0) eof = true;
        else if (n < 0) {
            if (errno != EAGAIN && errno != EINTR) ok = false;
        } else if ((size_t)n > capacity - 1 - used || memchr(buf, 0, (size_t)n)) {
            ok = false;
        } else {
            memcpy(output + used, buf, (size_t)n);
            used += (size_t)n;
            output[used] = '\0';
        }
    }
    close(fd[0]);
    if (!ok) {
        kill(-pid, SIGKILL);
        if (!exited) while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    ok = ok && exited && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (!ok) output[0] = '\0';
    log_info("Tool execution finished: success=%d bytes=%zu", ok, used);
    return ok;
}

typedef struct {
    char *args[TOOL_ARG_LIMIT + 1];
    size_t count;
    size_t bytes;
    bool failed;
} tool_args_t;

static int collect_arg(FIOBJ value, void *udata)
{
    tool_args_t *a = udata;
    FIOBJ serialized = FIOBJ_INVALID;
    if (fiobj_type_is(value, FIOBJ_T_STRING) != 1)
        serialized = fiobj_obj2json(value, 0);
    fio_str_info_s s = fiobj_obj2cstr(serialized != FIOBJ_INVALID ? serialized : value);
    if (!s.data || a->count >= TOOL_ARG_LIMIT || s.len >= TOOL_ARG_BYTES - a->bytes ||
        memchr(s.data, 0, s.len)) a->failed = true;
    else {
        char *copy = strndup(s.data, s.len);
        if (!copy) a->failed = true;
        else { a->args[a->count++] = copy; a->bytes += s.len + 1; }
    }
    if (serialized != FIOBJ_INVALID) fiobj_free(serialized);
    return a->failed ? -1 : 0;
}

bool execute_model_tool(const char *engine, const char *name, FIOBJ arguments,
                        const char *token, const char *bucket, bool requires_auth,
                        char *output, size_t capacity)
{
    if (fiobj_type_is(arguments, FIOBJ_T_HASH) != 1 || (requires_auth && (!token || !*token)))
        return false;
    tool_args_t a = {0};
    fiobj_each1(arguments, 0, collect_arg, &a);
    if (requires_auth && !a.failed) {
        FIOBJ options = fiobj_hash_new();
        FIOBJ key = fiobj_str_new("user_token", 10);
        fiobj_hash_set(options, key, fiobj_str_new(token, strlen(token)));
        fiobj_free(key);
        if (bucket) {
            key = fiobj_str_new("bucket_id", 9);
            fiobj_hash_set(options, key, fiobj_str_new(bucket, strlen(bucket)));
            fiobj_free(key);
        }
        collect_arg(options, &a);
        fiobj_free(options);
    }
    bool ok = !a.failed && execute_tool_argv(engine, name, a.args, output, capacity);
    for (size_t i = 0; i < a.count; i++) free(a.args[i]);
    return ok;
}
