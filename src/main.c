#include "main.h"
#include "ptr_client.h"
#include "execution_metrics.h"
#include <pthread.h>

#define DEFAULT_AWAIT_MS 10
#define DEFAULT_TIMEOUT DEFAULT_AWAIT_MS * 10

void replace_char(char *str, char find, char replace) 
{
    if (!str) return;
    for (; *str; ++str) {
        if (*str == find) {
            *str = replace;
        }
    }
}

// Not used in code for any functionality, left for debugging purposes
void json2cstr(FIOBJ obj, char **buffer)
{
  char* cstr = fiobj_obj2cstr(fiobj_obj2json(obj, 0)).data;
  strncpy(*buffer, cstr, strlen(cstr));
}

void await_for_lock(fio_lock_i *lock)
{
  int timeout_counter = 0;
  while (1)
  {
    fio_throttle_thread(mstons(DEFAULT_AWAIT_MS));
    if (fio_is_locked(lock) == 0 || timeout_counter >= DEFAULT_TIMEOUT)
    {
      log_debug("Freeing lock, either because unlocked or timeout hit in");
      return;
    }
    timeout_counter += 1;
  }
}

int compare_string(FIOBJ str, char *plain)
{
  fio_str_info_s info = fiobj_obj2cstr(str);
  char *mt = info.data;
  return strcmp(mt, plain);
}

char *read_string_since(char *str, const char *delim)
{
  if (strstr(str, delim) == NULL)
  {
    return str;
  }
  char *result = strsep(&str, delim);
  result = strsep(&str, delim);
  return result;
}

char *parse_content_disposition(char *cd_str)
{
  char *fname = read_string_since(cd_str, ";");
  fname = read_string_since(fname, "=");
  return fname;
}

long mstons(long milis)
{
  return milis * 10000 * 100;
}

char *read_until_delim(char **buffer, char start_token, char delim) {
    if (!buffer || !*buffer) return NULL;

    char *start = strchr(*buffer, start_token);
    if (!start) return NULL;

    char *end = strchr(start, delim);
    size_t len = end ? (size_t)(end - start) : strlen(start);

    char *result = malloc(len + 1);
    if (!result) return NULL;
    memcpy(result, start, len);
    result[len] = '\0';

    if (end)
        *buffer = end + 1;
    else
        *buffer = start + len;

    return result;
}

char *concat(const char *s1, const char *s2) {
    size_t len1 = strlen(s1);
    size_t len2 = strlen(s2);
    char *result = malloc(len1 + len2 + 1); // +1 for the null terminator
    if (!result) return NULL;
    memcpy(result, s1, len1);
    memcpy(result + len1, s2, len2 + 1); // +1 to copy the null terminator
    return result;
}

// Returns 1 if 'needle' is found anywhere in 'haystack', 0 otherwise.
int contains_substring(const char *haystack, const char *needle) {
    if (!haystack || !needle) return 0;
    return strstr(haystack, needle) != NULL ? 1 : 0;
}

static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
static void lock_log(bool locked, void *unused)
{
    (void)unused;
    if (locked) pthread_mutex_lock(&log_mutex);
    else pthread_mutex_unlock(&log_mutex);
}

void initialize_log()
{
  FILE *log_fp;
  time_t *timer = malloc(32);
  time(timer);
  struct tm *tmbuf = gmtime(timer);
  char *formatted_time = malloc(32);
  http_date2rfc2822(formatted_time, tmbuf);
  formatted_time = read_string_since(formatted_time, " ");
  char *fname = malloc(64);
  sprintf(fname, "./log/relay_%s.log", formatted_time);
  log_fp = fopen(fname, "a");
  int log_level = fio_cli_get_i("-llog");
  if (log_level == 0)
  {
    log_level = LOG_INFO;
  }
  log_set_lock(lock_log, NULL);
  if (log_fp) log_add_fp(log_fp, log_level);
  log_set_level(log_level);
  log_set_quiet(fio_cli_get_bool("-q"));
  free(fname);
}

/* Only a bounded, authenticated discovery probe. It does not expose a tool
 * to agents or dispatch an execution. PTR failure must not stop PMR. */
static void check_ptr_startup(void)
{
  ptr_config config;
  ptr_status status = ptr_config_init(&config);
  if (status == PTR_DISABLED) {
    log_info("PTR startup: disabled");
    return;
  }
  if (status == PTR_OK) {
    int64_t now = ptr_mono_ms();
    status = now < 0 ? PTR_TIMEOUT :
      ptr_discover(&config, now + config.request_ms, NULL);
  }
  if (status == PTR_OK) {
    log_info("PTR startup: authenticated fixture capability verified; per-turn authorization required");
  } else {
    log_warn("PTR startup: %s; ordinary inference remains enabled", ptr_status_name(status));
  }
}

int main(int argc, char const *argv[])
{
  /* accept command line arguments and setup default values, see "cli.c" */
  initialize_cli(argc, argv);

  initialize_log();

  if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
    log_error("Failed to initialize libcurl");
    return 1;
  }

  if (!em_configure() || (em_prometheus_enabled() && fio_cli_get_i("-w") != 1)) {
    log_error("Invalid execution metrics configuration (switches require true/false; exporter requires -w=1)");
    return 1;
  }
  check_ptr_startup();
  initialize_redis();

  /* initialize HTTP service, see "http_service.h" */
  initialize_http_service();

  /* start facil */
  fio_start(.threads = fio_cli_get_i("-t"), .workers = fio_cli_get_i("-w"));

  /* cleanup CLI, see "cli.c" */
  free_cli();
  return 0;
}
