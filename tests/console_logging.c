#include "../src/log.h"
#include <string.h>

int main(int argc, char **argv) {
  log_set_level(LOG_INFO);
  log_set_quiet(argc > 1 && strcmp(argv[1], "quiet") == 0);
  log_debug("hidden-debug");
  log_info("console-info");
  log_warn("console-warn");
  log_error("console-error");
  return 0;
}
