#include "execution_metrics_http.h"
#include "main.h"
#include "execution.h"
#include "agent_tools.h"
#include "ptr_client.h"
#include <openssl/crypto.h>
#include <ctype.h>
#include "plain_request.h"


static FIOBJ paths = FIOBJ_INVALID;
// hssi_s is actually a hash
// volatile allows the server to run in 1 worker, but in multi-threaded mode
// should move to IPC mechanism
volatile FIOBJ hssi_s = FIOBJ_INVALID;


static bool valid_session_id(const char *session_id)
{
  if (!session_id || !*session_id) return false;
  for (const unsigned char *p = (const unsigned char *)session_id; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_') return false;
  return true;
}

static void on_models_request(http_s *h) {
  FIOBJ models = get_models_json();
  FIOBJ json = fiobj_obj2json(models, 0);
  fio_str_info_s json_str = fiobj_obj2cstr(json);
  http_set_header(h, HTTP_HEADER_CONTENT_TYPE, http_mimetype_find("json", 4));
  http_send_body(h, json_str.data, json_str.len);
  fiobj_free(models);
  fiobj_free(json);
}

static void on_chat_message(http_s *h) {
  FIOBJ json = h->body;
  size_t is_post = compare_string(h->method, "POST");
  size_t is_get = compare_string(h->method, "GET");
  if(fiobj_type(json) == FIOBJ_T_NULL && is_post == 0){
    http_send_error(h, (size_t)400);
    return; 
  }
  FIOBJ query_cp = fiobj_str_copy(h->query);
  char* sess_id_raw = fiobj_obj2cstr(query_cp).data;
  log_debug("%s", sess_id_raw);
  sess_id_raw = read_string_since(sess_id_raw, "=");
  if (!valid_session_id(sess_id_raw) || execution_reserved_id(sess_id_raw)) {
    fiobj_free(query_cp);
    http_send_error(h, 400);
    return;
  }

  if(is_post == 0){
    char* response;
    fio_str_info_s body = fiobj_obj2cstr(json);
    char *request_body = NULL;
    FIOBJ tool_key = fiobj_str_new("x-tool", 6);
    bool explicit_tool = fiobj_hash_haskey(h->headers, tool_key);
    fiobj_free(tool_key);
    if (explicit_tool || !pmr_plain_request(body.data, body.len, &request_body)) {
      log_warn("Tool-bearing or invalid legacy chat request rejected.");
      fiobj_free(query_cp);
      http_send_error(h, 400);
      return;
    }
    FIOBJ key = fiobj_str_new(sess_id_raw, strlen(sess_id_raw));
    http_sse_s* hssi = (http_sse_s*)fiobj_ptr_unwrap(fiobj_hash_get(hssi_s, key));
    log_debug("HSSI handles count: %d", fiobj_hash_count(hssi_s));
    pass_chat_message(sess_id_raw, request_body, &response, hssi, h);
    free(request_body);
    if(strcmp(response, "no_id") == 0)
    {
      http_set_header(h, fiobj_str_new("X-Precondition", 13), fiobj_str_new("Sent too early, first initiate SSE connection", 46));
      char* loc_value = malloc(strlen(sess_id_raw)+9);
      sprintf(loc_value, "/sess_id=%s", sess_id_raw);
      http_set_header(h, fiobj_str_new("Location", 9), fiobj_str_new(loc_value, strlen(loc_value)));
      http_send_error(h, (size_t)412);
      return;
    }
    http_send_body(h, response, strlen(response));
    fiobj_free(key);
  }
  if(is_get == 0){
    http_send_error(h, (size_t)400);
  }
  fiobj_free(query_cp);
  fiobj_free(json);
}

// Server-based functions

/* Authenticate publication independently of inference, before reading or
 * relaying artifacts. PTR also verifies this credential over mTLS. */
static bool publication_authenticate(const char secret[65])
{
  const char *path = getenv("PMR_PTR_PUBLICATION_SECRET_FILE");
  if (!path || path[0] != '/') {
    log_warn("PTR publication rejected: stage=pmr_secret_config");
    return false;
  }
  FILE *file = fopen(path, "rb");
  if (!file) {
    log_warn("PTR publication rejected: stage=pmr_secret_read");
    return false;
  }
  char expected[67] = {0};
  size_t len = fread(expected, 1, sizeof(expected), file);
  bool ok = !ferror(file) && (len == 64 || (len == 65 && expected[64] == '\n'));
  fclose(file);
  if (!ok) {
    log_warn("PTR publication rejected: stage=pmr_secret_format");
  } else if (CRYPTO_memcmp(expected, secret, 64) != 0) {
    log_warn("PTR publication rejected: stage=pmr_secret_mismatch");
    ok = false;
  }
  OPENSSL_cleanse(expected, sizeof(expected));
  return ok;
}

static void on_ptr_publish(http_s *h)
{
  static atomic_flag busy = ATOMIC_FLAG_INIT;
  if (!execution_authenticate(h)) {
    log_warn("PTR publication rejected: stage=pmr_execution_auth");
    http_send_error(h, 403);
    return;
  }
  if (compare_string(h->method, "POST") != 0) {
    http_send_error(h, 405);
    return;
  }
  static const char header_name[] = "x-ptr-publication-secret";
  FIOBJ key = fiobj_str_new(header_name, sizeof(header_name) - 1);
  FIOBJ value = fiobj_hash_get(h->headers, key);
  fiobj_free(key);
  if (fiobj_type(value) != FIOBJ_T_STRING) {
    log_warn("PTR publication rejected: stage=pmr_publication_header");
    http_send_error(h, 403);
    return;
  }
  fio_str_info_s header = fiobj_obj2cstr(value);
  char secret[65] = {0};
  if (header.len != sizeof(secret) - 1) {
    log_warn("PTR publication rejected: stage=pmr_publication_header_length");
    http_send_error(h, 403);
    return;
  }
  memcpy(secret, header.data, sizeof(secret) - 1);
  if (strspn(secret, "0123456789abcdef") != sizeof(secret) - 1) {
    log_warn("PTR publication rejected: stage=pmr_publication_header_format");
    OPENSSL_cleanse(secret, sizeof(secret));
    http_send_error(h, 403);
    return;
  }
  if (!publication_authenticate(secret)) {
    OPENSSL_cleanse(secret, sizeof(secret));
    http_send_error(h, 403);
    return;
  }
  fio_str_info_s body = fiobj_obj2cstr(h->body);
  if (!body.data || !body.len || body.len > 128U * 1024U || memchr(body.data, 0, body.len)) {
    log_warn("PTR publication rejected: stage=pmr_envelope");
    OPENSSL_cleanse(secret, sizeof(secret));
    http_send_error(h, body.len > 128U * 1024U ? 413 : 400);
    return;
  }
  if (atomic_flag_test_and_set(&busy)) {
    log_warn("PTR publication rejected: stage=pmr_busy");
    OPENSSL_cleanse(secret, sizeof(secret));
    http_send_error(h, 429);
    return;
  }

  char *payload = strndup(body.data, body.len), *response = NULL;
  ptr_config config;
  long code = 0;
  ptr_status status = ptr_config_init(&config);
  if (status != PTR_OK) {
    log_warn("PTR publication unavailable: stage=pmr_ptr_config status=%s", ptr_status_name(status));
  } else if (!payload) {
    status = PTR_UNAVAILABLE;
    log_warn("PTR publication unavailable: stage=pmr_allocation");
  } else {
    status = ptr_registry_publish(&config, payload, secret, ptr_mono_ms() + 3000, &code, &response);
    if (status != PTR_OK || code != 200)
      log_warn("PTR publication failed: stage=ptr_exchange status=%s http=%ld", ptr_status_name(status), code);
    else
      log_info("PTR publication acknowledged: http=200");
  }
  free(payload);
  OPENSSL_cleanse(secret, sizeof(secret));

  if (status == PTR_OK && code == 200) {
    http_set_header(h, HTTP_HEADER_CONTENT_TYPE, http_mimetype_find("json", 4));
    http_send_body(h, response, strlen(response));
  } else if (status == PTR_OK && (code == 400 || code == 403 || code == 409 || code == 413 || code == 429 || code == 503 || code == 504)) {
    http_send_error(h, (size_t)code);
  } else if (status == PTR_TIMEOUT) {
    http_send_error(h, 504);
  } else if (status == PTR_TRANSPORT || status == PTR_PROTOCOL_ERROR || status == PTR_OK) {
    http_send_error(h, 502);
  } else {
    http_send_error(h, 503);
  }
  free(response);
  atomic_flag_clear(&busy);
}

static void on_http_request(http_s *h) {
  if (compare_string(h->path, "/metrics") == 0) { http_send_error(h, 404); return; }
  if (compare_string(h->path, "/chat/tools/publish") == 0) { on_ptr_publish(h); return; }
  if (compare_string(h->path, "/chat/tools") == 0) {
    if (!execution_authenticate(h)) { http_send_error(h, 403); return; }
    if (compare_string(h->method, "GET") != 0) { http_send_error(h, 405); return; }
    agent_tools_catalog_http(h); return;
  }
  if (compare_string(h->path, "/chat/execute") == 0) { execution_handle_post(h); return; }
  // Handle /models directly (not in config endpoints)
  if(compare_string(h->path, "/models") == 0){
    on_models_request(h);
    return;
  }
  for(size_t i = 0; i < fiobj_hash_count(paths); i++){
    FIOBJ key = fiobj_num_new((intptr_t)i);
    char* path = fiobj_obj2cstr(fiobj_hash_get(paths, key)).data;
    if(compare_string(h->path, path) == 0){
      if(strcmp(path, "/chat/message") == 0){
        fio_str_info_s q = fiobj_obj2cstr(h->query);
        if (q.len >= 13 && !memcmp(q.data, "sess_id=exec-", 13)) { http_send_error(h, 400); return; }
        on_chat_message(h);
        break;
      }
    }
  }
}

static void on_sse_open(http_sse_s* sse) {
  http_sse_set_timout(sse, fio_cli_get_i("-ping"));
  if (execution_reserved_id(sse->udata)) {
    if (execution_register(sse)) http_sse_write(sse, .event = {.data = "connection", .len = 10}, .data = {.data = "ready", .len = 5});
    else http_sse_write(sse, .event = {.data = "errmessage", .len = 10}, .data = {.data = "Execution session unavailable.", .len = 30});
    return;
  }  
  FIOBJ val = fiobj_ptr_wrap(sse);
  FIOBJ skey = fiobj_str_new(sse->udata, strlen(sse->udata));
  log_debug("Handle wrapper pointer (On_SSE_Open): %p", val);
  int res = fiobj_hash_set(hssi_s, skey, val);
  if(res == -1){
    log_fatal("Moving sse object to shared hash failed.");
    return;
  }
  http_sse_write(sse, .event = {.data = "connection", .len = 10},
                 .data = {.data = "ready", .len = 5});
}

static void on_sse_close(http_sse_s* sse){
  if (execution_reserved_id(sse->udata)) { execution_unregister(sse); free(sse->udata); return; }
  FIOBJ skey = fiobj_str_new(sse->udata, strlen(sse->udata));
  log_debug("%s :: %s", "TRY-DISCONN", sse->udata);
  fiobj_hash_remove(hssi_s, skey);
  log_debug("%s", "OK-DISCONN");
  log_info("Session for %s disconnected", sse->udata);
}

static void on_sse_upgrade(http_s* request, char* requested_protocol, size_t len)
{
  log_debug("UPREQ: %s", requested_protocol);
  char* sess_id_raw = fiobj_obj2cstr(request->query).data;
  if(compare_string(request->query, "null") == 0){
    log_fatal("Missing query, aborting upgrade");
    return;
  }
  sess_id_raw = read_string_since(sess_id_raw, "=");
  if (!valid_session_id(sess_id_raw)) { http_send_error(request, 400); return; }
  if (execution_reserved_id(sess_id_raw) && (!execution_session_id(sess_id_raw) || !execution_authenticate(request))) {
    http_send_error(request, 403); return;
  }
  http_upgrade2sse(request, 
                  .on_open = on_sse_open, 
                  .on_close = on_sse_close, 
                  .udata = strdup(sess_id_raw)
  );
}

void initialize_http_service(void) {
  if(hssi_s == FIOBJ_INVALID){
    hssi_s = fiobj_hash_new();
  }
  paths = fiobj_hash_new();
  const char* config_path = fio_cli_get("-cfg");
  FILE* config_f_struct;
  config_f_struct = fopen(config_path, "r");
  if(config_f_struct == NULL){
    // Failover cause there is no config file, cannot proceed.
    log_error("Aborting because there is no config file.");
    exit(-1);
  }
  int config_fd = fileno(config_f_struct);
  FIOBJ holder = fiobj_data_newfd(config_fd);  
  fio_str_info_s stream = fiobj_data_read(holder, 0);
  FIOBJ container = FIOBJ_INVALID;
  size_t consumed = fiobj_json2obj(&container, stream.data, strlen(stream.data));
  FIOBJ endpoints_key = fiobj_str_new("endpoints", 9);
  if (consumed > 0 
      && FIOBJ_TYPE_IS(container, FIOBJ_T_HASH)
      && fiobj_hash_get(container, endpoints_key)) { 
    FIOBJ endpoints = fiobj_hash_get(container, endpoints_key);
    fiobj_type_enum array_t = FIOBJ_T_ARRAY;
    size_t endpoints_type = fiobj_type_is(endpoints, array_t);
    if(endpoints_type == 1)
    {
      for(size_t i = 0; i < fiobj_ary_count(endpoints); i++){
        FIOBJ key = fiobj_num_new((intptr_t)i);
        int res = fiobj_hash_set(paths, key, fiobj_dup(fiobj_ary_index(endpoints, i)));
        if(res == -1){
          continue;
        }
        fiobj_free(key);
      }
    }
    // Load tool_support list from config if present
    load_tool_support_from_config(container);
  }
  fiobj_free(endpoints_key);
  fiobj_free(container);
  fiobj_free(holder);

  // Fetch available models from Ollama at startup
  load_models_from_ollama();

  if (http_listen(fio_cli_get("-p"), fio_cli_get("-b"),
                  .on_request = on_http_request,
                  .on_upgrade = on_sse_upgrade,
                  .max_body_size = fio_cli_get_i("-maxbd") * 1024 * 1024,
                  .ws_max_msg_size = fio_cli_get_i("-max-msg") * 1024,
                  .public_folder = fio_cli_get("-public"),
                  .log = fio_cli_get_bool("-log"),
                  .timeout = fio_cli_get_i("-keep-alive"),
                  .ws_timeout = fio_cli_get_i("-ping")) == -1) {
    /* listen failed ?*/
    log_fatal("ERROR: facil couldn't initialize HTTP service (already running?)");
    exit(1);
  }
  if (!em_http_start(fio_cli_get("-p")))
    log_warn("Cannot start dedicated metrics listener; execution remains available");
}
