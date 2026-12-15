#include "main.h"
#include "execution.h"
#include <ctype.h>
#include <pthread.h>


static FIOBJ paths = FIOBJ_INVALID;
// hssi_s is actually a hash
// volatile allows the server to run in 1 worker, but in multi-threaded mode
// should move to IPC mechanism
volatile FIOBJ hssi_s = FIOBJ_INVALID;


typedef struct pending_memory_s {
  char *session_id;
  char *request;
  struct pending_memory_s *next;
} pending_memory_t;

static pthread_mutex_t pending_memory_lock = PTHREAD_MUTEX_INITIALIZER;
static pending_memory_t *pending_memory_head = NULL;

static bool valid_session_id(const char *session_id)
{
  if (!session_id || !*session_id) return false;
  for (const unsigned char *p = (const unsigned char *)session_id; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_') return false;
  return true;
}

static void discard_pending_memory(const char *session_id)
{
  pthread_mutex_lock(&pending_memory_lock);
  pending_memory_t **entry = &pending_memory_head;
  while (*entry) {
    if (strcmp((*entry)->session_id, session_id) == 0) {
      pending_memory_t *removed = *entry;
      *entry = removed->next;
      free(removed->session_id);
      free(removed->request);
      free(removed);
      break;
    }
    entry = &(*entry)->next;
  }
  pthread_mutex_unlock(&pending_memory_lock);
}

static bool store_pending_memory(const char *session_id, char *request)
{
  pending_memory_t *entry = calloc(1, sizeof(*entry));
  if (!entry) return false;
  entry->session_id = strdup(session_id);
  entry->request = request;
  if (!entry->session_id) {
    free(entry);
    return false;
  }
  pthread_mutex_lock(&pending_memory_lock);
  pending_memory_t **current = &pending_memory_head;
  while (*current) {
    if (strcmp((*current)->session_id, session_id) == 0) {
      pending_memory_t *old = *current;
      entry->next = old->next;
      *current = entry;
      free(old->session_id);
      free(old->request);
      free(old);
      pthread_mutex_unlock(&pending_memory_lock);
      return true;
    }
    current = &(*current)->next;
  }
  entry->next = pending_memory_head;
  pending_memory_head = entry;
  pthread_mutex_unlock(&pending_memory_lock);
  return true;
}

static char *take_pending_memory(const char *session_id)
{
  char *request = NULL;
  pthread_mutex_lock(&pending_memory_lock);
  pending_memory_t **entry = &pending_memory_head;
  while (*entry) {
    if (strcmp((*entry)->session_id, session_id) == 0) {
      pending_memory_t *removed = *entry;
      *entry = removed->next;
      request = removed->request;
      free(removed->session_id);
      free(removed);
      break;
    }
    entry = &(*entry)->next;
  }
  pthread_mutex_unlock(&pending_memory_lock);
  return request;
}

static void on_memory_header_present(http_s *h)
{
  FIOBJ headers = h->headers;
  FIOBJ r = http_req2str(h);
  FIOBJ query_cp = fiobj_str_copy(h->query);
  char *session_id = read_string_since(fiobj_obj2cstr(query_cp).data, "=");
  if (!valid_session_id(session_id)) {
    fiobj_free(query_cp);
    fiobj_free(r);
    return;
  }
  FIOBJ mem_hdr_key = fiobj_str_new("x-memory", 8);
  int is_present = fiobj_hash_haskey(headers, mem_hdr_key);
  log_debug("MEM-HDR: %d", is_present);
  if(is_present == 1)
  {
    FIOBJ memory_config = fiobj_hash_get(headers, mem_hdr_key);
    log_debug("HDR-TYPE: %s", fiobj_type_name(memory_config));
    if(fiobj_type_is(memory_config, FIOBJ_T_STRING) == 1)
    {
      FIOBJ mem_off_str = fiobj_str_new("0", 1);

      if(strcmp(fiobj_obj2cstr(memory_config).data, fiobj_obj2cstr(mem_off_str).data) == 0)
      {
        log_debug("Memory header is set to 0, skipping");
        discard_pending_memory(session_id);
        fiobj_free(query_cp);
        fiobj_free(r);
        fiobj_free(mem_hdr_key);
        //fiobj_free(memory_config);
        fiobj_free(mem_off_str);
        return;
      }
      fio_str_info_s b = fiobj_obj2cstr(h->body);
      char* msg = newest_message_from_request(b.data);
      char* model = malloc(MODEL_NAME_L);
      extract_model(&model, b.data);
      char fname[512];
      int fname_len = snprintf(fname, sizeof(fname), "tools/%s_message", session_id);
      FILE *fp = fname_len > 0 && (size_t)fname_len < sizeof(fname) ? fopen(fname, "w") : NULL;
      if (!fp) {
        log_warn("Unable to prepare memory input.");
        fiobj_free(query_cp);
        fiobj_free(r);
        fiobj_free(mem_hdr_key);
        fiobj_free(mem_off_str);
        return;
      }
      fprintf(fp, "%s", msg);
      fclose(fp);
      // Memory script shall be deployed not as a tool, but with a server itself or configured through .json
      char* memory_result = malloc(MEMRES_L);
      memset(memory_result, 0, MEMRES_L);
      char *memory_args[] = {model, session_id, NULL};
      if (!execute_tool_argv("python", "tools/memory.py", memory_args, memory_result, MEMRES_L))
          log_warn("Memory tool execution failed.");
      FIOBJ memory_message = fiobj_hash_new();
      FIOBJ memory_message_obj = fiobj_str_new(memory_result, strlen(memory_result));
      FIOBJ role_key_s = fiobj_str_new("role", 4);
      FIOBJ content_key_s = fiobj_str_new("content", 7);
      FIOBJ system_key_s = fiobj_str_new("system", 6);
      // FIXME: Move keys and value objects into refference access variable, so those could be freed
      fiobj_hash_set(memory_message, role_key_s, system_key_s);
      fiobj_hash_set(memory_message, content_key_s, memory_message_obj);
      char* req_handle = malloc(b.len + 1);
      if (!req_handle) {
        free(memory_result);
        fiobj_free(query_cp);
        fiobj_free(memory_message);
        fiobj_free(r);
        fiobj_free(mem_hdr_key);
        fiobj_free(mem_off_str);
        return;
      }
      memcpy(req_handle, b.data, b.len + 1);
      char *original_req_handle = req_handle;
      push_on_top_curr_req_messages(memory_message, &req_handle);
      if (req_handle != original_req_handle)
        free(original_req_handle);
      if (!store_pending_memory(session_id, req_handle))
        free(req_handle);
      free(memory_result);
      fiobj_free(query_cp);
      fiobj_free(memory_message_obj);
      fiobj_free(role_key_s);
      fiobj_free(content_key_s);
      fiobj_free(system_key_s);
      fiobj_free(memory_message);
      fiobj_free(r);
      fiobj_free(mem_hdr_key);
    }
    else
    {
      fiobj_free(query_cp);
      fiobj_free(r);
      fiobj_free(mem_hdr_key);
    }
  }
  else
  {
    fiobj_free(query_cp);
    fiobj_free(r);
    fiobj_free(mem_hdr_key);
  }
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
    char* request_body = NULL;
    FIOBJ rag_key = fiobj_str_new("x-rag", 5);
    FIOBJ rag_value = fiobj_hash_get(h->headers, rag_key);
    bool rag = fiobj_type_is(rag_value, FIOBJ_T_STRING) == 1 &&
        strcmp(fiobj_obj2cstr(rag_value).data, "1") == 0;
    fiobj_free(rag_key);
    if(rag){
      fio_str_info_s rb = fiobj_obj2cstr(json);
      request_body = malloc(rb.len + 1);
      if (!request_body) {
        fiobj_free(query_cp);
        http_send_error(h, 500);
        return;
      }
      memcpy(request_body, rb.data, rb.len);
      request_body[rb.len] = '\0';
    } else {
      request_body = take_pending_memory(sess_id_raw);
      if (!request_body) {
        fio_str_info_s rb = fiobj_obj2cstr(json);
        request_body = malloc(rb.len + 1);
        if (!request_body) {
          fiobj_free(query_cp);
          http_send_error(h, 500);
          return;
        }
        memcpy(request_body, rb.data, rb.len);
        request_body[rb.len] = '\0';
      }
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

static void on_http_request(http_s *h) {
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
        on_memory_header_present(h);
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
  discard_pending_memory(sse->udata);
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
}
