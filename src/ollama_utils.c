#include "main.h"

void push_on_top_curr_req_messages(FIOBJ message, char** req_handle)
{
    FIOBJ messagekey = fiobj_str_new("messages", 8);
    FIOBJ ollama_req = FIOBJ_INVALID; 
    fiobj_json2obj(&ollama_req, *req_handle, strlen(*req_handle));  
    FIOBJ message_arr = fiobj_dup(fiobj_hash_get(ollama_req, messagekey)); 
    FIOBJ tmp_message_arr = fiobj_ary_new2(fiobj_ary_count(message_arr) + 1);
    fiobj_ary_push(tmp_message_arr, fiobj_dup(message));
    for(size_t i = 0; i < fiobj_ary_count(message_arr); i++)
    {
        fiobj_ary_push(tmp_message_arr, fiobj_dup(fiobj_ary_entry(message_arr, i)));
    }
    fiobj_hash_set(ollama_req, messagekey, tmp_message_arr);
    fiobj_free(messagekey);
    *req_handle = fiobj_obj2cstr(fiobj_obj2json(ollama_req, 0)).data;
    fiobj_free(message_arr);
    // Note: do NOT free tmp_message_arr here — fiobj_hash_set already took ownership
}

void apnd_syssec2req(FIOBJ container, char** req_handle)
{
    FIOBJ syspromptskey = fiobj_str_new("sysprompts", 10);
    FIOBJ prompts = fiobj_hash_get(container, syspromptskey);
    if(fiobj_type_is(prompts, FIOBJ_T_HASH) == 0)
    {
        return;
    }
    char* model = fio_malloc(MODEL_NAME_L);
    extract_model(&model, *req_handle);
    log_debug("%s", model);
    if(model == NULL || strlen(model) == 0)
    {
        log_error("%s", "Model is empty, cannot set sys prompts");
        return;
    }
    FIOBJ model_obj = fiobj_str_tmp();
    fiobj_str_printf(model_obj, "%s", model);
    if(fiobj_hash_haskey(prompts, model_obj) != 1)
    {
        log_error("%s %s", "Couldnt set a context message from session for", model);
        return;
    }
    FIOBJ nprompts = fiobj_hash_get(prompts, model_obj);
    log_debug("%d", fiobj_type_is(nprompts, FIOBJ_T_ARRAY));
    if(fiobj_type_is(nprompts, FIOBJ_T_ARRAY) == 1)
    {
        int promptc = fiobj_ary_count(nprompts);
        for(int i = 0; i < promptc; i++)
        {
            FIOBJ prompt_hash = fiobj_ary_entry(nprompts, i);
            if(fiobj_type_is(prompt_hash, FIOBJ_T_HASH) == 1)
            {
                push_on_top_curr_req_messages(prompt_hash, req_handle);
            }
        }
    }
    fio_free(model);
    fiobj_free(syspromptskey);
    fiobj_free(model_obj);
    // prompts is borrowed from container.
}

