/* Operator-only synthetic fixture; no user input, no public server route. */
#include "../src/ptr_client.h"
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>

static bool new_id(char out[PTR_ID_SIZE])
{
    unsigned char b[16];
    if (getrandom(b,sizeof(b),0)!=(ssize_t)sizeof(b)) return false;
    b[6]=(b[6]&15)|64; b[8]=(b[8]&63)|128;
    int n=snprintf(out,PTR_ID_SIZE,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],
        b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
    return n==36;
}
int main(void)
{
    if (curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK) return 1;
    ptr_config cfg;
    ptr_status s=ptr_config_init(&cfg);
    const char *stage="config";
    char id[PTR_ID_SIZE], correlation[PTR_ID_SIZE];
    if (s!=PTR_OK) goto done;
    if (getenv("PMR_TEST_PUBLICATION")) {
        char *reply = NULL;
        long code = 0;
        stage = "publication";
        s = ptr_registry_publish(&cfg, "{\"artifact\":\"cHJpbnQoMSk=\"}",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ptr_mono_ms() + cfg.request_ms, &code, &reply);
        if (s == PTR_OK && code != 200) s = PTR_REJECTED;
        free(reply);
        goto done;
    }
    stage="ids";
    if (!new_id(id)||!new_id(correlation)) { s=PTR_TRANSPORT; goto done; }
    stage="discovery";
    s=ptr_discover(&cfg,ptr_mono_ms()+cfg.request_ms,NULL);
    if (s!=PTR_OK) goto done;
    stage="execute";
    ptr_stats stats;
    const char sample[]="\xc5\x81\xf0\x9f\x98\x80\n";
    s=ptr_execute_fixture(&cfg,id,correlation,sample,sizeof(sample)-1,
                          ptr_mono_ms()+cfg.request_ms,NULL,&stats);
    if (s!=PTR_OK) goto done;
    printf("fixture: bytes=%u codePoints=%u lines=%u\n",
           stats.utf8_bytes,stats.code_points,stats.line_count);
    stage="cancel";
    s=ptr_cancel(&cfg,id,ptr_mono_ms()+cfg.request_ms,NULL);
done:
    fprintf(stderr,"PTR smoke %s: %s\n",stage,ptr_status_name(s));
    curl_global_cleanup();
    return s==PTR_OK?0:1;
}
