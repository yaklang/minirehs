#include "native/teddy.c"
#include <stdio.h>
#include <assert.h>

enum { rules = 300, limit = 4096 };
static int32_t offsets[rules+1], actual[limit*2], expected[limit*2];
static uint8_t flat[rules*32];
static int by_id_end(const void *x, const void *y) {
    const int32_t *a = x, *b = y;
    return a[1] != b[1] ? a[1] - b[1] : a[0] - b[0];
}
int main(void) {
    for (int j=0; j<rules; ++j) {
        uint8_t *p = flat + offsets[j];
        int n = 2+j%23;
        p[0] = (uint8_t)("abr"[j%3]);
        p[1] = (uint8_t)("oyz"[j%3]);
        for(int i=2; i<n; ++i) p[i] = (uint8_t)((i*j+j)%31);
        offsets[j+1] = offsets[j]+n;
    }
    mrehs_pf *pf = mrehs_pf_new_teddy(rules,flat,offsets,2);
    assert(pf && pf->prefixLengths);
    teddy_prepare_triggers(pf);
    assert(pf->triggerLengths && teddy_has_avx2() && teddy_has_ssse3());
    for(int trial=0; trial<1024; ++trial) {
        size_t n=(size_t)(trial%512);
        uint8_t *buf=malloc(n ? n : 1);
        assert(buf);
        for (size_t i=0; i<n; ++i) buf[i]=(uint8_t)(trial+i*31u);
        for (size_t i=trial%13; i<n; i+=19) {
            int j=(int)((i*trial+7)%rules);
            size_t w=(size_t)(offsets[j+1]-offsets[j]); if(w>n-i) w=n-i;
            memcpy(buf+i,flat+offsets[j],w);
            if(trial%2==0) buf[i]-='a'-'A';
        }
        int count=0;
        for(size_t pos=0;pos<n;pos++) for(int j=0;j<rules;j++){
            size_t w=offsets[j+1]-offsets[j];
            if(w>n-pos) continue;
            size_t k=0;
            for(;k<w;k++){
                uint8_t c=buf[pos+k];
                if(c>='A' && c<='Z') c+='a'-'A';
                if(c!=flat[offsets[j]+k]) break;
            }
            if(k==w){assert(count<limit);expected[2*count]=(int32_t)(pos+w);expected[2*count+1]=j;count++;}
        }
        qsort(expected,count,2*sizeof(int32_t),by_id_end);
        for(int scalar=0;scalar<4;scalar++){
            int got=scalar ? mrehs_pf_scan_scalar(pf,buf,n,actual,limit) : mrehs_pf_scan(pf,buf,n,actual,limit);
            if(scalar==2) got=teddy_scan_ssse3(pf,buf,n,actual,limit);
            if(scalar==3) got=teddy_scan_avx2(pf,buf,n,actual,limit);
            assert(got==count); qsort(actual,got,2*sizeof(int32_t),by_id_end);
            assert(!memcmp(expected,actual,2*got*sizeof(int32_t)));
        }
        free(buf);
    }
    mrehs_pf_free(pf);
    puts("PASS: 1024 subjects, 300 literals; native SIMD and scalar vs exhaustive byte matching");
}
