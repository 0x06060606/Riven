// Source of the sample binaries. build.sh compiles it for each platform.
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif
#define KEEP __attribute__((noinline))

extern int puts(const char *);
extern int host_value;

// Uses the TEA constant, loops, and is called from two places.
static KEEP unsigned mix(unsigned v, unsigned rounds) {
    unsigned sum = 0;
    for (unsigned i = 0; i < rounds; i++) {
        sum += 0x9e3779b9u;
        v += ((v << 4) ^ (v >> 5)) + sum;
    }
    return v;
}

API KEEP int sample_check(const char *key) {
    unsigned h = 0;
    while (*key)
        h = h * 31 + (unsigned char)*key++;
    if (mix(h, 32) == 0x12345678u) {
        puts("sample: key accepted");
        return 1;
    }
    puts("sample: key refused");
    return 0;
}

API KEEP int sample_scale(int v) { return (int)mix((unsigned)v, 8) + host_value; }

typedef int (*op)(int);
static KEEP int twice(int v) { return v * 2; }

// Reached only through this table, so finding it takes pointers in data.
API op const sample_ops[] = {sample_scale, twice};
API const char *const sample_names[] = {"scale operation", "twice operation"};

API int sample_run(int which, int v) { return sample_ops[which & 1](v) + sample_check(sample_names[which & 1]); }
