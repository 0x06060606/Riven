// Source of the samples for structs. build.sh compiles it.
#ifdef _WIN32
#define API __declspec(dllexport)
int _fltused; // expected of anything that uses floats
#else
#define API __attribute__((visibility("default")))
#endif
#define KEEP __attribute__((noinline))

struct Vec3 { float x, y, z; };
struct Weapon { int ammo, max; const char *name; };
struct Player {
    void *vtable;
    struct Vec3 pos;       // 0x08
    int health;            // 0x14
    struct Weapon *weapon; // 0x18
    int kills[4];          // 0x20
    struct Player *next;   // 0x30
};

// Gets its struct from the function below.
static KEEP void respawn(struct Player *p) {
    p->pos.y = 64;
    p->health = 100;
    p->next = 0;
}

API KEEP int object_damage(struct Player *p, int n) {
    p->health -= n;
    if (p->health <= 0) {
        p->kills[2]++;
        respawn(p);
    }
    return p->weapon->ammo;
}

// A loop along a list.
API KEEP int object_total(struct Player *p) {
    int sum = 0;
    for (; p; p = p->next)
        sum += p->health + p->weapon->max;
    return sum;
}
