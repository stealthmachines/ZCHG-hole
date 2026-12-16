/* verify.c - runs the directive's mandatory assertions and the mesh router's. */
#include "hdgl_core.h"
#include "hdgl_mesh_route.h"
#include <stdio.h>
int main(void) {
    run_hdgl_self_verification();
    run_hdgl_mesh_verification();
    printf("hdgl_core: all self-verification assertions passed\n");
    return 0;
}
