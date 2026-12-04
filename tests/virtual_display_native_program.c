#include "virtual_display_fixture.h"

void probe(void) {
    measure_baseline();
    ExitProcess(save("base.bin",base,sizeof(base))?0:11);
}
