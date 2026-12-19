#ifndef EXTRA_PROBES_H
#define EXTRA_PROBES_H
#include "../probes.h"

/* Our own additional probes (the assignment asks for >= 3 new ones).
 * Same contract as run_probe(): BLOCKED if the action failed, ALLOWED if it
 * succeeded, ERROR for an unknown name. */
probe_result run_extra_probe(const char *name);

extern const char *const extra_probe_names[];   /* NULL-terminated */

#endif
