/* { "version": "v4.2-rc1", "commit": "06931e62246844c73fba24d7aeb4a5dc897a2739", "comment": "topology_thread_cpumask() was renamed to topology_sibling_cpumask()", "author": "Bartosz Golaszewski <bgolaszewski@baylibre.com>", "date": "Tue May 26 15:11:28 2015 +0200" } */

#include <linux/topology.h>

const struct cpumask *foo(int cpu)
{
	return topology_sibling_cpumask(cpu);
}
