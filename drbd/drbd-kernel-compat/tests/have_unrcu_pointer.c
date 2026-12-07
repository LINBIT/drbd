/* { "version": "v5.14-rc1", "commit": "76c8eaafe4f061f3790112842a2fbb297e4bea88", "comment": "unrcu_pointer() was added to remove __rcu from a pointer", "author": "Paul E. McKenney <paulmck@kernel.org>", "date": "Wed Apr 21 14:30:54 2021 -0700" } */

#include <linux/rcupdate.h>

int *foo(int __rcu **p)
{
	return unrcu_pointer(xchg(p, NULL));
}
